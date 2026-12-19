import { spawn } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const token = (process.env.DSO_TG_BOT_TOKEN || '').trim();
const allowedChatId = String(process.env.DSO_TG_CHAT_ID || '').trim();
const baseUrl = (process.env.DSO_BASE_URL || 'https://localhost:7263').replace(/\/+$/, '');
const demoKeyFile = path.join(os.homedir(), 'Desktop', 'devsecops-demo-key.txt');

if (!token || !allowedChatId) {
  console.error('[ECHEC] DSO_TG_BOT_TOKEN ou DSO_TG_CHAT_ID manquant.');
  process.exit(1);
}

const tgApi = `https://api.telegram.org/bot${token}`;
let activeRun = null; // { child, label, mode, startedAt, aborted, currentAct }
let stopping = false;

const MAIN_KEYBOARD = {
  inline_keyboard: [
    [
      { text: '\u{1F3AC} Mode Acte par Acte (Clicker)', callback_data: 'demo:step' },
    ],
    [
      { text: '\u25B6\uFE0F D\u00E9mo Auto (4s)', callback_data: 'demo:live:4000' },
      { text: '\u26A1 Auto Rapide (2.2s)', callback_data: 'demo:live:2200' },
    ],
    [
      { text: '\u{1F525} Lancer Scan CI/CD Live', callback_data: 'demo:attack' },
      { text: '\u{1F6EB} Check Pr\u00E9-Vol', callback_data: 'demo:preflight' },
    ],
    [
      { text: '\u{1F9EA} V\u00E9rifier Pack 3', callback_data: 'demo:verify' },
      { text: '\u{1F9E0} Fiche Q&A Jury', callback_data: 'demo:qa' },
    ],
    [
      { text: '\u{1F4E1} \u00C9tat', callback_data: 'demo:status' },
      { text: '\u23F9\uFE0F Arr\u00EAter la d\u00E9mo', callback_data: 'demo:stop' },
    ],
  ],
};

function buildStepKeyboard(currentAct) {
  const nextRow = currentAct < 5
    ? [{ text: `\u23ED\uFE0F Acte suivant (${currentAct + 1}/5)`, callback_data: 'step:next' }]
    : [{ text: '\u{1F4CA} Retour Dashboard Live (5s)', callback_data: 'step:live' }];

  return {
    inline_keyboard: [
      nextRow,
      [
        { text: currentAct === 1 ? '\u2705 1' : '1\uFE0F\u20E3', callback_data: 'step:goto:1' },
        { text: currentAct === 2 ? '\u2705 2' : '2\uFE0F\u20E3', callback_data: 'step:goto:2' },
        { text: currentAct === 3 ? '\u2705 3' : '3\uFE0F\u20E3', callback_data: 'step:goto:3' },
        { text: currentAct === 4 ? '\u2705 4' : '4\uFE0F\u20E3', callback_data: 'step:goto:4' },
        { text: currentAct === 5 ? '\u2705 5' : '5\uFE0F\u20E3', callback_data: 'step:goto:5' },
      ],
      [
        { text: '\u{1F525} Scan CI/CD Live', callback_data: 'demo:attack' },
        { text: '\u{1F9E0} Q&A Jury', callback_data: 'demo:qa' },
      ],
      [
        { text: '\u23F9\uFE0F Terminer & Fermer Edge', callback_data: 'demo:stop' },
      ],
    ],
  };
}

const JURY_QA_TEXT = [
  '\u{1F9E0} FICHE Q&A JURY \u2014 DevSecOpsSaaS',
  '',
  '1) Isolation Multi-Tenant :',
  '\u2022 Filtres globaux EF Core (HasQueryFilter) sur OrganisationId via ContexteOrganisation et le claim JWT orgId : aucun client ne peut lire les donn\u00E9es d\u2019une autre organisation.',
  '',
  '2) S\u00E9curit\u00E9 des cl\u00E9s CI/CD (dso_live_*) :',
  '\u2022 Affich\u00E9e une seule fois \u00E0 la cr\u00E9ation, jamais stock\u00E9e en clair. Hachage SHA-256 v\u00E9rifi\u00E9 par ApiKeyAuthenticationHandler avec r\u00E9vocation instantan\u00E9e (HTTP 401 JSON).',
  '',
  '3) Scoring Contextuel & Security Gate :',
  '\u2022 Score R\u00E9el = CVSS Brut \u00D7 Facteur Gravit\u00E9 \u00D7 Facteur Exposition (Internet vs Interne). D\u00E8s que Score R\u00E9el \u2265 SeuilAlerte, cr\u00E9ation d\u2019alerte SOC + notification Telegram + blocage CI.',
  '',
  '4) RBAC & Durcissement HTTP :',
  '\u2022 4 r\u00F4les cloisonn\u00E9s (Owner Master Key, Admin, D\u00E9veloppeur, Analyste SOC), HTTP 403 JSON cross-r\u00F4le, CSP stricte, X-Frame-Options: DENY, nosniff, et journal d\u2019audit exportable CSV/PDF.',
].join('\n');

async function tgCall(method, payload = {}) {
  const res = await fetch(`${tgApi}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({ ok: false }));
  if (!data.ok) {
    throw new Error(`Telegram ${method} a \u00E9chou\u00E9 : ${data.description || res.status}`);
  }
  return data.result;
}

async function sendText(text, keyboard = null) {
  const body = {
    chat_id: allowedChatId,
    text,
    disable_web_page_preview: true,
  };
  if (keyboard) body.reply_markup = keyboard;
  return tgCall('sendMessage', body);
}

function localHttpsRequest(method, urlPath, headers = {}, bodyStr = null, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const parsed = new URL(`${baseUrl}${urlPath}`);
    const t0 = Date.now();
    const reqHeaders = { ...headers };
    if (bodyStr !== null) {
      reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
    }

    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 443,
        path: parsed.pathname + parsed.search,
        method,
        headers: reqHeaders,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode || 0,
            ms: Date.now() - t0,
            text,
          });
        });
      }
    );

    req.on('error', (err) => resolve({ ok: false, status: 0, ms: Date.now() - t0, error: err.message, text: '' }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, status: 0, ms: Date.now() - t0, error: 'd\u00E9lai d\u00E9pass\u00E9', text: '' });
    });

    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

function killProcessTree(pid) {
  return new Promise((resolve) => {
    if (process.platform === 'win32') {
      const killer = spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' });
      killer.on('close', () => resolve());
      killer.on('error', () => resolve());
    } else {
      try { process.kill(pid, 'SIGTERM'); } catch {}
      resolve();
    }
  });
}

function readDemoKey() {
  if (process.env.DSO_DEMO_KEY?.trim()) return process.env.DSO_DEMO_KEY.trim();
  if (fs.existsSync(demoKeyFile)) return fs.readFileSync(demoKeyFile, 'utf8').trim();
  return '';
}

async function runPreflightCheck() {
  const results = [];

  // 1) Kestrel reachability
  const rootRes = await localHttpsRequest('GET', '/');
  results.push({
    ok: rootRes.status === 200,
    line: `${rootRes.status === 200 ? '\u2705' : '\u274C'} Serveur Kestrel : ${rootRes.status === 200 ? `HTTP 200 (${rootRes.ms} ms)` : rootRes.error || 'HTTP ' + rootRes.status}`,
  });

  // 2) Unauth API protection
  const authRes = await localHttpsRequest('GET', '/api/admin/dashboard');
  const authOk = authRes.status === 401;
  results.push({
    ok: authOk,
    line: `${authOk ? '\u2705' : '\u274C'} Garde API JWT : HTTP ${authRes.status}`,
  });

  // 3) Saved Demo API Key validity (empty {} returns 400 if key is valid, 401 if invalid/revoked)
  const key = readDemoKey();
  if (!key) {
    results.push({ ok: false, line: '\u274C Cl\u00E9 API D\u00E9mo : absente (lancez V\u00E9rifier Pack 3)' });
  } else {
    const keyRes = await localHttpsRequest(
      'POST',
      '/api/Rapports',
      { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      '{}'
    );
    const keyValid = keyRes.status !== 0 && keyRes.status !== 401 && keyRes.status !== 403;
    results.push({
      ok: keyValid,
      line: `${keyValid ? '\u2705' : '\u274C'} Cl\u00E9 dso_live_ : ${keyValid ? `Active (${key.slice(0, 16)}\u2026)` : `Rejet\u00E9e (HTTP ${keyRes.status})`}`,
    });
  }

  // 4) Edge + demo-day.mjs ready
  const edgePaths = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  ];
  const hasEdge = edgePaths.some((p) => fs.existsSync(p));
  const hasScript = fs.existsSync(path.join(__dirname, 'demo-day.mjs'));
  results.push({
    ok: hasEdge && hasScript,
    line: `${hasEdge && hasScript ? '\u2705' : '\u274C'} Navigateur Edge & Script : ${hasEdge && hasScript ? 'Pr\u00EAts' : 'Manquant'}`,
  });

  const passed = results.filter((r) => r.ok).length;
  const header =
    passed === results.length
      ? `\u{1F6EB} CHECK PR\u00C9-VOL : ${passed}/${results.length} OK \u2014 PR\u00CAT POUR LA SC\u00C8NE !`
      : `\u26A0\uFE0F CHECK PR\u00C9-VOL : ${passed}/${results.length} OK \u2014 ACTION REQUISE`;

  const kb = activeRun?.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;
  await sendText(`${header}\n\n${results.map((r) => r.line).join('\n')}`, kb);
}

async function fireLiveCiCdScan() {
  const key = readDemoKey();
  if (!key) {
    await sendText(
      '\u274C Aucune cl\u00E9 API d\u00E9mo trouv\u00E9e sur le Bureau. Lancez d\u2019abord "V\u00E9rifier Pack 3" pour en g\u00E9n\u00E9rer une.',
      MAIN_KEYBOARD
    );
    return;
  }

  const stamp = new Date().toTimeString().slice(0, 8).replace(/:/g, '');
  const buildNum = `BUILD-LIVE-${stamp}`;
  const payload = {
    outil: 'Gitleaks + Trivy',
    commitSha: `live${stamp}9f84c2d1e7b3a40519c8d2e6f4a1b7`,
    branche: 'main',
    numeroBuild: buildNum,
    vulnerabilites: [
      {
        cveId: `SECRET-STRIPE-LIVE-${stamp.slice(-3)}`,
        titre: 'Cl\u00E9 secr\u00E8te Stripe Live d\u00E9tect\u00E9e lors du build CI/CD',
        description: 'Fuite de secret critique inject\u00E9e en direct depuis la t\u00E9l\u00E9commande Demo Day.',
        fichier: 'config/payments.production.json',
        ligne: 14,
        package: 'config/payments.production.json',
        recommandation: 'R\u00E9voquer imm\u00E9diatement la cl\u00E9 et utiliser Azure Key Vault / GitHub Secrets',
        scoreBrut: 9.4,
        gravite: 'Critique',
      },
      {
        cveId: 'CVE-2024-30105',
        titre: 'Unbounded recursion in Npgsql SSL/TLS renegotiation',
        description: 'Vuln\u00E9rabilit\u00E9 haute d\u00E9tect\u00E9e sur la passerelle expos\u00E9e Internet.',
        fichier: 'src/Gateway.Api/Gateway.Api.csproj',
        ligne: 18,
        package: 'Npgsql',
        recommandation: 'Mettre \u00E0 jour Npgsql vers 8.0.3+',
        scoreBrut: 7.5,
        gravite: 'Haute',
      },
    ],
  };

  await sendText(`\u{1F525} Envoi du scan CI/CD ${buildNum} vers POST /api/Rapports...`);
  const res = await localHttpsRequest(
    'POST',
    '/api/Rapports',
    {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
    },
    JSON.stringify(payload),
    15000
  );

  let parsed = null;
  try { parsed = JSON.parse(res.text); } catch {}

  const kb = activeRun?.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;

  if (res.ok) {
    const projet = parsed?.projetNom || 'Core Banking Gateway';
    const nbVulns = parsed?.nbVulnerabilitesDetectees ?? 2;
    const alertes = parsed?.nbAlertesCreees ?? parsed?.alertesCreees ?? 'OK';
    await sendText(
      [
        `\u2705 Scan CI/CD ing\u00E9r\u00E9 en direct !`,
        `\u2022 Build : ${buildNum}`,
        `\u2022 Statut : HTTP ${res.status} (${res.ms} ms)`,
        `\u2022 Projet : ${projet}`,
        `\u2022 Failles d\u00E9tect\u00E9es : ${nbVulns} | Alertes SOC : ${alertes}`,
        `\u{1F440} Si le Mode Live (5s) est actif sur le projecteur, la jauge de posture va se mettre \u00E0 jour toute seule !`,
      ].join('\n'),
      kb
    );
  } else {
    const errMsg = parsed?.message || res.error || res.text.slice(0, 160);
    await sendText(`\u274C \u00C9chec du scan (HTTP ${res.status}, ${res.ms} ms) : ${errMsg}`, kb);
  }
}

async function startDemo(mode, paceMs, label) {
  if (activeRun) {
    const kb = activeRun.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;
    await sendText(`\u26A0\uFE0F "${activeRun.label}" est d\u00E9j\u00E0 en cours. Appuyez d\u2019abord sur Arr\u00EAter.`, kb);
    return;
  }

  const health = await localHttpsRequest('GET', '/');
  if (health.status !== 200) {
    await sendText(
      `\u274C Serveur Kestrel injoignable sur ${baseUrl} (${health.error || 'HTTP ' + health.status}).\nLancez : dotnet run --launch-profile https`,
      MAIN_KEYBOARD
    );
    return;
  }

  await sendText(`\u{1F680} D\u00E9marrage de "${label}" sur le PC...`);
  console.log(`[REMOTE] Lancement : ${label} (mode=${mode}, cadence=${paceMs}ms)`);

  const child = spawn(process.execPath, [path.join(__dirname, 'demo-day.mjs')], {
    cwd: __dirname,
    env: {
      ...process.env,
      DSO_BASE_URL: baseUrl,
      DSO_MODE: mode,
      DSO_PACE_MS: String(paceMs),
      DSO_ROTATE_EXPOSED: '0',
    },
    stdio: [mode === 'step' ? 'pipe' : 'ignore', 'pipe', 'pipe'],
  });

  activeRun = { child, label, mode, startedAt: Date.now(), aborted: false, currentAct: 1 };
  let buffer = '';
  let pendingAct = '';
  const summaryLines = [];

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    process.stdout.write(chunk);
    buffer += chunk;
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? '';

    for (const raw of lines) {
      const line = raw.trim();
      if (!line) continue;

      if (mode === 'live' || mode === 'step') {
        if (line.startsWith('ACTE ') || line.startsWith('ACT ')) {
          pendingAct = line;
        } else if ((line.startsWith('DIRE :') || line.startsWith('SAY:')) && pendingAct) {
          const speech = line.replace(/^(DIRE\s*:|SAY:)\s*/, '').trim();
          const msg = `\u{1F3AC} ${pendingAct}\n\u{1F5E3}\uFE0F ${speech}`;
          pendingAct = '';
          sendText(msg).catch((e) => console.error('[TG WARN]', e.message));
        } else if (line.startsWith('[STEP_READY]')) {
          const actNum = Number(line.split(/\s+/)[1]) || 1;
          if (activeRun) activeRun.currentAct = actNum;
          sendText(
            `\u{1F4F1} Acte ${actNum}/5 affich\u00E9 sur le projecteur. Prenez votre temps, puis appuyez sur Suivant :`,
            buildStepKeyboard(actNum)
          ).catch((e) => console.error('[TG WARN]', e.message));
        } else if (line === '[STEP_END]') {
          sendText(
            '\u{1F3C1} Tous les 5 actes ont \u00E9t\u00E9 pr\u00E9sent\u00E9s ! Edge reste ouvert pour les questions du jury.',
            buildStepKeyboard(5)
          ).catch(() => {});
        }
      } else if (line.startsWith('[PASS]') || line.startsWith('[FAIL]')) {
        summaryLines.push(line);
      }
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => process.stderr.write(chunk));

  child.on('close', async (code) => {
    const run = activeRun;
    activeRun = null;
    const secs = run ? ((Date.now() - run.startedAt) / 1000).toFixed(1) : '?';

    if (run?.aborted) {
      await sendText(`\u23F9\uFE0F "${label}" arr\u00EAt\u00E9e apr\u00E8s ${secs}s.`, MAIN_KEYBOARD).catch(() => {});
      return;
    }

    if (code === 0) {
      const tail = summaryLines.length ? `\n\n${summaryLines.slice(-10).join('\n')}` : '';
      await sendText(`\u2705 "${label}" termin\u00E9e avec succ\u00E8s en ${secs}s !${tail}`, MAIN_KEYBOARD).catch(() => {});
    } else {
      await sendText(
        `\u274C "${label}" s\u2019est arr\u00EAt\u00E9e (code ${code}) apr\u00E8s ${secs}s. V\u00E9rifiez le terminal du PC.`,
        MAIN_KEYBOARD
      ).catch(() => {});
    }
  });
}

async function handleAction(data) {
  if (data === 'demo:qa') {
    const kb = activeRun?.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;
    await sendText(JURY_QA_TEXT, kb);
    return;
  }

  if (data === 'demo:preflight') {
    await runPreflightCheck();
    return;
  }

  if (data === 'demo:attack') {
    await fireLiveCiCdScan();
    return;
  }

  if (data === 'demo:status') {
    const health = await localHttpsRequest('GET', '/');
    const serverState = health.status === 200 ? `\u{1F7E2} En ligne (${baseUrl}, ${health.ms} ms)` : `\u{1F534} Hors ligne (${baseUrl})`;
    const runState = activeRun ? `\u25B6\uFE0F En cours : ${activeRun.label}` : '\u23F8\uFE0F Pr\u00EAt (en attente)';
    const kb = activeRun?.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;
    await sendText(`\u{1F4E1} \u00C9tat DevSecOpsSaaS\n\u2022 Serveur : ${serverState}\n\u2022 Pilote d\u00E9mo : ${runState}`, kb);
    return;
  }

  if (data === 'demo:stop') {
    if (!activeRun) {
      await sendText('\u2139\uFE0F Aucune d\u00E9mo n\u2019est en cours.', MAIN_KEYBOARD);
      return;
    }
    activeRun.aborted = true;
    if (activeRun.mode === 'step' && activeRun.child.stdin?.writable) {
      activeRun.child.stdin.write('QUIT\n');
      setTimeout(() => {
        if (activeRun?.child?.pid) killProcessTree(activeRun.child.pid);
      }, 2500);
    } else {
      await killProcessTree(activeRun.child.pid);
    }
    return;
  }

  if (data === 'demo:step') {
    await startDemo('step', 900, 'Mode Acte par Acte');
    return;
  }

  if (data === 'step:next' || data === 'step:live' || data.startsWith('step:goto:')) {
    if (!activeRun || activeRun.mode !== 'step' || !activeRun.child.stdin?.writable) {
      await sendText('\u2139\uFE0F Le Mode Acte par Acte n\u2019est pas actif. Lancez-le ci-dessous :', MAIN_KEYBOARD);
      return;
    }
    if (data === 'step:next') {
      activeRun.child.stdin.write('NEXT\n');
    } else if (data === 'step:live') {
      activeRun.child.stdin.write('DASHBOARD_LIVE\n');
    } else {
      const n = data.split(':')[2];
      activeRun.child.stdin.write(`GOTO:${n}\n`);
    }
    return;
  }

  if (data === 'demo:verify') {
    await startDemo('verify', 250, 'V\u00E9rification Pack 3 + Mode Live');
    return;
  }

  if (data.startsWith('demo:live:')) {
    const pace = Number(data.split(':')[2]) || 4000;
    const label = pace <= 2500 ? 'D\u00E9mo Auto Rapide' : 'D\u00E9mo Auto 5 Actes';
    await startDemo('live', pace, label);
  }
}

async function main() {
  const me = await tgCall('getMe');
  await tgCall('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
  console.log(`[OK] Connecte en tant que @${me.username} — verrouille sur le Chat ID ${allowedChatId}`);

  let offset = 0;
  try {
    const initial = await tgCall('getUpdates', {
      timeout: 0,
      allowed_updates: ['message', 'callback_query'],
    });
    if (initial.length > 0) {
      offset = initial[initial.length - 1].update_id + 1;
    }
  } catch (err) {
    console.warn('[WARN] Sync initial :', err.message);
  }

  await sendText(
    '\u{1F39B}\uFE0F T\u00E9l\u00E9commande Demo Day DevSecOpsSaaS (v2 Clicker) EN LIGNE.\nChoisissez un mode ci-dessous (tapez /demo \u00E0 tout moment) :',
    MAIN_KEYBOARD
  );
  console.log('[OK] Panneau Clicker envoye sur Telegram. En attente de vos clics... (Ctrl+C pour arreter)');

  while (!stopping) {
    try {
      const updates = await tgCall('getUpdates', {
        offset,
        timeout: 25,
        allowed_updates: ['message', 'callback_query'],
      });

      for (const u of updates) {
        offset = u.update_id + 1;

        if (u.callback_query) {
          const cq = u.callback_query;
          const chatId = String(cq.message?.chat?.id || '');
          if (chatId !== allowedChatId) {
            await tgCall('answerCallbackQuery', {
              callback_query_id: cq.id,
              text: 'Chat non autoris\u00E9.',
            }).catch(() => {});
            continue;
          }
          await tgCall('answerCallbackQuery', {
            callback_query_id: cq.id,
            text: 'Commande re\u00E7ue !',
          }).catch(() => {});
          await handleAction(cq.data || '');
        } else if (u.message?.text) {
          const chatId = String(u.message.chat?.id || '');
          if (chatId !== allowedChatId) continue;

          const cmd = u.message.text.trim().split(/\s+/)[0].split('@')[0].toLowerCase();
          if (cmd === '/demo' || cmd === '/panneau' || cmd === '/start') {
            const kb = activeRun?.mode === 'step' ? buildStepKeyboard(activeRun.currentAct || 1) : MAIN_KEYBOARD;
            await sendText('\u{1F39B}\uFE0F T\u00E9l\u00E9commande Demo Day DevSecOpsSaaS :', kb);
          } else if (cmd === '/stop') {
            await handleAction('demo:stop');
          } else if (cmd === '/status' || cmd === '/etat') {
            await handleAction('demo:status');
          } else if (cmd === '/qa') {
            await handleAction('demo:qa');
          } else if (cmd === '/scan') {
            await handleAction('demo:attack');
          }
        }
      }
    } catch (err) {
      if (!stopping) {
        console.error('[POLL WARN]', err.message);
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  }
}

process.on('SIGINT', async () => {
  stopping = true;
  if (activeRun) await killProcessTree(activeRun.child.pid);
  process.exit(0);
});

main().catch((err) => {
  console.error('[FATAL]', err.message);
  process.exit(1);
});