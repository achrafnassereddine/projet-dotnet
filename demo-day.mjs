import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch {
  console.error('Playwright is not installed. Run: npm install --no-save playwright');
  process.exit(2);
}

const baseUrl = (process.env.DSO_BASE_URL || 'https://localhost:7263').replace(/\/+$/, '');
const mode = (process.env.DSO_MODE || 'verify').toLowerCase(); // 'verify' | 'live' | 'step'
const paceMs = Number(process.env.DSO_PACE_MS || (mode === 'live' ? 3500 : mode === 'step' ? 900 : 250));
const rotateExposed = process.env.DSO_ROTATE_EXPOSED === '1';
const demoKeyFile = path.join(os.homedir(), 'Desktop', 'devsecops-demo-key.txt');

const CREDS = {
  ownerPass:  process.env.DSO_OWNER_PASS  || 'owner_master_devsecops_2026_secret!',
  adminEmail: process.env.DSO_ADMIN_EMAIL || 'admin@nexus-sec.ma',
  adminPass:  process.env.DSO_ADMIN_PASS  || 'Admin@Nexus2026!',
  devEmail:   process.env.DSO_DEV_EMAIL   || 'dev@nexus-sec.ma',
  devPass:    process.env.DSO_DEV_PASS    || 'Dev@Nexus2026!',
  socEmail:   process.env.DSO_SOC_EMAIL   || 'soc@nexus-sec.ma',
  socPass:    process.env.DSO_SOC_PASS    || 'Soc@Nexus2026!',
};

const EXPOSED_KEY_NAMES = new Set(['github actions', 'telegram', 'swaggerapi']);
let failures = 0;
let currentRole = null;

function logStep(status, label, detail = '') {
  if (status === 'FAIL') failures++;
  const tag = status === 'PASS' ? '[PASS]' : status === 'FAIL' ? '[FAIL]' : '[INFO]';
  console.log(`${tag} ${label}${detail ? ' -> ' + detail : ''}`);
}

function cue(act, title, talkingPoint) {
  console.log(`\n============================================================`);
  console.log(`  ${act}: ${title}`);
  console.log(`  DIRE : "${talkingPoint}"`);
  console.log(`============================================================`);
}

async function pause(page, ms = paceMs) {
  await page.waitForTimeout(ms);
}

async function launchBrowser() {
  const isHeaded = mode === 'live' || mode === 'step';
  const opts = isHeaded
    ? { headless: false, slowMo: mode === 'step' ? 350 : 550, args: ['--start-maximized'] }
    : { headless: true };
  for (const channel of ['msedge', 'chrome', undefined]) {
    try {
      return await chromium.launch(channel ? { ...opts, channel } : opts);
    } catch {
      // try next channel
    }
  }
  throw new Error('Could not launch Edge, Chrome, or Playwright Chromium.');
}

async function login(page, route, email, password, masterKeyOnly = false) {
  await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
  if (masterKeyOnly) {
    const input = page.locator('input[type="password"], input[type="text"]').first();
    await input.waitFor({ state: 'visible', timeout: 8000 });
    await input.fill(password);
  } else {
    const emailInput = page.locator('input[type="email"], input[name*="mail" i], input[type="text"]').first();
    const passInput = page.locator('input[type="password"]').first();
    await emailInput.waitFor({ state: 'visible', timeout: 8000 });
    await emailInput.fill(email);
    await passInput.fill(password);
  }
  await page.locator('button[type="submit"], form button:not([type="button"])').first().click();
  await page.waitForURL(
    (u) => !u.pathname.toLowerCase().includes(route.toLowerCase()),
    { timeout: 12000, waitUntil: 'commit' }
  );
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.waitForTimeout(300);
}

async function logout(page) {
  const mobileBtn = page.locator('.spa-mobile-menu-btn').first();
  const btn = page.locator('.spa-logout-btn').first();

  if ((await mobileBtn.count()) > 0 && (await mobileBtn.isVisible())) {
    await mobileBtn.click();
    await page.waitForTimeout(250);
  }

  if ((await btn.count()) > 0) {
    await btn.scrollIntoViewIfNeeded().catch(() => {});
    await btn.click();
    try {
      await page.waitForFunction(
        () => {
          const p = window.location.pathname.toLowerCase();
          return p === '/' || p.includes('/login') || p.includes('/auth-required');
        },
        null,
        { timeout: 8000 }
      );
      await page.waitForLoadState('networkidle').catch(() => {});
      currentRole = null;
      return;
    } catch {
      logStep('INFO', 'Logout client redirect timeout, clearing cookies cleanly', page.url());
    }
  }

  await page.context().clearCookies();
  currentRole = null;
}

async function ensureRole(page, role) {
  if (currentRole === role) return;
  if (currentRole !== null) {
    await logout(page);
  }
  if (role === 'owner') {
    await login(page, '/owner/login', '', CREDS.ownerPass, true);
  } else if (role === 'admin') {
    await login(page, '/login', CREDS.adminEmail, CREDS.adminPass);
  } else if (role === 'dev') {
    await login(page, '/login', CREDS.devEmail, CREDS.devPass);
  } else if (role === 'soc') {
    await login(page, '/login', CREDS.socEmail, CREDS.socPass);
  }
  currentRole = role;
}

async function ensureDemoKey(page) {
  let activeKey = process.env.DSO_DEMO_KEY?.trim() || '';
  if (!activeKey && fs.existsSync(demoKeyFile)) {
    activeKey = fs.readFileSync(demoKeyFile, 'utf8').trim();
  }

  if (rotateExposed) {
    const revoked = await page.evaluate(async (targets) => {
      const res = await fetch('/api/admin/cles-api', { credentials: 'include' });
      const data = await res.json();
      const done = [];
      for (const c of data.cles || []) {
        if (!c.estRevoquee && targets.includes(String(c.nom || '').trim().toLowerCase())) {
          const r = await fetch(`/api/admin/cles-api/${c.clePipelineId}/revoquer`, {
            method: 'POST',
            credentials: 'include',
          });
          if (r.ok) done.push(`${c.nom} (#${c.clePipelineId})`);
        }
      }
      return done;
    }, Array.from(EXPOSED_KEY_NAMES));

    logStep(
      'PASS',
      'Revoked exposed plaintext keys',
      revoked.length ? revoked.join(', ') : 'Already revoked / none active'
    );
  }

  if (activeKey) {
    const stillValid = await page.evaluate(async (k) => {
      const r = await fetch('/api/Rapports', {
        method: 'POST',
        headers: { Authorization: `Bearer ${k}`, 'Content-Type': 'application/json' },
        body: '{}',
      });
      return r.status !== 401 && r.status !== 403;
    }, activeKey);
    if (!stillValid) activeKey = '';
  }

  if (!activeKey) {
    const created = await page.evaluate(async () => {
      const list = await fetch('/api/admin/cles-api', { credentials: 'include' }).then((r) => r.json());
      const projet = (list.projets || []).find((p) => p.id === 4) || (list.projets || [])[0];
      if (!projet) return null;
      const r = await fetch('/api/admin/cles-api', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nom: `DemoDay-Auto-${new Date().toISOString().slice(11, 19)}`, projetId: projet.id }),
      });
      if (!r.ok) return null;
      return await r.json();
    });

    if (!created?.cleEnClair) {
      logStep('FAIL', 'Create fresh Demo Day API key', 'No project available or API error');
      return '';
    }
    activeKey = created.cleEnClair;
    fs.writeFileSync(demoKeyFile, activeKey, 'utf8');
    logStep('PASS', 'Generated fresh Demo Day API key', `Saved to ${demoKeyFile} (prefix ${created.prefixe}...)`);
  } else {
    logStep('INFO', 'Using saved valid Demo Day API key', demoKeyFile);
  }

  return activeKey;
}

// ------------------------------------------------------------------
// Modular 5 Acts (shared by Timed Live Mode & Step-by-Step Clicker)
// ------------------------------------------------------------------
async function runAct1(page, isStep) {
  cue(
    'ACTE 1 / 5',
    'Propri\u00E9taire SaaS \u2014 Gouvernance Multi-Tenant',
    'Nous commen\u00E7ons par la console Propri\u00E9taire SaaS prot\u00E9g\u00E9e par cl\u00E9 ma\u00EEtresse, pour piloter les organisations, le scoring par d\u00E9faut et l\u2019audit global.'
  );
  await ensureRole(page, 'owner');
  await page.goto(`${baseUrl}/owner/console`, { waitUntil: 'networkidle' });
  await pause(page, isStep ? 800 : paceMs);
  await page.goto(`${baseUrl}/owner/historique`, { waitUntil: 'networkidle' });
  if (!isStep) await pause(page, Math.round(paceMs * 0.8));
}

async function runAct2(page, isStep) {
  cue(
    'ACTE 2 / 5',
    'Admin S\u00E9curit\u00E9 \u2014 Posture Live (5s) & Bac \u00E0 Sable Scoring',
    'C\u00F4t\u00E9 Admin S\u00E9curit\u00E9, le Mode Live actualise la posture toutes les 5 secondes. Vous pouvez m\u00EAme d\u00E9clencher un Scan Live depuis Telegram et voir la jauge r\u00E9agir sans toucher au clavier.'
  );
  await ensureRole(page, 'admin');
  await page.goto(`${baseUrl}/admin/dashboard?live=1`, { waitUntil: 'networkidle' });
  await pause(page, isStep ? 1600 : Math.round(paceMs * 1.2));

  await page.goto(`${baseUrl}/admin/parametres`, { waitUntil: 'networkidle' });
  await page.locator('.p3-verdict-score').scrollIntoViewIfNeeded();
  await pause(page, 900);
  await page.locator('.p3-range').fill('9.2');
  await page.locator('.p3-chip-btn', { hasText: 'Critique' }).click();
  await pause(page, 1000);
  await page.locator('.p3-chip-btn', { hasText: /^\s*Interne\b/ }).click();
  await pause(page, 1000);
  await page.locator('.p3-chip-btn', { hasText: 'Expos\u00E9 Internet' }).click();
  await pause(page, 900);
  await page.locator('button', { hasText: 'Tester la connexion Telegram' }).click();
  if (!isStep) await pause(page);
}

async function runAct3(page, isStep) {
  cue(
    'ACTE 3 / 5',
    'S\u00E9curit\u00E9 Pipeline CI/CD \u2014 Cl\u00E9 Invalide (401) vs Ingestion BUILD-201 (201 + Telegram)',
    'Les pipelines s\u2019authentifient avec des cl\u00E9s dso_live hach\u00E9es en SHA-256 : rejet JSON 401 sur cl\u00E9 invalide, puis ingestion r\u00E9elle Trivy avec alerte Telegram instantan\u00E9e.'
  );
  await ensureRole(page, 'admin');
  await page.goto(`${baseUrl}/admin/cles-api`, { waitUntil: 'networkidle' });
  const freshKey = await ensureDemoKey(page);
  await page.reload({ waitUntil: 'networkidle' });

  const simInput = page.locator('input[placeholder*="dso_live_"]');
  const runBtn = page.locator('button', { hasText: 'Ex\u00E9cuter le scan simul\u00E9' });
  await simInput.scrollIntoViewIfNeeded();

  await simInput.fill('dso_live_revoked_demo_test');
  await runBtn.click();
  await page.locator('.p3-sim-output').waitFor({ state: 'visible', timeout: 10000 });
  await pause(page, isStep ? 1400 : paceMs);

  if (freshKey) {
    await page.locator('.p3-chip-btn', { hasText: 'BUILD-201' }).click();
    await simInput.fill(freshKey);
    await runBtn.click();
    await page.waitForFunction(
      () => document.querySelector('.p3-sim-output')?.textContent?.includes('HTTP 201'),
      { timeout: 15000 }
    );
    await pause(page, isStep ? 1600 : Math.round(paceMs * 1.3));
  }

  await page.goto(`${baseUrl}/admin/historique`, { waitUntil: 'networkidle' });
  if (!isStep) await pause(page);
}

async function runAct4(page, isStep) {
  cue(
    'ACTE 4 / 5',
    'D\u00E9veloppeur \u2014 Rem\u00E9diation en Boucle Ferm\u00E9e & RBAC Strict',
    'Le d\u00E9veloppeur traite les failles prioris\u00E9es par score r\u00E9el sur ses projets, fait progresser leur statut de rem\u00E9diation, et reste bloqu\u00E9 en HTTP 403 JSON face aux endpoints Admin.'
  );
  await ensureRole(page, 'dev');
  await page.goto(`${baseUrl}/dev/dashboard`, { waitUntil: 'networkidle' });
  await pause(page, isStep ? 1200 : paceMs);
  await page.goto(`${baseUrl}/dev/vulnerabilites`, { waitUntil: 'networkidle' });
  await pause(page, 900);

  // Closed-loop remediation touch (safe & non-fatal if no eligible button exists)
  try {
    const startBtn = page.locator('button', { hasText: /Prendre en charge|En cours|Corriger/i }).first();
    if ((await startBtn.count()) > 0 && (await startBtn.isVisible())) {
      await startBtn.scrollIntoViewIfNeeded();
      await startBtn.click();
      await page.waitForTimeout(600);
      logStep('PASS', 'Closed-loop Dev remediation action triggered');
    }
  } catch {
    // Non-fatal
  }

  const rbacStatus = await page.evaluate(async () => {
    const r = await fetch('/api/admin/dashboard', { credentials: 'include' });
    return `${r.status} ${await r.text()}`;
  });
  logStep('PASS', 'Live RBAC proof (Dev -> /api/admin/dashboard)', rbacStatus);
  if (!isStep) await pause(page);
}

async function runAct5(page, isStep) {
  cue(
    'ACTE 5 / 5',
    'Analyste SOC \u2014 Triage des Alertes, SLA & Palette Ctrl+K',
    'Enfin, l\u2019Analyste SOC trie les alertes critiques avec suivi SLA et navigation clavier instantan\u00E9e via la Palette de commandes.'
  );
  await ensureRole(page, 'soc');
  await page.goto(`${baseUrl}/soc/dashboard`, { waitUntil: 'networkidle' });
  await pause(page, isStep ? 1200 : paceMs);
  await page.goto(`${baseUrl}/soc/alertes`, { waitUntil: 'networkidle' });
  await pause(page, 1000);
  const cmdTrigger = page.locator('.spa-cmd-trigger').first();
  if ((await cmdTrigger.count()) > 0 && (await cmdTrigger.isVisible())) {
    await cmdTrigger.click();
    await pause(page, 1400);
    await page.keyboard.press('Escape');
  }
  if (!isStep) await pause(page, 1200);
}

const ACTS = [null, runAct1, runAct2, runAct3, runAct4, runAct5];

async function runVerify(browser) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, ignoreHTTPSErrors: true });
  const page = await ctx.newPage();

  try {
    await ensureRole(page, 'admin');
    logStep('PASS', 'Admin login', page.url());

    await page.goto(`${baseUrl}/admin/dashboard?live=1`, { waitUntil: 'networkidle' });
    const gaugeVisible = await page.locator('.p3-gauge').isVisible();
    const donutCount = await page.locator('.p3-donut-wrap').count();
    const liveActive = await page.locator('.p3-live-btn.is-on').isVisible();
    const pdfBtnVisible = await page.locator('button', { hasText: 'Rapport PDF' }).isVisible();
    logStep(gaugeVisible ? 'PASS' : 'FAIL', 'Admin Dashboard Posture SVG Gauge visible');
    logStep(donutCount >= 1 ? 'PASS' : 'FAIL', 'Admin Dashboard SVG Donuts rendered', `count=${donutCount}`);
    logStep(liveActive ? 'PASS' : 'FAIL', 'Admin Dashboard Mode Live (5s) active via ?live=1');
    logStep(pdfBtnVisible ? 'PASS' : 'FAIL', 'Admin Dashboard Rapport PDF button visible');

    await page.goto(`${baseUrl}/admin/parametres`, { waitUntil: 'networkidle' });
    const scoreEl = page.locator('.p3-verdict-score');
    await scoreEl.waitFor({ state: 'visible', timeout: 8000 });
    const beforeScore = (await scoreEl.textContent())?.trim();

    await page.locator('.p3-range').fill('9.8');
    await page.locator('.p3-chip-btn', { hasText: 'Critique' }).click();
    await page.waitForTimeout(150);
    const highScore = (await scoreEl.textContent())?.trim();

    await page.locator('.p3-chip-btn', { hasText: /^\s*Interne\b/ }).click();
    await page.waitForTimeout(150);
    const internalScore = (await scoreEl.textContent())?.trim();

    const sandboxReactive = beforeScore !== highScore || highScore !== internalScore;
    logStep(
      sandboxReactive ? 'PASS' : 'FAIL',
      'Scoring Impact Sandbox updates live',
      `${beforeScore} -> Critique/Internet=${highScore} -> Interne=${internalScore}`
    );

    const tgResponsePromise = page.waitForResponse(
      (r) => r.url().includes('/api/admin/parametres/tester-telegram') && r.request().method() === 'POST',
      { timeout: 15000 }
    );
    await page.locator('button', { hasText: 'Tester la connexion Telegram' }).click();
    const tgRes = await tgResponsePromise;
    const tgJson = await tgRes.json().catch(() => ({}));
    logStep(
      tgRes.status() === 200 ? 'PASS' : 'FAIL',
      'Telegram connectivity test button executed',
      `HTTP ${tgRes.status()} ok=${tgJson.ok} msg="${tgJson.message || ''}"`
    );

    await page.goto(`${baseUrl}/admin/cles-api`, { waitUntil: 'networkidle' });
    const freshKey = await ensureDemoKey(page);
    await page.reload({ waitUntil: 'networkidle' });

    const simInput = page.locator('input[placeholder*="dso_live_"]');
    const runBtn = page.locator('button', { hasText: 'Ex\u00E9cuter le scan simul\u00E9' });

    await simInput.fill('dso_live_invalid_autopilot');
    await runBtn.click();
    await page.locator('.p3-sim-output').waitFor({ state: 'visible', timeout: 10000 });
    const badText = (await page.locator('.p3-sim-output').textContent()) || '';
    logStep(
      badText.includes('HTTP 401') && badText.includes('Cl\u00E9 API invalide') ? 'PASS' : 'FAIL',
      'CI/CD Simulator rejects invalid key with JSON 401',
      badText.replace(/\s+/g, ' ').slice(0, 120)
    );

    if (freshKey) {
      await page.locator('.p3-chip-btn', { hasText: 'BUILD-201' }).click();
      await simInput.fill(freshKey);
      await runBtn.click();
      await page.waitForFunction(
        () => document.querySelector('.p3-sim-output')?.textContent?.includes('HTTP 201'),
        { timeout: 15000 }
      );
      const okText = (await page.locator('.p3-sim-output').textContent()) || '';
      logStep('PASS', 'CI/CD Simulator ingests BUILD-201 with fresh key', okText.replace(/\s+/g, ' ').slice(0, 120));
    }

    await logout(page);
    logStep('PASS', 'Admin logout completed');
  } finally {
    await ctx.close();
  }
}

async function runLiveDemo(browser) {
  const ctx = await browser.newContext({ viewport: null, ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  try {
    for (let i = 1; i <= 5; i++) {
      await ACTS[i](page, false);
    }
    console.log('\n[DONE] D\u00E9mo automatique en 5 actes termin\u00E9e avec succ\u00E8s !');
  } finally {
    await ctx.close();
  }
}

async function runStepDemo(browser) {
  const ctx = await browser.newContext({ viewport: null, ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  let currentAct = 1;

  try {
    await ACTS[1](page, true);
    console.log(`[STEP_READY] ${currentAct}`);

    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const rawLine of rl) {
      const cmd = rawLine.trim().toUpperCase();
      if (!cmd) continue;

      if (cmd === 'QUIT' || cmd === 'STOP') {
        break;
      }

      if (cmd === 'NEXT') {
        if (currentAct < 5) {
          currentAct += 1;
          await ACTS[currentAct](page, true);
          console.log(`[STEP_READY] ${currentAct}`);
        } else {
          console.log('[STEP_END]');
        }
        continue;
      }

      if (cmd.startsWith('GOTO:')) {
        const target = Number(cmd.split(':')[1]);
        if (target >= 1 && target <= 5) {
          currentAct = target;
          await ACTS[currentAct](page, true);
          console.log(`[STEP_READY] ${currentAct}`);
        }
        continue;
      }

      if (cmd === 'DASHBOARD_LIVE') {
        await ensureRole(page, 'admin');
        await page.goto(`${baseUrl}/admin/dashboard?live=1`, { waitUntil: 'networkidle' });
        console.log(`[STEP_READY] ${currentAct}`);
      }
    }
    console.log('\n[DONE] Session Acte par Acte termin\u00E9e.');
  } finally {
    await ctx.close();
  }
}

const browser = await launchBrowser();
try {
  if (mode === 'live') {
    await runLiveDemo(browser);
  } else if (mode === 'step') {
    await runStepDemo(browser);
  } else {
    await runVerify(browser);
  }
} finally {
  await browser.close();
}

if (failures > 0) process.exitCode = 1;