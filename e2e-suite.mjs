import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch {
  console.error(
    'Playwright is not installed.\nRun once inside ' + process.cwd() + ':\n  npm install --no-save playwright'
  );
  process.exit(2);
}

const baseUrl = (process.env.DSO_BASE_URL || 'https://localhost:7263').replace(/\/+$/, '');
const creds = {
  owner: { email: process.env.DSO_OWNER_EMAIL, pass: process.env.DSO_OWNER_PASS },
  admin: { email: process.env.DSO_ADMIN_EMAIL, pass: process.env.DSO_ADMIN_PASS },
  dev:   { email: process.env.DSO_DEV_EMAIL,   pass: process.env.DSO_DEV_PASS },
  soc:   { email: process.env.DSO_SOC_EMAIL,   pass: process.env.DSO_SOC_PASS },
};

const ROLE_CONFIG = {
  owner: {
    label: 'Owner',
    loginRoute: '/owner/login',
    masterKeyOnly: true,
    routes: ['/owner/console', '/owner/historique'],
    rbacCheck: false,
  },
  admin: {
    label: 'Admin',
    loginRoute: '/login',
    routes: [
      '/admin/dashboard',
      '/admin/projets',
      '/admin/cles-api',
      '/admin/utilisateurs',
      '/admin/parametres',
      '/admin/historique',
      '/profil',
    ],
    rbacCheck: false,
  },
  dev: {
    label: 'Developpeur',
    loginRoute: '/login',
    routes: ['/dev/dashboard', '/dev/projets', '/dev/vulnerabilites', '/profil'],
    rbacCheck: true,
  },
  soc: {
    label: 'AnalysteSOC',
    loginRoute: '/login',
    routes: ['/soc/dashboard', '/soc/alertes', '/profil'],
    rbacCheck: true,
  },
};

const PUBLIC_ROUTES = ['/', '/login', '/owner/login', '/auth-required', '/access-denied', '/privacy'];
const VIEWPORTS = [
  { width: 360, height: 800, label: '360' },
  { width: 390, height: 844, label: '390' },
  { width: 768, height: 1024, label: '768' },
  { width: 1280, height: 800, label: '1280' },
  { width: 1440, height: 900, label: '1440' },
];

const outDir = path.join(os.homedir(), 'Desktop', 'devsecops-e2e-report');
fs.mkdirSync(outDir, { recursive: true });

const results = [];
let hasFailure = false;

function record(status, check, detail = '') {
  if (status === 'FAIL') hasFailure = true;
  results.push({ status, check, detail });
  const pad = status === 'PASS' ? '[PASS]' : status === 'FAIL' ? '[FAIL]' : '[SKIP]';
  console.log(`${pad} ${check}${detail ? ' -> ' + detail : ''}`);
}

function attachMonitors(page) {
  const state = { consoleErrors: [], pageErrors: [], serverErrors: [], failedReqs: [] };
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (!/status of (401|403)\b/i.test(text)) {
        state.consoleErrors.push(text);
      }
    }
  });
  page.on('pageerror', (err) => state.pageErrors.push(err.message));
  page.on('response', (res) => {
    if (res.status() >= 500) {
      state.serverErrors.push(`${res.status()} ${res.url()}`);
    }
  });
  page.on('requestfailed', (req) => {
    const errText = req.failure()?.errorText || 'FAILED';
    if (!/ERR_ABORTED/i.test(errText)) {
      state.failedReqs.push(`${errText} ${req.url()}`);
    }
  });
  return state;
}

async function prepareContext(browser, viewport) {
  const context = await browser.newContext({ viewport, ignoreHTTPSErrors: true });
  await context.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push(`${e.violatedDirective}: ${e.blockedURI}`);
    });
  });
  return context;
}

async function inspectPageHealth(page, monitors, label) {
  const metrics = await page.evaluate(() => {
    const overflow = document.documentElement.scrollWidth - window.innerWidth;
    const imgsNoAlt = Array.from(document.querySelectorAll('img')).filter((img) => !img.hasAttribute('alt')).length;
    const csp = Array.isArray(window.__cspViolations) ? [...window.__cspViolations] : [];
    const tinyFonts = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const n = walker.currentNode;
      if (!n.nodeValue?.trim()) continue;
      const el = n.parentElement;
      if (!el) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const size = parseFloat(getComputedStyle(el).fontSize);
      if (size < 11) tinyFonts.push(`${size}px:${n.nodeValue.trim().slice(0, 20)}`);
    }
    return { overflow, imgsNoAlt, csp, tinyFontCount: tinyFonts.length, tinyFonts: tinyFonts.slice(0, 6) };
  });

  const issues = [];
  if (metrics.overflow > 1) issues.push(`overflow +${metrics.overflow}px`);
  if (metrics.imgsNoAlt > 0) issues.push(`imgsNoAlt=${metrics.imgsNoAlt}`);
  if (metrics.csp.length > 0) issues.push(`CSP=${metrics.csp.join('; ')}`);
  if (metrics.tinyFontCount > 0) issues.push(`tinyFonts=${metrics.tinyFontCount} [${metrics.tinyFonts.join(", ")}]`);
  if (monitors.consoleErrors.length > 0) issues.push(`consoleErr=${monitors.consoleErrors[0]}`);
  if (monitors.pageErrors.length > 0) issues.push(`pageErr=${monitors.pageErrors[0]}`);
  if (monitors.serverErrors.length > 0) issues.push(`5xx=${monitors.serverErrors[0]}`);
  if (monitors.failedReqs.length > 0) issues.push(`netFail=${monitors.failedReqs.join(', ')}`);

  monitors.consoleErrors.length = 0;
  monitors.pageErrors.length = 0;
  monitors.serverErrors.length = 0;
  monitors.failedReqs.length = 0;

  if (issues.length === 0) {
    record('PASS', label);
  } else {
    record('FAIL', label, issues.join(' | '));
  }
}

async function loginRole(page, loginRoute, email, password, masterKeyOnly = false) {
  await page.goto(`${baseUrl}${loginRoute}`, { waitUntil: 'networkidle' });
  if (masterKeyOnly) {
    const anyInput = page.locator('input[type="password"], input[name*="key" i], input[name*="secret" i], input[name*="master" i], input[type="text"]').first();
    await anyInput.waitFor({ state: 'visible', timeout: 8000 });
    const passField = page.locator('input[type="password"]').first();
    const target = (await passField.count()) > 0 ? passField : anyInput;
    await target.fill(password);
  } else {
    const emailInput = page.locator('input[type="email"], input[name*="mail" i], input[name*="user" i], input[type="text"]').first();
    const passInput = page.locator('input[type="password"]').first();
    await emailInput.waitFor({ state: 'visible', timeout: 8000 });
    await emailInput.fill(email);
    await passInput.fill(password);
  }

  const submitBtn = page.locator('button[type="submit"], form button:not([type="button"])').first();
  await submitBtn.click();

  try {
    await page.waitForURL((u) => !u.pathname.toLowerCase().includes(loginRoute.toLowerCase()), { timeout: 10000 });
  } catch {
    return false;
  }
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(300);
  return true;
}

async function testPack2ShellFeatures(page, roleLabel, firstRoute) {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(`${baseUrl}${firstRoute}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(250);

  await page.keyboard.press('Tab');
  const skipFocused = await page.evaluate(() =>
    Boolean(document.activeElement?.classList?.contains('spa-skip-link'))
  );
  record(skipFocused ? 'PASS' : 'FAIL', `[${roleLabel}] First Tab focuses skip link`);
  // blurSkipAfterTest: move focus off skip link so it slides back offscreen before mobile click
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.waitForTimeout(220);

  const paletteFired = await page.evaluate(
    () =>
      new Promise((resolve) => {
        const timer = setTimeout(() => resolve(false), 1200);
        window.addEventListener(
          'devsec:open-palette',
          () => {
            clearTimeout(timer);
            resolve(true);
          },
          { once: true }
        );
        document.querySelector('.spa-cmd-trigger')?.click();
      })
  );
  record(paletteFired ? 'PASS' : 'FAIL', `[${roleLabel}] Sidebar Ctrl+K trigger dispatches devsec:open-palette`);

  const paletteBackdrop = page.locator('.ui-cmd-backdrop');
  await page.waitForTimeout(200);
  const paletteOpen = await paletteBackdrop.isVisible();
  record(paletteOpen ? 'PASS' : 'FAIL', `[${roleLabel}] Command Palette dialog opens`);
  if (paletteOpen) {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(250);
    let paletteClosed = (await paletteBackdrop.count()) === 0 || !(await paletteBackdrop.isVisible());
    if (!paletteClosed) {
      await paletteBackdrop.click({ position: { x: 12, y: 12 } });
      await page.waitForTimeout(250);
      paletteClosed = (await paletteBackdrop.count()) === 0 || !(await paletteBackdrop.isVisible());
    }
    record(paletteClosed ? 'PASS' : 'FAIL', `[${roleLabel}] Command Palette closes cleanly`);
  }

  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(250);

  const mobileBarVisible = await page.locator('.spa-mobile-bar').isVisible();
  record(mobileBarVisible ? 'PASS' : 'FAIL', `[${roleLabel}] 390px mobile top bar visible`);

  await page.evaluate(() => document.activeElement?.blur?.());
  await page.waitForTimeout(220);
  await page.locator('.spa-mobile-menu-btn').click();
  await page.waitForTimeout(250);

  const drawerOpen = await page.locator('#spa-sidebar-nav.is-mobile-open').isVisible();
  record(drawerOpen ? 'PASS' : 'FAIL', `[${roleLabel}] 390px mobile drawer opens`);

  if (drawerOpen) {
    const logoutBox = await page.locator('#spa-sidebar-nav .spa-logout-btn').boundingBox();
    record(
      logoutBox && logoutBox.width > 0 && logoutBox.height > 0 ? 'PASS' : 'FAIL',
      `[${roleLabel}] 390px drawer contains reachable Logout button`
    );

    let escaped = false;
    for (let i = 0; i < 12; i++) {
      await page.keyboard.press('Tab');
      const inside = await page.evaluate(() => Boolean(document.activeElement?.closest('#spa-sidebar-nav')));
      if (!inside) {
        escaped = true;
        break;
      }
    }
    record(!escaped ? 'PASS' : 'FAIL', `[${roleLabel}] 390px drawer Tab focus trap holds`);

    await page.screenshot({ path: path.join(outDir, `${roleLabel.toLowerCase()}_mobile_drawer_390.png`) });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(250);
    const closedByEsc = (await page.locator('#spa-sidebar-nav.is-mobile-open').count()) === 0;
    record(closedByEsc ? 'PASS' : 'FAIL', `[${roleLabel}] 390px drawer closes on Escape`);

    await page.locator('.spa-mobile-menu-btn').click();
    await page.waitForTimeout(250);
    const navBox = await page.locator('#spa-sidebar-nav').boundingBox();
    const clickX = Math.min(380, Math.round((navBox?.x || 0) + (navBox?.width || 296) + 30));
    await page.locator('.spa-drawer-backdrop').click({ position: { x: clickX, y: 400 } });
    await page.waitForTimeout(250);
    const closedByBackdrop = (await page.locator('#spa-sidebar-nav.is-mobile-open').count()) === 0;
    record(closedByBackdrop ? 'PASS' : 'FAIL', `[${roleLabel}] 390px drawer closes on backdrop click`);
  }

  await page.setViewportSize({ width: 1280, height: 800 });
}

let browser;
try {
  browser = await chromium.launch({ headless: true });
} catch {
  try {
    browser = await chromium.launch({ headless: true, channel: 'msedge' });
    console.log('[INFO] Using installed Microsoft Edge');
  } catch {
    browser = await chromium.launch({ headless: true, channel: 'chrome' });
    console.log('[INFO] Using installed Google Chrome');
  }
}

let shellTestedOnce = false;

try {
  console.log('\n=== 1) Public Routes & Multi-Viewport Sweep ===');
  for (const vp of VIEWPORTS) {
    const ctx = await prepareContext(browser, { width: vp.width, height: vp.height });
    const page = await ctx.newPage();
    const monitors = attachMonitors(page);

    for (const route of PUBLIC_ROUTES) {
      await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(200);
      await inspectPageHealth(page, monitors, `[Public ${vp.label}px] ${route}`);
      if (vp.width === 390 || vp.width === 1280) {
        const slug = route === '/' ? 'home' : route.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '');
        await page.screenshot({ path: path.join(outDir, `public_${slug}_${vp.label}.png`), fullPage: true });
      }
    }
    await ctx.close();
  }

  console.log('\n=== 2) Unauthenticated Route Guard ===');
  {
    const ctx = await prepareContext(browser, { width: 1280, height: 800 });
    const page = await ctx.newPage();
    await page.goto(`${baseUrl}/admin/dashboard`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);
    const currentUrl = page.url().toLowerCase();
    const guarded = currentUrl.includes('/login') || currentUrl.includes('/auth-required');
    record(guarded ? 'PASS' : 'FAIL', 'Unauth /admin/dashboard redirects to login/auth-required', page.url());
    await ctx.close();
  }

  console.log('\n=== 3) Role-Based E2E, RBAC & Mobile Drawer ===');
  for (const [roleKey, cfg] of Object.entries(ROLE_CONFIG)) {
    const c = creds[roleKey];
    if (!c.pass || (!cfg.masterKeyOnly && !c.email)) {
      record(
        'SKIP',
        `[${cfg.label}] E2E flow`,
        cfg.masterKeyOnly
          ? `Set DSO_${roleKey.toUpperCase()}_PASS to enable`
          : `Set DSO_${roleKey.toUpperCase()}_EMAIL and DSO_${roleKey.toUpperCase()}_PASS to enable`
      );
      continue;
    }

    const ctx = await prepareContext(browser, { width: 1280, height: 800 });
    const page = await ctx.newPage();
    const monitors = attachMonitors(page);

    const ok = await loginRole(page, cfg.loginRoute, c.email, c.pass, Boolean(cfg.masterKeyOnly));
    record(ok ? 'PASS' : 'FAIL', `[${cfg.label}] Login via ${cfg.loginRoute}`, page.url());
    if (!ok) {
      await page.screenshot({ path: path.join(outDir, `${roleKey}_login_failed.png`), fullPage: true });
      await ctx.close();
      continue;
    }

    for (const route of cfg.routes) {
      await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(250);
      await inspectPageHealth(page, monitors, `[${cfg.label} 1280px] ${route}`);
      const slug = route.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '');
      await page.screenshot({ path: path.join(outDir, `${roleKey}_${slug}.png`), fullPage: true });
    }

    if (cfg.rbacCheck) {
      const rbac = await page.evaluate(async () => {
        const r = await fetch('/api/admin/dashboard', { credentials: 'include' });
        const text = await r.text();
        return { status: r.status, contentType: r.headers.get('content-type') || '', text };
      });
      const ok403 =
        rbac.status === 403 &&
        rbac.contentType.toLowerCase().includes('application/json') &&
        rbac.text.toLowerCase().includes('message');
      record(
        ok403 ? 'PASS' : 'FAIL',
        `[${cfg.label}] Cross-role GET /api/admin/dashboard -> 403 JSON`,
        `HTTP ${rbac.status} ${rbac.text.slice(0, 120)}`
      );
    }

    if (!shellTestedOnce) {
      try {
        await testPack2ShellFeatures(page, cfg.label, cfg.routes[0]);
      } catch (err) {
        record('FAIL', `[${cfg.label}] Shell/Drawer check error`, String(err?.message || err).split('\n')[0]);
      }
      shellTestedOnce = true;
    }

    await page.locator('.spa-logout-btn').first().click();
    try {
      await page.waitForURL((u) => u.pathname.toLowerCase().includes('/login'), { timeout: 8000 });
      record('PASS', `[${cfg.label}] Logout redirects to login`, page.url());
    } catch {
      record('FAIL', `[${cfg.label}] Logout did not redirect to login`, page.url());
    }

    await ctx.close();
  }
} finally {
  await browser.close();
}

const reportPath = path.join(outDir, 'report.json');
fs.writeFileSync(reportPath, JSON.stringify(results, null, 2), 'utf8');

const passCount = results.filter((r) => r.status === 'PASS').length;
const failCount = results.filter((r) => r.status === 'FAIL').length;
const skipCount = results.filter((r) => r.status === 'SKIP').length;
console.log(`\nSummary: ${passCount} PASS | ${failCount} FAIL | ${skipCount} SKIP`);
console.log(`Report & screenshots: ${outDir}`);
if (hasFailure) process.exitCode = 1;