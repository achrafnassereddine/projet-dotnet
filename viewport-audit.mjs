import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch {
  console.error(
    'Playwright is not installed.\nRun once: npm install --no-save playwright && npx playwright install chromium'
  );
  process.exit(1);
}

const args = process.argv.slice(2);
const baseUrl = args.find((a) => a.startsWith('--url='))?.slice(6) || 'https://localhost:7263';
const routesArg = args.find((a) => a.startsWith('--routes='))?.slice(9);
const routes = routesArg
  ? routesArg.split(',').map((r) => r.trim()).filter(Boolean)
  : ['/', '/login', '/owner/login', '/auth-required', '/access-denied', '/privacy'];

const viewports = [
  { width: 360, height: 800, label: '360' },
  { width: 390, height: 844, label: '390' },
  { width: 768, height: 1024, label: '768' },
  { width: 1024, height: 768, label: '1024' },
  { width: 1280, height: 800, label: '1280' },
  { width: 1440, height: 900, label: '1440' },
];

const outDir = path.join(os.homedir(), 'Desktop', 'devsecops-viewport-audit');
fs.mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({ headless: true });
const report = [];

try {
  for (const vp of viewports) {
    const context = await browser.newContext({
      viewport: { width: vp.width, height: vp.height },
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();

    for (const route of routes) {
      const consoleErrors = [];
      const pageErrors = [];
      const onConsole = (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text());
      };
      const onPageError = (err) => pageErrors.push(err.message);
      page.on('console', onConsole);
      page.on('pageerror', onPageError);

      await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(250);

      const checks = await page.evaluate(() => {
        const overflow = document.documentElement.scrollWidth - window.innerWidth;
        const imgsNoAlt = Array.from(document.querySelectorAll('img')).filter((img) => !img.hasAttribute('alt')).length;

        const smallTargets = [];
        for (const el of document.querySelectorAll('a, button, input:not([type="hidden"]), select')) {
          const rect = el.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const style = getComputedStyle(el);
          if (style.visibility === 'hidden' || style.display === 'none') continue;
          if (rect.width < 24 || rect.height < 24) {
            smallTargets.push({
              tag: el.tagName.toLowerCase(),
              text: (el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 32),
              w: Math.round(rect.width),
              h: Math.round(rect.height),
            });
          }
        }

        const tinyFonts = [];
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) {
          const node = walker.currentNode;
          if (!node.nodeValue?.trim()) continue;
          const parent = node.parentElement;
          if (!parent) continue;
          const rect = parent.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const size = parseFloat(getComputedStyle(parent).fontSize);
          if (size < 11) {
            tinyFonts.push({ text: node.nodeValue.trim().slice(0, 28), size });
          }
        }

        return { overflow, imgsNoAlt, smallTargets: smallTargets.slice(0, 8), tinyFonts: tinyFonts.slice(0, 8) };
      });

      const safeRoute = route === '/' ? 'home' : route.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '');
      const fileName = `${safeRoute}_${vp.label}.png`;
      await page.screenshot({ path: path.join(outDir, fileName), fullPage: true });

      const entry = {
        route,
        viewport: vp.label,
        overflowPx: checks.overflow,
        imgsNoAlt: checks.imgsNoAlt,
        smallTargets: checks.smallTargets,
        tinyFonts: checks.tinyFonts,
        consoleErrors,
        pageErrors,
      };
      report.push(entry);

      const flags = [];
      if (checks.overflow > 1) flags.push(`OVERFLOW +${checks.overflow}px`);
      if (checks.imgsNoAlt > 0) flags.push(`IMG_NO_ALT ${checks.imgsNoAlt}`);
      if (checks.smallTargets.length > 0) flags.push(`SMALL_TARGETS ${checks.smallTargets.length}`);
      if (checks.tinyFonts.length > 0) flags.push(`TINY_FONTS ${checks.tinyFonts.length}`);
      if (consoleErrors.length > 0) flags.push(`CONSOLE_ERR ${consoleErrors.length}`);
      if (pageErrors.length > 0) flags.push(`PAGE_ERR ${pageErrors.length}`);

      console.log(`[${flags.length === 0 ? 'PASS' : 'WARN'}] ${vp.label}px ${route}${flags.length ? ' -> ' + flags.join(', ') : ''}`);

      page.off('console', onConsole);
      page.off('pageerror', onPageError);
    }

    await context.close();
  }
} finally {
  await browser.close();
}

const reportPath = path.join(outDir, 'report.json');
fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), 'utf8');
console.log(`\nSaved screenshots + report to: ${outDir}`);