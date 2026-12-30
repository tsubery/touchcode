// Regenerates the README screenshots in docs/screenshots, light and dark, at 2x.
// The vault is a throwaway one with made-up accounts and a virtual key.
// Run: npm run screenshots (needs Playwright + Chromium, like test:e2e)
import { createRequire } from 'node:module';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const extDir = join(root, 'dist', 'chrome');
const out = join(root, '..', 'docs', 'screenshots');
mkdirSync(out, { recursive: true });

const SITE = 'https://login.northwind.example/';
const ACCOUNTS = [
  ['Northwind Bank', 'alex', 'login.northwind.example', 'KRUGS4ZANFZSAYJAORSXG5BAONSWG4TF'],
  ['Acme Mail', 'alex@acme.example', 'acme.example', 'JBSWY3DPEHPK3PXP'],
  ['Contoso Cloud', 'admin', 'contoso.example', 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U'],
  ['Fabrikam Code', 'alexk', 'fabrikam.example', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'],
  ['Globex Registrar', 'alex', 'globex.example', 'ONSWG4TFOQYTEMZUGU3DOOBZGA2DKNRX'],
  ['Initech VPN', 'a.kim', 'initech.example', 'NBSWY3DPO5XXE3DEEBQW4ZBANFZSA3LF'],
];

// Codes turn red in their last 5 seconds: shoot early in a 30-second period.
async function freshPeriod() {
  const left = 30 - ((Date.now() / 1000) % 30);
  if (left < 20) await new Promise((res) => setTimeout(res, left * 1000 + 500));
}

async function shoot(scheme) {
  const suffix = scheme === 'dark' ? '-dark' : '';
  const profile = mkdtempSync(join(tmpdir(), 'tc-shots-'));
  const ctx = await chromium.launchPersistentContext(profile, {
    channel: 'chromium', headless: true, viewport: { width: 760, height: 1000 }, deviceScaleFactor: 2, colorScheme: scheme,
    args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
  });
  try {
    let [worker] = ctx.serviceWorkers();
    worker ??= await ctx.waitForEvent('serviceworker');
    const id = new URL(worker.url()).host;
    const page = await ctx.newPage();
    // Only the toolbar button's activeTab grant reveals a tab's URL, and it can't be pressed here.
    await page.addInitScript((site) => {
      if (location.pathname.endsWith('/codes.html')) chrome.tabs.get = async (tabId) => ({ id: tabId, url: site });
    }, SITE);
    page.on('dialog', (d) => d.accept());
    await page.goto(`chrome-extension://${id}/vault.html`);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } });

    await page.fill('#create-label', 'Blue key');
    await page.click('#create-enroll');
    await page.locator('#create-step2').waitFor();
    await page.fill('#create-confirm', (await page.textContent('#create-code')).trim().split('-').pop());
    await page.click('#create-finish');
    await page.locator('#v-unlocked').waitFor();
    for (const [issuer, account, domain, secret] of ACCOUNTS) {
      const before = await page.locator('#codes .code-row').count();
      await page.click('#add-open');
      await page.click('[data-method="uri"]');
      await page.fill('#add-uri', `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}`);
      await page.dispatchEvent('#add-uri', 'input');
      await page.fill('#add-domains', domain);
      // With autofill on, the codes window would fill the page and close.
      if (issuer === ACCOUNTS[0][0]) await page.uncheck('#add-autofill');
      await page.click('#add');
      await page.waitForFunction((n) => document.querySelectorAll('#codes .code-row').length === n, before + 1);
    }
    await page.evaluate(() => document.querySelector('#status').setAttribute('hidden', ''));

    const cardClip = async (topSel, bottomSel, pad = 16) => {
      const card = await page.locator('#vault').boundingBox();
      const top = await page.locator(topSel).boundingBox();
      const bottom = await page.locator(bottomSel).boundingBox();
      return { x: card.x, y: top.y - pad, width: card.width, height: bottom.y + bottom.height - top.y + 2 * pad };
    };

    // Settings page: codes hidden, one shown.
    await page.locator('#codes .code').nth(1).click();
    await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelectorAll('#codes .code')[1].textContent));
    await page.mouse.move(0, 0);
    await freshPeriod();
    await page.waitForTimeout(1100);
    await page.screenshot({ path: join(out, `vault${suffix}.png`), clip: await cardClip('.vault-head', '#add-open') });

    // Add code, with a secret typed in and the domain guessed from the issuer.
    await page.click('#add-open');
    await page.click('[data-method="secret"]');
    await page.fill('#add-issuer', 'Umbrella Shop');
    await page.dispatchEvent('#add-issuer', 'input');
    await page.fill('#add-account', 'alex');
    await page.fill('#add-secret', 'OBQXG43XN5ZGIIDTMVRXEZLU');
    await page.evaluate(() => document.activeElement.blur());
    await page.screenshot({ path: join(out, `add-code${suffix}.png`), clip: await cardClip('#add-open', '#add-cancel') });

    // The codes window on a site with a code, then with the others shown.
    await page.setViewportSize({ width: 420, height: 600 });
    await freshPeriod();
    await page.goto(`chrome-extension://${id}/codes.html?tab=1`);
    await page.waitForFunction(() => document.activeElement?.textContent === 'Fill');
    await page.evaluate(() => document.activeElement.blur());
    const windowClip = () => page.evaluate(() => ({ x: 0, y: 0, width: 420, height: Math.ceil(document.querySelector('#codes').getBoundingClientRect().bottom) + 16 }));
    await page.screenshot({ path: join(out, `codes-window${suffix}.png`), clip: await windowClip() });
    await page.click('#show-all');
    await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('#list .code')?.textContent ?? ''));
    await page.evaluate(() => document.activeElement.blur());
    await freshPeriod();
    await page.waitForTimeout(1100);
    const clip = await windowClip();
    await page.setViewportSize({ width: 420, height: Math.max(600, clip.height) });
    await page.screenshot({ path: join(out, `codes-window-all${suffix}.png`), clip });
  } finally {
    await ctx.close();
    rmSync(profile, { recursive: true, force: true });
  }
  console.log(`${scheme} screenshots written to ${out}`);
}

await shoot('light');
await shoot('dark');
