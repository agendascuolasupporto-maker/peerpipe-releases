import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const BASE_URL = process.env.BASE_URL || 'http://127.0.0.1:4321';

test.describe('PeerPipe - Collaudo Funzionale, Accessibilita, Sicurezza e Responsive', () => {
  test('H01-H06 & N04: Caricamento pulito, 0 errori console/HTTP>=500 e audit axe-core', async ({ page }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const serverErrors: string[] = [];
    page.on('console', (msg) => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => { if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`); });
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    await expect(page.locator('canvas').first()).toBeVisible();
    await expect(page.getByRole('link', { name: /windows/i }).first()).toBeVisible();
    await expect(page.getByRole('link', { name: /android/i }).first()).toBeVisible();
    await expect(page.getByText(/Argon2id/i).first()).toBeVisible();
    await expect(page.getByText(/XChaCha20-Poly1305/i).first()).toBeVisible();
    const axeResults = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
    expect(axeResults.violations, JSON.stringify(axeResults.violations, null, 2)).toEqual([]);
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(serverErrors).toEqual([]);
  });

  test('H02, E02, N01, N02: Simulatore P2P S02 senza rete e nome file lungo', async ({ page }) => {
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    const selectBtn = page.getByRole('button', { name: /Seleziona file/i }).first();
    await selectBtn.scrollIntoViewIfNeeded();
    await page.waitForTimeout(500);
    const networkRequests: string[] = [];
    page.on('request', (req) => { if (!req.url().startsWith('data:')) networkRequests.push(`${req.method()} ${req.url()}`); });
    const fileInput = page.locator('#peerpipe-sim-file');
    const longName = 'documento_riservato_' + 'a'.repeat(110) + '.pdf';
    await fileInput.setInputFiles({ name: longName, mimeType: 'application/pdf', buffer: Buffer.from('contenuto-dummy-non-letto') });
    await expect(page.getByText(longName, { exact: false }).first()).toBeVisible({ timeout: 5000 });
    const sendBtn = page.getByRole('button', { name: /invia|avvia|trasferisci/i }).first();
    if (await sendBtn.isVisible().catch(() => false)) { await sendBtn.click(); await sendBtn.click({ force: true }).catch(() => {}); }
    const resetBtn = page.getByRole('button', { name: /reset|azzera|nuovo/i }).first();
    await expect(resetBtn).toBeVisible({ timeout: 10000 });
    await resetBtn.click();
    expect(networkRequests).toEqual([]);
  });

  test('H04: Centro Download S04 - copia SHA-256 e Get-FileHash con aria-live polite', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    const copyHashBtn = page.getByRole('button', { name: /Copia SHA-256/i }).first();
    await copyHashBtn.scrollIntoViewIfNeeded();
    await page.waitForTimeout(500);
    await copyHashBtn.click();
    const liveRegion = page.locator('span[aria-live="polite"]').first();
    await expect(liveRegion).not.toHaveText('');
    const copyPsBtn = page.getByRole('button', { name: /Copia comando/i }).first();
    await copyPsBtn.scrollIntoViewIfNeeded();
    await copyPsBtn.click();
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    expect(clip).toMatch(/Get-FileHash/i);
  });

  test('H05 & E05: FAQ accordion details/summary accessibile da tastiera', async ({ page }) => {
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    const firstDetails = page.locator('details').first();
    const firstSummary = firstDetails.locator('summary').first();
    await firstSummary.scrollIntoViewIfNeeded();
    const initialOpen = await firstDetails.evaluate((el) => (el as HTMLDetailsElement).open);
    await firstSummary.focus();
    await page.keyboard.press('Enter');
    expect(await firstDetails.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(!initialOpen);
    await page.keyboard.press('Space');
    expect(await firstDetails.evaluate((el) => (el as HTMLDetailsElement).open)).toBe(initialOpen);
  });

  test('E01: prefers-reduced-motion e DPR cap <= 2 su Canvas S01', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto(BASE_URL, { waitUntil: 'networkidle' });
    const canvas = page.locator('canvas').first();
    await expect(canvas).toBeVisible();
    const ratioOk = await canvas.evaluate((c) => { const r = c.getBoundingClientRect(); return r.width === 0 ? true : c.width / r.width <= 2.1; });
    expect(ratioOk).toBe(true);
  });

  for (const vp of [{ name: 'mobile-360', width: 360, height: 800 }, { name: 'mobile-390', width: 390, height: 844 }, { name: 'desktop-1440', width: 1440, height: 900 }]) {
    test(`E03: Responsive ${vp.name} (${vp.width}px) senza overflow orizzontale`, async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.goto(BASE_URL, { waitUntil: 'networkidle' });
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow).toBe(false);
    });
  }
});
