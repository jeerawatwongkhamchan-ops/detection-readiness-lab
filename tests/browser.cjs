const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const root = path.resolve(__dirname, '..');
const { chromium } = require(path.join(root, 'tools/browser/node_modules/playwright'));
const AxeBuilder = require(path.join(root, 'tools/browser/node_modules/@axe-core/playwright')).default;

async function main() {
  const browser = await chromium.launch({ channel: process.env.DETLAB_BROWSER || 'chrome', headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const errors = [];
  const external = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  page.on('request', request => { if (/^https?:/.test(request.url())) external.push(request.url()); });
  const open = name => page.goto(pathToFileURL(path.join(root, `output/${name}/report.html`)).href);
  try {
    await open('demo');
    assert.equal(await page.locator('body').getAttribute('data-total'), '6');
    assert.equal(await page.locator('.event-group:visible').count(), 6);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    assert.match(await page.locator('.event-group:visible').innerText(), /E-003/);
    await page.click('#expand-all');
    assert.equal(await page.locator('.event-group:visible > .event-detail details').first().getAttribute('open'), '');
    await page.click('#expand-all');
    assert.equal(await page.locator('.event-group:visible > .event-detail details').first().getAttribute('open'), null);
    await page.click('#reset');
    await page.fill('#search', 'SCENARIO-04');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    assert.match(await page.locator('.event-group:visible').innerText(), /E-004/);
    await page.click('#reset');
    await page.click('[data-outcome="FN"]');
    assert.equal(await page.inputValue('#outcome'), 'FN');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.click('#reset');
    await page.selectOption('#outcome', 'insufficient_data');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /field is missing/);
    await page.click('#reset');
    await page.fill('#search', 'no-such-event');
    assert.equal(await page.locator('.event-group:visible').count(), 0);
    assert.equal(await page.locator('#no-results').isVisible(), true);
    await page.click('#reset');
    await page.selectOption('#outcome', 'unlabeled');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    assert.match(await page.locator('.event-group:visible').innerText(), /E-006/);
    await page.click('#reset');
    const screenshots = path.join(root, 'docs/screenshots');
    fs.mkdirSync(screenshots, { recursive: true });
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: path.join(screenshots, 'report-overview.png') });
    await page.screenshot({ path: path.join(screenshots, 'report-desktop.png'), fullPage: true });
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      await page.click('#expand-all');
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
      assert.equal(overflow, false, `Page overflow at ${width}px`);
      await page.click('#expand-all');
    }
    await page.setViewportSize({ width: 320, height: 900 });
    await page.screenshot({ path: path.join(screenshots, 'report-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator('#search').focus();
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'outcome');
    await page.locator('#event-0 > summary').focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('#event-0').getAttribute('open'), '');
    await page.keyboard.press('Enter');
    for (const expanded of [false, true]) {
      if (expanded) await page.click('#expand-all');
      const accessibility = await new AxeBuilder({ page }).analyze();
      assert.deepEqual(accessibility.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.map(n => ({ target: n.target, html: n.html, reason: n.failureSummary })) })), []);
    }
    await open('no-labels');
    assert.equal(await page.locator('body').getAttribute('data-scored'), '0');
    assert.match(await page.locator('.metric-panel').innerText(), /N\/A/);
    await open('empty');
    assert.equal(await page.locator('.event-group').count(), 0);
    assert.equal(await page.locator('#no-results').isVisible(), true);
    assert.equal(await page.locator('#expand-all').isDisabled(), true);
    await open('hostile');
    await page.click('#expand-all');
    await page.locator('.raw > summary').click();
    assert.equal(await page.evaluate(() => window.pwned), undefined);
    assert.equal(await page.locator('img').count(), 0);
    assert.equal(await page.locator('script').count(), 1);
    assert.match(await page.locator('.raw pre').last().innerText(), /ภาษาไทย/);
    await page.setViewportSize({ width: 320, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    assert.deepEqual(external, []);
    assert.deepEqual(errors, []);
    console.log('PASS: offline filters, matrix links, search, disclosure, keyboard, four widths, axe, empty/unlabeled, inert hostile evidence, zero external requests');
    console.log('Browser:', await browser.version());
  } finally {
    await context.close();
    await browser.close();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
