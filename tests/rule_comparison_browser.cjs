const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const root = path.resolve(__dirname, '..');
const { chromium } = require(path.join(root, 'tools/browser/node_modules/playwright'));
const AxeBuilder = require(path.join(root, 'tools/browser/node_modules/@axe-core/playwright')).default;
(async () => {
  const browser = await chromium.launch({ channel: process.env.DETLAB_BROWSER || 'chrome', headless: true });
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    const errors = [], external = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    page.on('request', request => { if (/^https?:/.test(request.url())) external.push(request.url()); });
    const open = (set, version) => page.goto(pathToFileURL(path.join(root, `output/rule-comparison/${set}/${version}/report.html`)).href);
    for (const [set, total, oldMatches, newMatches] of [['labeled-fixtures', 17, 7, 6], ['original-lessons', 6, 3, 3], ['public-process-creation', 69, 0, 2]]) {
      for (const [version, matches] of [['old', oldMatches], ['new', newMatches]]) {
        await open(set, version);
        assert.equal(await page.locator('body').getAttribute('data-total'), String(total));
        await page.selectOption('#outcome', 'matched');
        assert.equal(await page.locator('.event-group:visible').count(), matches);
        if (set.startsWith('public')) assert.match(await page.locator('body').innerText(), /N\/A/);
      }
    }
    await open('labeled-fixtures', 'new');
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 2);
    await page.fill('#search', 'C06');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /explicitly authorizes/);
    assert.match(await page.locator('.event-group:visible').innerText(), /powershell_encoded_switch/);
    for (const width of [320, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.screenshot({ path: path.join(root, 'output/rule-comparison/new-fp-evidence.png'), fullPage: true });
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS: six comparison reports, old/new match counts, new authorized FP evidence, mobile, axe, zero external requests/errors');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
