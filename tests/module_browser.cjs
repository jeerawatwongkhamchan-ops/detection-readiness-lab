const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const root = path.resolve(__dirname, '..');
const { chromium } = require(path.join(root, 'tools/browser/node_modules/playwright'));
const AxeBuilder = require(path.join(root, 'tools/browser/node_modules/@axe-core/playwright')).default;
(async () => {
  const browser = await chromium.launch({ channel: process.env.DETLAB_BROWSER || 'chrome', headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const errors = [], external = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('request', r => { if (/^https?:/.test(r.url())) external.push(r.url()); });
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/module-webclient-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const [side, covered] of [['before', 9], ['after', 25]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '28');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.locator('.rule-card a').nth(9).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '17');
    const readiness = await page.locator('#readiness').innerText();
    assert.match(readiness, /integer EventID 4103/);
    assert.match(readiness, /source, EventID, Payload/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'M04');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /explicitly approves/);
    assert.match(await page.locator('.event-group:visible').innerText(), /does not prove/);
    assert.match(await page.locator('.event-group:visible').innerText(), /module_typename/);
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.click('#reset');
    await page.selectOption('#outcome', 'FN');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /scope-limit FN/);
    if (process.argv.includes('--public')) {
      for (const [side, covered] of [['before', 2578], ['after', 2665]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /697 filtered/);
      await page.locator('.rule-card a').nth(9).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '87');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 12);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      await page.selectOption('#outcome', 'insufficient_data');
      assert.equal(await page.locator('.event-group:visible').count(), 2);
      await page.locator('.event-group:visible summary').first().click();
      assert.match(await page.locator('.event-group:visible').first().innerText(), /exactly one leading CommandInvocation/);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS:4103 exact command/type, approved FP, scope FN, mobile/axe/offline; ' + (process.argv.includes('--public') ? 'original3362 source2665/evaluated2662/remaining697/12unscored matches/2module UNKNOWN' : 'synthetic28'));
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
