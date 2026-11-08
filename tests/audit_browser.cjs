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
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  page.on('request', request => { if (/^https?:/.test(request.url())) external.push(request.url()); });
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/audit-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const [side, covered] of [['before', 3], ['after', 13]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '18');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.selectOption('#coverage', 'incomplete');
    assert.equal(await page.locator('.event-group').count(), 3);
    await page.locator('.rule-card a').nth(3).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '11');
    assert.match(await page.locator('#readiness').innerText(), /integer EventID 1102/);
    assert.match(await page.locator('#readiness').innerText(), /source, EventID, Channel/);
    assert.match(await page.locator('#input-scope').innerText(), /Original input events: 18/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'A04');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /Administrator/);
    assert.match(await page.locator('.event-group:visible').innerText(), /explicitly approves/);
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.click('#reset');
    await page.fill('#search', 'A03');
    assert.equal(await page.locator('.event-group:visible').getAttribute('data-matched'), 'true');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /Not supplied/);
    if (process.argv.includes('--public')) {
      for (const [side, covered] of [['before', 1604], ['after', 1605]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.locator('.rule-card a').nth(3).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '1');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 1);
      await page.locator('.event-group:visible summary').first().click();
      assert.match(await page.locator('.event-group:visible').innerText(), /otrf-http:1/);
      assert.match(await page.locator('body').innerText(), /N\/A/);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS: audit coverage, canonical source/channel, approved-maintenance FP, missing actor, four widths, axe, offline evidence' + (process.argv.includes('--public') ? '; original3362 comparison' : ''));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
