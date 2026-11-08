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
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/service-value-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const side of ['before', 'after']) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '26');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), 23);
    }
    await page.locator('.rule-card a').nth(6).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '19');
    assert.match(await page.locator('#readiness').innerText(), /integer EventID 13/);
    assert.match(await page.locator('#readiness').innerText(), /TargetObject, EventType/);
    assert.match(await page.locator('#input-scope').innerText(), /Original input events: 26/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'V04');
    await page.locator('.event-group:visible summary').first().click();
    const evidence = await page.locator('.event-group:visible').innerText();
    assert.match(evidence, /explicitly approves/);
    assert.match(evidence, /service_binary_value/);
    assert.match(evidence, /boundary assumed/);
    assert.match(evidence, /no prior value/);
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
    await page.click('#reset');
    await page.fill('#search', 'V15');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /active-control-set mapping/);
    await page.screenshot({ path: path.join(root, 'output/service-value-comparison/unknown-controlset.png'), fullPage: true });
    if (process.argv.includes('--public')) {
      for (const side of ['before', 'after']) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), /2370 filtered/);
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /992 filtered/);
      await page.locator('.rule-card a').nth(6).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '129');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
      assert.match(await page.locator('body').innerText(), /N\/A/);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS: service-value scope/overlap, authorized FP, scope-limit FN, boundary/prior-value caveats, UNKNOWN, four widths, axe, offline evidence' + (process.argv.includes('--public') ? '; original3362+129additional evaluations, unique2370 unchanged' : ''));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
