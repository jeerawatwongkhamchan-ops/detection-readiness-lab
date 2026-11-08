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
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/service-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const [side, covered] of [['before', 5], ['after', 21]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '24');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.selectOption('#coverage', 'incomplete');
    assert.equal(await page.locator('.event-group').count(), 6);
    await page.locator('.rule-card a').nth(5).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '17');
    assert.match(await page.locator('#readiness').innerText(), /integer EventID 12/);
    assert.match(await page.locator('#readiness').innerText(), /TargetObject, EventType/);
    assert.match(await page.locator('#input-scope').innerText(), /Original input events: 24/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'S04');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /explicitly approves/);
    assert.match(await page.locator('.event-group:visible').innerText(), /service_root_key/);
    assert.match(await page.locator('.event-group:visible').innerText(), /registry_key_action/);
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.click('#reset');
    await page.fill('#search', 'S14');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /active-control-set mapping/);
    await page.screenshot({ path: path.join(root, 'output/service-comparison/unknown-controlset.png'), fullPage: true });
    if (process.argv.includes('--public')) {
      for (const [side, covered] of [['before', 1937], ['after', 2370]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /992 filtered/);
      await page.locator('.rule-card a').nth(5).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '433');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
      assert.match(await page.locator('body').innerText(), /N\/A/);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS: service-key comparison, scope, authorized-install FP, ControlSet UNKNOWN, four widths, axe, offline evidence' + (process.argv.includes('--public') ? '; original3362+remaining992' : ''));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
