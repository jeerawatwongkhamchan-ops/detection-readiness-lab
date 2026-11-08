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
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/registry-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const [side, covered] of [['before', 2], ['after', 15]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '18');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.selectOption('#coverage', 'incomplete');
    assert.equal(await page.locator('.event-group').count(), 6);
    await page.click('#reset');
    await page.locator('.rule-card a').nth(2).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '14');
    assert.match(await page.locator('#readiness').innerText(), /integer EventID 13/);
    assert.match(await page.locator('#readiness').innerText(), /TargetObject, EventType/);
    assert.match(await page.locator('#input-scope').innerText(), /Original input events: 18/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'R05');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /approved-installer/);
    assert.match(await page.locator('.event-group:visible').innerText(), /explicitly authorizes/);
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.click('#reset');
    await page.fill('#search', 'R07');
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /Ambiguous flattened target/);
    if (process.argv.includes('--public')) {
      for (const [side, covered] of [['before', 1475], ['after', 1604]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.locator('.rule-card a').nth(2).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '129');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      await open('registry-lab', 'after');
      assert.equal(await page.locator('body').getAttribute('data-total'), '657');
      await page.locator('.rule-card a').nth(2).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '13');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 1);
      await page.locator('.event-group:visible summary').first().click();
      assert.match(await page.locator('.event-group:visible').innerText(), /Run\\+Updater/);
      assert.match(await page.locator('body').innerText(), /N\/A/);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS: Registry before/after coverage, authorized-installer FP, ambiguous target, typed scope, four widths, axe and offline evidence' + (process.argv.includes('--public') ? '; public3362 and separate657 lab' : ''));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
