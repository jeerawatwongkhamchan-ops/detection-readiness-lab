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
  const gotoFile = p => page.goto(pathToFileURL(path.join(root, p)).href);
  const open = (set, side) => gotoFile(`output/raw-access-comparison/${set}/${side}/report.html`);
  try {
    await gotoFile('output/capacity32/report.html');
    assert.equal(await page.locator('.rule-card a').count(), 32);
    assert.equal(await page.locator('body').getAttribute('data-total'), '1');
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    for (const index of [0, 31]) {
      await gotoFile('output/capacity32/report.html');
      await page.locator('.rule-card a').nth(index).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '1');
      assert.match(page.url(), new RegExp(`rule-${String(index).padStart(2, '0')}/report.html$`));
    }
    for (const [side, covered] of [['before', 16], ['after', 32]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '35');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.locator('.rule-card a').nth(16).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '17');
    const readiness = await page.locator('#readiness').innerText();
    assert.match(readiness, /integer EventID 9/);
    assert.match(readiness, /source, EventID, Image, Device/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'R04');
    await page.locator('.event-group:visible summary').first().click();
    const evidence = await page.locator('.event-group:visible').innerText();
    for (const text of [/explicitly approves/, /recorded_executable/, /raw_disk_device/, /not recovered file content/, /not a trusted-activity verdict/]) {
      assert.match(evidence, text);
    }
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
      for (const [side, covered] of [['before', 2845], ['after', 2854]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /508 filtered/);
      await page.locator('.rule-card a').nth(16).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '9');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
      await page.selectOption('#outcome', 'not_matched');
      assert.equal(await page.locator('.event-group:visible').count(), 9);
      await page.locator('.event-group:visible summary').first().click();
      assert.match(await page.locator('.event-group:visible').first().innerText(), /System/);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      await page.selectOption('#outcome', 'insufficient_data');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS:32-rule capacity first/last links, Sysmon9 raw roots/EXE scope, FP/FN/mobile/axe/offline; ' + (process.argv.includes('--public') ? 'original3362 source2854/evaluated2851/remaining508/0newmatches' : 'synthetic35'));
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
