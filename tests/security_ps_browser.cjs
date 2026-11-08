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
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/security-powershell-comparison/${set}/${side}/report.html`)).href);
  const widths = async () => {
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: 1000 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);
    }
  };
  try {
    for (const [side, covered] of [['before', 18], ['after', 34]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '37');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.locator('.rule-card a').nth(18).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '17');
    const readiness = await page.locator('#readiness').innerText();
    assert.match(readiness, /integer EventID 4688/);
    assert.match(readiness, /source, EventID, NewProcessName, CommandLine/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'U04');
    await page.locator('.event-group:visible summary').first().click();
    const evidence = await page.locator('.event-group:visible').innerText();
    for (const text of [/explicitly approves/, /powershell_image/, /powershell_encoded_switch/, /0x100/, /0x200/, /not decoded or executed/]) {
      assert.match(evidence, text);
    }
    await widths();
    assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
    await page.click('#reset');
    await page.selectOption('#outcome', 'FN');
    assert.equal(await page.locator('.event-group:visible').count(), 1);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').innerText(), /scope-limit FN/);
    if (process.argv.includes('--public')) {
      for (const [side, covered] of [['before', 2861], ['after', 2866]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /496 filtered/);
      await page.locator('.rule-card a').nth(18).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '5');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 1);
      await page.locator('.event-group:visible summary').first().click();
      const row = await page.locator('.event-group:visible').first().innerText();
      assert.match(row, /otrf-empire:328/);
      assert.match(row, /no automatic Sysmon\/Security correlation/);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      await widths();
      assert.deepEqual((await new AxeBuilder({ page }).analyze()).violations, []);
      await page.selectOption('#outcome', 'insufficient_data');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS:4688 encoded startup, separate child/creator IDs, approved FP/Core scope FN/mobile/axe/offline; ' + (process.argv.includes('--public') ? 'original3362 source2866/evaluated2863/remaining496/1unscored record' : 'synthetic37'));
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
