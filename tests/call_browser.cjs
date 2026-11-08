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
  const open = (set, side) => page.goto(pathToFileURL(path.join(root, `output/privileged-call-comparison/${set}/${side}/report.html`)).href);
  try {
    for (const [side, covered] of [['before', 17], ['after', 33]]) {
      await open('synthetic', side);
      assert.equal(await page.locator('body').getAttribute('data-total'), '36');
      await page.selectOption('#coverage', 'covered');
      assert.equal(await page.locator('.event-group').count(), covered);
    }
    await page.locator('.rule-card a').nth(17).click();
    assert.equal(await page.locator('body').getAttribute('data-total'), '17');
    const readiness = await page.locator('#readiness').innerText();
    assert.match(readiness, /integer EventID 4673/);
    assert.match(readiness, /source, EventID, ProcessName, PrivilegeList/);
    await page.selectOption('#outcome', 'FP');
    assert.equal(await page.locator('.event-group:visible').count(), 3);
    await page.fill('#search', 'K04');
    await page.locator('.event-group:visible summary').first().click();
    const evidence = await page.locator('.event-group:visible').innerText();
    for (const text of [/explicitly approves/, /privilege_named/, /script_host/, /AUDIT_FAILURE/, /not SCM service creation or token enablement/]) {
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
      for (const [side, covered] of [['before', 2854], ['after', 2861]]) {
        await open('original-public', side);
        assert.equal(await page.locator('body').getAttribute('data-total'), '3362');
        await page.selectOption('#coverage', 'covered');
        assert.match(await page.locator('#visible-count').innerText(), new RegExp(`${covered} filtered`));
      }
      await page.selectOption('#coverage', 'no_applicable_rule');
      assert.match(await page.locator('#visible-count').innerText(), /501 filtered/);
      await page.locator('.rule-card a').nth(17).click();
      assert.equal(await page.locator('body').getAttribute('data-total'), '7');
      await page.selectOption('#outcome', 'matched');
      assert.equal(await page.locator('.event-group:visible').count(), 4);
      await page.locator('.event-group:visible summary').first().click();
      const row = await page.locator('.event-group:visible').first().innerText();
      assert.match(row, /AUDIT_FAILURE/);
      assert.match(row, /SeProfileSingleProcessPrivilege/);
      assert.match(row, /do not establish successful privilege use/);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      await page.selectOption('#outcome', 'insufficient_data');
      assert.equal(await page.locator('.event-group:visible').count(), 0);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('PASS:4673 script-host named-privilege attempts, failed approved FP, scope FN/mobile/axe/offline; ' + (process.argv.includes('--public') ? 'original3362 source2861/evaluated2858/remaining501/4unscored failed-call matches' : 'synthetic36'));
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
