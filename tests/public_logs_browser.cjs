// Smoke-check newly generated external-data reports using the existing browser tools.
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const root = path.resolve(__dirname, '..');
const { chromium } = require(path.join(root, 'tools/browser/node_modules/playwright'));
(async () => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const page = await browser.newPage();
    const errors = [], requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    page.on('request', request => { if (/^https?:/.test(request.url())) requests.push(request.url()); });
    for (const [name, count] of [['process-creation', 69], ['otrf-empire', 2067], ['otrf-http', 110], ['splunk-encoded', 1185]]) {
      const start = performance.now();
      await page.goto(pathToFileURL(path.join(root, `output/public-logs/${name}/report.html`)).href);
      assert.equal(await page.locator('body').getAttribute('data-total'), String(count));
      assert.equal(await page.locator('.event-group:visible').count(), count);
      assert.match(await page.locator('body').innerText(), /N\/A/);
      console.log(name, count, 'rows rendered; load+DOM checks ms:', Math.round(performance.now() - start));
    }
    await page.goto(pathToFileURL(path.join(root, 'output/public-logs/process-creation/report.html')).href);
    await page.fill('#search', '33445');
    assert.ok(await page.locator('.event-group:visible').count() > 0);
    await page.locator('.event-group:visible summary').first().click();
    assert.match(await page.locator('.event-group:visible').first().innerText(), /-enc/);
    await page.screenshot({ path: path.join(root, 'output/public-logs/browser-evidence.png') });
    assert.deepEqual(errors, []);
    assert.deepEqual(requests, []);
    console.log('PASS: four real-log reports, evidence search, expansion, N/A, no browser errors or external requests');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
