const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const {spawn} = require('node:child_process');
const root = path.resolve(__dirname, '..');
const {chromium} = require(path.join(root, 'tools/browser/node_modules/playwright'));
const Axe = require(path.join(root, 'tools/browser/node_modules/@axe-core/playwright')).default;

async function main() {
  const python = process.env.DETLAB_PYTHON || 'python';
  const server = spawn(python, ['-m', 'detlab', 'web', '--port', '0', '--no-browser'], {cwd: root});
  const ready = new Promise((resolve, reject) => {
    let text = '';
    const timer = setTimeout(() => reject(new Error('Workspace did not start')), 20000);
    server.stdout.on('data', bytes => {
      text += bytes;
      const match = text.match(/http:\/\/127\.0\.0\.1:\d+/);
      if (match) { clearTimeout(timer); resolve(match[0]); }
    });
    server.on('exit', code => { clearTimeout(timer); reject(new Error(`Workspace exited ${code}: ${text}`)); });
  });
  let browser;
  try {
    const address = await ready;
    browser = await chromium.launch({channel: process.env.DETLAB_BROWSER || 'chrome', headless: true});
    const context = await browser.newContext({viewport: {width: 1440, height: 1000}});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(address);
    await page.waitForFunction(() => document.getElementById('selected-count').textContent === '2 / 40 กฎ');
    fs.mkdirSync(path.join(root, 'output/workspace-preview'), {recursive: true});
    await page.screenshot({path: path.join(root, 'output/workspace-preview/upload.png'), fullPage: true});
    assert.deepEqual((await new Axe({page}).analyze()).violations, []);
    await page.getByRole('button', {name: 'ลองด้วยข้อมูลตัวอย่าง'}).click();
    await page.waitForFunction(() => document.getElementById('total').textContent === '16');
    assert.equal(await page.locator('#matched').textContent(), '5');
    await page.selectOption('#outcome', 'FP');
    assert.ok(await page.locator('#event-body .detail-button').count() > 0);
    await page.locator('#event-body .detail-button').first().click();
    assert.ok(await page.locator('.predicate:visible').count() > 0);
    assert.ok(await page.locator('.evidence-detail:visible').textContent());
    for (const width of [320, 768, 1024, 1440]) {
      await page.setViewportSize({width, height: 1000});
      if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) {
        console.log(await page.evaluate(() => [...document.querySelectorAll('body *')].filter(node => node.getBoundingClientRect().right > innerWidth + 1).slice(0, 20).map(node => [node.tagName, node.id, node.className, node.getBoundingClientRect().width])));
        await page.screenshot({path: path.join(root, 'output/workspace-preview/overflow.png'), fullPage: true});
      }
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false, `Overflow at ${width}`);
    }
    assert.deepEqual((await new Axe({page}).analyze()).violations, []);
    await page.evaluate(() => { document.activeElement.blur(); window.scrollTo(0, 0); });
    await page.screenshot({path: path.join(root, 'output/workspace-preview/results.png'), fullPage: true});
    const downloadPromise = page.waitForEvent('download');
    await page.locator('#json-report').click();
    const download = await downloadPromise;
    const downloaded = JSON.parse(fs.readFileSync(await download.path(), 'utf8'));
    assert.equal(downloaded.summary.total, 16);

    // Real file picker upload is evaluated automatically without a CLI evaluation command.
    const complete = page.waitForResponse(response => response.url().endsWith('/api/evaluate'));
    await page.locator('#log-file').setInputFiles(path.join(root, 'samples/multi/events.jsonl'));
    assert.equal((await complete).status(), 200);
    await page.waitForFunction(() => document.getElementById('result-source').textContent === 'events.jsonl');
    assert.equal(await page.locator('#matched').textContent(), '5');
    await page.locator('.label-options summary').click();
    await page.locator('#labels-file').setInputFiles(path.join(root, 'samples/multi/labels.json'));
    const labeled = page.waitForResponse(response => response.url().endsWith('/api/evaluate'));
    await page.locator('#run').click();
    assert.equal((await labeled).status(), 200);
    await page.waitForFunction(() => !document.getElementById('run').disabled);
    await page.selectOption('#outcome', 'FP');
    assert.ok(await page.locator('#event-body .detail-button').count() > 0);

    // Dropped files use the same path as the picker. Evidence is always rendered as text.
    await page.locator('#clear-labels').click();
    const text = JSON.stringify({event_id: '<img src=x onerror=alert(1)>', source: 'Microsoft-Windows-Sysmon', EventID: 1, Image: 'powershell.exe', CommandLine: 'powershell.exe -enc ABC'});
    const dropped = page.waitForResponse(response => response.url().endsWith('/api/evaluate'));
    await page.locator('#drop-zone').evaluate((zone, text) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([text], 'dropped.jsonl', {type: 'application/json'}));
      zone.dispatchEvent(new DragEvent('drop', {dataTransfer: transfer, bubbles: true, cancelable: true}));
    }, text);
    assert.equal((await dropped).status(), 200);
    await page.waitForFunction(() => document.getElementById('total').textContent === '1');
    assert.equal(await page.locator('#event-body img').count(), 0);

    const invalid = page.waitForResponse(response => response.url().endsWith('/api/evaluate'));
    await page.locator('#log-file').setInputFiles({name: 'bad.jsonl', mimeType: 'application/json', buffer: Buffer.from('{bad}')});
    assert.equal((await invalid).status(), 400);
    await page.locator('#error').waitFor({state: 'visible'});
    assert.equal(await page.locator('#error').evaluate(node => node === document.activeElement), true);
    assert.equal(await page.locator('#total').textContent(), '1');
    if (process.env.DETLAB_EVTX_INPUT) {
      await page.locator('#log-file').setInputFiles(process.env.DETLAB_EVTX_INPUT);
      await page.selectOption('#event-id', '10');
      const evtx = page.waitForResponse(response => response.url().endsWith('/api/evaluate'));
      await page.locator('#run').click();
      assert.equal((await evtx).status(), 200);
      await page.waitForFunction(() => !document.getElementById('run').disabled);
      assert.equal(await page.locator('#matched').textContent(), '1');
      assert.ok((await page.locator('#import-note').textContent()).includes('นำเข้า 1'));
      console.log('PASS native EVTX Event 10 through browser upload');
    }
    assert.deepEqual(errors, []);
    console.log('PASS workspace demo, upload, drop, labels, download, filters, predicates, error recovery, XSS, responsive, axe');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
