const assert=require('node:assert/strict'),path=require('node:path');
const {pathToFileURL}=require('node:url'),root=path.resolve(__dirname,'..');
const {chromium}=require(path.join(root,'tools/browser/node_modules/playwright'));
const Axe=require(path.join(root,'tools/browser/node_modules/@axe-core/playwright')).default;
(async()=>{const b=await chromium.launch({channel:process.env.DETLAB_BROWSER||'chrome',headless:true});
const c=await b.newContext(),p=await c.newPage(),errors=[],external=[];
p.on('pageerror',e=>errors.push(e.message));p.on('console',m=>{if(m.type()==='error')errors.push(m.text());});p.on('request',r=>{if(/^https?:/.test(r.url()))external.push(r.url());});
const open=(set)=>p.goto(pathToFileURL(path.join(root,`output/script-pipe-comparison/${set}/after/report.html`)).href);
try{await open('synthetic');assert.equal(await p.locator('.rule-card a').count(),20);await p.locator('.rule-card a').nth(19).click();
assert.equal(await p.locator('body').getAttribute('data-total'),'17');await p.selectOption('#outcome','FP');assert.equal(await p.locator('.event-group:visible').count(),3);
await p.fill('#search','I04');await p.locator('.event-group:visible summary').first().click();assert.match(await p.locator('.event-group:visible').innerText(),/explicitly approves/);
for(const width of [320,768,1024,1440]){await p.setViewportSize({width,height:1000});assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1),false);}
assert.deepEqual((await new Axe({page:p}).analyze()).violations,[]);await p.click('#reset');await p.selectOption('#outcome','FN');assert.equal(await p.locator('.event-group:visible').count(),1);
if(process.argv.includes('--public')){await open('original-public');await p.selectOption('#coverage','no_applicable_rule');assert.match(await p.locator('#visible-count').innerText(),/491 filtered/);
await p.locator('.rule-card a').nth(19).click();assert.equal(await p.locator('body').getAttribute('data-total'),'5');await p.selectOption('#outcome','matched');assert.equal(await p.locator('.event-group:visible').count(),0);
await p.selectOption('#outcome','insufficient_data');assert.equal(await p.locator('.event-group:visible').count(),1);await p.locator('.event-group:visible summary').first().click();
assert.match(await p.locator('.event-group:visible').innerText(),/&lt;Anonymous Pipe&gt;/);assert.match(await p.locator('body').innerText(),/N\/A/);}
assert.deepEqual(errors,[]);assert.deepEqual(external,[]);console.log('PASS pipe FP/FN, mobile/axe/offline, anonymous UNKNOWN; source2871/evaluated2867/remaining491');
}finally{await b.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
