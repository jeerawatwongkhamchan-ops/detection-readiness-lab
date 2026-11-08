const assert=require('node:assert/strict'),path=require('node:path');
const {pathToFileURL}=require('node:url'),root=path.resolve(__dirname,'..');
const {chromium}=require(path.join(root,'tools/browser/node_modules/playwright'));
const Axe=require(path.join(root,'tools/browser/node_modules/@axe-core/playwright')).default;
(async()=>{const b=await chromium.launch({channel:process.env.DETLAB_BROWSER||'chrome',headless:true});const c=await b.newContext(),p=await c.newPage(),errors=[],external=[];
p.on('pageerror',e=>errors.push(e.message));p.on('console',m=>{if(m.type()==='error')errors.push(m.text());});p.on('request',r=>{if(/^https?:/.test(r.url()))external.push(r.url());});
const open=set=>p.goto(pathToFileURL(path.join(root,`output/handle-duplicate-comparison/${set}/after/report.html`)).href);
try{await open('synthetic');assert.equal(await p.locator('.rule-card a').count(),21);await p.locator('.rule-card a').nth(20).click();
await p.selectOption('#outcome','FP');assert.equal(await p.locator('.event-group:visible').count(),3);await p.fill('#search','D04');await p.locator('.event-group:visible summary').first().click();
const row=await p.locator('.event-group:visible').innerText();for(const re of [/explicitly approves/,/pid_different/,/0x10/,/0x20/,/no process identity/])assert.match(row,re);
for(const width of [320,768,1024,1440]){await p.setViewportSize({width,height:1000});assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1),false);}
assert.deepEqual((await new Axe({page:p}).analyze()).violations,[]);await p.click('#reset');await p.selectOption('#outcome','FN');assert.equal(await p.locator('.event-group:visible').count(),1);
await p.click('#reset');await p.fill('#search','D13');await p.locator('.event-group:visible summary').first().click();assert.match(await p.locator('.event-group:visible').innerText(),/TargetProcessId/);
if(process.argv.includes('--public')){await open('original-public');await p.selectOption('#coverage','no_applicable_rule');assert.match(await p.locator('#visible-count').innerText(),/379 filtered/);await p.locator('.rule-card a').nth(20).click();assert.equal(await p.locator('body').getAttribute('data-total'),'112');await p.selectOption('#outcome','matched');assert.equal(await p.locator('.event-group:visible').count(),112);await p.locator('.event-group:visible summary').first().click();const x=await p.locator('.event-group:visible').first().innerText();assert.match(x,/AUDIT_SUCCESS/);assert.match(x,/not mapped to System or LSASS/);assert.match(await p.locator('body').innerText(),/N\/A/);await p.selectOption('#outcome','insufficient_data');assert.equal(await p.locator('.event-group:visible').count(),0);}
assert.deepEqual(errors,[]);assert.deepEqual(external,[]);console.log('PASS PID comparison/dependency, FP/FN/mobile/axe/offline; public112unscored/remaining379');}finally{await b.close();}})().catch(e=>{console.error(e);process.exitCode=1;});
