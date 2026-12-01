// Headless mocked native bridge integration; no real PC commands.
const assert=require('node:assert/strict');
const {createRequire}=require('node:module');
const path=require('node:path');
const {pathToFileURL}=require('node:url');
const requirePrism=createRequire(path.join(process.env.PRISM_QA_DIR||process.cwd(),'jnet-qa.cjs'));
const puppeteer=requirePrism('puppeteer');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
(async()=>{
 const browser=await puppeteer.launch({headless:true,executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',args:['--allow-file-access-from-files']});
 try{
  const page=await browser.newPage(),errors=[];
  await page.setViewport({width:392,height:854,deviceScaleFactor:1,isMobile:true,hasTouch:true});
  page.on('pageerror',e=>errors.push(e.message));
  page.on('dialog',d=>d.accept());
  await page.evaluateOnNewDocument(()=>{
    const host='a'.repeat(32), reply=(id,r)=>setTimeout(()=>window.mcpReply(id,true,r),5);
    let saved=null;
    const result=(stdout,exit=0)=>({outcome:{executed:true,pending:false,data:{outcome:{executed:true,pending:false,data:{stdout,stderr:'',exit_code:exit}}}}});
    window.calls=[];
    window.DesktopMcp={
      loadActions(id){reply(id,saved||{version:1,layouts:{},custom:[]})},
      saveActions(id,raw){saved=JSON.parse(raw);window.saved=saved;reply(id,{saved:true})},
      restore(id){reply(id,{saved:true,projects:[{host_id:host,nickname:'Test PC',connected:true,tools:['user_command']}]})},
      call(id,name,raw){const args=JSON.parse(raw);window.calls.push({name,args});reply(id,result(name==='quick_action'?(args.action==='mute_state'?'False':'37'):'42'))}
    };
  });
  const target=process.argv[2];assert.ok(target,'Pass extracted APK assets/ui/index.html');
  await page.goto(pathToFileURL(path.resolve(target)).href,{waitUntil:'load'});
  await page.waitForSelector('#dashboard:not([hidden])',{timeout:10000});await sleep(450);
  await page.evaluate(()=>document.querySelectorAll('#dock button')[1].dispatchEvent(new MouseEvent('click',{bubbles:true,detail:0})));
  await page.waitForSelector('[data-page="1"]:not([hidden])');
  const count=await page.$$eval('.action-widget',xs=>xs.length);assert.equal(count,7);
  await page.$eval('[data-action-id="volume"] .widget-controls .secondary',b=>b.click());
  await page.waitForFunction(()=>document.querySelector('[data-action-id="volume"] .widget-value').textContent==='37%');
  await page.$eval('[data-action-id="cpu"] .widget-controls .secondary',b=>b.click());
  await page.waitForFunction(()=>document.querySelector('[data-action-id="cpu"] .widget-value').textContent==='42%');
  assert.equal(await page.$eval('[data-action-id="cpu"] .widget-state',e=>e.dataset.state),'success');
  await page.$eval('#edit-actions',b=>b.click());
  assert.equal(await page.$eval('[data-action-id="volume"] .widget-controls .primary',b=>b.disabled),true);
  await page.$eval('[data-action-id="mute"] .remove-widget',b=>b.click());
  assert.equal(await page.$$eval('.action-widget',xs=>xs.length),6);
  await page.evaluate(()=>[...document.querySelectorAll('.action-add-row')].find(x=>x.textContent.includes('Mute audio')).querySelector('.plus').click());
  assert.equal(await page.$$eval('.action-widget',xs=>xs.length),7);
  await page.$eval('[data-action-id="mute"] .widget-editbar button:nth-of-type(2)',b=>b.click());
  await page.evaluate(()=>[...document.querySelectorAll('#action-addable button')].find(x=>x.textContent.includes('Create custom')).click());
  await page.waitForSelector('#action-editor[open]');
  await page.$eval('#action-editor input',n=>{n.value='Test action';n.dispatchEvent(new Event('input',{bubbles:true}))});
  await page.$eval('#action-editor textarea',n=>{n.value='Write-Output 42';n.dispatchEvent(new Event('input',{bubbles:true}))});
  await page.evaluate(()=>[...document.querySelectorAll('#action-editor button')].find(x=>x.textContent==='Save action').click());
  await page.waitForFunction(()=>!document.querySelector('#action-editor').open&&document.querySelector('[data-action-id^="custom-"]'));
  await page.$eval('#edit-actions',b=>b.click());
  await page.$eval('[data-action-id^="custom-"] .widget-controls .primary',b=>b.click());
  await page.waitForFunction(()=>document.querySelector('[data-action-id^="custom-"] .widget-value').textContent==='42');
  await page.waitForFunction(()=>window.saved?.custom?.length===1);
  assert.equal(await page.evaluate(()=>window.saved.layouts['a'.repeat(32)].length),8);
  assert.deepEqual(errors,[]);
  console.log('PASS: initial dashboard, volume and CPU results, edit suppression, remove/add, reorder, custom action, layout persistence; zero page errors');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
