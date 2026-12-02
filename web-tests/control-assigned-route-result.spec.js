import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851',readPath='/control/route-diagnostic/result';
const purpose='runtime.diagnostics.route.v1',requestAction='support.route-diagnostic.request',readAction='support.route-diagnostic.result.read';
const reference={policyRevision:23,contentHash:'b'.repeat(64),outboundTag:'proxy-a',profileId:'health',profileRevision:4};
const commandFor=device=>(device==='device-a'?'I':'J').repeat(42)+'A';
const field=(page,name)=>page.locator('#device-assigned-route'+(name?'-'+name:''));
function profiles(device,validFor=60000,checkCount=2){const now=Date.now();return {device,policyRevision:23,
 activation:{state:'reported',policyRevision:23,outcome:'committed',activePolicyRevision:23},
 routeDiagnosticOptions:{schemaVersion:1,state:'available',observedAtMs:now,validUntilMs:now+validFor,eligibleCount:1,complete:true,options:[{routeRef:{...reference},checkCount}]}};}
function admission(device,ttl){const now=Date.now()-1000;return {schemaVersion:1,action:purpose,targetDevice:device,commandId:commandFor(device),state:'requested',requestedAtMs:now,expiresAtMs:now+ttl*1000};}
function retained(device='device-a',changes={}){return {schemaVersion:1,action:purpose,targetDevice:device,commandId:commandFor(device),routeRef:{...reference},
 state:'completed',observation:'retained',acceptedAtMs:Date.now()-1000,retainedUntilMs:Date.now()+3600000,outcome:'TRUE',
 checks:[{outcome:'TRUE',code:'ok'},{outcome:'SKIPPED',code:'not_checked'}],...changes};}
function respond(route,value,status=200,date=new Date()){
 return route.fulfill({status,headers:{'Content-Type':'application/json','Date':date.toUTCString()},body:JSON.stringify(value)});
}
async function intercept(page,read,{validFor=60000,checkCount=2,submit}={}){
 const admissions=[];
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body?.action==='configuration.inventory.get'&&body.payload.includeRouteDiagnosticOptions===true)return respond(route,profiles(body.payload.id,validFor,checkCount));
  if(body?.action===requestAction){admissions.push(body);return submit?submit(route,body):respond(route,admission(body.payload.targetDevice,body.payload.ttlSeconds));}
  if(body?.action===readAction)throw Error('Retained result used generic dispatcher');
  return route.continue();
 });
 await page.route('**'+readPath,route=>read(route,route.request().postDataJSON()));
 return admissions;
}
async function select(page,device){await page.locator('#inventory-device').fill(device);await page.locator('#load-inventory').click();await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');}
async function open(page,request,{read=true,admit=true,reauthentication=false,fresh=false}={}){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportRouteDiagnosticActions:admit,supportRouteDiagnosticResults:read,reauthentication}});
 if(fresh)await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.setViewportSize({width:390,height:844});
 const target=origin+'/#inventory-title';
 const sessionReply=page.waitForResponse(response=>response.url()===origin+'/session'&&response.request().method()==='POST');
 // Reopening the same fragment must bootstrap the newly reset fixture capabilities.
 if(page.url()===target)await page.reload();else await page.goto(target);
 const reply=await sessionReply;expect(reply.status()).toBe(200);const capabilities=await reply.json();
 expect(capabilities.authenticated).toBe(true);
 expect(capabilities.supportRouteDiagnosticActions===true).toBe(admit);
 expect(capabilities.supportRouteDiagnosticResults===true).toBe(read);
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await select(page,'device-a');await field(page).locator('summary').click();
}
async function admit(page,{read=true,ttl='300',confirmed=true}={}){
 await field(page,'load').click();await expect(field(page,'profile')).toBeEnabled();await field(page,'profile').selectOption('0');
 await field(page,'duration').selectOption(ttl);await field(page,'confirm').check();await field(page,'request').click();
 if(!confirmed)return;await expect(field(page,'metadata')).toBeVisible();if(read)await expect(field(page,'result-load')).toBeEnabled();
}
async function visibility(page,hidden){await page.evaluate(value=>{Object.defineProperty(document,'hidden',{configurable:true,value});document.dispatchEvent(new Event('visibilitychange'));},hidden);}

test('retained route result uses only the accepted command and dedicated explicit read',async({page,request})=>{
 const reads=[],raw=[];let dropAdmission=false;const admissions=await intercept(page,(route,body)=>{reads.push(body);raw.push(route.request().postData());return respond(route,retained(body.payload.targetDevice));},{submit:(route,body)=>dropAdmission?route.abort('failed'):respond(route,admission(body.payload.targetDevice,body.payload.ttlSeconds))});
 await open(page,request,{read:false});await admit(page,{read:false});await expect(field(page,'result-section')).toBeHidden();expect(reads).toEqual([]);
 await open(page,request,{admit:false});await expect(field(page,'request-fields')).toBeHidden();await expect(field(page,'result-load')).toBeDisabled();expect(reads).toEqual([]);
 await open(page,request);await expect(field(page,'result-load')).toBeDisabled();await admit(page);expect(reads).toEqual([]);
 await field(page,'result-load').click();await expect(field(page,'result-view')).toBeVisible();expect(reads).toHaveLength(1);
 const body=reads[0];expect(body).toEqual({version:1,action:readAction,requestId:expect.any(String),payload:{schemaVersion:1,action:purpose,commandId:commandFor('device-a'),targetDevice:'device-a'}});
 expect(raw[0]).toBe(JSON.stringify({action:readAction,payload:{action:purpose,commandId:commandFor('device-a'),schemaVersion:1,targetDevice:'device-a'},requestId:body.requestId,version:1}));
 expect(admissions).toHaveLength(2);expect(await field(page,'result-section').locator('input').count()).toBe(0);
 dropAdmission=true;await open(page,request);await admit(page,{confirmed:false});await expect(field(page,'notice')).toContainText('Состояние запуска неизвестно');await expect(field(page,'result-load')).toBeDisabled();expect(reads).toHaveLength(1);
});

test('retained route result renders only closed historical facts and bounded checks',async({page,request})=>{
 const value=retained('device-a',{checks:[{outcome:'TRUE',code:'ok'},{outcome:'FALSE',code:'tls_failed'},{outcome:'UNKNOWN',code:'probe_unavailable'},{outcome:'SKIPPED',code:'not_checked'}]});
 await intercept(page,route=>respond(route,value),{checkCount:4});await open(page,request);await admit(page);await field(page,'result-load').click();
 await expect(field(page,'result-view')).toBeVisible();await expect(field(page,'result-outcome')).toHaveText('Проверка пройдена');
 await expect(field(page,'result-checks').locator('li')).toHaveCount(4);await expect(field(page,'result-checks')).toContainText('Проверка 4: Пропущена');
 await expect(field(page,'result-policy')).toHaveText('23');await expect(field(page,'result-profile')).toHaveText('4');
 await expect(field(page,'result-accepted')).toHaveAttribute('datetime',new Date(value.acceptedAtMs).toISOString());
 await expect(field(page,'result-section')).toContainText('Сохранённая проверка может отличаться');
 for(const text of [reference.contentHash,reference.outboundTag,reference.profileId,'мс','latency','requestHash','permitHash'])await expect(field(page,'result-section')).not.toContainText(text);
});

test('retained route result rejects foreign or malformed projections',async({page,request})=>{
 await page.addInitScript(()=>{
  window.__retainedBounds={cancels:0,largeMfaParses:0};
  const cancel=ReadableStreamDefaultReader.prototype.cancel,parse=JSON.parse;
  ReadableStreamDefaultReader.prototype.cancel=function(...args){window.__retainedBounds.cancels++;return cancel.apply(this,args);};
  JSON.parse=function(value,...args){if(typeof value==='string'&&value.includes('catalog_reauthentication_required')&&value.length>128)window.__retainedBounds.largeMfaParses++;return parse.call(this,value,...args);};
 });
 let mode='device',reads=0;
 await intercept(page,(route,body)=>{
  reads++;const value=retained(body.payload.targetDevice);
  if(mode==='denied')return respond(route,{code:'catalog_denied'},403);
  if(mode==='malformed-challenge')return respond(route,{code:'catalog_reauthentication_required',extra:'secret-sentinel'},403);
  if(mode==='oversized-challenge')return route.fulfill({status:403,headers:{'Content-Type':'application/json'},body:JSON.stringify({code:'catalog_reauthentication_required'})+' '.repeat(131072)});
  if(mode==='device')value.targetDevice='device-b';if(mode==='command')value.commandId=commandFor('device-b');
  if(mode==='reference')value.routeRef.profileRevision++;if(mode==='field')value.targetAddress='203.0.113.77 secret-sentinel';
  if(mode==='code')value.checks[0].code='secret-sentinel';if(mode==='profile-count')value.checks=Array(3).fill({outcome:'TRUE',code:'ok'});if(mode==='count')value.checks=Array(5).fill({outcome:'TRUE',code:'ok'});
  if(mode==='oversize')value.padding='x'.repeat(5000);
  if(mode==='media')return route.fulfill({headers:{'Content-Type':'text/html'},body:JSON.stringify(value)});
  if(mode==='utf8')return route.fulfill({headers:{'Content-Type':'application/json','Date':new Date().toUTCString()},body:Buffer.from([255])});
  return respond(route,value);
 });
 await open(page,request);await admit(page);
 for(mode of ['device','command','reference','field','code','profile-count','count','oversize','media','utf8']){
  const before=reads;await field(page,'result-load').click();await expect(field(page,'result-load')).toBeEnabled();expect(reads).toBe(before+1);
  await expect(field(page,'result-view')).toBeHidden();await expect(field(page)).not.toContainText('secret-sentinel');await expect(field(page)).not.toContainText('203.0.113.77');
 }
 expect(reads).toBe(10);
 for(mode of ['denied','malformed-challenge','oversized-challenge']){
  const cancellations=await page.evaluate(()=>window.__retainedBounds.cancels);
  const before=reads;await field(page,'result-load').click();await expect(field(page,'result-load')).toBeEnabled();expect(reads).toBe(before+1);
  await expect(page.locator('#workspace')).toBeVisible();await expect(field(page,'metadata')).toBeVisible();await expect(field(page,'command')).toHaveValue(commandFor('device-a'));
  await expect(field(page,'result-view')).toBeHidden();await expect(page.locator('#reauthentication')).toBeHidden();await expect(field(page)).not.toContainText('secret-sentinel');
  await expect(field(page,'result-notice')).toHaveText('Сохранённый результат недоступен. Автоматического повтора нет.');
  if(mode==='oversized-challenge'){expect(await page.evaluate(()=>window.__retainedBounds.cancels)).toBe(cancellations+1);expect(await page.evaluate(()=>window.__retainedBounds.largeMfaParses)).toBe(0);}
 }
 expect(reads).toBe(13);
});

test('retained route result requires fresh MFA and a separate explicit read',async({page,request})=>{
 const bodies=[];const admissions=await intercept(page,(route,body)=>{bodies.push(body);return bodies.length===1?respond(route,{code:'catalog_reauthentication_required'},403):respond(route,retained());});
 await open(page,request,{reauthentication:true,fresh:true});await admit(page);await field(page,'result-load').click();
 await expect(field(page,'result-notice')).toHaveText('Подтвердите вход и отдельно загрузите результат.');await expect(field(page,'result-load')).toBeDisabled();
 await page.context().route('**/fixture/id/protocol/openid-connect/auth?**',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><title>Synthetic verified MFA</title>'}));
 const popupPromise=page.waitForEvent('popup');await page.locator('#reauthentication-start').click();const popup=await popupPromise;
 await expect(popup).toHaveURL(/\/fixture\/id\/protocol\/openid-connect\/auth\?/);const url=new URL(popup.url());expect(url.searchParams.get('prompt')).toBe('login');expect(url.searchParams.get('max_age')).toBe('0');
 // Explicit synthetic visibility events exercise UI state, not an OS window-manager claim.
 await visibility(page,true);expect(bodies).toHaveLength(1);await request.post(origin+'/fixture/reauth-complete',{data:{}});await visibility(page,false);
 await page.locator('#reauthentication-check').click();await expect(field(page,'result-notice')).toHaveText('Вход подтверждён. Нажмите «Загрузить сохранённый результат».');
 await expect(field(page,'result-load')).toBeEnabled();expect(bodies).toHaveLength(1);expect(admissions).toHaveLength(1);
 await field(page,'result-load').click();await expect(field(page,'result-view')).toBeVisible();expect(bodies).toHaveLength(2);expect(bodies[1].requestId).not.toBe(bodies[0].requestId);expect(admissions).toHaveLength(1);
 await popup.close();
});

test('retained route result discards late replies after device or session changes',async({page,request})=>{
 let release,started=0;
 await intercept(page,async(route,body)=>{
  started++;if(body.payload.targetDevice==='device-a'){await new Promise(resolve=>{release=resolve;});return respond(route,retained('device-a',{outcome:'FALSE',checks:[{outcome:'FALSE',code:'tls_failed'}]})).catch(()=>{});}
  return respond(route,retained('device-b'));
 });
 await open(page,request);await admit(page);await field(page,'result-load').click();await expect.poll(()=>started).toBe(1);
 await select(page,'device-b');await field(page).locator('summary').click();await admit(page);await field(page,'result-load').click();await expect(field(page,'result-outcome')).toHaveText('Проверка пройдена');
 release();await expect(field(page,'result-notice')).toHaveText('Сохранённый результат загружен.');await expect(field(page,'result-checks')).not.toContainText('Ошибка TLS');
 await select(page,'device-a');await field(page).locator('summary').click();await admit(page);await field(page,'result-load').click();await expect.poll(()=>started).toBe(3);
 await request.post(origin+'/fixture/expire',{data:{}});await page.locator('#load-inventory').click();await expect(page.locator('#workspace')).toBeHidden();
 release();await expect(field(page,'result-view')).toBeHidden();await expect(field(page,'metadata')).toBeHidden();
});

test('retained route result clears on navigation hide and panel close',async({page,request})=>{
 let reads=0,release;
 await intercept(page,async(route,body)=>{reads++;await new Promise(resolve=>{release=resolve;});return respond(route,retained(body.payload.targetDevice)).catch(()=>{});});
 await open(page,request);await admit(page);await field(page,'result-load').click();await expect.poll(()=>reads).toBe(1);
 await field(page).locator('summary').click();release();await expect(field(page,'result-view')).toBeHidden();await field(page).locator('summary').click();await expect(field(page,'result-load')).toBeDisabled();expect(reads).toBe(1);
 await admit(page);await field(page,'result-load').click();await expect.poll(()=>reads).toBe(2);await visibility(page,true);release();await visibility(page,false);
 await expect(field(page,'result-view')).toBeHidden();await expect(field(page,'result-load')).toBeDisabled();expect(reads).toBe(2);
 await field(page).locator('summary').click();await admit(page);await field(page,'result-load').click();await expect.poll(()=>reads).toBe(3);
 await page.locator('#console-nav-toggle').click();await page.getByRole('link',{name:'Источники',exact:true}).click({timeout:5000});release();
 await expect(field(page,'result-view')).toBeHidden();await expect(field(page,'command')).toHaveValue('');expect(reads).toBe(3);
});

test('retained route result outlives profile options without extending retention',async({page,request})=>{
 const start=Date.now(),until=start+1200000;let reads=0;
 await page.clock.install({time:new Date(start)});
 await intercept(page,route=>{reads++;return respond(route,retained('device-a',{acceptedAtMs:start+1000,retainedUntilMs:until}));},{validFor:60000});
 await open(page,request);await admit(page,{ttl:'60'});await page.clock.fastForward(61000);
 await expect(field(page,'metadata')).toBeHidden();await expect(field(page,'request')).toBeDisabled();await expect(field(page,'result-load')).toBeEnabled();
 await field(page,'result-load').click();await expect(field(page,'result-view')).toBeVisible();expect(reads).toBe(1);
 await page.evaluate(()=>{const now=Date.now;Date.now=()=>now()-3600000;});await page.clock.fastForward(1200001);
 await expect(field(page,'result-view')).toBeHidden();await expect(field(page,'result-notice')).toHaveText('Срок хранения результата истёк.');await expect(field(page,'result-load')).toBeDisabled();expect(reads).toBe(1);
});

test('retained route result stays readable and keyboard operable on mobile',async({page,request})=>{
 let reads=0,release;
 await intercept(page,async route=>{reads++;if(reads===1)await new Promise(resolve=>{release=resolve;});return respond(route,retained()).catch(()=>{});});
 await open(page,request);await page.setViewportSize({width:320,height:740});await admit(page);
 await field(page,'result-load').focus();await field(page,'result-load').press('Enter');await expect.poll(()=>reads).toBe(1);
 await page.keyboard.press('Tab');await expect(field(page,'result-cancel')).toBeFocused();await page.keyboard.press('Space');await expect(field(page,'result-load')).toBeFocused();release();
 await expect(field(page,'result-view')).toBeHidden();await field(page,'result-load').press('Enter');await expect(field(page,'result-view')).toBeVisible();expect(reads).toBe(2);
 await expect(page.getByRole('button',{name:'Загрузить сохранённый результат',exact:true})).toHaveCount(1);
 expect(await field(page,'result-section').evaluate(node=>node.scrollWidth<=node.clientWidth)).toBe(true);
 const box=await field(page,'result-load').boundingBox();expect(box).not.toBeNull();expect(box.x).toBeGreaterThanOrEqual(0);expect(box.x+box.width).toBeLessThanOrEqual(320);
});
