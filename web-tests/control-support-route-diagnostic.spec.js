import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='support.route-diagnostic.request',purpose='runtime.diagnostics.route.v1';
const commandId='I'.repeat(42)+'A';
const field=(page,name)=>page.locator('#device-assigned-route'+(name?'-'+name:''));
const reference={policyRevision:23,contentHash:'b'.repeat(64),outboundTag:'proxy-a',profileId:'health',profileRevision:4};

function projection(device,{state='available',options=[{routeRef:{...reference},checkCount:2}],eligibleCount=options.length,observedAtMs=Date.now(),validUntilMs=observedAtMs+60000}={}){
 return {device,policyRevision:23,activation:{state:'reported',policyRevision:23,outcome:'committed',activePolicyRevision:23},
  routeDiagnosticOptions:{schemaVersion:1,state,observedAtMs,...(state==='unavailable'?{}:{validUntilMs}),eligibleCount,
   complete:state==='available',options}};
}
function receipt(device,ttl){const requestedAtMs=Date.now()-1000;return {schemaVersion:1,action:purpose,targetDevice:device,commandId,state:'requested',requestedAtMs,expiresAtMs:requestedAtMs+ttl*1000};}
async function intercept(page,read,submit){
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body?.action==='configuration.inventory.get'&&body.payload.includeRouteDiagnosticOptions===true)return read(route,body);
  if(body?.action===action)return submit(route,body);
  return route.continue();
 });
}
async function select(page,device){
 await page.locator('#inventory-device').fill(device);await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}
async function open(page,request,{enabled=true,reauthentication=false}={}){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportRouteDiagnosticActions:enabled,reauthentication}});
 await page.setViewportSize({width:390,height:844});await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();await select(page,'device-a');
 if(enabled)await field(page).locator('summary').click();
}
async function load(page){await field(page,'load').click();await expect(field(page,'profile')).toBeEnabled();}
async function choose(page,index='0'){await field(page,'profile').selectOption(index);await field(page,'confirm').check();}

test('assigned route picker stays hidden without its authenticated capability',async({page,request})=>{
 const reads=[],submits=[];
 await intercept(page,(route,body)=>{reads.push(body);return route.fulfill({json:projection('device-a')});},(route,body)=>{submits.push(body);return route.fulfill({status:403,json:{}});});
 await open(page,request,{enabled:false});
 await expect(field(page)).toBeHidden();await expect(field(page,'request')).toBeDisabled();
 expect(reads).toEqual([]);expect(submits).toEqual([]);
});

test('assigned route picker loads real references and submits only the explicit selected option',async({page,request})=>{
 const reads=[],submits=[],raw=[];
 await intercept(page,(route,body)=>{reads.push(body);return route.fulfill({json:projection(body.payload.id)});},(route,body)=>{submits.push(body);raw.push(route.request().postData());return route.fulfill({json:receipt(body.payload.targetDevice,body.payload.ttlSeconds)});});
 await open(page,request);
 await expect(field(page,'request')).toBeDisabled();expect(reads).toHaveLength(0);expect(submits).toHaveLength(0);
 await load(page);await expect(field(page,'coverage')).toContainText('Показаны все назначенные профили политики 23: 1.');
 await expect(page.getByRole('combobox',{name:'Назначенный профиль проверки'})).toHaveCount(1);
 expect(await field(page).locator('input:not([type="checkbox"]):not([readonly])').count()).toBe(0);
 await expect(field(page,'command')).toHaveJSProperty('readOnly',true);
 await field(page,'profile').selectOption('0');await field(page,'confirm').check();
 await field(page,'duration').selectOption('600');await expect(field(page,'confirm')).not.toBeChecked();
 await expect(field(page,'request')).toBeDisabled();expect(submits).toHaveLength(0);
 await field(page,'confirm').focus();await field(page,'confirm').press('Space');
 await field(page,'request').focus();await field(page,'request').press('Enter');
 await expect(field(page,'metadata')).toBeVisible();
 await expect(field(page,'state')).toHaveText('Запрос создан. Для запуска нужно согласие на устройстве.');
 expect(reads).toHaveLength(1);expect(reads[0].payload).toEqual({id:'device-a',includeRouteDiagnosticOptions:true});
 expect(submits).toHaveLength(1);expect(submits[0]).toEqual({version:1,action,requestId:expect.stringMatching(/^[A-Za-z0-9_-]{24,128}$/),payload:{schemaVersion:1,action:purpose,targetDevice:'device-a',ttlSeconds:600,routeRef:reference}});
 expect(raw[0]).toBe(JSON.stringify({action,payload:{action:purpose,routeRef:{contentHash:reference.contentHash,outboundTag:reference.outboundTag,policyRevision:23,profileId:reference.profileId,profileRevision:4},schemaVersion:1,targetDevice:'device-a',ttlSeconds:600},requestId:submits[0].requestId,version:1}));
 await expect(field(page)).not.toContainText(reference.contentHash);await expect(field(page)).not.toContainText(reference.profileId);
 expect(await field(page).evaluate(element=>element.scrollWidth<=element.clientWidth+1)).toBe(true);
 const stored=await page.evaluate(()=>[...Object.values(localStorage),...Object.values(sessionStorage)].join('\n'));
 expect(stored).not.toContain(reference.contentHash);expect(stored).not.toContain('"routeRef"');
});

test('assigned route picker distinguishes unavailable and an explicitly bounded prefix',async({page,request})=>{
 let reads=0;const submits=[];const second={...reference,outboundTag:'proxy-b',profileId:'home',profileRevision:5};
 await intercept(page,(route,body)=>route.fulfill({json:++reads===1?projection(body.payload.id,{state:'unavailable',options:[],eligibleCount:0}):
  projection(body.payload.id,{state:'bounded',eligibleCount:16,options:[{routeRef:reference,checkCount:2},{routeRef:second,checkCount:1}]})}),
  (route,body)=>{submits.push(body);return route.fulfill({json:receipt(body.payload.targetDevice,body.payload.ttlSeconds)});});
 await open(page,request);await field(page,'load').click();
 await expect(field(page,'coverage')).toHaveText('Профили текущей активированной политики недоступны.');
 await expect(field(page,'profile')).toBeDisabled();await expect(field(page,'request')).toBeDisabled();
 await load(page);await expect(field(page,'coverage')).toContainText('Показано 2 из 16');
 await expect(field(page,'coverage')).toContainText('Это не весь список.');
 await expect(field(page,'profile').locator('option')).toHaveCount(3);
 await choose(page,'1');await field(page,'request').click();await expect(field(page,'metadata')).toBeVisible();
 expect(submits).toHaveLength(1);expect(submits[0].payload.routeRef).toEqual(second);
});

test('assigned route picker aborts an older read before an explicit refresh and ignores its late body',async({page,request})=>{
 let reads=0,entered,release,finished;
 const held=new Promise(resolve=>{entered=resolve;}),gate=new Promise(resolve=>{release=resolve;}),settled=new Promise(resolve=>{finished=resolve;});
 const submits=[];
 await intercept(page,async(route,body)=>{
  if(++reads===1){entered();try{await gate;await route.fulfill({json:projection(body.payload.id,{state:'unavailable',options:[],eligibleCount:0})}).catch(()=>{});}finally{finished();}return;}
  return route.fulfill({json:projection(body.payload.id)});
 },(route,body)=>{submits.push(body);return route.fulfill({json:receipt(body.payload.targetDevice,body.payload.ttlSeconds)});});
 await open(page,request);await field(page,'load').click();await held;
 await expect(field(page,'cancel-read')).toBeEnabled();await expect(field(page,'load')).toBeEnabled();
 try{await load(page);}finally{release();}await settled;
 await expect(field(page,'profile')).toBeEnabled();await expect(field(page,'coverage')).toContainText('Показаны все');
 await choose(page);await field(page,'request').click();await expect(field(page,'metadata')).toBeVisible();
 expect(reads).toBe(2);expect(submits).toHaveLength(1);
});

test('assigned route picker fences late reads and submissions after changing the device',async({page,request})=>{
 let entered,release,finished;const held=new Promise(resolve=>{entered=resolve;}),gate=new Promise(resolve=>{release=resolve;}),settled=new Promise(resolve=>{finished=resolve;});
 let sent,releaseSend,finishedSend;const sending=new Promise(resolve=>{sent=resolve;}),sendGate=new Promise(resolve=>{releaseSend=resolve;}),sendSettled=new Promise(resolve=>{finishedSend=resolve;});
 const submits=[];
 await intercept(page,async(route,body)=>{
  if(body.payload.id==='device-a'){entered();try{await gate;await route.fulfill({json:projection('device-a')}).catch(()=>{});}finally{finished();}return;}
  return route.fulfill({json:projection(body.payload.id)});
 },async(route,body)=>{
  submits.push(body);
  if(submits.length===1){sent();try{await sendGate;await route.fulfill({json:receipt('device-b',body.payload.ttlSeconds)}).catch(()=>{});}finally{finishedSend();}return;}
  return route.fulfill({json:receipt('device-b',body.payload.ttlSeconds)});
 });
 await open(page,request);await field(page,'load').click();await held;
 try{await select(page,'device-b');}finally{release();}await settled;
 await field(page).locator('summary').click();await expect(field(page,'device')).toHaveText('device-b');
 await expect(field(page,'profile')).toBeDisabled();await expect(field(page,'metadata')).toBeHidden();
 await load(page);await choose(page);await field(page,'request').click();await sending;
 try{await select(page,'device-a');}finally{releaseSend();}await sendSettled;
 await field(page).locator('summary').click();await expect(field(page,'device')).toHaveText('device-a');
 await expect(field(page,'metadata')).toBeHidden();await expect(field(page,'profile')).toBeDisabled();
 expect(submits).toHaveLength(1);
 await load(page);await choose(page);await field(page,'request').click();
 await expect(field(page,'notice')).toContainText('Состояние запуска неизвестно');await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'retry')).toBeHidden();expect(submits.map(body=>body.payload.targetDevice)).toEqual(['device-b','device-a']);
});

test('assigned route picker resumes only the exact frozen request after explicit verified MFA',async({page,request})=>{
 const raw=[],reads=[];
 await intercept(page,(route,body)=>{reads.push(body);return route.fulfill({json:projection(body.payload.id)});},(route,body)=>{
  raw.push(route.request().postData());return raw.length===1?route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}}):route.fulfill({json:receipt(body.payload.targetDevice,body.payload.ttlSeconds)});
 });
 await open(page,request,{reauthentication:true});await load(page);await choose(page);await field(page,'request').click();
 await expect(field(page,'notice')).toHaveText('Подтвердите вход и явно повторите этот запрос.');await expect(field(page,'retry')).toBeDisabled();
 await page.context().route('**/fixture/id/protocol/openid-connect/auth?**',route=>route.fulfill({contentType:'text/html',body:'<!doctype html><title>Synthetic Keycloak</title>'}));
 const opened=page.waitForEvent('popup');await page.locator('#reauthentication-start').click();const popup=await opened;
 await expect(popup).toHaveURL(/\/fixture\/id\/protocol\/openid-connect\/auth\?/);
 const url=new URL(popup.url());expect(url.searchParams.get('prompt')).toBe('login');expect(url.searchParams.get('max_age')).toBe('0');
 expect(url.searchParams.get('redirect_uri')).toBe(origin+'/callback');
 // A deterministic UI visibility event, not a claim about an OS/window manager.
 await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'));});
 expect(raw).toHaveLength(1);await expect(field(page,'retry')).toBeDisabled();
 await popup.close();await page.bringToFront();
 await page.evaluate(()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'));});
 await request.post(origin+'/fixture/reauth-complete',{data:{}});await page.locator('#reauthentication-check').click();
 await expect(field(page,'retry')).toBeEnabled();expect(raw).toHaveLength(1);expect(reads).toHaveLength(1);
 await field(page,'retry').click();await expect(field(page,'metadata')).toBeVisible();expect(raw).toHaveLength(2);expect(raw[1]).toBe(raw[0]);
 await expect(field(page,'retry')).toBeHidden();
});

test('assigned route picker erases navigation and expired session data without automatic work',async({page,request})=>{
 let expired=false;const submits=[];
 await intercept(page,(route,body)=>expired?route.continue():route.fulfill({json:projection(body.payload.id)}),(route,body)=>{submits.push(body);return route.fulfill({status:503,json:{}});});
 await open(page,request);await load(page);await choose(page);
 await page.locator('#console-nav-toggle').click();
 await page.getByRole('link',{name:'Источники',exact:true}).click({timeout:5000});
 await expect(field(page,'profile').locator('option')).toHaveCount(1);await expect(field(page,'confirm')).not.toBeChecked();
 await page.goto(origin+'/#inventory-title');await expect(page.locator('#load-inventory')).toBeEnabled();await select(page,'device-a');await field(page).locator('summary').click();
 await load(page);await request.post(origin+'/fixture/expire',{data:{}});expired=true;
 await field(page,'load').click();await expect(page.locator('#workspace')).toBeHidden();await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'profile').locator('option')).toHaveCount(1);expect(submits).toEqual([]);
});

test('assigned route picker rejects malformed references expires locally and never retries a network outcome',async({page,request})=>{
 await page.clock.install({time:new Date()});let reads=0;const submits=[];
 await intercept(page,(route,body)=>{
  const value=projection(body.payload.id);
  if(++reads===1)value.routeDiagnosticOptions.options[0].routeRef={...reference,target:'synthetic hostile target'};
  if(reads===2)value.routeDiagnosticOptions.validUntilMs=value.routeDiagnosticOptions.observedAtMs+600000;
  return route.fulfill({json:value});
 },(route,body)=>{submits.push(body);return route.abort('failed');});
 await open(page,request);await field(page,'load').click();await expect(field(page,'notice')).toContainText('Не удалось подтвердить назначенные профили');
 await expect(field(page,'profile')).toBeDisabled();await expect(field(page)).not.toContainText('synthetic hostile target');
 await load(page);await page.clock.fastForward(180001);await expect(field(page,'notice')).toHaveText('Срок профилей истёк. Загрузите их заново.');await expect(field(page,'request')).toBeDisabled();
 await load(page);await choose(page);await field(page,'request').click();await expect(field(page,'notice')).toContainText('Состояние запуска неизвестно');
 await expect(field(page,'retry')).toBeHidden();await expect(field(page,'request')).toBeDisabled();expect(submits).toHaveLength(1);
 expect(await field(page).locator('button').allTextContents()).not.toContain('Прочитать результат');
});
