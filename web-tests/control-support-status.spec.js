import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const prefix='support.status.';
const requestedID='E'.repeat(42)+'A';
const completedID='F'.repeat(42)+'A';
const panel=(page,part)=>page.locator('#device-support-status'+(part?'-'+part:''));

function metadata(device,commandId,state,requestedAtMs,ttlSeconds){
 return {schemaVersion:1,targetDevice:device,commandId,state,requestedAtMs,expiresAtMs:requestedAtMs+ttlSeconds*1000};
}

function result(device,commandId,from){
 return {schemaVersion:1,targetDevice:device,commandId,capturedAfterMs:from,capturedBeforeMs:from+2000,acceptedAtMs:from+3000,
  snapshot:{build:160,phase:'off',policyRevision:7,engineKnown:true,engineActive:false,network:'wifi'}};
}

async function intercept(page,handle){
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(!body?.action?.startsWith(prefix))return route.continue();
  return handle(route,body);
 });
}

async function select(page,device){
 await page.locator('#inventory-device').fill(device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}

async function open(page,request,enabled=true,reauthentication=false){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportStatusActions:enabled,reauthentication}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await select(page,'device-a');
 if(enabled)await page.locator('#device-support-status summary').click();
}

test('support status stays hidden without a trusted session capability',async({page,request})=>{
 const seen=[];
 await intercept(page,async(route,body)=>{seen.push(body);return route.fulfill({status:403,json:{}});});
 await open(page,request,false);
 await expect(page.locator('#support-status')).toHaveCount(1);
 await expect(panel(page)).toHaveCount(1);
 await expect(panel(page)).toBeHidden();
 await expect(panel(page,'request')).toBeDisabled();
 await expect(panel(page,'result-read')).toBeDisabled();
 expect(seen).toEqual([]);
});

test('device status commands require confirmation and keep results separate from metadata',async({page,request})=>{
 const seen=[],from=Date.now()-10000;
 await intercept(page,async(route,body)=>{
  seen.push(body);
  const {commandId}=body.payload;
  if(body.action===prefix+'result.read')return route.fulfill({json:result('device-a',commandId,from+1000)});
  const state=body.action===prefix+'cancel'?'canceled':commandId===completedID?'completed':'requested';
  return route.fulfill({json:metadata('device-a',commandId||requestedID,state,from,600)});
 });
 await open(page,request);
 await expect(panel(page,'device')).toHaveText('device-a');
 await expect(panel(page,'request')).toBeDisabled();
 await expect(panel(page,'cancel')).toBeDisabled();
 expect(seen).toEqual([]);

 await panel(page,'duration').selectOption('600');
 await panel(page,'request-confirm').check();
 await panel(page,'request').click();
 await expect(panel(page,'command')).toHaveValue(requestedID);
 await expect(panel(page,'state')).toHaveText('Запрос создан. Снимок ещё не принят.');
 await expect(panel(page,'requested-at')).toHaveAttribute('datetime',new Date(from).toISOString());
 await expect(panel(page,'expires-at')).toHaveAttribute('datetime',new Date(from+600000).toISOString());
 await expect(panel(page,'request-confirm')).not.toBeChecked();
 await expect(panel(page,'cancel')).toBeDisabled();
 await panel(page,'cancel-confirm').check();
 await panel(page,'cancel').click();
 await expect(panel(page,'state')).toHaveText('Запрос отменён.');
 await expect(panel(page,'result')).toBeHidden();

 await panel(page,'command').fill(completedID);
 await expect(panel(page,'metadata')).toBeHidden();
 await panel(page,'get').click();
 await expect(panel(page,'state')).toHaveText('Снимок принят сервером.');
 await expect(panel(page,'result')).toBeHidden();
 await panel(page,'result-read').click();
 await expect(panel(page,'metadata')).toBeHidden();
 await expect(panel(page,'result')).toBeVisible();
 await expect(panel(page,'result-facts')).toContainText('Выключен');
 await expect(panel(page,'result-facts')).toContainText('Wi-Fi');
 await expect(panel(page,'captured-after')).toHaveAttribute('datetime',new Date(from+1000).toISOString());
 await expect(panel(page,'captured-before')).toHaveAttribute('datetime',new Date(from+3000).toISOString());
 await expect(panel(page,'accepted-at')).toHaveAttribute('datetime',new Date(from+4000).toISOString());
 expect(seen.map(({action,payload})=>[action,payload])).toEqual([
  [prefix+'request',{schemaVersion:1,action:'runtime.status.v1',targetDevice:'device-a',ttlSeconds:600}],
  [prefix+'cancel',{schemaVersion:1,targetDevice:'device-a',commandId:requestedID}],
  [prefix+'get',{schemaVersion:1,targetDevice:'device-a',commandId:completedID}],
  [prefix+'result.read',{schemaVersion:1,targetDevice:'device-a',commandId:completedID}],
 ]);
 expect(new Set(seen.map(body=>body.requestId)).size).toBe(seen.length);
 expect(await panel(page).evaluate(element=>element.scrollWidth<=element.clientWidth+1)).toBe(true);
});

test('device status discards late results after device and session changes',async({page,request})=>{
 const calls=[];
 let entered,release,finished;
 const held=new Promise(resolve=>{entered=resolve;});
 const gate=new Promise(resolve=>{release=resolve;});
 const settled=new Promise(resolve=>{finished=resolve;});
 await intercept(page,async(route,body)=>{
  calls.push(body.payload.targetDevice);
  if(calls.length===1){
   entered();
   try{
    await gate;
    await route.fulfill({json:result('device-a',completedID,Date.now()-10000)}).catch(()=>{});
   }finally{finished();}
   return;
  }
  if(calls.length===2)return route.fulfill({json:result('device-a',completedID,Date.now()-10000)});
  if(calls.length===3)return route.fulfill({json:result('device-b',completedID,Date.now()-10000)});
  return route.fulfill({status:401,json:{}});
 });
 await open(page,request);
 await panel(page,'command').fill(completedID);
 await panel(page,'result-read').click();
 await held;
 try{await select(page,'device-b');}
 finally{release();}
 await settled;
 await page.locator('#device-support-status summary').click();
 await expect(panel(page,'device')).toHaveText('device-b');
 await expect(panel(page,'result')).toBeHidden();
 await expect(panel(page,'command')).toHaveValue('');
 await panel(page,'command').fill(completedID);
 await panel(page,'result-read').click();
 await expect(panel(page,'notice')).toHaveText('Ответ не соответствует запросу или выбранному устройству.');
 await expect(panel(page,'result')).toBeHidden();
 await panel(page,'result-read').click();
 await expect(panel(page,'result')).toBeVisible();
 await panel(page,'result-read').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#status')).toHaveText('Вход завершён или нет доступа к статусу VPN.');
 await expect(panel(page)).toBeHidden();
 await expect(panel(page,'result-facts')).toBeEmpty();
 await expect(panel(page,'accepted-at')).not.toHaveAttribute('datetime',/.+/);
 expect(calls).toEqual(['device-a','device-b','device-b','device-b']);
});

test('device status retries a mutation only on request with the original envelope',async({page,request})=>{
 const writes=[];
 await intercept(page,async(route)=>{
  writes.push(route.request().postData());
  if(writes.length===1)return route.fulfill({status:503,json:{}});
  if(writes.length===2)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({json:metadata('device-a',requestedID,'requested',Date.now(),300)});
 });
 await open(page,request,true,true);
 await panel(page,'request-confirm').check();
 await panel(page,'request').click();
 await expect(panel(page,'retry')).toBeEnabled();
 await expect(panel(page,'request')).toBeDisabled();
 expect(writes).toHaveLength(1);
 await panel(page,'retry').click();
 await expect(page.locator('#reauthentication')).toBeVisible();
 expect(writes).toHaveLength(2);
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 await expect(page.locator('#reauthentication')).toBeHidden();
 await expect(panel(page,'retry')).toBeEnabled();
 expect(writes).toHaveLength(2);
 await panel(page,'retry').click();
 await expect(panel(page,'state')).toHaveText('Запрос создан. Снимок ещё не принят.');
 await expect(panel(page,'retry')).toBeHidden();
 expect(writes).toHaveLength(3);
 expect(new Set(writes).size).toBe(1);
});
