import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const windowId='D'.repeat(42)+'A';
const diagnosticAction='diagnostics.window.';
const resultAction=diagnosticAction+'result.read';
const state=page=>page.locator('#diagnostic-window-status');
const button=(page,action)=>page.locator('#diagnostic-window-'+action);
const resultView=page=>page.locator('#diagnostic-window-result');
const resultNotice=page=>page.locator('#diagnostic-window-result-status');
const counters={lifecycle:1,recovery:2,network:3,dns:4,transport:5,engine:6,engine_failure:7};
function response(device,state,from,duration){
 return {device,state,windowId,requestedAtMs:from,expiresAtMs:from+duration};
}
async function openDevice(page,request){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await selectDevice(page,'device-a');
}
async function selectDevice(page,device){
 await page.locator('#inventory-device').fill(device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#diagnostic-window summary').click();
}
async function intercept(page,handle){
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(!body?.action?.startsWith(diagnosticAction))return route.continue();
  return handle(route,body);
 });
}

test('mobile diagnostic window reads creates and cancels only explicit scoped actions',async({page,request})=>{
 const seen=[];
 const from=Date.now();
 await intercept(page,async(route,body)=>{
  seen.push(body);
  const states={create:'requested',cancel:'canceled'};
  const verb=body.action.slice(diagnosticAction.length);
  if(verb==='get')return route.fulfill({json:{device:'device-a',state:'none'}});
  return route.fulfill({json:response('device-a',states[verb],from,600000)});
 });
 await openDevice(page,request);
 await expect(page.locator('#diagnostic-window')).toContainText('Он не запускает сбор данных на устройстве.');
 expect(seen).toHaveLength(0);
 await button(page,'read').click();
 await expect(state(page)).toHaveText('Для устройства нет запроса.');
 await page.getByLabel('Длительность',{exact:true}).selectOption('600');
 expect(seen).toHaveLength(1);
 await button(page,'create').click();
 await expect(state(page)).toHaveText('Запрос создан. Сбор данных не подтверждён.');
 await expect(page.locator('#diagnostic-window-time')).toHaveAttribute('datetime',new Date(from+600000).toISOString());
 await expect(button(page,'create')).toBeDisabled();
 await button(page,'cancel').click();
 await expect(state(page)).toHaveText('Запрос отменён.');
 await expect(button(page,'cancel')).toBeHidden();
 expect(seen.map(({action,payload})=>[action,payload])).toEqual([
  [diagnosticAction+'get',{id:'device-a'}],
  [diagnosticAction+'create',{id:'device-a',ttlSeconds:600}],
  [diagnosticAction+'cancel',{id:'device-a',windowId}],
 ]);
 expect(new Set(seen.map(entry=>entry.requestId)).size).toBe(3);
 expect(await page.locator('#diagnostic-window').evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
});

test('diagnostic window conflict and expiry never send an automatic mutation',async({page,request})=>{
 const now=Date.parse('2026-11-29T21:30:00Z'),calls=[];
 await page.clock.install({time:new Date(now)});
 await intercept(page,async(route,body)=>{
  calls.push(body.action);
  if(body.action===diagnosticAction+'create')return route.fulfill({status:409,json:{}});
  return route.fulfill({headers:{Date:new Date(now).toUTCString()},json:response('device-a','requested',now-55000,60000)});
 });
 await openDevice(page,request);
 await button(page,'create').click();
 await expect(state(page)).toContainText('Проверьте текущий запрос.');
 await expect(button(page,'retry')).toBeHidden();
 expect(calls).toEqual([diagnosticAction+'create']);
 await button(page,'read').click();
 await expect(button(page,'cancel')).toBeVisible();
 await page.clock.runFor(6500);
 await expect(state(page)).toHaveText('Срок запроса истёк.');
 await expect(button(page,'cancel')).toBeHidden();
 await expect(button(page,'create')).toBeEnabled();
 expect(calls).toEqual([diagnosticAction+'create',diagnosticAction+'get']);
});

test('diagnostic window assurance retry preserves the exact request and denial clears it',async({page,request})=>{
 const writes=[];
 await intercept(page,async(route,body)=>{
  if(body.action===diagnosticAction+'get')return route.fulfill({status:403,json:{}});
  writes.push(body);
  if(writes.length===1)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({json:response('device-a','requested',Date.now(),300000)});
 });
 await openDevice(page,request);
 await button(page,'create').click();
 await expect(state(page)).toHaveText('Подтвердите вход и повторите действие.');
 await expect(page.locator('#reauthentication-title')).toBeFocused();
 await expect(button(page,'create')).toBeDisabled();
 expect(writes).toHaveLength(1);
 await button(page,'retry').click();
 await expect(state(page)).toContainText('Запрос создан.');
 expect(writes).toHaveLength(2);
 expect(writes[1]).toEqual(writes[0]);
 await button(page,'read').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#diagnostic-window-time')).not.toHaveAttribute('datetime',/.+/);
 await expect(button(page,'cancel')).toBeHidden();
 await expect(state(page)).toBeEmpty();
});

test('diagnostic window refuses a substituted device and discards an in-flight result after switching cards',async({page,request})=>{
 let intercepted,release,finished,reads=0;
 const entered=new Promise(resolve=>{intercepted=resolve;});
 const wait=new Promise(resolve=>{release=resolve;});
 const complete=new Promise(resolve=>{finished=resolve;});
 await intercept(page,async(route,body)=>{
  reads++;
  if(reads===1)return route.fulfill({json:response('device-b','requested',Date.now(),300000)});
  intercepted();
  await wait;
  await route.fulfill({json:response(body.payload.id,'requested',Date.now(),300000)}).catch(()=>{});
  finished();
 });
 await openDevice(page,request);
 await button(page,'read').click();
 await expect(state(page)).toHaveText('Ответ не соответствует выбранному устройству или запросу.');
 await expect(button(page,'cancel')).toBeHidden();
 await button(page,'read').click();
 await entered;
 try{
  await selectDevice(page,'device-b');
 }finally{
  release();
 }
 await complete;
 await expect(state(page)).toBeEmpty();
 await expect(page.locator('#diagnostic-window-time')).not.toHaveAttribute('datetime',/.+/);
 await expect(button(page,'cancel')).toBeHidden();
 expect(reads).toBe(2);
});

test('mobile diagnostic result loads only the exact selected window and clears on cancel',async({page,request})=>{
 const seen=[],from=Date.now()-5000,receivedAtMs=from+1000;
 await intercept(page,async(route,body)=>{
  seen.push([body.action,body.payload]);
  if(body.action===resultAction)return route.fulfill({json:{device:'device-a',windowId,receivedAtMs,counters}});
  return route.fulfill({json:response('device-a',body.action.endsWith('cancel')?'canceled':'requested',from,300000)});
 });
 await openDevice(page,request);
 await expect(button(page,'result-load')).toBeHidden();
 await button(page,'read').click();
 await expect(button(page,'result-load')).toBeEnabled();
 expect(seen).toEqual([[diagnosticAction+'get',{id:'device-a'}]]);
 await button(page,'result-load').click();
 await expect(resultView(page)).toBeVisible();
 await expect(resultNotice(page)).toHaveText('Результат загружен.');
 await expect(page.locator('#diagnostic-window-result-time')).toHaveAttribute('datetime',new Date(receivedAtMs).toISOString());
 for(const [name,count] of Object.entries(counters))await expect(page.locator('#diagnostic-counter-'+name)).toHaveText(String(count));
 expect(await page.locator('#diagnostic-window').evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 await button(page,'cancel').click();
 await expect(resultView(page)).toBeHidden();
 await expect(page.locator('#diagnostic-counter-network')).toBeEmpty();
 await expect(page.locator('#diagnostic-window-result-time')).not.toHaveAttribute('datetime',/.+/);
 await expect(button(page,'result-load')).toBeHidden();
 expect(seen).toEqual([
  [diagnosticAction+'get',{id:'device-a'}],
  [resultAction,{id:'device-a',windowId}],
  [diagnosticAction+'cancel',{id:'device-a',windowId}],
 ]);
});

test('diagnostic result rejects substituted device and window and keeps the console on scoped absence or MFA',async({page,request})=>{
 const from=Date.now()-5000;
 const valid={device:'device-a',windowId,receivedAtMs:from+1000,counters};
 const replies=[
  {json:{...valid,device:'device-b'}},
  {json:{...valid,windowId:'E'.repeat(42)+'A'}},
  {json:{...valid,counters:{...counters,network:4096}}},
  {status:404,json:{}},
  {status:403,json:{code:'catalog_reauthentication_required'}},
 ];
 await intercept(page,async(route,body)=>{
  if(body.action!==resultAction)return route.fulfill({json:response('device-a','requested',from,300000)});
  return route.fulfill(replies.shift());
 });
 await openDevice(page,request);
 await button(page,'read').click();
 for(const text of [
  'Ответ не соответствует выбранному устройству или окну.',
  'Ответ не соответствует выбранному устройству или окну.',
  'Ответ не соответствует выбранному устройству или окну.',
  'Результат этого окна недоступен.',
  'Подтвердите вход и загрузите результат снова.',
 ]){
  await button(page,'result-load').click();
  await expect(resultNotice(page)).toHaveText(text);
  await expect(resultView(page)).toBeHidden();
  await expect(page.locator('#workspace')).toBeVisible();
  await expect(page.locator('#diagnostic-counter-network')).toBeEmpty();
 }
 await expect(page.locator('#reauthentication-title')).toBeFocused();
 expect(replies).toHaveLength(0);
});

test('diagnostic result ignores a delayed old card response and clears counts when the session ends',async({page,request})=>{
 const from=Date.now()-5000,receivedAtMs=from+1000,otherWindow='E'.repeat(42)+'A';
 let signal,finish,release;
 const entered=new Promise(resolve=>{signal=resolve;});
 const hold=new Promise(resolve=>{release=resolve;});
 const finished=new Promise(resolve=>{finish=resolve;});
 let secondCardReads=0;
 await intercept(page,async(route,body)=>{
  const id=body.payload.id,isFirst=id==='device-a';
  const exactWindow=isFirst?windowId:otherWindow;
  if(body.action!==resultAction)return route.fulfill({json:{...response(id,'requested',from,300000),windowId:exactWindow}});
  const result={device:id,windowId:exactWindow,receivedAtMs,counters:{...counters,network:isFirst?111:222}};
  if(isFirst){
   signal();
   await hold;
   await route.fulfill({json:result}).catch(()=>{});
   finish();
   return;
  }
  secondCardReads++;
  return route.fulfill(secondCardReads===1?{json:result}:{status:401,json:{}});
 });
 await openDevice(page,request);
 await button(page,'read').click();
 await button(page,'result-load').click();
 await entered;
 try{
  await selectDevice(page,'device-b');
  await expect(resultView(page)).toBeHidden();
  await button(page,'read').click();
  await button(page,'result-load').click();
  await expect(page.locator('#diagnostic-counter-network')).toHaveText('222');
 }finally{
  release();
 }
 await finished;
 await expect(page.locator('#diagnostic-counter-network')).toHaveText('222');
 await button(page,'result-load').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(resultView(page)).toBeHidden();
 await expect(resultNotice(page)).toBeEmpty();
 await expect(page.locator('#diagnostic-counter-network')).toBeEmpty();
});
