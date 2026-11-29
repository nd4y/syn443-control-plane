import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
const origin='http://127.0.0.1:17851';
const reviewedBuild=JSON.parse(readFileSync(new URL('../console-ui/android-engine-build.json',import.meta.url),'utf8'));
const state=async request=>(await request.post(origin+'/fixture/state',{data:{}})).json();
async function open(page,request,options={}){
 await request.post(origin+'/fixture/reset',{data:options});await page.goto(origin);await page.reload();
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}
test('runtime observation is separately attributed and never invents an activation or mutation',async({page,request})=>{
 await open(page,request,{runtime:'recent'});
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await expect(page.locator('#inventory-runtime-detail')).toContainText('По данным клиента · Wi-Fi · сборка 74 · политика 23');
 await expect(page.locator('#inventory-runtime-time')).toContainText('Получен сервером:');
 await expect(page.locator('#inventory-report')).toContainText('Откат');
 const observed=await state(request);
 expect(observed.calls.filter(x=>x==='configuration.runtime.get')).toHaveLength(1);
 expect(observed.calls).not.toContain('configuration.publish');expect(observed.operations).toBe(0);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});
test('a fresh matching device build opens the verified engine catalogue from its card',async({page,request})=>{
 await page.setViewportSize({width:320,height:900});
 await page.route('**/control/action',async route=>{
  const operation=route.request().postDataJSON();
  if(operation.action!=='configuration.runtime.get'||operation.payload.id!=='device-a')return route.fallback();
  const response=await route.fetch(),view=await response.json();
  view.report.build=reviewedBuild.versionCode;
  return route.fulfill({response,json:view});
 });
 await open(page,request,{runtime:'recent',runtimeSecondDevice:true});
 const reference=page.getByRole('button',{name:'Версии движков сборки',exact:true});
 const catalogue=page.locator('#android-engine-build');
 await expect(reference).toBeVisible();
 await expect(catalogue).toHaveJSProperty('open',false);
 await reference.click();
 await expect(catalogue.locator('summary')).toBeFocused();
 await expect(catalogue.locator('code')).toHaveText(Object.values(reviewedBuild.engines));
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);

 await page.locator('#inventory-device').fill('device-b');
 await page.getByRole('button',{name:'Открыть карточку',exact:true}).click();
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await expect(reference).toBeHidden();
 expect((await state(request)).operations).toBe(0);
});
test('unrecognized expired and missing device builds never get a catalogue shortcut',async({page,request})=>{
 let build=reviewedBuild.versionCode+1;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.runtime.get')return route.fallback();
  const response=await route.fetch(),view=await response.json();
  if(view.report)view.report.build=build;
  return route.fulfill({response,json:view});
 });
 const reference=page.getByRole('button',{name:'Версии движков сборки',exact:true});
 await open(page,request,{runtime:'recent'});
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await expect(reference).toBeHidden();
 build=reviewedBuild.versionCode;
 await open(page,request,{runtime:'expires'});
 await expect(reference).toBeVisible();
 await expect(page.locator('#inventory-runtime')).toHaveText('Отчёт устарел',{timeout:5000});
 await expect(reference).toBeHidden();
 await open(page,request,{runtime:'none'});
 await expect(page.locator('#inventory-runtime')).toHaveText('Нет отчёта');
 await expect(reference).toBeHidden();
});
test('adaptive algorithm follows the current issued policy and ages with the active device report',async({page,request})=>{
 const algorithm='m4-graph-tcp-v1';
 await page.setViewportSize({width:360,height:800});
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.inventory.get'||op.payload.id!=='device-a')return route.fallback();
  const response=await route.fetch(),view=await response.json();
  view.issuedSettings.algorithmRevision=algorithm;
  return route.fulfill({response,json:view});
 });
 const issued=page.locator('#inventory-issued-algorithm'),observed=page.locator('#inventory-runtime-detail');
 await open(page,request,{runtime:'recent'});
 await expect(issued).toHaveText('Алгоритм '+algorithm);
 await expect(observed).toContainText('алгоритм политики '+algorithm);
 await open(page,request,{runtime:'expires'});
 await expect(issued).toHaveText('Алгоритм '+algorithm);
 await expect(page.locator('#inventory-runtime')).toHaveText('Отчёт устарел',{timeout:8000});
 await expect(observed).not.toContainText(algorithm);
 await expect(issued).toHaveText('Алгоритм '+algorithm);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test('issued program revision follows only a matching fresh online tunnel on a phone',async({page,request})=>{
 await page.setViewportSize({width:360,height:800});
 const issued=page.locator('#inventory-issued-algorithm'),runtime=page.locator('#inventory-runtime-detail');
 let revision=7, matching=true;
 await page.route('**/control/action',async route=>{
  const action=route.request().postDataJSON().action;
  if(!['configuration.inventory.get','configuration.runtime.get'].includes(action))return route.fallback();
  const response=await route.fetch(),view=await response.json();
  if(action==='configuration.inventory.get'&&view.issuedSettings){
   view.issuedSettings.algorithmRevision='m4-confirmed-v1';
   if(revision!==null)view.issuedSettings.decisionProgramRevision=revision;
  }else if(view.report&&!matching)view.report.policyRevision--;
  return route.fulfill({response,json:view});
 });
 await open(page,request,{runtime:'recent'});
 await expect(issued).toHaveText('Алгоритм m4-confirmed-v1 · программа №7');
 await expect(runtime).toContainText('программа №7');
 for(const scenario of [{runtime:'stale'},{runtime:'recent',runtimeEngine:'starting_stopped'},{runtime:'recent',runtimeEngine:'recovering_active'}]){
  await open(page,request,scenario);
  await expect(issued).toContainText('программа №7');
  await expect(runtime).not.toContainText('программа №');
 }
 matching=false;
 await open(page,request,{runtime:'recent'});
 await expect(issued).toContainText('программа №7');await expect(runtime).not.toContainText('программа №');
 matching=true;
 for(revision of [null,0,'7',7.5]){
  await open(page,request,{runtime:'recent'});
  await expect(issued).toHaveText('Алгоритм m4-confirmed-v1');
  await expect(runtime).not.toContainText('программа №');
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect((await state(request)).operations).toBe(0);
});

test('issued algorithm is never attributed to a stopped engine or a different observed revision',async({page,request})=>{
 const detail=page.locator('#inventory-runtime-detail');
 await open(page,request,{runtime:'recent',runtimeEngine:'starting_stopped'});
 await expect(detail).toContainText('движок остановлен');
 await expect(detail).not.toContainText('алгоритм политики');
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.runtime.get')return route.fallback();
  const response=await route.fetch(),view=await response.json();
  view.report.policyRevision=22;
  return route.fulfill({response,json:view});
 });
 await open(page,request,{runtime:'recent'});
 await expect(detail).toContainText('политика 22');
 await expect(detail).not.toContainText('алгоритм политики');
 await expect(page.locator('#inventory-issued-algorithm')).toHaveText('Алгоритм m4-confirmed-v1');
});

test('runtime observation expires locally without polling or refreshing a historical receipt',async({page,request})=>{
 await open(page,request,{runtime:'expires'});
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 const stamp=await page.locator('#inventory-runtime-time').getAttribute('datetime');
 await expect(page.locator('#inventory-runtime')).toHaveText('Отчёт устарел',{timeout:5000});
 await expect(page.locator('#inventory-runtime-detail')).toContainText('Последнее сообщение: VPN включён');
 await expect(page.locator('#inventory-runtime-time')).toHaveAttribute('datetime',stamp);
 expect((await state(request)).calls.filter(x=>x==='configuration.runtime.get')).toHaveLength(1);
 await open(page,request,{runtime:'stale'});await expect(page.locator('#inventory-runtime')).toHaveText('Отчёт устарел');
});

test('mobile runtime shows the reported engine independently of the phase and never supplies a missing cause',async({page,request})=>{
 await page.setViewportSize({width:320,height:900});
 const summary=page.locator('#inventory-runtime'),detail=page.locator('#inventory-runtime-detail');
 for(const [runtimeEngine,phase,engine] of [
  ['blocked_unknown','VPN заблокирован','состояние движка неизвестно'],
  ['starting_stopped','Запуск VPN','движок остановлен'],
  ['recovering_active','Восстановление VPN','движок активен'],
 ]){
  await open(page,request,{runtime:'recent',runtimeEngine});
  await expect(summary).toHaveText('Сообщено: '+phase);
  const algorithm=runtimeEngine==='recovering_active'?' · алгоритм политики m4-confirmed-v1':'';
  await expect(detail).toHaveText('По данным клиента · Wi-Fi · сборка 74 · политика 23 · '+engine+algorithm);
  await expect(page.locator('#inventory-report')).toContainText('Откат');
 }
 await open(page,request,{runtime:'stale',runtimeEngine:'recovering_active'});
 await expect(summary).toHaveText('Отчёт устарел');
 await expect(detail).toHaveText('Последнее сообщение: Восстановление VPN · Wi-Fi · сборка 74 · политика 23 · движок активен');
 await expect(page.locator('#inventory-runtime-time')).toHaveAttribute('datetime',/^20/);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect((await state(request)).operations).toBe(0);
});
test('runtime observation refuses substituted future extra contradictory and stale sample metadata',async({page,request})=>{
 for(const runtime of ['foreign','extra','future','old-sample','false-online','false-fresh']){
  await open(page,request,{runtime});
  await expect(page.locator('#inventory-view')).toBeVisible();await expect(page.locator('#inventory-runtime')).toHaveText('Состояние недоступно');
  await expect(page.locator('#inventory-runtime-detail')).toContainText('некорректный отчёт');await expect(page.locator('#inventory-runtime-time')).toBeHidden();
  await expect(page.locator('#inventory-view')).not.toContainText('synthetic-untrusted');
 }
});
test('runtime observation denial and session expiry erase cached state and private proposals',async({page,request})=>{
 for(const action of ['revoke','expire']){
  await open(page,request,{runtime:'recent'});
  await page.getByRole('link',{name:'Открыть публикацию',exact:true}).click();await page.locator('#layer-from-device').click();
  await expect(page.locator('#layer-proposal')).not.toHaveValue('');
  await page.getByRole('link',{name:'Устройства',exact:true}).click();
  await request.post(origin+'/fixture/'+action,{data:{}});await page.locator('#refresh-runtime').click();
  await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#layer-proposal')).toHaveValue('');
  await expect(page.locator('#inventory-runtime')).toHaveText('');await expect(page.locator('#inventory-runtime-time')).toBeHidden();
 }
});
test('unknown or unavailable runtime keeps its configuration card and narrow keyboard actions usable',async({page,request})=>{
 await page.setViewportSize({width:320,height:900});await open(page,request);
 await expect(page.locator('#inventory-runtime')).toHaveText('Нет отчёта');await expect(page.locator('#inventory-runtime-time')).toBeHidden();
 await open(page,request,{runtimeUnavailable:true});await expect(page.locator('#inventory-runtime')).toHaveText('Состояние недоступно');
 await expect(page.locator('#inventory-view')).toBeVisible();await expect(page.locator('#inventory-state')).not.toHaveText('');
 await page.locator('#inventory-view').press('Tab');await expect(page.getByRole('link',{name:'Открыть публикацию',exact:true})).toBeFocused();
 await page.getByRole('link',{name:'Открыть публикацию',exact:true}).press('Tab');await expect(page.locator('#refresh-runtime')).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect((await state(request)).operations).toBe(0);
});

const selectorRows=[
 {tag:'region',type:'selector',outbounds:['west','east']},
 {tag:'west',type:'vless'},
 {tag:'east',type:'socks'},
 {tag:'local',type:'direct'}
];
async function selectedRouteFixture(page,change){
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(!['configuration.inventory.get','configuration.runtime.get'].includes(op.action))return route.fallback();
  const response=await route.fetch(),view=await response.json();
  if(op.action==='configuration.inventory.get'){
   view.issuedSettings.outbounds=selectorRows;
   view.issuedSettings.routeFinal='region';
  }else if(view.report){
   expect(op.payload.includeSelectedRoute).toBe(true);
   view.report.version=2;
   view.report.selectedRoute={selectorIndex:0,memberIndex:1,observedAtMs:view.report.sampledAtMs};
   change(view);
   if(!Object.hasOwn(view,'selectedRouteValidUntilMs')){
    view.selectedRouteValidUntilMs=Math.min(view.report.selectedRoute.observedAtMs,view.report.receivedAtMs)+60000;
   }
  }
  return route.fulfill({response,json:view});
 });
}

test('phone card shows the measured selector member and expires it before the engine observation',async({page,request})=>{
 await page.setViewportSize({width:320,height:900});
 await page.clock.install();
 let index=1;
 await selectedRouteFixture(page,view=>{
  view.report.selectedRoute.memberIndex=index;
  view.report.selectedRoute.observedAtMs-=49000;
 });
 await open(page,request,{runtime:'recent'});
 const choice=page.locator('#inventory-runtime-selector');
 await expect(choice).toHaveText('При проверке на устройстве селектор region выбрал west.');
 index=2;
 const next=await request.post(origin+'/fixture/runtime-update',{data:{device:'device-a',phase:'online'}});
 expect(next.ok()).toBe(true);
 await page.locator('#refresh-runtime').click();
 await expect(choice).toHaveText('При проверке на устройстве селектор region выбрал east.');
 const receipt=await page.locator('#inventory-runtime-time').getAttribute('datetime');
 await page.clock.pauseAt(new Date(Date.now()+1000));
 await page.clock.runFor(12000);
 await expect(choice).toBeHidden();
 await expect(choice).toHaveText('');
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await expect(page.locator('#inventory-runtime-time')).toHaveAttribute('datetime',receipt);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect((await state(request)).operations).toBe(0);
});

test('selector choices require exact revision, current membership, and well-formed measured evidence',async({page,request})=>{
 let alter=()=>{};
 await selectedRouteFixture(page,v=>alter(v));
 const choice=page.locator('#inventory-runtime-selector'),status=page.locator('#inventory-runtime');
 for(const change of [
  v=>{v.report.policyRevision--;},
  v=>{v.report.selectedRoute.memberIndex=3;},
  v=>{v.report.selectedRoute.selectorIndex=3;},
  v=>{v.report.selectedRoute.observedAtMs-=60000;}
 ]){
  alter=change;await open(page,request,{runtime:'recent'});
  await expect(status).toHaveText('Сообщено: VPN включён');await expect(choice).toBeHidden();
 }
 for(const change of [
  v=>{v.report.selectedRoute.memberIndex='1';},
  v=>{v.report.selectedRoute.memberIndex=0;},
  v=>{v.report.selectedRoute.secret='synthetic-untrusted';},
  v=>{v.report.selectedRoute.observedAtMs++;},
  v=>{v.report.selectedRoute.observedAtMs-=60001;},
  v=>{v.selectedRouteValidUntilMs=v.report.receivedAtMs+60001;},
  v=>{v.report.phase='recovering';}
 ]){
  alter=change;await open(page,request,{runtime:'recent'});
  await expect(status).toHaveText('Состояние недоступно');await expect(choice).toBeHidden();
  await expect(page.locator('#inventory-view')).not.toContainText('synthetic-untrusted');
 }
});

test('the selector name disappears at an earlier access deadline when the tab resumes',async({page,request})=>{
 await page.clock.install();
 await selectedRouteFixture(page,v=>{v.selectedRouteValidUntilMs=v.observedAtMs+10000;});
 await open(page,request,{runtime:'recent'});
 const choice=page.locator('#inventory-runtime-selector');
 await expect(choice).toBeVisible();
 await page.clock.setSystemTime(new Date(Date.now()+30000));
 await page.evaluate(()=>window.dispatchEvent(new Event('pageshow')));
 await expect(choice).toBeHidden();await expect(choice).toHaveText('');
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await page.clock.setSystemTime(new Date(Date.now()));
 await page.evaluate(()=>window.dispatchEvent(new Event('pageshow')));
 await expect(choice).toBeHidden();
});

test('older server supplies the original engine report and a denied read cannot trigger a fallback',async({page,request})=>{
 const calls=[];
 let denied=false,legacy=true;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.runtime.get')return route.fallback();
  calls.push(Object.keys(op.payload).sort());
  if(denied)return route.fulfill({status:403,json:{}});
  if(legacy&&op.payload.includeSelectedRoute)return route.fulfill({status:400,json:{}});
  return route.fallback();
 });
 await open(page,request,{runtime:'recent'});
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 await expect(page.locator('#inventory-runtime-selector')).toBeHidden();
 expect(calls).toEqual([['id','includeSelectedRoute'],['id']]);
 await page.locator('#refresh-runtime').click();
 await expect(page.locator('#inventory-runtime')).toHaveText('Сообщено: VPN включён');
 expect(calls.at(-1)).toEqual(['id']);
 legacy=false;
 await open(page,request,{runtime:'recent'});
 expect(calls.at(-1)).toEqual(['id','includeSelectedRoute']);
 const before=calls.length;
 denied=true;
 await page.locator('#refresh-runtime').click();
 await expect(page.locator('#workspace')).toBeHidden();
 expect(calls.slice(before)).toEqual([['id','includeSelectedRoute']]);
});
