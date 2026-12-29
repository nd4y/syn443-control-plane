import {test,expect} from '@playwright/test';
const origin='http://127.0.0.1:17851';
const reset=(request,body={})=>request.post(origin+'/fixture/reset',{data:body});
const favoritesOnly=page=>page.getByRole('checkbox',{name:'Только избранные в этой вкладке',exact:true});

const ownerAt=index=>'Op_'+String(index).padStart(2,'0')+'x'.repeat(37)+'A';
const ownersPage=(ids,next='')=>({users:ids.map(owner=>({owner})),next,observedAtMs:1800000000000});
const ownerDevices=(ids,next='')=>({devices:ids.map(device=>({device,policyRevision:0,desiredRevision:0,
 report:{state:'not_issued',activePolicyRevision:0}})),reportExpiry:true,next,observedAtMs:1800000000000});

test('phone user lookup pages explicitly and keeps device reads scoped to the selected owner',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:320,height:740});
 const owners=Array.from({length:33},(_,i)=>ownerAt(i)),owner=owners.at(-1);
 const devices=Array.from({length:32},(_,i)=>'device-'+String(i).padStart(2,'0'));
 const users=[],lists=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON(),payload=op.payload;
  if(op.action==='configuration.users.list'){
   expect(op.version).toBe(1);users.push(payload);
   return route.fulfill({json:payload.after?ownersPage([owner]):ownersPage(owners.slice(0,32),owners[31])});
  }
  if(op.action==='configuration.devices.list'){
   lists.push(payload);
   if(payload.owner)return route.fulfill({json:payload.prefix||payload.after?
    ownerDevices(['device-a']):ownerDevices(devices,devices.at(-1))});
  }
  if(op.action==='configuration.inventory.get'&&lists.at(-1)?.owner){
   const response=await route.fetch();
   return route.fulfill({response,json:{...await response.json(),owner}});
  }
  return route.continue();
 });
 await page.goto(origin);
 const favorite=page.getByRole('button',{name:'Избранное для device-a',exact:true});
 const open=page.getByRole('button',{name:'Открыть устройство device-a',exact:true});
 await favorite.click();await open.click();await expect(page.locator('#inventory-view')).toBeVisible();
 await page.locator('#return-devices').click();
 const picker=page.locator('#user-picker > summary'),input=page.getByLabel('Пользователь по ID',{exact:true});
 await picker.press('Enter');await input.fill('oP_');
 await expect(page.locator('#search-users')).toBeEnabled();expect(users).toEqual([]);
 await input.press('Enter');
 await expect(page.locator('#user-rows button')).toHaveCount(32);
 await expect(page.locator('#more-users')).toBeEnabled();
 expect(users).toEqual([{after:'',prefix:'oP_'}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#more-users').press('Enter');
 const choice=page.getByRole('button',{name:'Показать устройства пользователя '+owner,exact:true});
 await expect(choice).toBeFocused();await expect(page.locator('#user-rows button')).toHaveCount(1);
 await expect(page.locator('#more-users')).toBeHidden();
 expect(users).toEqual([{after:'',prefix:'oP_'},{after:owners[31],prefix:'oP_'}]);
 expect(lists).toEqual([{after:'',includeReportExpiry:true}]);
 await choice.press('Enter');
 await expect(page.locator('#device-owner-label')).toBeFocused();
 await expect(page.locator('#device-owner-label')).toContainText(owner);
 await expect(page.locator('#inventory-device')).toHaveValue('');
 await expect(page.locator('#inventory-view')).toBeHidden();await expect(page.locator('#inventory-meta')).toBeEmpty();
 await expect(page.locator('#user-rows')).toBeEmpty();await expect(page.locator('#user-search')).toHaveValue('');
 await expect(page.locator('#device-rows tr')).toHaveCount(32);
 await expect(page.locator('#search-all-devices')).toContainText('у пользователя');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#more-devices').click();await expect(page.locator('#device-rows tr')).toHaveCount(33);
 await expect(favorite).toHaveAttribute('aria-pressed','true');
 const search=page.locator('#device-search');
 await search.fill('DEVICE-A');await search.press('Enter');
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await page.locator('#refresh-devices').click();await expect(open).toBeEnabled();
 await open.click();await expect(page.locator('#inventory-meta')).toContainText(owner);
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#return-devices').click();await page.locator('#clear-device-prefix').click();
 await expect(page.locator('#device-rows tr')).toHaveCount(32);
 await expect(page.locator('#inventory-view')).toBeHidden();
 const first={after:'',owner,includeReportExpiry:true},prefix={...first,prefix:'DEVICE-A'};
 expect(lists.slice(1)).toEqual([first,{...first,after:devices.at(-1)},prefix,prefix,first]);
 await page.locator('#clear-device-owner').click();
 await expect(page.locator('#device-owner-scope')).toBeHidden();await expect(favorite).toHaveAttribute('aria-pressed','true');
 await expect(page.locator('#more-devices')).toBeHidden();
 expect(lists.at(-1)).toEqual({after:'',includeReportExpiry:true});expect(users).toHaveLength(2);
 expect(page.url()).not.toContain(owner);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('user lookup rejects invalid prefixes malformed pages and unscoped device fallback',async({page,request})=>{
 await reset(request);
 const owner=ownerAt(0),next=ownerAt(1),all=Array.from({length:33},(_,i)=>ownerAt(i));
 let reply=ownersPage([owner]),reject=true;
 const lists=[],lookups=[],runtime=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.users.list'){
   lookups.push(op.payload);return route.fulfill({json:reply});
  }
  if(op.action==='configuration.devices.list'){
   lists.push(op.payload);
   if(op.payload.owner)return route.fulfill(reject?{status:400,json:{}}:{json:ownerDevices(['device-a'])});
  }
  if(op.action==='configuration.inventory.get'){
   const response=await route.fetch();
   return route.fulfill({response,json:{...await response.json(),owner:next}});
  }
  if(op.action==='configuration.runtime.get')runtime.push(op.payload);
  return route.continue();
 });
 await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await page.locator('#user-picker > summary').click();
 const input=page.locator('#user-search'),find=page.locator('#search-users'),status=page.locator('#users-status');
 for(const bad of ['%','*',' user','я','A'.repeat(44)]){
  await input.fill(bad);await expect(input).toHaveAttribute('aria-invalid','true');
  await expect(find).toBeDisabled();await input.press('Enter');
 }
 expect(lookups).toEqual([]);
 await input.fill('op_');await find.click();await expect(page.locator('#user-rows button')).toHaveCount(1);
 const invalid=[
  {...ownersPage([owner]),extra:true},ownersPage([owner,owner]),ownersPage([next,owner]),ownersPage(all),
  ownersPage([owner],owner),ownersPage(all.slice(0,32),all[32]),ownersPage([owner,'Z'+next.slice(1)]),
  ownersPage([owner,owner.slice(0,42)+'B']),ownersPage([owner.slice(1)]),
  {...ownersPage([owner]),users:[{owner},{owner:next,name:'unexpected'}]},
  {...ownersPage([owner]),observedAtMs:0},{...ownersPage([owner]),next:null}
 ];
 for(const bad of invalid){
  reply=bad;await find.click();
  await expect(status).toContainText('Пользователи скрыты');
  await expect(page.locator('#user-rows')).toBeEmpty();await expect(page.locator('#more-users')).toBeHidden();
 }
 expect(lookups).toHaveLength(1+invalid.length);
 reply=ownersPage(all.slice(0,32),all[31]);await find.click();
 await expect(page.locator('#user-rows button')).toHaveCount(32);
 reply=ownersPage([all[31]]);await page.locator('#more-users').click();
 await expect(status).toContainText('Пользователи скрыты');await expect(page.locator('#user-rows')).toBeEmpty();
 expect(lookups.at(-1)).toEqual({after:all[31],prefix:'op_'});
 expect(lists).toEqual([{after:'',includeReportExpiry:true}]);
 reply=ownersPage([]);await input.fill('absent');await find.click();await expect(status).toContainText('не найдено');
 reply=ownersPage([owner]);await input.fill(owner.toUpperCase());await find.click();
 await page.locator('#user-rows button').click();
 await expect(page.locator('#devices-status')).toContainText('Фильтр сохранён');
 await expect(page.locator('#device-owner-label')).toContainText(owner);
 await expect(page.locator('#device-rows')).toBeEmpty();
 expect(lookups.at(-1)).toEqual({after:'',prefix:owner.toUpperCase()});
 expect(lists).toEqual([{after:'',includeReportExpiry:true},{after:'',owner,includeReportExpiry:true}]);
 reject=false;await page.locator('#refresh-devices').click();
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-status')).toContainText('Карточка не соответствует выбранному пользователю');
 await expect(page.locator('#inventory-meta')).toBeEmpty();await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#device-owner-label')).toContainText(owner);
 expect(runtime).toEqual([]);expect(lists.slice(1)).toEqual(Array(2).fill({after:'',owner,includeReportExpiry:true}));
});

test('user lookup cancels stale pages and clears owner selection on logout or access loss',async({page,request})=>{
 const owner=ownerAt(2),requests=[];
 let deferred,denyUsers=false,expireDevices=false;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.users.list'){
   requests.push(op.payload);
   const hold=deferred;
   if(hold){
    deferred=null;hold.start();await hold.gate;
    try{await route.fulfill({json:ownersPage([ownerAt(1)])});}catch{/* Cancelled in the browser. */}
    finally{hold.done();}
    return;
   }
   return route.fulfill(denyUsers?{status:403,json:{}}:{json:ownersPage([owner])});
  }
  if(op.action==='configuration.devices.list'&&op.payload.owner){
   expect(op.payload.owner).toBe(owner);
   return route.fulfill(expireDevices?{status:401,json:{}}:{json:ownerDevices(['device-a'])});
  }
  return route.continue();
 });
 const picker=page.locator('#user-picker > summary'),input=page.locator('#user-search');
 const find=page.locator('#search-users'),rows=page.locator('#user-rows'),scope=page.locator('#device-owner-label');
 const open=async()=>{
  await reset(request);await page.goto(origin);
  await expect(page.locator('#refresh-devices')).toBeEnabled();
  await picker.click();await expect(input).toHaveValue('');
 };
 const choose=async()=>{
  await find.click();await rows.locator('button').click();
  await expect(scope).toContainText(owner);await expect(page.locator('#refresh-devices')).toBeEnabled();
 };
 const erased=async()=>{
  await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#login')).toBeEnabled();
  await expect(rows).toBeEmpty();await expect(input).toHaveValue('');await expect(scope).toBeEmpty();
  await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#more-users')).toBeHidden();
  await expect(page.locator('#inventory-view')).toBeHidden();await expect(page.locator('#inventory-device')).toHaveValue('');
 };
 await open();expect(requests).toEqual([]);
 for(const operation of ['cancel','replace','logout']){
  let start,release,done;
  const started=new Promise(resolve=>{start=resolve;}),gate=new Promise(resolve=>{release=resolve;});
  const finished=new Promise(resolve=>{done=resolve;});
  deferred={start,gate,done};
  try{
   await input.fill('Op_');await find.click();await started;
   await expect(find).toBeDisabled();await expect(page.locator('#cancel-users')).toBeVisible();
   if(operation==='cancel'){
    await page.locator('#cancel-users').click();await expect(input).toBeFocused();
   }else if(operation==='replace'){
    await input.fill('Op_02');await choose();
    await picker.click();await expect(input).toHaveValue('');
   }else{
    await page.locator('#logout').click();await erased();
   }
  }finally{release();await finished;}
  await expect(rows).toBeEmpty();await expect(page.locator('#users-status')).toBeEmpty();
  if(operation==='replace')await expect(scope).toContainText(owner);
 }
 await erased();
 expect(requests.map(p=>p.prefix)).toEqual(['Op_','Op_','Op_02','Op_']);
 await open();await choose();expect(requests.at(-1)).toEqual({after:''});
 await picker.click();denyUsers=true;await find.click();await erased();
 await expect(page.locator('#status')).toContainText('Доступ отозван');
 denyUsers=false;await open();await choose();expireDevices=true;
 await page.locator('#refresh-devices').click();await erased();
 await expect(page.locator('#status')).toContainText('Сессия завершена');
});

test('authorized device inventory opens a card without copying identifiers and separates old reports',async({page,request})=>{
 await reset(request);await page.goto(origin);
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await expect(page.locator('#devices-status')).toHaveText('Загружено устройств: 1.');
 await expect(page.locator('#device-rows')).toContainText('Архивный отчёт · Откат');
 await expect(page.locator('#device-rows')).not.toContainText('Online');
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-device')).toHaveValue('device-a');
 await expect(page.locator('#inventory-view')).toBeVisible();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls).not.toContain('configuration.publish');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('device inventory pagination is explicit and fits a narrow keyboard scroll region',async({page,request})=>{
 await reset(request,{devicePages:true});await page.setViewportSize({width:360,height:800});await page.goto(origin);
 await expect(page.locator('#device-rows tr')).toHaveCount(32);
 await expect(page.locator('#more-devices')).toBeEnabled();
 await page.locator('#policy-incidents-title').click();await expect(page.locator('#policy-incidents-scope')).toContainText('Выдана политика: 32.');
 await page.locator('#more-devices').click();await expect(page.locator('#device-rows tr')).toHaveCount(33);
 await expect(page.locator('#policy-incidents-scope')).toContainText('Выдана политика: 33.');
 await expect(page.locator('#more-devices')).toBeHidden();
 await page.locator('#devices-region').focus();await expect(page.locator('#devices-region')).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();await expect(page.locator('#inventory-view')).toBeVisible();
});

test('selected device moves keyboard focus out of the collapsed discovery list',async({page,request})=>{
 await reset(request);await page.goto(origin);
 const button=page.getByRole('button',{name:'Открыть устройство device-a',exact:true});
 await expect(button).toBeEnabled();await button.focus();await button.press('Enter');
 const card=page.getByRole('region',{name:'Конфигурация выбранного устройства',exact:true});
 await expect(card).toBeVisible();await expect(card).toBeFocused();
 await expect(page.locator('#devices-disclosure')).not.toHaveAttribute('open','');
 await card.press('Tab');await expect(page.getByRole('link',{name:'Открыть публикацию',exact:true})).toBeFocused();
});

test('mobile card errors bring the retry into view without stealing focus after navigation',async({page,request})=>{
 await page.clock.install();
 await page.setViewportSize({width:360,height:800});
 await reset(request,{devicePages:true});
 let attempts=0,releaseTimeout,releaseLate;
 const timeout=new Promise(resolve=>{releaseTimeout=resolve;});
 const late=new Promise(resolve=>{releaseLate=resolve;});
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.inventory.get')return route.continue();
  const attempt=++attempts;
  if(attempt===2){
   await timeout;
   try{await route.abort();}catch{/* The browser cancelled this timed-out read. */}
   return;
  }
  if(attempt===3)await late;
  await route.fulfill({status:404,json:{}});
 });
 try{
  await page.goto(origin);
  const rows=page.locator('#device-rows tr');
  await expect(rows).toHaveCount(32);
  const first=rows.first().getByRole('button',{name:/Открыть устройство/});
  const notice=page.locator('#inventory-status'),retry=page.locator('#load-inventory');
  await expect(first).toBeEnabled();
  await page.clock.pauseAt(new Date(Date.now()+1000));
  for(const [index,text] of ['Карточка недоступна','Сервер не ответил вовремя'].entries()){
   await first.click();
   await expect.poll(()=>attempts).toBe(index+1);
   if(index===1)await page.clock.runFor(15001);
   await expect(notice).toContainText(text);
   await expect(notice).toBeFocused();
   await expect(notice).toBeInViewport();
   await expect(retry).toBeEnabled();
   await expect(retry).toBeInViewport();
   await expect(page.locator('#status')).toBeEmpty();
   await expect(page.locator('#inventory-view')).toBeHidden();
  }
  releaseTimeout();
  await first.click();
  await expect.poll(()=>attempts).toBe(3);
  await page.locator('#console-nav-toggle').click();
  await page.locator('#console-nav a[href="#telemetry-title"]').click();
  await expect(page.locator('#telemetry-title')).toBeFocused();
  releaseLate();
  await expect(page.locator('#load-telemetry')).toBeEnabled();
  await expect(page.locator('#telemetry-title')).toBeFocused();
  await expect(page.locator('#status')).toBeEmpty();
  expect(attempts).toBe(3);
 }finally{releaseTimeout();releaseLate();}
});

test('issued algorithm metadata has its own line and cannot keep stale device data',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#device=device-a');
 const issued=page.locator('#inventory-issued'),algorithm=page.locator('#inventory-issued-algorithm');
 await expect(algorithm).toHaveText('Алгоритм m4-confirmed-v1');
 for(const width of [1280,360]){
  await page.setViewportSize({width,height:900});
  const policyBox=await issued.boundingBox(),algorithmBox=await algorithm.boundingBox();
  expect(algorithmBox.y).toBeGreaterThanOrEqual(policyBox.y+policyBox.height+7);
  expect(await algorithm.evaluate(el=>getComputedStyle(el,'::before').content)).toBe('none');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 }
 await page.locator('#inventory-device').fill('device-expired');await page.locator('#inventory-device').press('Enter');
 await expect(algorithm).toBeHidden();await expect(algorithm).toHaveText('');
});

test('device inventory refuses malformed oversized duplicate and substituted metadata atomically',async({page,request})=>{
 for(const invalidDeviceList of ['duplicate','extra','cursor','oversize','revision','report','order','missing-expiry','archive-expiry']){
  await reset(request,{invalidDeviceList});await page.goto(origin);
  await expect(page.locator('#devices-status')).toHaveText('Сервер вернул некорректный список. Устройства скрыты.');
  await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#devices-region')).toBeHidden();
  await expect(page.locator('#inventory-view')).toBeHidden();expect(await page.evaluate(()=>window.injected)).toBeUndefined();
 }
});

test('phone refuses contradictory active revisions in both the list and the selected card',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:320,height:740});
 let conflict=null;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON().action;
  if(!['configuration.devices.list','configuration.inventory.get'].includes(op))return route.continue();
  const response=await route.fetch(),body=await response.json();
  if(op==='configuration.devices.list'&&conflict)Object.assign(body.devices[0].report,conflict);
  if(op==='configuration.inventory.get'&&conflict)Object.assign(body.activation,conflict);
  return route.fulfill({response,json:body});
 });
 await page.goto(origin);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-view')).toBeVisible();
 for(const [outcome,activePolicyRevision] of [['rolled_back',23],['committed',21],['degraded',0]]){
  conflict={outcome,activePolicyRevision};
  await page.locator('#load-inventory').click();
  await expect(page.locator('#inventory-status')).toContainText('Карточка не соответствует');
  await expect(page.locator('#inventory-view')).toBeHidden();
  const disclosure=page.locator('#devices-disclosure');
  if(!await disclosure.evaluate(el=>el.open))await disclosure.locator('summary').first().click();
  await page.locator('#refresh-devices').click();
  await expect(page.locator('#devices-status')).toContainText('Сервер вернул некорректный список');
  await expect(page.locator('#device-rows')).toBeEmpty();
  conflict=null;await page.locator('#refresh-devices').click();
  await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
  await expect(page.locator('#inventory-view')).toBeVisible();
 }
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls).not.toContain('configuration.publish');
});

test('device inventory clears withdrawn or expired sessions and keeps manual lookup after unavailable discovery',async({page,request})=>{
 await reset(request);await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action==='configuration.devices.list')await route.fulfill({status:503,json:{}});else await route.continue();
 });
 await page.locator('#refresh-devices').click();await expect(page.locator('#device-rows')).toBeEmpty();
 await expect(page.locator('#devices-status')).toContainText('Список устройств недоступен');
 await page.locator('#inventory-device').fill('device-a');await page.locator('#inventory-device').press('Enter');await expect(page.locator('#inventory-view')).toBeVisible();
 await expect(page.locator('#devices-disclosure')).not.toHaveAttribute('open','');
 await page.locator('#devices-disclosure > summary').click();
 await page.unroute('**/control/action');
 await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#refresh-devices').click();
 await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#inventory-device')).toHaveValue('');
 await reset(request);await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await request.post(origin+'/fixture/expire',{data:{}});await page.locator('#refresh-devices').click();await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#device-rows')).toBeEmpty();
 await reset(request,{emptyDevices:true});await page.goto(origin);await expect(page.locator('#devices-status')).toContainText('Доступных устройств нет');await expect(page.locator('#device-rows')).toBeEmpty();
});

test('mobile device search filters the loaded pages and opens the newly matching card',async({page,request})=>{
 await reset(request,{devicePages:true});await page.setViewportSize({width:360,height:800});await page.goto(origin);
 await expect(page.locator('#device-rows tr')).toHaveCount(32);
 await page.getByLabel('Поиск по загруженным ID').fill('VICE-A');
 await expect(page.locator('#devices-status')).toContainText('0 из 32. Можно загрузить ещё.');
 await expect(page.locator('#devices-region')).toBeHidden();
 await page.getByRole('button',{name:'Ещё устройства'}).click();
 await expect(page.locator('#devices-status')).toContainText('1 из 33.');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 const open=page.getByRole('button',{name:'Открыть устройство device-a',exact:true});await open.focus();await open.press('Enter');
 await expect(page.locator('#inventory-view')).toBeFocused();await expect(page.locator('#inventory-device')).toHaveValue('device-a');
});

test('phone attention filter distinguishes current degraded and rollback receipts from previous or missing reports',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:360,height:800});
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.devices.list')return route.continue();
  const observedAtMs=1800000000000;
  const item=(device,state,outcome)=>({device,desiredRevision:7,policyRevision:23,
   ...(state==='reported'?{reportValidUntilMs:observedAtMs+120000}:{}),
   report:outcome?{state,outcome,receivedAtMs:observedAtMs-1,policyRevision:state==='historical'?22:23,
    activePolicyRevision:state==='historical'?21:outcome==='rolled_back'?22:23}:{state,activePolicyRevision:0}});
  await route.fulfill({json:{devices:[item('device-a','historical','rolled_back'),item('device-b','reported','degraded'),
   item('device-c','reported','rolled_back'),item('device-d','reported','committed'),item('device-e','awaiting_report')],
   next:'',observedAtMs,reportExpiry:true}});
 });
 await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(5);
 const filter=page.getByLabel('Показать',{exact:true});await filter.selectOption('attention');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(2);
 await expect(page.locator('#device-rows tr:visible').first()).toContainText('device-b');
 await expect(page.locator('#device-rows tr:visible').last()).toContainText('device-c');
 await expect(page.locator('#devices-status')).toContainText('2 из 5.');
 await page.getByRole('button',{name:'Избранное для device-c',exact:true}).click();
 await page.setViewportSize({width:320,height:740});
 const only=favoritesOnly(page),visible=page.locator('#device-rows tr:visible');
 await filter.focus();await page.keyboard.press('Tab');await expect(only).toBeFocused();
 await page.keyboard.press('Space');await expect(only).toBeChecked();
 await expect(filter).toHaveValue('attention');await expect(visible).toHaveCount(1);
 await expect(visible).toContainText('device-c');
 await expect(filter).toHaveAccessibleDescription('Проблемы применения учитываются только по актуальным отчётам об откате или ограничениях.');
 const label=page.locator('label:has(> #device-favorites-only)');
 await page.evaluate(()=>window.scrollTo(0,0));
 for(const field of [filter,label]){
  await expect(field).toBeInViewport({ratio:1});
  const box=await field.boundingBox();
  expect(box.height).toBeGreaterThanOrEqual(48);
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x+box.width).toBeLessThanOrEqual(320);
 }
 await expect(only).toBeFocused();
 await page.screenshot({path:'test-results/console-visual/filters.png',animations:'disabled',timeout:8000});
 await page.locator('#device-search').fill('VICE-B');await expect(visible).toHaveCount(0);
 await expect(page.locator('#devices-status')).toContainText('0 из 5.');
 await page.locator('#device-search').fill('VICE-C');await expect(visible).toHaveCount(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#device-search').fill('');await only.uncheck();
 await expect(filter).toHaveValue('attention');await expect(visible).toHaveCount(2);
});

test('session favorites use only the authorized list and clear on loss of access',async({page,request})=>{
 await reset(request);await page.goto(origin);const saved=page.getByRole('button',{name:'Избранное для device-a',exact:true});
 await expect(saved).toBeEnabled();const initial=(await(await request.post(origin+'/fixture/state',{data:{}})).json()).calls;
 await saved.focus();await saved.press('Space');await expect(saved).toHaveAttribute('aria-pressed','true');
 const filter=page.getByLabel('Показать',{exact:true}),only=favoritesOnly(page);await only.check();
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);await saved.press('Space');
 await expect(only).toBeFocused();await expect(page.locator('#device-rows tr:visible')).toHaveCount(0);
 await only.uncheck();await saved.press('Space');await only.check();
 const current=(await(await request.post(origin+'/fixture/state',{data:{}})).json()).calls;expect(current).toEqual(initial);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 await page.locator('#refresh-devices').click();await expect(saved).toHaveAttribute('aria-pressed','true');
 await expect(only).toBeChecked();await filter.selectOption('attention');
 await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#refresh-devices').click();
 await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#device-rows')).toBeEmpty();
 await expect(filter).toHaveValue('all');await expect(page.locator('#device-favorites-only')).not.toBeChecked();
 await reset(request);await page.goto(origin);await expect(saved).toHaveAttribute('aria-pressed','false');
 await expect(only).not.toBeChecked();
});

test('late authorized inventory response stays cleared after a concurrent session expiry',async({page,request})=>{
 await page.clock.install();await reset(request,{runtime:'recent'});await page.goto(origin);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.clock.pauseAt(new Date(Date.now()+1000));
 let startRuntime,startList,releaseRuntime,releaseList,listReleased=false;
 const runtimeStarted=new Promise(resolve=>{startRuntime=resolve;});
 const listStarted=new Promise(resolve=>{startList=resolve;});
 const runtimeGate=new Promise(resolve=>{releaseRuntime=resolve;});
 const listGate=new Promise(resolve=>{releaseList=resolve;});
 await page.route('**/control/action',async route=>{
  const action=route.request().postDataJSON().action;
  if(action==='configuration.runtime.get'){startRuntime();await runtimeGate;return route.fulfill({status:401,json:{}});}
  if(action==='configuration.devices.list'){
   const response=await route.fetch();expect(response.status()).toBe(200);
   expect((await response.json()).devices.map(row=>row.device)).toEqual(['device-a']);
   startList();await listGate;
   await route.fulfill({response});listReleased=true;return;
  }
  return route.continue();
 });
 try{
  await page.clock.runFor(60000);await runtimeStarted;
  await page.locator('#devices-disclosure > summary').click();await page.locator('#refresh-devices').click();
  await listStarted;releaseRuntime();await expect(page.locator('#workspace')).toBeHidden();
  // The session fence may discard the reply before reading its body.
  releaseList();await expect.poll(()=>listReleased).toBe(true);
  await expect(page.locator('#login')).toBeEnabled();
  await expect(page.locator('#status')).toHaveText('Сессия завершена. Войдите снова.');
  await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#device-filters')).toBeHidden();
  await expect(page.locator('#devices-status')).toHaveText('');
 }finally{releaseRuntime();releaseList();}
});

test('full inventory prefix search finds a later authorized device without walking the first pages',async({page,request})=>{
 await reset(request,{devicePages:true});await page.setViewportSize({width:360,height:800});
 const lists=[];page.on('request',r=>{if(r.url().endsWith('/control/action')){const op=r.postDataJSON();if(op.action==='configuration.devices.list')lists.push(op.payload);}});
 await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(32);
 const search=page.locator('#device-search');await search.fill('DEVICE-A');await search.press('Enter');
 await expect(page.locator('#device-rows tr')).toHaveCount(1);await expect(page.locator('#devices-status')).toContainText('В базе выбран префикс «DEVICE-A»');
 expect(lists).toEqual([{after:'',includeReportExpiry:true},{after:'',prefix:'DEVICE-A',includeReportExpiry:true}]);await expect(page.locator('#more-devices')).toBeHidden();
 await search.fill('absent');await page.locator('#search-all-devices').click();
 await expect(page.locator('#devices-status')).toContainText('Доступных устройств с началом ID «absent» нет');
 await expect(search).toBeVisible();await page.locator('#clear-device-prefix').click();await expect(page.locator('#device-rows tr')).toHaveCount(32);
 await expect(search).toBeFocused();expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test('device favorites survive unrelated prefix searches and expire when their own scope is empty',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:360,height:800});
 await page.goto(origin);
 const favorite=page.getByRole('button',{name:'Избранное для device-a',exact:true});
 const search=page.locator('#device-search');
 const clear=page.locator('#clear-device-prefix');
 const rows=page.locator('#device-rows tr');
 await favorite.click();
 await expect(favorite).toHaveAttribute('aria-pressed','true');
 await search.fill('other');
 await search.press('Enter');
 await expect(page.locator('#devices-status')).toContainText('«other»');
 await expect(rows).toHaveCount(0);
 await clear.click();
 await expect(favorite).toHaveAttribute('aria-pressed','true');
 await favoritesOnly(page).check();
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#devices-disclosure > summary').click();
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.devices.list'||op.payload.prefix!=='DEV')return route.continue();
  const response=await route.fetch({postData:{...op,payload:{after:'',prefix:'absent'}}});
  return route.fulfill({response});
 });
 await search.fill('DEV');await search.press('Enter');
 await expect(page.locator('#devices-status')).toContainText('«DEV»');
 await expect(rows).toHaveCount(0);
 await clear.click();
 await expect(favoritesOnly(page)).toBeChecked();await favoritesOnly(page).uncheck();
 await expect(favorite).toHaveAttribute('aria-pressed','false');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);
});

test('remote device search rejects an answer belonging to a different prefix',async({page,request})=>{
 await reset(request);await page.goto(origin);await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(op.action!=='configuration.devices.list')return route.continue();
  const response=await route.fetch({postData:{...op,payload:{after:''}}});return route.fulfill({response});
 });
 await page.locator('#device-search').fill('other');await page.locator('#search-all-devices').click();
 await expect(page.locator('#devices-status')).toContainText('Сервер вернул некорректный список');
 await expect(page.locator('#device-rows')).toBeEmpty();await expect(page.locator('#inventory-view')).toBeHidden();
});

test('reported rollback expires from the visible list and attention filter without another request',async({page,request})=>{
 await reset(request,{runtimeSecondDevice:true});await page.setViewportSize({width:360,height:800});
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 let calls=0,boundary=false;
 const observedAtMs=1800000000000,validUntilMs=observedAtMs+10000,opened=[];
 const activation=device=>({state:'reported',outcome:'degraded',policyRevision:23,activePolicyRevision:23,
  receivedAtMs:observedAtMs+(device==='device-a'?1:0)});
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(boundary&&op.action==='configuration.inventory.get'){
   opened.push(op.payload.id);expect(op.payload.includeReportExpiry).toBe(true);
   const response=await route.fetch(),body=await response.json();
   return route.fulfill({response,json:{...body,activation:activation(op.payload.id),reportTiming:{observedAtMs,validUntilMs}}});
  }
  if(op.action!=='configuration.devices.list')return route.continue();
  calls++;expect(op.payload.includeReportExpiry).toBe(true);
  if(boundary)return route.fulfill({json:{next:'',observedAtMs,reportExpiry:true,
   devices:['device-a','device-b'].map(device=>({device,policyRevision:23,desiredRevision:7,
    reportValidUntilMs:validUntilMs,report:activation(device)}))}});
  const row=(device,duration)=>({device,policyRevision:3,desiredRevision:2,reportValidUntilMs:observedAtMs+duration,
   report:{state:'reported',outcome:'rolled_back',policyRevision:3,activePolicyRevision:device==='device-a'?0:2,receivedAtMs:observedAtMs-900}});
  return route.fulfill({json:{devices:[row('device-a',10000),row('device-b',20000)],next:'',observedAtMs,reportExpiry:true}});
 });
 await page.goto(origin);const rows=page.locator('#device-rows tr'),filter=page.getByLabel('Показать',{exact:true});
 await expect(rows).toHaveCount(2);await filter.selectOption('attention');await expect(rows.first()).toBeVisible();
 for(const device of ['device-a','device-b'])await page.getByRole('button',{name:'Избранное для '+device,exact:true}).click();
 await favoritesOnly(page).check();
 await expect(rows.first()).toContainText('на момент отчёта активной политики не было');
 await rows.first().getByRole('button',{name:'Открыть устройство device-a',exact:true}).focus();
 await page.clock.fastForward(9999);await expect(rows.first()).toContainText('Отчёт о выданной политике');
 await page.clock.fastForward(1);await expect(rows.first()).toBeHidden();await expect(rows.last()).toBeVisible();
 await expect(filter).toBeFocused();await expect(favoritesOnly(page)).toBeChecked();
 const region=page.locator('#devices-region');await region.focus();await expect(region).toBeFocused();
 await page.clock.setSystemTime(new Date('2027-01-02T00:00:00Z'));await page.evaluate(()=>window.dispatchEvent(new Event('pageshow')));
 await expect(region).toBeHidden();await expect(filter).toBeFocused();await expect(favoritesOnly(page)).toBeChecked();
 await filter.selectOption('all');await expect(rows.first()).toContainText('Архивный отчёт · Откат');
 await expect(rows.first()).toContainText('на момент отчёта активной политики не было');
 // A later wake-up with the clock rolled back must not revive either report.
 await page.clock.setSystemTime(new Date('2027-01-01T12:01:01Z'));await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
 await expect(rows.last()).toContainText('Архивный отчёт');await expect(page.locator('#policy-incidents-title')).toContainText('актуальных отчётов нет');expect(calls).toBe(1);

 // The database read can include a receipt one millisecond after the server observation.
 // The same outcome exactly at the observation is still a current issue.
 boundary=true;await page.locator('#refresh-devices').click();
 const stamp=new Date(observedAtMs+1).toISOString(),result='Применена с ограничениями · политика 23';
 const snapshot='Снимок от '+stamp+' · '+result,badge=page.locator('#inventory-report'),application=page.locator('#inventory-application');
 await expect(rows.first()).toHaveAttribute('data-report-state','snapshot');
 await expect(rows.first()).toHaveAttribute('data-attention','false');
 await expect(rows.first().locator('td').nth(3)).toHaveText(snapshot);
 await expect(rows.last()).toHaveAttribute('data-report-state','reported');
 await expect(rows.last()).toHaveAttribute('data-attention','true');
 await filter.selectOption('attention');await expect(rows.first()).toBeHidden();await expect(rows.last()).toBeVisible();
 await page.locator('#policy-incidents-title').click();
 await expect(page.locator('#policy-incidents-rows td')).toHaveText(['2','1','1','0','0','1']);
 await page.getByRole('button',{name:'Открыть устройство device-b',exact:true}).click();
 await expect(badge).toHaveText(result);await expect(badge).toHaveAttribute('data-tone','warning');
 await expect(application).toHaveText('Желаемая конфигурация применена с ограничениями.');
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#return-devices').click();await filter.selectOption('all');
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 const checkSnapshot=async()=>{
  await expect(badge).toHaveText(snapshot);await expect(badge).toHaveAttribute('data-tone','neutral');
  await expect(page.locator('#inventory-meta')).toContainText(snapshot);
  await expect(page.locator('#inventory-report-time')).toHaveAttribute('datetime',stamp);
  await expect(application).toHaveText('Актуальное подтверждение применения ещё не получено.');
  await expect(rows.first()).toHaveAttribute('data-report-state','snapshot');
  await expect(rows.first().locator('td').nth(3)).toHaveText(snapshot);
 };
 await checkSnapshot();await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.clock.fastForward(10000);
 await expect(rows.last()).toHaveAttribute('data-report-state','historical');
 await checkSnapshot();expect(calls).toBe(2);expect(opened).toEqual(['device-b','device-a']);
});

test('legacy device catalog keeps an explicitly dated snapshot and never retries denied access',async({page,request})=>{
 await reset(request);
 let deny=false;const payloads=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(op.action!=='configuration.devices.list')return route.continue();
  payloads.push(op.payload);
  if(deny||op.payload.includeReportExpiry)return route.fulfill({status:deny?403:400,json:{}});
  const row=(device,outcome)=>({device,desiredRevision:1,policyRevision:2,
   report:{state:'reported',policyRevision:2,activePolicyRevision:outcome==='rolled_back'?0:2,outcome,receivedAtMs:1799999999999}});
  return route.fulfill({json:{next:'',observedAtMs:1800000000000,devices:[
   row('device-a','committed'),row('device-b','degraded'),row('device-c','rolled_back')]}});
 });
 await page.goto(origin);const rows=page.locator('#device-rows tr:visible');
 await expect(rows).toHaveCount(3);await expect(rows.first()).toContainText('при загрузке');
 await expect(rows.last()).toContainText('на момент отчёта активной политики не было');
 await page.locator('#device-search').fill('device-a');
 await page.locator('#policy-incidents-title').click();await expect(page.locator('#policy-incidents-title')).toContainText('актуальных отчётов нет');
 await expect(page.locator('#policy-incidents-rows td')).toHaveText(['1','0','Нет данных','0','0','1']);
 await page.locator('#device-search').fill('');
 const filter=page.locator('#device-filter');await filter.selectOption('attention');
 await expect(rows).toHaveCount(0);await expect(page.locator('#devices-status')).toContainText('0 из 3.');
 await expect(page.locator('#policy-incidents-rows td')).toHaveText(['3','0','Нет данных','0','0','3']);
 await filter.selectOption('all');await expect(rows).toHaveCount(3);
 expect(payloads).toEqual([{after:'',includeReportExpiry:true},{after:''}]);
 deny=true;await page.locator('#refresh-devices').click();await expect(page.locator('#device-rows')).toBeEmpty();
 await expect(page.locator('#policy-incidents')).toBeHidden();await expect(page.locator('#policy-incidents-rows')).toBeEmpty();
 await expect.poll(()=>payloads.length).toBe(3);expect(payloads.at(-1)).toEqual({after:'',includeReportExpiry:true});
});

test('policy incidence groups use observed denominators across an attention filter on a phone',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:360,height:800});let reads=0;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.devices.list')return route.continue();
  reads++;
  const now=1800000000000;
  const row=(device,policyRevision,state,outcome)=>({device,policyRevision,desiredRevision:0,
   ...(state==='reported'?{reportValidUntilMs:now+120000}:{}),
   report:outcome?{state,policyRevision:state==='historical'?1:policyRevision,activePolicyRevision:outcome==='rolled_back'?0:policyRevision,outcome,receivedAtMs:now-1000}:{state,activePolicyRevision:0}});
  return route.fulfill({json:{reportExpiry:true,observedAtMs:now,next:'',devices:[
   row('a-one',9,'reported','degraded'),row('a-two',9,'reported','committed'),row('b-one',9,'historical','rolled_back'),
   row('c-one',8,'awaiting_report'),row('d-one',0,'not_issued')]}});
 });
 await page.goto(origin);const summary=page.locator('#policy-incidents-title');
 await expect(summary).toHaveText('Проблемы применения: 1 из 2 устройств с актуальным отчётом');
 await summary.click();const groups=page.locator('#policy-incidents-rows tr');
 await expect(groups).toHaveCount(2);
 expect(await groups.nth(0).locator('th,td').allTextContents()).toEqual(['9','3','2','1','1','0','0']);
 expect(await groups.nth(1).locator('th,td').allTextContents()).toEqual(['8','1','0','Нет данных','0','1','0']);
 await expect(page.locator('#policy-incidents-scope')).toContainText('Выдана политика: 4. Без выданной политики: 1.');
 const filter=page.getByLabel('Показать',{exact:true});await filter.selectOption('attention');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);await expect(summary).toContainText('1 из 2');
 await page.locator('#device-search').fill('c-one');await expect(summary).toContainText('актуальных отчётов нет');
 await expect(groups).toHaveCount(1);await expect(groups).toContainText('Нет данных');
 await page.locator('#device-search').fill('');await filter.selectOption('all');
 await page.getByRole('button',{name:'Избранное для a-two',exact:true}).click();await favoritesOnly(page).check();
 await expect(summary).toContainText('0 из 1');await expect(groups).toHaveCount(1);
 await filter.selectOption('attention');await expect(page.locator('#device-rows tr:visible')).toHaveCount(0);
 await expect(summary).toContainText('0 из 1');await expect(groups).toHaveCount(1);
 await favoritesOnly(page).uncheck();await expect(page.locator('#device-rows tr:visible')).toHaveCount(1);
 await expect(summary).toContainText('1 из 2');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);expect(reads).toBe(1);
});

const compareBuildsButton=page=>page.getByRole('button',{name:'Сравнить сборки и ревизии',exact:true});
async function openBuildComparison(page){
 await page.goto(origin);
 await page.locator('#build-incidents > summary').click();
 await expect(page.locator('#build-incidents-scope')).toBeVisible();
}
test('mobile build comparison keeps the full baseline and separates stale unknown and missing reports',async({page,request})=>{
 await reset(request,{devicePages:true,runtime:'recent'});
 await page.setViewportSize({width:360,height:800});
 const reads=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.runtime.get')return route.continue();
  reads.push(op.payload);
  const id=op.payload.id;
  const response=await route.fetch(),view=await response.json();
  const index=Number(id.slice(-2));
  if(index===9)return route.fulfill({json:{device:id,observedAtMs:view.observedAtMs,state:'none'}});
  view.report.build=index<5?81:74;
  view.report.phase=['online','recovering','blocked','no_network','unknown','starting','off','online','recovering'][index];
  if(view.report.phase==='off')view.report.engineActive=false;
  if(index===8){
   view.state='stale';
   view.report.sampledAtMs=view.report.receivedAtMs=view.observedAtMs-180000;
  }
  return route.fulfill({response,json:view});
 });
 await openBuildComparison(page);
 await page.locator('#device-search').fill('device-0');
 await page.locator('#device-filter').selectOption('attention');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(0);
 await expect(page.locator('#build-incidents-scope')).toContainText('10.');
 expect(reads).toEqual([]);
 await compareBuildsButton(page).click();
 const rows=page.locator('#build-incidents-rows tr');
 await expect(rows).toHaveCount(2);
 expect(await rows.nth(0).locator('th,td').allTextContents()).toEqual(['81','5','4','2','1','1','0']);
 expect(await rows.nth(1).locator('th,td').allTextContents()).toEqual(['74','4','3','0','0','0','1']);
 await expect(page.locator('#build-incidents-status')).toHaveText('Блокировка или восстановление VPN: 2 из 7 устройств с известным статусом. Устаревших отчётов: 1. Без отчёта: 1.');
 expect(reads).toEqual(Array.from({length:10},(_,i)=>({id:'device-0'+i})));
 const region=page.getByRole('region',{name:'Состояние VPN по сборкам'});
 await region.focus();await expect(region).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
 expect(state.calls.every(name=>['configuration.devices.list','configuration.runtime.get'].includes(name))).toBe(true);
 await page.locator('#device-search').fill('device-01');
 await expect(rows).toHaveCount(0);await expect(page.locator('#build-incidents-status')).toBeEmpty();
});
test('mobile VPN revisions use each listed issue and the same reads as the build comparison',async({page,request})=>{
 await reset(request,{runtime:'recent'});
 await page.setViewportSize({width:360,height:800});
 const samples=[
  [25,25,'online'],[25,25,'blocked'],[25,25,'no_network'],[25,25,'unknown'],
  [25,23,'blocked'],[25,0,'blocked'],[25,23,'recovering','stale'],[25],
  [23,23,'recovering'],[23,25,'blocked'],[7],[0,0,'off']
 ];
 const devices=samples.map(([policyRevision],index)=>({
  device:'target-'+String(index).padStart(2,'0'),policyRevision,desiredRevision:7,
  report:{state:policyRevision?'awaiting_report':'not_issued',activePolicyRevision:0}
 }));
 const reads=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.devices.list')return route.fulfill({json:{reportExpiry:true,observedAtMs:1800000000000,next:'',devices}});
  if(op.action!=='configuration.runtime.get')return route.continue();
  reads.push(op.payload);
  const [,policyRevision,phase,state]=samples[Number(op.payload.id.slice(-2))];
  if(!phase)return route.fulfill({json:{device:op.payload.id,observedAtMs:1800000000000,state:'none'}});
  const response=await route.fetch(),view=await response.json();
  Object.assign(view.report,{policyRevision,phase,engineActive:phase!=='off'});
  if(state==='stale'){
   view.state=state;
   view.report.sampledAtMs=view.report.receivedAtMs=view.observedAtMs-180000;
  }
  return route.fulfill({response,json:view});
 });
 await openBuildComparison(page);
 await page.locator('#device-filter').selectOption('attention');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(0);
 const button=compareBuildsButton(page),rows=page.locator('#revision-incidents-rows tr'),status=page.locator('#revision-incidents-status');
 await button.click();
 await expect(rows).toHaveCount(4);
 await expect(rows.nth(0).locator('th,td')).toHaveText(['25','8','3','1','1','1','1','1','1','1']);
 await expect(rows.nth(1).locator('th,td')).toHaveText(['23','2','1','1','0','0','1','0','0','0']);
 await expect(rows.nth(2).locator('th,td')).toHaveText(['7','1','0','Нет данных','Нет данных','0','0','0','0','1']);
 await expect(rows.nth(3).locator('th,td')).toHaveText(['Нет выдачи','1','0','Нет данных','Нет данных','0','0','1','0','0']);
 await expect(status).toContainText('Охват по выданным политикам: 4 из 11.');
 await expect(status).toContainText('2 из 4 устройств с известным статусом.');
 await expect(status).toContainText('Без выдачи в списке: 1.');
 await expect(page.locator('#build-incidents-rows td')).toHaveText(['10','8','5','1','1','1']);
 expect(reads).toEqual(devices.map(({device})=>({id:device})));
 const panel=page.locator('#revision-incidents-view');
 await expect(panel).not.toContainText('target-');
 await expect(panel).toContainText('Одинаковые номера могут означать разные политики.');
 const region=page.getByRole('region',{name:'Состояние VPN по номерам выдачи'});
 await region.focus();await expect(region).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#device-search').fill('target-11');
 await expect(panel).toBeHidden();await expect(rows).toHaveCount(0);await expect(status).toBeEmpty();
 await button.click();await expect(status).toContainText('В выборке нет устройств с выданной политикой.');
 await expect(rows).toHaveCount(1);await expect(rows.locator('th')).toHaveText('Нет выдачи');
 expect(reads.slice(devices.length)).toEqual([{id:'target-11'}]);
});
test('build comparison limits the sample and reads only matching favorites without background work',async({page,request})=>{
 await reset(request,{devicePages:true,runtime:'recent'});
 const reads=[];
 page.on('request',req=>{
  if(!req.url().endsWith('/control/action'))return;
  const op=req.postDataJSON();
  if(op.action==='configuration.runtime.get')reads.push(op.payload.id);
 });
 await openBuildComparison(page);
 const button=compareBuildsButton(page),rows=page.locator('#build-incidents-rows');
 await expect(button).toBeEnabled();
 await expect(page.locator('#build-incidents-scope')).toContainText('32.');
 await page.getByRole('button',{name:'Ещё устройства'}).click();
 await expect(button).toBeDisabled();
 await expect(page.locator('#build-incidents-scope')).toContainText('до 32');
 await page.getByRole('button',{name:'Избранное для device-a',exact:true}).click();
 await favoritesOnly(page).check();
 await page.locator('#device-filter').selectOption('attention');
 await expect(page.locator('#device-rows tr:visible')).toHaveCount(0);
 await expect(page.locator('#build-incidents-scope')).toContainText('1. Фильтр проблем применения не сужает выборку.');
 await expect(button).toBeEnabled();expect(reads).toEqual([]);
 await button.click();
 await expect(rows.locator('th')).toHaveText('74');
 expect(reads).toEqual(['device-a']);
 await page.locator('#build-incidents > summary').click();
 await expect(rows).toBeEmpty();
 await page.locator('#build-incidents > summary').click();
 await expect(page.locator('#build-incidents-view')).toBeHidden();
 await page.locator('#device-filter').selectOption('all');await expect(favoritesOnly(page)).toBeChecked();
 await page.getByRole('button',{name:'Избранное для device-a',exact:true}).click();
 await expect(page.locator('#build-incidents')).toBeHidden();
 expect(reads).toEqual(['device-a']);
});
test('build comparison ages reports at the original deadline without inventing healthy devices',async({page,request})=>{
 await reset(request,{runtime:'recent'});
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
 await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 let reads=0;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.runtime.get')return route.continue();
  reads++;
  const response=await route.fetch(),view=await response.json();
  view.report.phase='blocked';
  view.report.receivedAtMs=view.observedAtMs-170000;
  view.report.sampledAtMs=view.observedAtMs-175000;
  return route.fulfill({response,json:view});
 });
 await openBuildComparison(page);
 await compareBuildsButton(page).click();
 const status=page.locator('#build-incidents-status'),cells=page.locator('#build-incidents-rows td');
 await expect(status).toContainText('1 из 1');
 const revision=page.locator('#revision-incidents-rows td'),coverage=page.locator('#revision-incidents-status');
 await expect(coverage).toContainText('Охват по выданным политикам: 1 из 1.');
 await page.clock.fastForward(4999);await expect(status).toContainText('1 из 1');
 await expect(revision).toHaveText(['1','1','1','0','0','0','0','0','0']);
 await page.clock.fastForward(1);await expect(status).toContainText('Актуальных данных о состоянии VPN нет.');
 await expect(coverage).toContainText('Охват по выданным политикам: 0 из 1.');
 const expired=['1','0','Нет данных','Нет данных','0','0','0','1','0'];
 await expect(revision).toHaveText(expired);
 await expect(cells).toHaveText(['1','0','Нет данных','Нет данных','0','1']);
 await page.clock.setSystemTime(new Date('2027-01-01T11:59:00Z'));
 await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
 await expect(revision).toHaveText(expired);
 await expect(cells).toHaveText(['1','0','Нет данных','Нет данных','0','1']);
 expect(reads).toBe(1);
});
test('an absent runtime report stays unknown and session expiry clears a previously visible build',async({page,request})=>{
 await reset(request,{runtime:'none'});
 await openBuildComparison(page);
 const button=compareBuildsButton(page),status=page.locator('#build-incidents-status');
 await button.click();
 await expect(status).toContainText('Актуальных данных о состоянии VPN нет.');
 await expect(status).toContainText('Без отчёта: 1.');
 await expect(page.locator('#build-incidents-view')).toBeHidden();
 const revision=page.locator('#revision-incidents-rows');
 await expect(revision.locator('td')).toHaveText(['1','0','Нет данных','Нет данных','0','0','0','0','1']);
 await request.post(origin+'/fixture/runtime-update',{data:{device:'device-a',phase:'recovering'}});
 await button.click();await expect(status).toContainText('1 из 1');
 await expect(revision.locator('td')).toHaveText(['1','1','1','0','0','0','0','0','0']);
 await request.post(origin+'/fixture/expire',{data:{}});
 await button.click();await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#build-incidents-rows')).toBeEmpty();
 await expect(revision).toBeEmpty();await expect(page.locator('#revision-incidents-status')).toBeEmpty();
 await expect(status).toBeEmpty();
});
test('build comparison drops partial or malformed results and erases reports on lost authority',async({page,request})=>{
 await reset(request,{runtime:'recent',devicePages:true});
 let fault='';
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.runtime.get'||op.payload.id!=='device-01')return route.continue();
  if(fault==='unavailable')return route.fulfill({status:503,json:{}});
  if(fault==='denied')return route.fulfill({status:403,json:{}});
  const response=await route.fetch(),view=await response.json();
  if(fault==='foreign')view.device='device-00';
  if(fault==='extra')view.report.extra='synthetic-hidden';
  if(fault==='stale')view.state='stale';
  if(fault==='unsafe-revision')view.report.policyRevision=Number.MAX_SAFE_INTEGER+1;
  if(fault==='unbound-online')view.report.policyRevision=0;
  if(fault==='build')view.report.build=2100000001;
  return route.fulfill({response,json:view});
 });
 await openBuildComparison(page);
 await page.locator('#device-search').fill('device-0');
 const button=compareBuildsButton(page),rows=page.locator('#build-incidents-rows'),status=page.locator('#build-incidents-status');
 await button.click();await expect(rows.locator('th')).toHaveText('74');
 for(fault of ['foreign','extra','stale','build','unsafe-revision','unbound-online','unavailable']){
  await button.click();
  await expect(status).toContainText(fault==='unavailable'?'Не удалось получить всю выборку':'некорректный отчёт');
  await expect(page.locator('#revision-incidents-rows')).toBeEmpty();
  await expect(page.locator('#revision-incidents-status')).toBeEmpty();
  await expect(page.locator('#revision-incidents-view')).toBeHidden();
  await expect(rows).toBeEmpty();await expect(page.locator('#build-incidents-view')).toBeHidden();
  await expect(page.locator('body')).not.toContainText('synthetic-hidden');
 }
 fault='denied';await button.click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(rows).toBeEmpty();await expect(status).toBeEmpty();
 await expect(page.locator('#build-incidents-scope')).toBeEmpty();
 await expect(page.locator('#device-rows')).toBeEmpty();
});
test('a changed sample and the shared deadline stop unfinished build comparison reads',async({page,request})=>{
 await reset(request,{runtime:'recent',devicePages:true});
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
 await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 await openBuildComparison(page);
 const button=compareBuildsButton(page),status=page.locator('#build-incidents-status');
 for(const scenario of ['filter','deadline']){
  let signalStarted,release,reads=0;
  const started=new Promise(resolve=>{signalStarted=resolve;});
  const gate=new Promise(resolve=>{release=resolve;});
  const hold=async route=>{
   if(route.request().postDataJSON().action!=='configuration.runtime.get')return route.continue();
   reads++;
   const response=await route.fetch();
   signalStarted();await gate;
   try{await route.fulfill({response});}catch{/* The browser cancelled its fetch. */}
  };
  await page.route('**/control/action',hold);
  try{
   await button.click();await started;
   if(scenario==='filter'){
    await page.locator('#device-search').fill('device-0');
    await expect(status).toBeEmpty();
   }else{
    await page.clock.fastForward(15000);
    await expect(status).toContainText('Не удалось получить всю выборку');
   }
   await expect(button).toBeEnabled();
  }finally{release();await page.unroute('**/control/action',hold);}
  await expect(page.locator('#revision-incidents-rows')).toBeEmpty();
  await expect(page.locator('#revision-incidents-status')).toBeEmpty();
  await expect(page.locator('#build-incidents-rows')).toBeEmpty();
  expect(reads).toBe(1);
 }
});
