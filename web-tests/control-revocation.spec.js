import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='configuration.revocation.get';
const observedAtMs=1790000000000;
const clockHeaders={Date:new Date(observedAtMs).toUTCString()};
const respond=(route,json,status=200)=>route.fulfill({status,headers:clockHeaders,json});
const result=(device,netbirdPeer='confirmed',controlAccess='revoked')=>({
 device,controlAccess,netbirdPeer,proxyRevocation:'unsupported',observedAtMs
});
const field=(page,key)=>page.locator('#device-revocation-'+key);
async function open(page,request){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.goto(origin);
 await expect(page.locator('#inventory-device')).toBeEnabled();
}
async function cleared(page){
 await expect(field(page,'view')).toBeHidden();
 for(const key of ['id','access','peer','time'])await expect(field(page,key)).toBeEmpty();
 await expect(field(page,'time')).not.toHaveAttribute('datetime',/.+/);
}

test('mobile revocation lookup works without an active device card',async({page,request})=>{
 const id='retired-'+'D'.repeat(56),reads=[],cards=[];
 await page.setViewportSize({width:320,height:800});
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body.action==='configuration.inventory.get'){cards.push(body.payload.id);return route.fulfill({status:404,json:{}});}
  if(body.action!==action)return route.continue();
  reads.push(body);
  return respond(route,result(id));
 });
 await open(page,request);
 const input=page.locator('#inventory-device'),read=page.getByRole('button',{name:'Статус доступа',exact:true});
 const primary=page.getByRole('button',{name:'Открыть карточку',exact:true});
 const a=await primary.boundingBox(),b=await read.boundingBox();
 expect(a.y).toBe(b.y);
 expect(a.x+a.width).toBeLessThanOrEqual(b.x);
 expect(b.x+b.width).toBeLessThanOrEqual(320);
 expect(Math.min(a.height,b.height)).toBeGreaterThanOrEqual(48);
 await input.fill('invalid id');await read.click();
 await expect(field(page,'notice')).toContainText('Введите ID устройства');
 await input.fill(id);await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toContainText('Карточка недоступна');
 await expect(page.locator('#inventory-view')).toBeHidden();
 expect(reads).toEqual([]);
 await read.click();
 await expect(field(page,'view')).toBeVisible();
 expect(cards).toEqual([id]);
 expect(reads).toEqual([{version:1,action,requestId:expect.any(String),payload:{id}}]);
 await expect(field(page,'id')).toHaveText(id);
 await expect(field(page,'access')).toHaveText('Отозвана');
 await expect(field(page,'peer')).toHaveText('Отзыв пира подтверждён.');
 await expect(field(page,'time')).toHaveAttribute('datetime',new Date(observedAtMs).toISOString());
 await expect(field(page,'view')).toContainText('не поддерживает отзыв выданных внешних профилей');
 await expect(field(page,'view')).toContainText('не подтверждает завершение всех сессий или отключение VPN');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 await page.evaluate(()=>{location.hash='#sources-title';});
 await expect(page.locator('#source-revocation-note')).toBeVisible();
 await expect(page.locator('#source-revocation-note')).toContainText('Отключение источника, отзыв подписки и удаление настроек в панели');
 await expect(page.locator('#source-revocation-note')).toContainText('отзовите профили у провайдера');
 await cleared(page);
});

async function signInAgain(page,expected){
 const logins=[];
 await page.route('**/login',route=>{
  logins.push(route.request().postDataJSON());
  return route.fulfill({json:{url:origin+'/fixture/id/protocol/openid-connect/auth?synthetic=1'}});
 });
 await page.locator('#login').click();
 await expect(page.getByRole('heading',{name:'Synthetic identity provider'})).toBeVisible();
 expect(logins).toEqual([expected]);
 // Mirror the callback's return target using only the verified login payload.
 await page.goto(origin+'/'+(logins[0].device?'#device='+logins[0].device:''));
 await expect(page.locator('#workspace')).toBeVisible();
}

test('revoked linked inventory denial clears the login target and allows an explicit status lookup',async({page,request})=>{
 const id='revoked-device',cards=[],reads=[];
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:320,height:800});
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  // Let the console fixture itself reject this inactive inventory ID with 403.
  if(body.action==='configuration.inventory.get')cards.push(body.payload.id);
  if(body.action!==action)return route.continue();
  reads.push(body.payload);
  return respond(route,result(id));
 });
 const denied=page.waitForResponse(response=>response.url()===origin+'/control/action'&&
  response.request().postDataJSON().action==='configuration.inventory.get');
 await page.goto(origin+'/#device='+id);
 expect((await denied).status()).toBe(403);
 await expect(page).toHaveURL(origin+'/#inventory-title');
 await expect(page.locator('#status')).toHaveText('Карточка недоступна. После входа введите ID и нажмите «Статус доступа».');
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#inventory-device')).toHaveValue('');
 await cleared(page);
 expect(cards).toEqual([id]);
 expect(reads).toEqual([]);
 await signInAgain(page,{});
 const input=page.locator('#inventory-device');
 await expect(field(page,'read')).toBeEnabled();
 await expect(input).toBeEnabled();
 await expect(input).toHaveValue('');
 await expect(page.locator('#inventory-view')).toBeHidden();
 expect(cards).toEqual([id]);
 expect(reads).toEqual([]);
 await input.fill(id);
 await page.getByRole('button',{name:'Статус доступа',exact:true}).click();
 await expect(field(page,'id')).toHaveText(id);
 await expect(field(page,'access')).toHaveText('Отозвана');
 await expect(field(page,'peer')).toHaveText('Отзыв пира подтверждён.');
 await expect(field(page,'view')).toBeVisible();
 await expect(page.locator('#inventory-view')).toBeHidden();
 expect(reads).toEqual([{id}]);
 expect(cards).toEqual([id]);
});

test('expired linked inventory preserves its login target and reopens the authorized card',async({page,request})=>{
 const id='device-a',cards=[],reads=[];
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:390,height:844});
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body.action===action)reads.push(body.payload);
  if(body.action==='configuration.inventory.get'){
   cards.push(body.payload.id);
   if(cards.length===1)return route.fulfill({status:401,json:{}});
  }
  return route.continue();
 });
 await page.goto(origin+'/#device='+id);
 await expect(page.locator('#status')).toContainText('Сессия завершена');
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page).toHaveURL(origin+'/#device='+id);
 expect(cards).toEqual([id]);
 await signInAgain(page,{device:id});
 await expect(page).toHaveURL(origin+'/#device='+id);
 await expect(page.locator('#inventory-device')).toHaveValue(id);
 await expect(page.locator('#inventory-view')).toBeVisible();
 await expect(page.locator('#inventory-issued')).toHaveText('Версия 23');
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await cleared(page);
 expect(cards).toEqual([id,id]);
 expect(reads).toEqual([]);
});

test('revocation distinguishes every NetBird state and rejects malformed replies',async({page,request})=>{
 let reply,calls=0;
 await page.route('**/control/action',route=>{
  if(route.request().postDataJSON().action!==action)return route.continue();
  calls++;
  return respond(route,reply);
 });
 await open(page,request);
 await page.locator('#inventory-device').fill('device-a');
 const read=field(page,'read');
 for(const [state,label] of [
  ['untracked','Нет сведений об операциях с пиром.'],
  ['never_issued','В учтённых операциях пир не был зарегистрирован.'],
  ['managed','Пир зарегистрирован.'],
  ['pending','Операция с пиром ещё не подтверждена.'],
  ['blocked','Операция с пиром заблокирована. Требуется проверка администратора.'],
  ['confirmed','Отзыв пира подтверждён.']
 ]){
  reply=result('device-a',state,state==='managed'?'active':'revoked');
  await read.click();
  await expect(field(page,'peer')).toHaveText(label);
  await expect(field(page,'access')).toHaveText(state==='managed'?'Активна':'Отозвана');
 }
 for(const invalid of [{device:'device-b'},{controlAccess:'active_session'},{netbirdPeer:'__proto__'},
  {controlAccess:'revoked',netbirdPeer:'managed'},
  {netbirdPeer:['managed']},{proxyRevocation:'confirmed'},{proxyRevocation:undefined},{observedAtMs:0},
  {observedAtMs:1.5},{observedAtMs:String(observedAtMs)},{observedAtMs:Number.MAX_SAFE_INTEGER},
  {extra:'untrusted-sensitive-value'}]){
  reply={...result('device-a'),...invalid};
  const expected=calls+1;
  await read.click();
  await expect.poll(()=>calls).toBe(expected);
  await expect(read).toBeEnabled();
  await expect(field(page,'notice')).toContainText('некорректный результат');
  await cleared(page);
  await expect(page.locator('body')).not.toContainText('untrusted-sensitive-value');
 }
});

test('NetBird registration stays distinct from connectivity across active devices and screen sizes',async({page,request})=>{
 const reads=[],expected=[],device='current-'+'a'.repeat(56);
 let reply;
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body.action!==action)return route.continue();
  reads.push(body.payload);
  return respond(route,reply);
 });
 await open(page,request);
 const input=page.locator('#inventory-device'),read=field(page,'read'),view=field(page,'view');
 await expect(input).toHaveAccessibleDescription('Выберите устройство или введите ID из приложения.');
 await expect(read).toHaveAccessibleName('Статус доступа');
 await expect(read).toHaveAccessibleDescription(/регистрацию в SYN443 и сведения о пире NetBird/);
 await expect(read).toHaveAttribute('aria-controls','device-revocation-view');
 await expect(field(page,'notice')).toHaveAttribute('role','status');
 for(const width of [320,1440]){
  await page.setViewportSize({width,height:800});
  await input.fill(device);
  await cleared(page);
  for(const [state,label] of [
   ['untracked','Нет сведений об операциях с пиром.'],
   ['never_issued','В учтённых операциях пир не был зарегистрирован.'],
   ['pending','Операция с пиром ещё не подтверждена.'],
   ['blocked','Операция с пиром заблокирована. Требуется проверка администратора.'],
   ['managed','Пир зарегистрирован.'],
   ['confirmed','Отзыв пира подтверждён.']
  ]){
   reply=result(device,state,'active');
   expected.push({id:device});
   await read.press('Enter');
   await expect(view).toBeVisible();
   await expect(view).toHaveAccessibleName('Регистрация в SYN443 и NetBird');
   await expect(field(page,'peer')).toHaveText(label);
   await expect(field(page,'id')).toHaveText(device);
   await expect(field(page,'access')).toHaveText('Активна');
   await expect(view.getByText('Текущее подключение к NetBird проверьте в приложении на устройстве.')).toBeVisible();
   expect(await view.evaluate(card=>{
    const rect=card.getBoundingClientRect();
    return document.documentElement.scrollWidth<=innerWidth&&rect.left>=0&&rect.right<=innerWidth&&
     [...card.querySelectorAll('dd,p')].every(node=>node.clientWidth>0&&
      node.scrollWidth<=node.clientWidth+1&&node.scrollHeight<=node.clientHeight+1);
   })).toBe(true);
  }
  await input.fill('another-device');
  await cleared(page);
  await expect(field(page,'notice')).toBeEmpty();
  reply=result('another-device','pending','revoked');
  expected.push({id:'another-device'});
  await read.click();
  await expect(field(page,'id')).toHaveText('another-device');
  await expect(field(page,'access')).toHaveText('Отозвана');
  await expect(field(page,'peer')).toHaveText('Операция с пиром ещё не подтверждена.');
  await expect(view).not.toContainText(device);
  expect(reads).toEqual(expected);
 }
});

test('revocation discards late reads on ID change, clear, navigation and logout',async({page,request})=>{
 // Deliberately deliver replies despite cancellation, including an old 403.
 await page.addInitScript(name=>{
  const fetchOriginal=window.fetch.bind(window);
  window.reads=[];
  window.fetch=(url,options)=>{
   if(url!=='/control/action'||JSON.parse(options.body).action!==name)return fetchOriginal(url,options);
   return new Promise(resolve=>window.reads.push({resolve,signal:options.signal}));
  };
 },action);
 await open(page,request);
 const input=page.locator('#inventory-device');
 async function hold(index){
  await field(page,'read').click();
  await page.waitForFunction(n=>window.reads.length===n,index+1);
  await expect(field(page,'read')).toBeDisabled();
 }
 const release=(index,device,status=200,stamp=observedAtMs,clock=clockHeaders,access='revoked')=>
  page.evaluate(async({index,body,status,clock})=>{
  const held=window.reads[index];
  held.resolve(new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json',...clock}}));
  await new Promise(resolve=>setTimeout(resolve,0));
  return held.signal.aborted;
 },{index,body:{...result(device,access==='active'?'managed':'confirmed',access),observedAtMs:stamp},status,clock});
 await input.fill('device-a');await hold(0);
 await input.fill('device-b');await hold(1);
 expect(await release(1,'device-b')).toBe(false);
 await expect(field(page,'id')).toHaveText('device-b');
 expect(await release(0,'device-a',403)).toBe(true);
 await expect(field(page,'id')).toHaveText('device-b');
 await expect(page.locator('#workspace')).toBeVisible();
 await hold(2);await field(page,'clear').click();
 expect(await release(2,'device-b')).toBe(true);
 await cleared(page);
 await expect(field(page,'notice')).toBeEmpty();
 await hold(3);await page.evaluate(()=>{location.hash='#sources-title';});
 await expect(page.locator('#sources-title')).toBeVisible();
 expect(await release(3,'device-b')).toBe(true);
 await cleared(page);
 await page.evaluate(()=>{location.hash='#inventory-title';});
 await page.getByRole('button',{name:'Избранное для device-a',exact:true}).click();
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 await expect(page.locator('#inventory-view')).toBeVisible();
 const favorite=page.locator('#device-rows tr[data-id="device-a"] button[aria-pressed]');
 let index=4;
 // Use in-page Response objects so a missing Date cannot be replaced by a mock server clock.
 for(const [stamp,clock,access] of [
  [observedAtMs-30001,clockHeaders,'revoked'],[observedAtMs,{},'revoked'],
  [observedAtMs,{},'active'],[observedAtMs,{Date:'invalid'},'active']
 ]){
  await hold(index);
  expect(await release(index,'device-a',200,stamp,clock,access)).toBe(false);
  await expect(field(page,'notice')).toContainText('время ответа сервера');
  await cleared(page);await reviewGone(page);
  await expect(page.locator('#inventory-view')).toBeVisible();
  await expect(favorite).toHaveAttribute('aria-pressed','true');
  index++;
 }
 await hold(index);await page.locator('#logout').click();
 await expect(page.locator('#workspace')).toBeHidden();
 expect(await release(index,'device-a')).toBe(true);
 await cleared(page);
 await expect(input).toHaveValue('');
});

test('revocation hides prior results on denied or expired sessions',async({page,request})=>{
 let status=200;
 await page.route('**/control/action',route=>{
  if(route.request().postDataJSON().action!==action)return route.continue();
  return respond(route,result('device-a'),status);
 });
 for(const denial of [401,403]){
  status=200;
  await open(page,request);
  await page.locator('#inventory-device').fill('device-a');
  await field(page,'read').click();
  await expect(field(page,'view')).toBeVisible();
  status=denial;
  await field(page,'read').click();
  await expect(page.locator('#workspace')).toBeHidden();
  await expect(page.locator('#status')).toContainText(denial===401?'Сессия завершена':'Недостаточно прав');
  await expect(page.locator('#inventory-device')).toHaveValue('');
  await cleared(page);
 }
});

const blockAction='configuration.revocation.apply';
const blocked=op=>({device:op.payload.id,requestId:op.requestId,controlAccess:'revoked',
 recordedAtMs:observedAtMs+1,proxyRevocation:'unsupported'});
const inventory=ids=>({devices:ids.map(device=>({device,policyRevision:0,desiredRevision:0,
 report:{state:'not_issued',activePolicyRevision:0}})),reportExpiry:true,next:'',observedAtMs});
async function confirmDevice(page,id){
 await page.locator('#inventory-device').fill(id);
 await field(page,'read').click();
 await field(page,'start').click();
 await expect(field(page,'review-id')).toHaveText(id);
 await expect(field(page,'confirm')).toHaveValue('');
 await expect(field(page,'apply')).toBeDisabled();
 await field(page,'confirm').fill(id);
 await expect(field(page,'apply')).toBeEnabled();
}
async function reviewGone(page){
 await expect(field(page,'start')).toBeHidden();
 await expect(field(page,'review')).toBeHidden();
 await expect(field(page,'review-id')).toBeEmpty();
 await expect(field(page,'confirm')).toHaveValue('');
 await expect(field(page,'apply')).toBeDisabled();
}

test('lost device block binds a fresh review and retires only that device on mobile',async({page,request})=>{
 const reads=[],writes=[],id='device-a';
 await page.setViewportSize({width:320,height:740});
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.devices.list')return route.fulfill({json:inventory([id,'device-b'])});
  if(op.action===action){
   reads.push(op);
   return respond(route,writes.length?result(id,'pending'):result(id,'managed','active'));
  }
  if(op.action!==blockAction)return route.continue();
  writes.push(op);
  return respond(route,blocked(op));
 });
 await open(page,request);
 const favorite=device=>page.getByRole('button',{name:'Избранное для '+device,exact:true});
 await favorite(id).click();await favorite('device-b').click();
 await page.getByRole('button',{name:'Открыть устройство '+id,exact:true}).click();
 await expect(page.locator('#inventory-view')).toBeVisible();
 await reviewGone(page);
 await field(page,'read').click();
 const start=field(page,'start'),apply=field(page,'apply'),confirm=field(page,'confirm');
 await expect(start).toHaveAccessibleName('Заблокировать устройство');
 await expect(start).toHaveAttribute('aria-expanded','false');
 await start.press('Enter');
 await expect(field(page,'heading')).toBeFocused();
 await expect(start).toHaveAttribute('aria-expanded','true');
 await expect(field(page,'review-id')).toHaveText(id);
 await expect(field(page,'effect')).toContainText('Действие необратимо');
 await expect(field(page,'review')).toContainText('Работающий VPN и кеш на устройстве могут сохраниться');
 await expect(confirm).toHaveAccessibleName('Повторите точный ID устройства');
 await expect(apply).toHaveAccessibleDescription(/device-a.*необратимо/);
 await expect(apply).toBeDisabled();
 for(const wrong of ['device','device-A','device-a ','device-b']){
  await confirm.fill(wrong);
  await expect(confirm).toHaveAttribute('aria-invalid','true');
  await expect(apply).toBeDisabled();
 }
 await confirm.fill(id);await confirm.press('Enter');
 await expect(apply).toBeEnabled();
 expect(writes).toEqual([]);
 expect(await field(page,'review').evaluate(node=>document.documentElement.scrollWidth<=innerWidth&&
  [...node.querySelectorAll('button,input,p,label')].every(el=>{
   const rect=el.getBoundingClientRect();
   return rect.left>=0&&rect.right<=innerWidth&&rect.width>0&&
    (el.tagName!=='BUTTON'||rect.height>=48)&&
    (el.tagName==='INPUT'||el.scrollWidth<=el.clientWidth+1&&el.scrollHeight<=el.clientHeight+1);
  }))).toBe(true);
 await apply.click();
 await expect(field(page,'notice')).toContainText('Доступ устройства device-a к SYN443 заблокирован');
 await expect(field(page,'notice')).toContainText('Проверьте пир NetBird отдельно');
 await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(page.locator('#inventory-meta')).toBeEmpty();
 await expect(page.locator('#inventory-runtime')).toBeEmpty();
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await expect(page.locator('#device-rows tr')).toHaveAttribute('data-id','device-b');
 await reviewGone(page);await cleared(page);
 expect(reads).toHaveLength(1);
 expect(writes).toEqual([{version:1,action:blockAction,requestId:expect.any(String),
  payload:{id,confirmDevice:id,reviewRequestId:reads[0].requestId}}]);
 expect(writes[0].requestId).not.toBe(reads[0].requestId);
 await field(page,'verify').click();
 await expect(field(page,'access')).toHaveText('Отозвана');
 await expect(field(page,'peer')).toHaveText('Операция с пиром ещё не подтверждена.');
 await reviewGone(page);
 expect(reads).toHaveLength(2);expect(writes).toHaveLength(1);
 await page.locator('#devices-disclosure > summary').click();
 await expect(favorite('device-b')).toHaveAttribute('aria-pressed','true');
 // A later explicit list refresh reintroduces the fixture ID, without inheriting its old favorite.
 await page.locator('#refresh-devices').click();
 await expect(favorite(id)).toHaveAttribute('aria-pressed','false');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('lost device review expires from the start of the lookup',async({page,request})=>{
 const id='TEST'+'X'.repeat(60),writes=[];
 let sample=observedAtMs+6000; // 1 s of HTTP date precision + 5 s in transit.
 await page.clock.install({time:new Date('2027-01-01T00:00:00Z')});
 await page.clock.pauseAt(new Date('2027-01-01T00:01:00Z'));
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action===blockAction){writes.push(op);return respond(route,blocked(op));}
  if(op.action!==action)return route.continue();
  await page.clock.fastForward(5000);
  return respond(route,{...result(id,'managed','active'),observedAtMs:sample});
 });
 await open(page,request);
 await page.setViewportSize({width:320,height:740});
 await confirmDevice(page,id);
 await field(page,'confirm').fill(id+'X');
 await expect(field(page,'apply')).toBeDisabled();
 await field(page,'confirm').fill(id);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 // The SQL audit predates the observation. Its timestamp is rounded down to seconds.
 for(const offset of [6000,950]){
  if(offset!==6000){
   sample=observedAtMs+offset;
   await confirmDevice(page,id);
  }
  await page.clock.fastForward(173999);
  await expect(field(page,'apply')).toBeEnabled();
  await page.clock.fastForward(1);
  await reviewGone(page);
  await expect(field(page,'notice')).toContainText('Три минуты истекли');
 }
 sample=observedAtMs-30000;
 await confirmDevice(page,id);
 // Conservative age is 30 s at response origin, plus 1 s precision and 5 s in transit.
 await page.clock.fastForward(143999);
 await expect(field(page,'apply')).toBeEnabled();
 await page.clock.fastForward(1);
 await reviewGone(page);
 for(const invalid of [observedAtMs-30001,observedAtMs+6001]){
  sample=invalid;
  await field(page,'read').click();
  await expect(field(page,'notice')).toContainText('время ответа сервера');
  await reviewGone(page);
 }
 expect(writes).toEqual([]);
});

test('lost device review is cleared on cancellation, target, owner and navigation changes',async({page,request})=>{
 const reads=[],writes=[],lists=[],id='device-a',owner='A'.repeat(43);
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.users.list')return route.fulfill({json:{users:[{owner}],next:'',observedAtMs}});
  if(op.action==='configuration.devices.list'){
   lists.push(op.payload);
   if(op.payload.owner)return route.fulfill({json:inventory([id])});
  }
  if(op.action===action){reads.push(op);return respond(route,writes.length?result(id,'pending'):result(id,'managed','active'));}
  if(op.action===blockAction){writes.push(op);return respond(route,blocked(op));}
  return route.continue();
 });
 await open(page,request);
 await confirmDevice(page,id);
 await field(page,'cancel').click();
 await reviewGone(page);await expect(field(page,'read')).toBeFocused();
 await confirmDevice(page,id);
 await field(page,'confirm').press('Escape');
 await reviewGone(page);
 await confirmDevice(page,id);
 await page.locator('#inventory-device').fill('device-A');
 await reviewGone(page);
 await confirmDevice(page,id);
 await page.locator('#user-picker > summary').click();await page.locator('#search-users').click();
 await page.locator('#user-rows button').click();
 await expect(page.locator('#device-owner-label')).toContainText(owner);
 await reviewGone(page);
 await page.locator('#inventory-device').fill('device-b');
 await field(page,'read').click();
 await expect(field(page,'notice')).toContainText('из списка пользователя');
 expect(reads).toHaveLength(4);
 await confirmDevice(page,id);
 await page.locator('#clear-device-owner').click();
 await expect(page.locator('#device-owner-scope')).toBeHidden();
 await reviewGone(page);
 await confirmDevice(page,id);
 await page.evaluate(()=>{location.hash='#sources-title';});
 await expect(page.locator('#sources-title')).toBeVisible();
 await reviewGone(page);
 await page.evaluate(()=>{location.hash='#inventory-title';});
 await expect(field(page,'read')).toBeVisible();
 await confirmDevice(page,id);
 await page.locator('#logout').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await reviewGone(page);await cleared(page);
 expect(writes).toEqual([]);

 // A fresh session may block a device in the selected user's list. Checking a retired
 // ID requires explicitly leaving that scope, without reading any other user's inventory.
 await open(page,request);
 await page.locator('#user-picker > summary').click();await page.locator('#search-users').click();
 await page.locator('#user-rows button').click();
 await expect(page.locator('#device-owner-label')).toContainText(owner);
 await confirmDevice(page,id);
 await field(page,'apply').click();
 const verify=field(page,'verify');
 await expect(verify).toHaveAccessibleName('Снять фильтр пользователя и проверить результат');
 await expect(page.locator('#device-owner-label')).toContainText(owner);
 await expect(page.locator('#device-rows')).toBeEmpty();
 const before=lists.length;
 await verify.click();
 await expect(field(page,'access')).toHaveText('Отозвана');
 await expect(page.locator('#device-owner-scope')).toBeHidden();
 await reviewGone(page);
 expect(lists).toHaveLength(before);expect(writes).toHaveLength(1);
 expect(reads.at(-1).payload).toEqual({id});
});

test('lost device MFA and denial never replay a write',async({page,request})=>{
 const reads=[],writes=[],id='device-a';
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action===action){reads.push(op);return respond(route,result(id,'blocked','active'));}
  if(op.action!==blockAction)return route.continue();
  writes.push(op);
  return route.fulfill({status:403,json:writes.length===1?{code:'catalog_reauthentication_required'}:{}});
 });
 await open(page,request);
 await confirmDevice(page,id);
 await field(page,'apply').click();
 await expect(page.locator('#reauthentication-title')).toBeFocused();
 await expect(field(page,'notice')).toContainText('Блокировка не подтверждена');
 await reviewGone(page);await expect(page.locator('#pending')).toBeHidden();
 // A separate read is in flight when the operator checks the new login.
 await page.evaluate(name=>{
  const original=window.fetch.bind(window);
  window.fetch=(url,options)=>{
   if(url!=='/control/action'||JSON.parse(options.body).action!==name)return original(url,options);
   window.fetch=original;
   return new Promise(resolve=>{window.priorRead={resolve,signal:options.signal};});
  };
 },action);
 await field(page,'read').click();
 await page.waitForFunction(()=>!!window.priorRead);
 let abortedBeforeReply=false;
 await page.route('**/session',async route=>{
  abortedBeforeReply=await page.evaluate(()=>window.priorRead.signal.aborted);
  await route.fulfill({json:{authenticated:true,reauthenticationAvailable:true,
   reauthenticationIssuer:origin+'/fixture/id',reauthenticationFresh:true}});
 });
 await page.locator('#reauthentication-check').click();
 await expect(page.locator('#reauthentication')).toBeHidden();
 expect(abortedBeforeReply).toBe(true);
 await page.evaluate(async({data,headers})=>{
  window.priorRead.resolve(new Response(JSON.stringify(data),{status:200,headers}));
  await new Promise(resolve=>setTimeout(resolve,0));
 },{data:result(id,'managed','active'),headers:clockHeaders});
 await reviewGone(page);await cleared(page);
 expect(reads).toHaveLength(1);expect(writes).toHaveLength(1);
 await confirmDevice(page,id);
 expect(reads).toHaveLength(2);expect(writes).toHaveLength(1);
 await field(page,'apply').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#status')).toContainText('Блокировка не подтверждена');
 expect(writes.map(write=>write.payload.reviewRequestId)).toEqual(reads.map(read=>read.requestId));
 expect(reads[0].requestId).not.toBe(reads[1].requestId);
 await expect(page.locator('#inventory-device')).toHaveValue('');
 await reviewGone(page);await cleared(page);
});

test('lost device conflict and uncertain receipts require another explicit check',async({page,request})=>{
 const id='device-a',reads=[],writes=[];
 let response,committed=false;
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action==='configuration.devices.list')return route.fulfill({json:inventory([id,'device-b'])});
  if(op.action===action){reads.push(op);return respond(route,result(id,'pending',committed?'revoked':'active'));}
  if(op.action!==blockAction)return route.continue();
  writes.push(op);
  return route.fulfill({headers:clockHeaders,...response(op)});
 });
 await open(page,request);
 await expect(page.locator('#device-rows tr')).toHaveCount(2);
 await page.locator('#inventory-device').fill(id);
 await field(page,'read').click();
 for(const [index,reply] of [
  ()=>({status:409,json:{}}),()=>({status:503,json:{}}),op=>({status:202,json:blocked(op)}),
  ...[{device:'device-b'},{requestId:'another-write'},{controlAccess:'active'},{recordedAtMs:0},
   {proxyRevocation:'confirmed'},{recordedAtMs:observedAtMs-30001},{extra:'untrusted-reply'}].map(change=>op=>({json:{...blocked(op),...change}}))
 ].entries()){
  response=reply;
  await field(page,'start').click();await field(page,'confirm').fill(id);
  await field(page,'apply').click();
  await expect(field(page,'notice')).toContainText(index===0?'Блокировка не подтверждена':'Результат блокировки неизвестен');
  await reviewGone(page);
  await expect(page.locator('body')).not.toContainText('untrusted-reply');
  await expect(page.locator('#pending')).toBeHidden();
  expect(writes).toHaveLength(index+1);expect(reads).toHaveLength(index+1);
  expect(writes[index].payload.reviewRequestId).toBe(reads[index].requestId);
  await field(page,'verify').click();
  await expect(field(page,'access')).toHaveText('Активна');
  expect(writes).toHaveLength(index+1);expect(reads).toHaveLength(index+2);
 }
 // The write reached the server but the proxy lost the acknowledgement.
 const posted=writes.length,lookups=reads.length;
 response=()=>{committed=true;return {status:503,json:{}};};
 await field(page,'start').click();await field(page,'confirm').fill(id);
 await field(page,'apply').click();
 await expect(field(page,'notice')).toContainText('Результат блокировки неизвестен');
 await reviewGone(page);
 await expect(page.locator('#device-rows tr')).toHaveCount(2);
 expect(writes).toHaveLength(posted+1);expect(reads).toHaveLength(lookups);
 await field(page,'verify').click();
 await expect(field(page,'access')).toHaveText('Отозвана');
 await reviewGone(page);
 await expect(page.locator('#device-rows tr')).toHaveCount(1);
 await expect(page.locator('#device-rows tr')).toHaveAttribute('data-id','device-b');
 expect(reads).toHaveLength(lookups+1);expect(writes).toHaveLength(posted+1);
});

test('lost device late write cannot update another visit',async({page,request})=>{
 await page.addInitScript(name=>{
  const original=window.fetch.bind(window);
  window.held=[];
  window.fetch=(url,options)=>{
   if(url!=='/control/action'||JSON.parse(options.body).action!==name)return original(url,options);
   return new Promise(resolve=>window.held.push({resolve,signal:options.signal,body:JSON.parse(options.body)}));
  };
 },blockAction);
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action===action)return respond(route,result(op.payload.id,'managed','active'));
  return route.continue();
 });
 await open(page,request);
 await page.evaluate(()=>{
  window.initialActions=['start','apply','verify'].map(key=>document.getElementById('device-revocation-'+key).onclick);
 });
 await confirmDevice(page,'device-a');
 await page.evaluate(()=>window.initialActions.forEach(invoke=>invoke()));
 await expect(field(page,'apply')).toBeEnabled();
 expect(await page.evaluate(()=>window.held.length)).toBe(0);
 await field(page,'apply').evaluate(button=>{
  const callback=button.onclick;
  button.click();button.click();callback();
 });
 await page.waitForFunction(()=>window.held.length>0);
 await expect(field(page,'read')).toBeDisabled();
 await page.evaluate(()=>{location.hash='#sources-title';});
 await expect(page.locator('#sources-title')).toBeVisible();
 await page.evaluate(()=>{location.hash='#inventory-title';});
 await expect(page.locator('#inventory-title')).toBeVisible();
 const sent=await page.evaluate(()=>window.held.map(op=>({aborted:op.signal.aborted,body:op.body})));
 expect(sent).toHaveLength(1);expect(sent[0].aborted).toBe(true);
 await page.evaluate(({response,headers})=>window.held[0].resolve(new Response(JSON.stringify(response),{status:200,headers})),
  {response:blocked(sent[0].body),headers:clockHeaders});
 await expect(field(page,'read')).toBeEnabled();
 await expect(field(page,'notice')).toBeEmpty();
 await expect(field(page,'verify')).toBeHidden();
 await cleared(page);await reviewGone(page);
 await confirmDevice(page,'device-b');
 await expect(field(page,'review-id')).toHaveText('device-b');
 await field(page,'apply').evaluate(button=>{
  const prior=button.onclick;
  window.dispatchEvent(new Event('syn443-console-session-ended'));
  prior();
 });
 await reviewGone(page);
 expect(await page.evaluate(()=>window.held.length)).toBe(1);
});
