import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='configuration.revocation.get';
const observedAtMs=1790000000000;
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
  return route.fulfill({json:result(id)});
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

test('revocation distinguishes every NetBird state and rejects malformed replies',async({page,request})=>{
 let reply,calls=0;
 await page.route('**/control/action',route=>{
  if(route.request().postDataJSON().action!==action)return route.continue();
  calls++;
  return route.fulfill({json:reply});
 });
 await open(page,request);
 await page.locator('#inventory-device').fill('device-a');
 const read=field(page,'read');
 for(const [state,label] of [
  ['untracked','Нет сведений об операциях с пиром.'],
  ['never_issued','В учтённых операциях пир не был зарегистрирован.'],
  ['managed','Пир зарегистрирован.'],
  ['pending','Ожидается подтверждение отзыва пира.'],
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
  return route.fulfill({json:reply});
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
  await expect(field(page,'peer')).toHaveText('Ожидается подтверждение отзыва пира.');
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
 const release=(index,device,status=200)=>page.evaluate(async({index,body,status})=>{
  const held=window.reads[index];
  held.resolve(new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}}));
  await new Promise(resolve=>setTimeout(resolve,0));
  return held.signal.aborted;
 },{index,body:result(device),status});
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
 await hold(4);await page.locator('#logout').click();
 await expect(page.locator('#workspace')).toBeHidden();
 expect(await release(4,'device-b')).toBe(true);
 await cleared(page);
 await expect(input).toHaveValue('');
});

test('revocation hides prior results on denied or expired sessions',async({page,request})=>{
 let status=200;
 await page.route('**/control/action',route=>{
  if(route.request().postDataJSON().action!==action)return route.continue();
  return route.fulfill({status,json:result('device-a')});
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
