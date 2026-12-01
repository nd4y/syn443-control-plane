import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='support.reconnect.suggest';
const purpose='runtime.reconnect.suggest.v1';
const commandId='I'.repeat(42)+'A';
const field=(page,name)=>page.locator('#device-support-reconnect'+(name?'-'+name:''));

function reply(device,requestedAtMs,ttl){
 return {schemaVersion:1,action:purpose,targetDevice:device,commandId,state:'requested',
  requestedAtMs,expiresAtMs:requestedAtMs+ttl*1000};
}

async function intercept(page,handler){
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  return body?.action===action?handler(route,body):route.continue();
 });
}

async function select(page,device){
 await page.locator('#inventory-device').fill(device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}

async function open(page,request,enabled=true,reauthentication=false){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportStatusActions:true,supportReconnectActions:enabled,reauthentication}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await select(page,'device-a');
 if(enabled)await field(page).locator('summary').click();
}

test('reconnect suggestion stays hidden without the trusted session capability',async({page,request})=>{
 const seen=[];
 await intercept(page,(route,body)=>{seen.push(body);return route.fulfill({status:403,json:{}});});
 await open(page,request,false);
 await expect(page.locator('#device-support-status')).toBeVisible();
 await expect(field(page)).toBeHidden();
 await expect(field(page,'request')).toBeDisabled();
 expect(seen).toEqual([]);
});

test('device reconnect suggests only the confirmed target and bounded lifetime',async({page,request})=>{
 const seen=[],from=Date.now()-10000;
 await intercept(page,(route,body)=>{
  seen.push(body);
  return route.fulfill({json:reply(body.payload.targetDevice,from,body.payload.ttlSeconds)});
 });
 await open(page,request);
 await expect(field(page,'device')).toHaveText('device-a');
 await expect(page.getByRole('combobox',{name:'Срок предложения'})).toHaveCount(1);
 const send=page.getByRole('button',{name:'Отправить предложение',exact:true});
 await expect(send).toBeDisabled();
 const confirm=page.getByRole('checkbox',{name:'Подтверждаю отправку предложения'});
 await confirm.check();
 await field(page,'duration').selectOption('600');
 await expect(confirm).not.toBeChecked();
 await expect(send).toBeDisabled();
 expect(seen).toEqual([]);
 await confirm.focus();
 await confirm.press('Space');
 await send.focus();
 await send.press('Enter');
 await expect(field(page,'state')).toHaveText('Предложение создано. Пользователь ещё не ответил.');
 await expect(field(page,'expires-at')).toHaveAttribute('datetime',new Date(from+600000).toISOString());
 await expect(confirm).not.toBeChecked();
 await expect(field(page,'notice')).toHaveAttribute('role','status');
 expect(seen).toEqual([{version:1,action,requestId:expect.stringMatching(/^[A-Za-z0-9_-]{24,128}$/),
  payload:{schemaVersion:1,action:purpose,targetDevice:'device-a',ttlSeconds:600}}]);
 expect(await field(page).evaluate(element=>element.scrollWidth<=element.clientWidth+1)).toBe(true);
});

test('device reconnect waits for strong login and retries the exact suggestion',async({page,request})=>{
 const seen=[];
 await intercept(page,(route,body)=>{
  seen.push(route.request().postData());
  if(seen.length===1)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({json:reply(body.payload.targetDevice,Date.now()-1000,body.payload.ttlSeconds)});
 });
 await open(page,request,true,true);
 await field(page,'confirm').check();
 await field(page,'request').click();
 await expect(field(page,'notice')).toHaveText('Подтвердите вход и повторите отправку.');
 await expect(field(page,'retry')).toBeDisabled();
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 await expect(field(page,'retry')).toBeEnabled();
 expect(seen).toHaveLength(1);
 await field(page,'retry').click();
 await expect(field(page,'metadata')).toBeVisible();
 expect(seen).toHaveLength(2);
 expect(seen[1]).toBe(seen[0]);
});

test('device reconnect discards the previous device and substituted metadata',async({page,request})=>{
 const seen=[];
 let entered,release,finished;
 const held=new Promise(resolve=>{entered=resolve;});
 const gate=new Promise(resolve=>{release=resolve;});
 const settled=new Promise(resolve=>{finished=resolve;});
 await intercept(page,async(route,body)=>{
  seen.push(body.payload.targetDevice);
  if(seen.length===1){
   entered();
   try{
    await gate;
    await route.fulfill({json:reply('device-a',Date.now()-1000,300)}).catch(()=>{});
   }finally{finished();}
   return;
  }
  if(seen.length===2)return route.fulfill({json:{...reply('device-a',Date.now()-1000,300),note:'synthetic hostile remote text'}});
  return route.fulfill({status:401,json:{}});
 });
 await open(page,request);
 await field(page,'confirm').check();
 await field(page,'request').click();
 await held;
 try{await select(page,'device-b');}finally{release();}
 await settled;
 await field(page).locator('summary').click();
 await expect(field(page,'device')).toHaveText('device-b');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'retry')).toBeHidden();
 await field(page,'confirm').check();
 await field(page,'request').click();
 await expect(field(page,'notice')).toHaveText('Ответ не соответствует предложению или выбранному устройству.');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page)).not.toContainText('synthetic hostile remote text');
 expect(seen).toEqual(['device-a','device-b']);
 await field(page,'retry').click();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'retry')).toBeHidden();
 expect(seen).toEqual(['device-a','device-b','device-b']);
});
