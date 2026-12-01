import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='support.archive.request';
const purpose='diagnostic.archive.upload.v1';
const commandId='I'.repeat(42)+'A';
const field=(page,name)=>page.locator('#device-support-archive'+(name?'-'+name:''));

function pending(device,requestedAtMs,ttl){
 return {schemaVersion:1,action:purpose,targetDevice:device,commandId,state:'pending',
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
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportStatusActions:true,
  supportArchiveActions:enabled,reauthentication}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await select(page,'device-a');
 if(enabled)await field(page).locator('summary').click();
}
async function requestArchive(page){
 await field(page,'confirm').check();
 await field(page,'request').click();
}

test('archive request stays hidden without the authenticated capability',async({page,request})=>{
 const seen=[];
 await intercept(page,(route,body)=>{seen.push(body);return route.fulfill({status:403,json:{}});});
 await open(page,request,false);
 await expect(page.locator('#device-support-status')).toBeVisible();
 await expect(field(page)).toBeHidden();
 await expect(field(page,'request')).toBeDisabled();
 expect(seen).toEqual([]);
});

test('archive request uses exact canonical bytes for the confirmed device',async({page,request})=>{
 const seen=[],time=Date.now()-1000;
 await intercept(page,(route,body)=>{
  seen.push(route.request().postData());
  return route.fulfill({json:pending(body.payload.targetDevice,time,body.payload.ttlSeconds)});
 });
 await open(page,request);
 await expect(field(page,'device')).toHaveText('device-a');
 await expect(field(page,'request')).toBeDisabled();
 await field(page,'confirm').check();
 await field(page,'duration').selectOption('900');
 await expect(field(page,'confirm')).not.toBeChecked();
 await expect(field(page,'request')).toBeDisabled();
 await requestArchive(page);
 await expect(field(page,'metadata')).toHaveText(/Для отправки архива нужно подтверждение на устройстве/);
 await expect(field(page,'expires-at')).toHaveAttribute('datetime',new Date(time+900000).toISOString());
 expect(seen).toHaveLength(1);
 const parsed=JSON.parse(seen[0]);
 expect(parsed.requestId).toMatch(/^[A-Za-z0-9_-]{24,128}$/);
 expect(seen[0]).toEqual(JSON.stringify({action,payload:{action:purpose,schemaVersion:1,
  targetDevice:'device-a',ttlSeconds:900},requestId:parsed.requestId,version:1}));
 expect(await field(page).evaluate(element=>element.scrollWidth<=element.clientWidth+1)).toBe(true);
});

test('archive request waits for fresh login and retries exactly once by choice',async({page,request})=>{
 const seen=[];
 await intercept(page,(route,body)=>{
  seen.push(route.request().postData());
  if(seen.length===1)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({json:pending(body.payload.targetDevice,Date.now()-1000,body.payload.ttlSeconds)});
 });
 await open(page,request,true,true);
 await requestArchive(page);
 await expect(field(page,'notice')).toHaveText('Подтвердите вход и повторите запрос.');
 await expect(field(page,'retry')).toBeDisabled();
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 await expect(field(page,'retry')).toBeEnabled();
 expect(seen).toHaveLength(1);
 await field(page,'retry').click();
 await expect(field(page,'metadata')).toBeVisible();
 expect(seen).toEqual([seen[0],seen[0]]);
});

test('archive request discards late responses and substituted content',async({page,request})=>{
 const seen=[];
 let enter,release,finish;
 const entered=new Promise(resolve=>{enter=resolve;});
 const held=new Promise(resolve=>{release=resolve;});
 const finished=new Promise(resolve=>{finish=resolve;});
 await intercept(page,async(route,body)=>{
  seen.push(body.payload.targetDevice);
  if(seen.length===1){
   enter();
   try{
    await held;
    await route.fulfill({json:pending('device-a',Date.now()-1000,300)}).catch(()=>{});
   }finally{finish();}
   return;
  }
  return route.fulfill({json:{...pending('device-b',Date.now()-1000,300),download:'synthetic forbidden content'}});
 });
 await open(page,request);
 await requestArchive(page);
 await entered;
 try{await select(page,'device-b');}finally{release();}
 await finished;
 await field(page).locator('summary').click();
 await expect(field(page,'device')).toHaveText('device-b');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'retry')).toBeHidden();
 await requestArchive(page);
 await expect(field(page,'notice')).toHaveText('Ответ не соответствует выбранному устройству или запросу.');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page)).not.toContainText('synthetic forbidden content');
 expect(seen).toEqual(['device-a','device-b']);
});
