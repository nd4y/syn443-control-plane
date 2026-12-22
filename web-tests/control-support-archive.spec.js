import {readFile} from 'node:fs/promises';
import {expect,test} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const action='support.archive.request';
const getAction='support.archive.get';
const purpose='diagnostic.archive.upload.v1';
const commandId='I'.repeat(42)+'A';
const field=(page,name)=>page.locator('#device-support-archive'+(name?'-'+name:''));

function pending(device,requestedAtMs,ttl){
 return {schemaVersion:1,action:purpose,targetDevice:device,commandId,state:'pending',
  requestedAtMs,expiresAtMs:requestedAtMs+ttl*1000};
}
async function intercept(page,handler,read){
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(read&&body?.action===getAction)return read(route,body);
  return body?.action===action?handler(route,body):route.continue();
 });
}
async function select(page,device){
 await page.locator('#inventory-device').fill(device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}
async function open(page,request,enabled=true,reauthentication=false,downloads=false){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true,supportStatusActions:true,
  supportArchiveActions:enabled,supportArchiveDownloads:downloads,reauthentication}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await select(page,'device-a');
 if(enabled||downloads)await field(page).locator('summary').click();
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
 await expect(field(page,'get')).toBeHidden();
 await expect(field(page,'get')).toBeDisabled();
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
 await open(page,request,true,false,true);
 await requestArchive(page);
 await entered;
 try{await select(page,'device-b');}finally{release();}
 await finished;
 await field(page).locator('summary').click();
 await expect(field(page,'device')).toHaveText('device-b');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'download-command')).toHaveValue('');
 await expect(field(page,'download')).toBeDisabled();
 await expect(field(page,'retry')).toBeHidden();
 await requestArchive(page);
 await expect(field(page,'notice')).toHaveText('Ответ не соответствует выбранному устройству или запросу.');
 await expect(field(page,'metadata')).toBeHidden();
 await expect(field(page,'download-command')).toHaveValue('');
 await expect(field(page,'download')).toBeDisabled();
 await expect(field(page)).not.toContainText('synthetic forbidden content');
 expect(seen).toEqual(['device-a','device-b']);
});

test('archive state reads the exact selected command without download authority',async({page,request})=>{
 const seen=[],requests=[],downloads=[];
 const results=[
  ['pending','Сервер ожидает архив от устройства.'],
  ['stored','Архив сохранён на сервере.'],
  ['expired','Срок запроса архива истёк.'],
 ];
 await intercept(page,(route,body)=>{
  requests.push(body);
  return route.fulfill({json:pending(body.payload.targetDevice,Date.now()-1000,body.payload.ttlSeconds)});
 },route=>{
  const state=results[seen.length]?.[0];
  seen.push(route.request().postData());
  return route.fulfill({json:{commandId,state,targetDevice:'device-a'}});
 });
 await page.route('**/control/archive/download',route=>{downloads.push(true);return route.abort();});
 await open(page,request);
 const refresh=field(page,'get');
 await expect(refresh).toHaveAccessibleName('Обновить состояние');
 await expect(refresh).toBeDisabled();
 await field(page,'download-command').fill('X'.repeat(43));
 await expect(refresh).toBeDisabled();
 await requestArchive(page);
 await expect(field(page,'download-command')).toHaveValue(commandId);
 await expect(refresh).toBeEnabled();
 expect(seen).toEqual([]);
 for(const [,label] of results){
  await refresh.click();
  await expect(field(page,'state')).toHaveText(label);
  await expect(field(page,'metadata')).toBeHidden();
  await expect(field(page,'download')).toBeHidden();
  await expect(field(page,'download')).toBeDisabled();
 }
 expect(seen).toHaveLength(3);
 expect(requests).toHaveLength(1);
 expect(downloads).toEqual([]);
 const ids=new Set();
 for(const raw of seen){
  const {requestId}=JSON.parse(raw);
  expect(requestId).toMatch(/^[A-Za-z0-9_-]{24,128}$/);
  expect(raw).toBe(JSON.stringify({action:getAction,payload:{commandId,targetDevice:'device-a'},requestId,version:1}));
  ids.add(requestId);
 }
 expect(ids.size).toBe(3);
 expect(await field(page).evaluate(element=>element.scrollWidth<=element.clientWidth+1)).toBe(true);
});

test('archive state rejects unbound or malformed replies and clears previous results',async({page,request})=>{
 const valid={commandId,state:'stored',targetDevice:'device-a'};
 const other='J'.repeat(42)+'A';
 let reply;
 await intercept(page,(route,body)=>route.fulfill({json:pending(body.payload.targetDevice,Date.now()-1000,300)}),
  route=>route.fulfill(reply));
 await open(page,request,true,false,true);
 const id=field(page,'download-command'),state=field(page,'state');
 await id.fill(commandId);
 async function success(){
  reply={json:valid};
  await field(page,'get').click();
  await expect(state).toHaveText('Архив сохранён на сервере.');
 }
 for(const bad of [
  {json:{...valid,commandId:other}},{json:{...valid,targetDevice:'device-b'}},
  {json:{...valid,state:'ready'}},{json:{...valid,state:['stored']}},{json:{...valid,state:'__proto__'}},
  {json:{commandId,state:'stored'}},{json:{...valid,download:'synthetic forbidden content'}},{status:503,json:{}},
 ]){
  await success();
  reply=bad;
  await field(page,'get').click();
  await expect(field(page,'notice')).toHaveText('Не удалось подтвердить состояние запроса архива.');
  await expect(state).toBeEmpty();
  await expect(id).toHaveValue(commandId);
  await expect(field(page)).not.toContainText('synthetic forbidden content');
 }
 await success();
 await id.fill(other);
 await expect(state).toBeEmpty();
 await id.fill(commandId);
 await success();
 await requestArchive(page);
 await expect(field(page,'metadata')).toBeVisible();
 await expect(state).toBeEmpty();
});

test('archive state ignores late replies after a card reload or a device change',async({page,request})=>{
 let hold;
 await intercept(page,route=>route.abort(),(route,body)=>hold(route,body));
 await open(page,request);
 for(const device of ['device-a','device-b']){
  let enter,release,finish;
  const entered=new Promise(resolve=>{enter=resolve;});
  const held=new Promise(resolve=>{release=resolve;});
  const finished=new Promise(resolve=>{finish=resolve;});
  hold=async(route,body)=>{
   enter();
   try{
    await held;
    await route.fulfill({json:{...body.payload,state:'stored'}}).catch(()=>{});
   }finally{finish();}
  };
  await field(page,'download-command').fill(commandId);
  await field(page,'get').click();
  await entered;
  try{
   await expect(field(page,'get')).toBeDisabled();
   await expect(field(page,'download-command')).toBeDisabled();
   if(device==='device-a'){
    await page.locator('#load-inventory').click();
    await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
   }else await select(page,device);
   await field(page).locator('summary').click();
   await expect(field(page,'device')).toHaveText(device);
   await expect(field(page,'download-command')).toHaveValue('');
   await field(page,'download-command').fill(commandId);
  }finally{release();}
  await finished;
  await expect(field(page,'get')).toBeEnabled();
  await expect(field(page,'state')).toBeEmpty();
  await expect(field(page,'notice')).toBeEmpty();
 }
});

test('archive state requires a fresh click after MFA without repeating the request',async({page,request})=>{
 const seen=[],requests=[];
 await intercept(page,(route,body)=>{requests.push(body);return route.abort();},(route,body)=>{
  seen.push(body);
  if(seen.length===1)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({json:{commandId,state:'stored',targetDevice:'device-a'}});
 });
 await open(page,request,true,true);
 await field(page,'download-command').fill(commandId);
 await field(page,'get').click();
 await expect(field(page,'notice')).toHaveText('Подтвердите вход и нажмите «Обновить состояние» ещё раз.');
 await expect(field(page,'get')).toBeDisabled();
 await expect(field(page,'state')).toBeEmpty();
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 await expect(field(page,'get')).toBeEnabled();
 await expect(field(page,'download-command')).toHaveValue(commandId);
 expect(seen).toHaveLength(1);
 await field(page,'get').click();
 await expect(field(page,'state')).toHaveText('Архив сохранён на сервере.');
 expect(seen).toHaveLength(2);
 expect(seen[1].payload).toEqual(seen[0].payload);
 expect(seen[1].requestId).not.toBe(seen[0].requestId);
 expect(requests).toEqual([]);
});

const archiveZIP=Buffer.from('504b030473796e7468657469632d617263686976652d7061796c6f6164','hex');
const zipHeaders={'Content-Type':'application/zip','Content-Disposition':'attachment; filename="syn443-support.zip"',
 'Content-Length':String(archiveZIP.length),'Cache-Control':'no-store'};

test('archive request clears the previous download ID while a same-device replacement is pending or failed',async({page,request})=>{
 const seen=[],downloads=[],replacement='J'.repeat(42)+'A';
 let enter,release;
 const entered=new Promise(resolve=>{enter=resolve;});
 const held=new Promise(resolve=>{release=resolve;});
 await intercept(page,async(route,body)=>{
  seen.push(route.request().postData());
  if(seen.length===2){
   enter();
   await held;
   return route.fulfill({status:503,json:{}});
  }
  const value=pending(body.payload.targetDevice,Date.now()-1000,body.payload.ttlSeconds);
  if(seen.length===3)value.commandId=replacement;
  return route.fulfill({json:value});
 });
 await page.route('**/control/archive/download',route=>{
  downloads.push(route.request().postDataJSON().payload);
  return route.fulfill({status:200,headers:zipHeaders,body:archiveZIP});
 });
 await open(page,request,true,false,true);
 await requestArchive(page);
 await expect(field(page,'download-command')).toHaveValue(commandId);
 await expect(field(page,'download')).toBeEnabled();
 await field(page,'duration').selectOption('900');
 await requestArchive(page);
 await entered;
 try{
  await expect(field(page,'metadata')).toBeHidden();
  await expect(field(page,'download-command')).toHaveValue('');
  await expect(field(page,'download-command')).toBeDisabled();
  await expect(field(page,'download')).toBeDisabled();
 }finally{release();}
 await expect(field(page,'retry')).toBeEnabled();
 await expect(field(page,'download-command')).toBeEnabled();
 await expect(field(page,'download-command')).toHaveValue('');
 await expect(field(page,'download')).toBeDisabled();
 await expect(field(page,'metadata')).toBeHidden();
 expect(downloads).toEqual([]);
 await field(page,'retry').click();
 await expect(field(page,'download-command')).toHaveValue(replacement);
 expect(seen).toHaveLength(3);
 expect(seen[1]).not.toBe(seen[0]);
 expect(seen[2]).toBe(seen[1]);
 await Promise.all([page.waitForEvent('download'),field(page,'download').click()]);
 expect(downloads).toEqual([{commandId:replacement,targetDevice:'device-a'}]);
});

test('archive download follows explicit selection with the exact device and attachment',async({page,request})=>{
 const seen=[];
 await intercept(page,(route,body)=>route.fulfill({json:pending(body.payload.targetDevice,Date.now()-1000,body.payload.ttlSeconds)}));
 await page.route('**/control/archive/download',route=>{
  seen.push(route.request().postData());
  return route.fulfill({status:200,headers:zipHeaders,body:archiveZIP});
 });
 await open(page,request,true,false,true);
 await expect(field(page,'download')).toBeDisabled();
 await requestArchive(page);
 await expect(field(page,'download-command')).toHaveValue(commandId);
 expect(seen).toEqual([]);
 const [download]=await Promise.all([page.waitForEvent('download'),field(page,'download').click()]);
 expect(download.suggestedFilename()).toBe('syn443-support.zip');
 expect(await readFile(await download.path())).toEqual(archiveZIP);
 await expect(field(page,'notice')).toHaveText('Архив передан браузеру для сохранения.');
 expect(seen).toHaveLength(1);
 const body=JSON.parse(seen[0]);
 expect(seen[0]).toEqual(JSON.stringify({action:'support.archive.download',payload:{commandId,targetDevice:'device-a'},
  requestId:body.requestId,version:1}));
 expect(body.requestId).toMatch(/^[A-Za-z0-9_-]{24,128}$/);
});

test('archive download requires another click after fresh Keycloak assurance',async({page,request})=>{
 const seen=[];
 await page.route('**/control/archive/download',route=>{
  seen.push(route.request().postDataJSON());
  if(seen.length===1)return route.fulfill({status:403,json:{code:'catalog_reauthentication_required'}});
  return route.fulfill({status:200,headers:zipHeaders,body:archiveZIP});
 });
 await open(page,request,true,true,true);
 await field(page,'download-command').fill(commandId);
 await field(page,'download').click();
 await expect(field(page,'notice')).toHaveText('Подтвердите вход и нажмите «Скачать архив» ещё раз.');
 await expect(field(page,'download')).toBeDisabled();
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 await expect(field(page,'download')).toBeEnabled();
 expect(seen).toHaveLength(1);
 await Promise.all([page.waitForEvent('download'),field(page,'download').click()]);
 expect(seen).toHaveLength(2);
 expect(seen[1].payload).toEqual(seen[0].payload);
 expect(seen[1].requestId).not.toBe(seen[0].requestId);
});

test('archive download discards a late ZIP after the selected device changes',async({page,request})=>{
 const downloads=[];
 page.on('download',value=>downloads.push(value.suggestedFilename()));
 let enter,release,finish;
 const entered=new Promise(resolve=>{enter=resolve;});
 const held=new Promise(resolve=>{release=resolve;});
 const finished=new Promise(resolve=>{finish=resolve;});
 await page.route('**/control/archive/download',async route=>{
  enter();
  try{
   await held;
   await route.fulfill({status:200,headers:zipHeaders,body:archiveZIP}).catch(()=>{});
  }finally{finish();}
 });
 await open(page,request,false,false,true);
 await expect(field(page,'get')).toBeHidden();
 await expect(field(page,'get')).toBeDisabled();
 await field(page,'download-command').fill(commandId);
 await field(page,'download').click();
 await entered;
 try{await select(page,'device-b');}finally{release();}
 await finished;
 await field(page).locator('summary').click();
 await expect(field(page,'device')).toHaveText('device-b');
 await expect(field(page,'download-command')).toHaveValue('');
 await expect(field(page,'download')).toBeDisabled();
 expect(downloads).toEqual([]);
});
