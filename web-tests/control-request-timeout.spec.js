import {test,expect} from '@playwright/test';
const origin='http://127.0.0.1:17851';
const plan={schemaVersion:1,graph:{profiles:{proxy:{sourceId:'source-a',profileId:'profile-a'}},chains:{},balancers:{},final:'proxy'},network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4'},activation:{timeoutSeconds:30,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
const state=async request=>(await request.post(origin+'/fixture/state',{data:{}})).json();

test('stalled initial session never blocks sign-in indefinitely or paints a late identity',async({page,request})=>{
 let started=0,release,released=false;
 const gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/session',async route=>{
  started++;await gate;
  try{await route.fulfill({json:{authenticated:true}});}catch{/* The initial session request was cancelled. */}finally{released=true;}
 });
 try{
  await page.clock.install();await request.post(origin+'/fixture/reset',{data:{}});await page.goto(origin,{waitUntil:'commit'});
  await expect.poll(()=>started).toBe(1);await expect(page.locator('#login')).toBeDisabled();await expect(page.locator('#workspace')).toBeHidden();
  await page.clock.pauseAt(new Date(Date.now()+1000));await page.clock.runFor(15001);
  await expect(page.locator('#login')).toBeEnabled();await expect(page.locator('#status')).toContainText('Сервер не ответил вовремя');
  release();await expect.poll(()=>released).toBe(true);await page.clock.runFor(60000);
  expect(started).toBe(1);await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#signin')).toBeVisible();
 }finally{release();}
});

test('stalled sign-in releases controls at its deadline and only an explicit retry navigates',async({page,request})=>{
 let attempts=0,release,released=false;
 const gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/login',async route=>{
  attempts++;
  if(attempts===1){await gate;try{await route.fulfill({json:{url:origin+'/fixture/id/protocol/openid-connect/auth?late=1'}});}catch{/* Cancelled first attempt. */}finally{released=true;}}
  else await route.fulfill({json:{url:origin+'/fixture/id/protocol/openid-connect/auth?retry=1'}});
 });
 try{
  await page.clock.install();await request.post(origin+'/fixture/reset',{data:{}});await request.post(origin+'/fixture/expire',{data:{}});
  await page.goto(origin);await expect(page.locator('#login')).toBeEnabled();
  await page.clock.pauseAt(new Date(Date.now()+1000));await page.locator('#login').click();await expect.poll(()=>attempts).toBe(1);
  await expect(page.locator('#login')).toBeDisabled();await page.clock.runFor(15001);
  await expect(page.locator('#login')).toBeEnabled();await expect(page.locator('#status')).toContainText('Сервер не ответил вовремя');
  await page.clock.runFor(60000);expect(attempts).toBe(1);expect(page.url()).toBe(origin+'/');
  release();await expect.poll(()=>released).toBe(true);expect(page.url()).toBe(origin+'/');
  await page.locator('#login').click();await expect(page.getByRole('heading',{name:'Synthetic identity provider'})).toBeVisible();expect(attempts).toBe(2);
 }finally{release();}
});

test('a device card timeout stays with the card and clears when the explicit retry succeeds',async({page,request})=>{
 let attempts=0,release,firstFinished=false;
 const gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.inventory.get'){await route.continue();return;}
  attempts++;
  if(attempts!==1){await route.continue();return;}
  await gate;
  try{await route.abort();}catch{/* The browser has already cancelled this request. */}finally{firstFinished=true;}
 });
 try{
  await page.clock.install();await request.post(origin+'/fixture/reset',{data:{}});await page.goto(origin+'/#inventory-title');
  const input=page.locator('#inventory-device'),open=page.locator('#load-inventory'),view=page.locator('#inventory-view');
  const feedback=page.locator('#inventory-status'),banner=page.locator('#status');
  await expect(open).toBeEnabled();await input.fill('device-a');await page.clock.pauseAt(new Date(Date.now()+1000));
  await open.click();await expect.poll(()=>attempts).toBe(1);await expect(view).toBeHidden();
  await page.clock.runFor(15001);
  await expect(open).toBeEnabled();await expect(feedback).toHaveText('Сервер не ответил вовремя. Откройте карточку ещё раз.');
  await expect(banner).toBeEmpty();await expect(view).toBeHidden();await expect(input).toHaveValue('device-a');
  release();await expect.poll(()=>firstFinished).toBe(true);
  expect(attempts).toBe(1);await open.click();
  await expect(feedback).toHaveText('Конфигурация загружена.');await expect(view).toBeVisible();
  await expect(banner).toBeEmpty();expect(attempts).toBe(2);
 }finally{release();}
});

test('a known device card denial stays visible when reading its response body times out',async({page,request})=>{
 await page.addInitScript(()=>{
  const normalFetch=window.fetch.bind(window);
  window.fetch=(url,options)=>{
   if(url!=='/control/action'||JSON.parse(options.body).action!=='configuration.inventory.get')return normalFetch(url,options);
   const stream=new ReadableStream({start(controller){
    options.signal.addEventListener('abort',()=>controller.error(new DOMException('Aborted','AbortError')),{once:true});
   }});
   const response=new Response(stream,{status:403});
   const readBody=response.text.bind(response);
   response.text=()=>{document.documentElement.dataset.fixtureDenialBody='reading';return readBody();};
   return Promise.resolve(response);
  };
 });
 await page.clock.install();await request.post(origin+'/fixture/reset',{data:{}});await page.goto(origin+'/#inventory-title');
 const open=page.locator('#load-inventory');await expect(open).toBeEnabled();await page.locator('#inventory-device').fill('device-a');
 await page.clock.pauseAt(new Date(Date.now()+1000));await open.click();
 await expect(page.locator('html')).toHaveAttribute('data-fixture-denial-body','reading');
 await page.clock.runFor(15001);
 await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(page.locator('#login')).toBeEnabled();await expect(page.locator('#status')).toHaveText('Доступ отозван или недостаточно прав.');
});

test('a committed save with a stalled response keeps its exact pending request for manual retry',async({page,request})=>{
 let release,committed=0,released=false;const bodies=[];
 const gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.draft.put'){await route.continue();return;}
  bodies.push(route.request().postData());
  if(bodies.length===1){const response=await route.fetch();expect(response.status()).toBe(200);committed++;await gate;try{await route.fulfill({response});}catch{/* Client deadline already cancelled this response. */}finally{released=true;}}
  else await route.continue();
 });
 try{
  await page.clock.install();await request.post(origin+'/fixture/reset',{data:{}});await page.goto(origin+'/#draft-title');
  await expect(page.locator('#new-draft')).toBeEnabled();await page.locator('#new-draft').click();await page.locator('#target-id').fill('device-a');await page.locator('#plan').fill(JSON.stringify(plan));
  await page.clock.pauseAt(new Date(Date.now()+1000));await page.locator('#save-draft').click();await expect.poll(()=>committed).toBe(1);
  expect((await state(request)).operations).toBe(1);await page.clock.runFor(15001);
  await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#retry-save')).toBeEnabled();await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan));
  await page.clock.runFor(60000);expect(bodies).toHaveLength(1);
  release();await expect.poll(()=>released).toBe(true);await page.locator('#retry-save').click();
  await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
  expect(bodies).toHaveLength(2);expect(bodies[1]).toBe(bodies[0]);const result=await state(request);expect(result.operations).toBe(1);expect(result.drafts[0].revision).toBe(1);
 }finally{release();}
});

async function saveSessionFixtureDraft(page,request){
 expect((await request.post(origin+'/fixture/reset',{data:{}})).status()).toBe(200);
 await page.setViewportSize({width:1280,height:900});
 await page.clock.install();await page.goto(origin+'/#draft-title');
 await expect(page.locator('#save-draft')).toBeEnabled();
 await page.locator('#draft-id').fill('draft-session-fixture');
 await page.locator('#target-id').fill('device-a');
 await page.locator('#plan').fill(JSON.stringify(plan));
 await page.locator('#save-draft').click();
 await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 expect((await state(request)).operations).toBe(1);
 await page.clock.pauseAt(new Date(Date.now()+1000));
}

async function endSessionThroughInvitation(page,request,endpoint,status){
 // Navigation and the invitation read remain available while the draft read waits.
 await page.getByRole('navigation',{name:'Разделы управления'}).getByRole('link',{name:'Приглашения',exact:true}).click();
 await expect(page.locator('#invites-title')).toBeVisible();
 expect((await request.post(origin+'/fixture/'+endpoint,{data:{}})).status()).toBe(200);
 await page.locator('#invite-id').fill(Buffer.alloc(32,3).toString('base64url'));
 const denied=page.waitForResponse(response=>response.url()===origin+'/control/action'&&response.request().postDataJSON().action==='invite.get');
 await page.locator('#invite-inspect').click();
 expect((await denied).status()).toBe(status);
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#plan')).toHaveValue('');
}

async function expectSessionDraftCleared(page,request){
 await expect(page.locator('#login')).toBeEnabled();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#signin')).toBeVisible();
 for(const id of ['draft-id','target-id','base-hash','plan'])await expect(page.locator('#'+id)).toHaveValue('');
 await expect(page.locator('#base-revision')).toHaveValue('0');
 await expect(page.locator('#draft-version')).toHaveText('Новый черновик');
 await expect(page.locator('#save-draft')).toBeDisabled();
 await expect(page.locator('#status')).not.toContainText('Личный черновик загружен');
 await expect(page.locator('#status')).not.toContainText('Сервер недоступен');
 await page.clock.runFor(60000);
 const observed=await state(request);
 expect(observed.operations).toBe(1);expect(observed.drafts).toHaveLength(1);
 expect(observed.drafts[0].id).toBe('draft-session-fixture');
 expect(observed.calls.filter(action=>action==='configuration.draft.get')).toHaveLength(1);
 expect(observed.calls).not.toContain('configuration.publish');
}

for(const [title,endpoint,status] of [
 ['a delayed draft read cannot restore private fields after invitation access is revoked','revoke',403],
 ['a delayed draft read cannot restore private fields after invitation session expiry','expire',401],
]){
 test(title,async({page,request})=>{
  let captured=0,release,released=false;
  const gate=new Promise(resolve=>{release=resolve;});
  await page.route('**/control/action',async route=>{
   if(route.request().postDataJSON().action!=='configuration.draft.get'){await route.continue();return;}
   // Capture the real saved draft before the fixture withdraws its session.
   const response=await route.fetch();expect(response.status()).toBe(200);
   const reply=await response.json();expect(reply.id).toBe('draft-session-fixture');expect(reply.plan).toEqual(plan);
   captured++;await gate;
   try{await route.fulfill({response});}catch{/* A session fence may cancel the old read. */}finally{released=true;}
  });
  try{
   await saveSessionFixtureDraft(page,request);
   await page.locator('#open-draft').click();await expect.poll(()=>captured).toBe(1);
   await endSessionThroughInvitation(page,request,endpoint,status);
   release();await expect.poll(()=>released).toBe(true);
   await expectSessionDraftCleared(page,request);expect(captured).toBe(1);
  }finally{release();}
 });
}

test('a streamed draft reply cannot restore private fields after a parallel session denial',async({page,request})=>{
 await page.addInitScript(()=>{
  const normalFetch=window.fetch.bind(window);
  window.fetch=async(url,options)=>{
   if(url!=='/control/action'||JSON.parse(options.body).action!=='configuration.draft.get')return normalFetch(url,options);
   const original=await normalFetch(url,options);
   if(!original.ok)return original;
   // The stream delays delivery of unmodified bytes from the actual fixture reply.
   const bytes=new Uint8Array(await original.arrayBuffer());
   let released=false;
   const stream=new ReadableStream({start(controller){
    window.releaseSessionFixtureDraftBody=()=>{
     if(released)return;released=true;controller.enqueue(bytes);controller.close();
    };
    options.signal.addEventListener('abort',()=>{
     if(released)return;released=true;controller.error(new DOMException('Aborted','AbortError'));
    },{once:true});
   }});
   const response=new Response(stream,{status:original.status,headers:original.headers});
   const readBody=response.json.bind(response);
   response.json=()=>{document.documentElement.dataset.fixtureDraftBody='reading';return readBody();};
   return response;
  };
 });
 try{
  await saveSessionFixtureDraft(page,request);
  await page.locator('#open-draft').click();
  await expect(page.locator('html')).toHaveAttribute('data-fixture-draft-body','reading');
  await endSessionThroughInvitation(page,request,'revoke',403);
  await page.evaluate(()=>window.releaseSessionFixtureDraftBody());
  await expectSessionDraftCleared(page,request);
 }finally{await page.evaluate(()=>window.releaseSessionFixtureDraftBody?.()).catch(()=>{});}
});
