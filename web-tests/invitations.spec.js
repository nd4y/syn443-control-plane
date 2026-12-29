import {test,expect} from '@playwright/test';
import jsQR from 'jsqr';

const origin='http://127.0.0.1:17851';
const opaque=n=>Buffer.alloc(32,n).toString('base64url');
const owner=opaque(1),grant=opaque(2),id=opaque(3),deviceKey=opaque(4);
const link='syn443://enroll/v1?'+new URLSearchParams({bootstrap:'synthetic.signed.descriptor',code:opaque(5),
  origin:'https://service.example.invalid',service:'Fixture_1'});
async function open(page,request,options={}){
 await request.post(origin+'/fixture/reset',{data:options});
 await page.setViewportSize({width:393,height:852});await page.goto(origin+'/#invites-title');
 await expect(page.getByRole('heading',{name:'Приглашения'})).toBeVisible();
}
async function propose(page){
 await page.locator('#invite-issue-form').getByRole('textbox',{name:'ID получателя',exact:true}).fill(owner);
 await page.getByLabel('Отпечаток назначения получателя').fill(grant);
 await page.getByLabel('Сервис привязки').fill('Fixture_1');
 await page.getByLabel('Версия описания сервиса').fill('2');
 await page.getByRole('button',{name:'Выпустить приглашение'}).click();
}
test('mobile invitation QR decodes to the exact local link and pairing needs the phone code',async({page,request})=>{
 const calls=[],urls=[];page.on('request',req=>urls.push(req.url()));
 await open(page,request,{reauthentication:true});
 await page.getByRole('button',{name:'Обновить подтверждение входа'}).click();
 await expect(page.locator('#reauthentication-title')).toBeFocused();
 let expires;
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();if(!body.action.startsWith('invite.'))return route.fallback();
  expect(route.request().headers()['x-syn443-csrf']).toBe('1');calls.push(body);
  expect(body).toEqual({version:1,action:body.action,requestId:expect.stringMatching(/^[A-Za-z0-9_-]{24,128}$/),payload:body.payload});
  if(body.action==='invite.get')expect(body.payload).toEqual({id,version:1});
  if(body.action==='invite.issue'){
   expires=body.payload.expires;expect(body.payload).toEqual({owner,grantHash:grant,serviceId:'Fixture_1',bootstrapRevision:2,expires});
   return route.fulfill({json:{id,version:1,expires,link}});
  }
  if(body.action==='invite.approve'&&body.payload.pairCode!=='204681')return route.fulfill({status:409,json:{error:'conflict'}});
  const state=body.action==='invite.approve'?'provisioning':'pending_approval';
  await route.fulfill({json:{id,owner,version:state==='provisioning'?3:2,expires,state,thumbprint:deviceKey,device:''}});
 });
 await propose(page);expect(calls).toHaveLength(0);
 await page.getByRole('button',{name:'Подтвердить действие'}).click();await expect(page.getByLabel('Одноразовая ссылка')).toHaveValue(link);
 const image=await page.locator('#invite-qr').evaluate(canvas=>{
  const {data}=canvas.getContext('2d').getImageData(0,0,canvas.width,canvas.height);
  let text='';for(let pos=0;pos<data.length;pos+=8192)text+=String.fromCharCode(...data.subarray(pos,pos+8192));
  return {width:canvas.width,height:canvas.height,bytes:btoa(text)};
 });
 expect(jsQR(new Uint8ClampedArray(Buffer.from(image.bytes,'base64')),image.width,image.height)?.data).toBe(link);
 expect(urls.every(url=>new URL(url).origin===origin&&!url.includes(opaque(5)))).toBeTruthy();
 await page.getByRole('button',{name:'Проверить состояние'}).click();
 await expect(page.getByLabel('Одноразовая ссылка')).toHaveValue('');
 await expect(page.locator('#invite-detail')).toContainText(deviceKey);
 expect(await page.locator('#invite-view').innerText()).not.toContain('204681');
 await expect(page.getByLabel('Код с экрана нового устройства')).toHaveAccessibleDescription('После пяти неверных попыток потребуется новое приглашение.');
 await page.getByLabel('Код с экрана нового устройства').fill('99999');
 await expect(page.getByRole('button',{name:'Подтвердить привязку'})).toBeDisabled();
 await page.getByLabel('Код с экрана нового устройства').fill('999999');
 await page.getByRole('button',{name:'Подтвердить привязку'}).click();expect(calls).toHaveLength(2);
 await page.getByRole('button',{name:'Подтвердить действие'}).click();
 await expect(page.locator('#invite-status')).toContainText('сверьте код на телефоне');
 expect(calls.at(-1).payload.pairCode).toBe('999999');
 await page.getByRole('button',{name:'Проверить состояние'}).click();
 await expect(page.getByLabel('Код с экрана нового устройства')).toHaveValue('');
 await page.getByLabel('Код с экрана нового устройства').fill('204681');
 await page.getByRole('button',{name:'Подтвердить привязку'}).click();
 await page.getByRole('button',{name:'Подтвердить действие'}).click();
 await expect(page.locator('#invite-detail')).toContainText('Конфигурация готовится');
 expect(calls.at(-1).payload).toEqual({id,version:2,thumbprint:deviceKey,pairCode:'204681'});
});
test('lost invitation reply repeats the same operation and expired link pixels are erased',async({page,request})=>{
 await open(page,request);await page.clock.install();
 const attempts=[];
 await page.route('**/control/action',async route=>{
  const operation=route.request().postDataJSON();if(operation.action!=='invite.issue')return route.fallback();
  attempts.push(route.request().postData());if(attempts.length===1)return route.abort('failed');
  await route.fulfill({json:{id,version:1,expires:operation.payload.expires,link}});
 });
 await propose(page);await page.getByRole('button',{name:'Подтвердить действие'}).click();
 await expect(page.getByRole('button',{name:'Повторить запрос'})).toBeVisible();
 await page.evaluate(()=>{window.dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true}));window.dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));});
 await expect(page.locator('#invite-retry-summary')).toContainText(owner);
 await expect(page.locator('#invite-retry-summary')).toContainText('Fixture_1');
 await expect(page.locator('#invite-retry-summary')).not.toContainText(grant);
 await expect(page.locator('#invite-owner')).toHaveValue('');
 await page.getByRole('button',{name:'Повторить запрос'}).click();
 await expect(page.locator('#invite-link')).toHaveValue(link);expect(attempts[0]).toBe(attempts[1]);
 await page.clock.fastForward(601000);await expect(page.locator('#invite-delivery')).toBeHidden();
 await expect(page.locator('#invite-link')).toHaveValue('');
 expect(await page.locator('#invite-qr').evaluate(canvas=>canvas.width)).toBe(0);
});
test('revocation requires explicit confirmation and leaving invitations discards a delayed link',async({page,request})=>{
 await open(page,request);const calls=[];
 let release;const hold=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(!op.action.startsWith('invite.'))return route.fallback();
  calls.push(op);const expires=Math.floor(Date.now()/1000)+300;
  if(op.action==='invite.issue'){
   await hold;
   try{await route.fulfill({json:{id,version:1,expires:op.payload.expires,link}});}catch{}
   return;
  }
  await route.fulfill({json:{id,owner,expires,version:op.action==='invite.revoke'?8:7,state:op.action==='invite.revoke'?'revoked':'issued',thumbprint:'',pairCode:'',device:''}});
 });
 await page.getByLabel('ID приглашения',{exact:true}).fill(id);await page.getByRole('button',{name:'Проверить состояние'}).click();
 await page.getByRole('button',{name:'Отозвать приглашение'}).click();await page.getByRole('button',{name:'Отмена',exact:true}).click();
 expect(calls).toHaveLength(1);await page.getByRole('button',{name:'Отозвать приглашение'}).click();
 await page.getByRole('button',{name:'Подтвердить действие'}).click();await expect(page.locator('#invite-detail')).toContainText('Приглашение отозвано');
 expect(calls[0].payload).toEqual({id,version:1});
 expect(calls.at(-1)).toEqual({version:1,action:'invite.revoke',requestId:expect.stringMatching(/^[A-Za-z0-9_-]{24,128}$/),payload:{id,version:7}});
 await propose(page);const waiting=page.waitForRequest(req=>req.url().endsWith('/control/action')&&req.postDataJSON()?.action==='invite.issue');
 await page.getByRole('button',{name:'Подтвердить действие'}).click();await waiting;
 await page.evaluate(()=>{location.hash='#inventory-title';});await expect(page.locator('#invites-title')).toBeHidden();release();
 await expect(page.locator('#invite-link')).toHaveValue('');await expect(page.locator('#invite-delivery')).toBeHidden();
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('an issued link copies only on request and an expired delivery cannot reach the clipboard',async({page,request})=>{
 await open(page,request);await page.clock.install();
 await page.evaluate(()=>{
  window.invitationCopies=[];
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{
   writeText(value){window.invitationCopies.push(value);return Promise.resolve();}
  }});
 });
 let expires;
 await page.route('**/control/action',async route=>{
  const operation=route.request().postDataJSON();if(operation.action!=='invite.issue')return route.fallback();
  expires=operation.payload.expires;await route.fulfill({json:{id,version:1,expires,link}});
 });
 await propose(page);await page.getByRole('button',{name:'Подтвердить действие'}).click();
 const copy=page.getByRole('button',{name:'Скопировать ссылку'});await expect(copy).toBeVisible();
 expect(await page.evaluate(()=>window.invitationCopies)).toEqual([]);
 await copy.click();await expect(page.locator('#invite-copy-status')).toHaveText('Ссылка скопирована.');
 expect(await page.evaluate(()=>window.invitationCopies)).toEqual([link]);
 await page.clock.setSystemTime(new Date((expires+1)*1000));
 await page.locator('#invite-copy').evaluate(button=>button.click());
 await expect(page.locator('#invite-delivery')).toBeHidden();
 expect(await page.evaluate(()=>window.invitationCopies)).toEqual([link]);
});

test('clipboard refusal offers manual copy and a completed invitation identifies only its registered device',async({page,request})=>{
 await open(page,request);
 await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{
  writeText:()=>Promise.reject(new DOMException('Denied','NotAllowedError'))
 }}));
 const enrolled=opaque(9);let resultState='completed',resultDevice=enrolled;
 await page.route('**/control/action',async route=>{
  const operation=route.request().postDataJSON();if(!operation.action.startsWith('invite.'))return route.fallback();
  if(operation.action==='invite.issue')return route.fulfill({json:{id,version:1,expires:operation.payload.expires,link}});
  await route.fulfill({json:{id,owner,version:4,expires:Math.floor(Date.now()/1000)+300,
   state:resultState,device:resultDevice,thumbprint:'',pairCode:''}});
 });
 await propose(page);await page.getByRole('button',{name:'Подтвердить действие'}).click();
 await page.getByRole('button',{name:'Скопировать ссылку'}).click();
 await expect(page.getByLabel('Одноразовая ссылка')).toBeFocused();
 expect(await page.locator('#invite-link').evaluate(field=>field.value.slice(field.selectionStart,field.selectionEnd))).toBe(link);
 await expect(page.locator('#invite-copy-status')).toContainText('Ссылка выделена');
 const inspect=page.getByRole('button',{name:'Проверить состояние'});
 await inspect.click();await expect(page.locator('#invite-detail')).toContainText('ID устройства '+enrolled);
 await expect(page.locator('#invite-delivery')).toBeHidden();
 resultState='provisioning';await inspect.click();await expect(page.locator('#invite-detail')).toContainText('Конфигурация готовится');
 await expect(page.locator('#invite-detail')).not.toContainText(enrolled);
 resultState='completed';resultDevice='invalid';await inspect.click();await expect(page.locator('#invite-status')).toContainText('Операция не подтверждена');
 await expect(page.locator('#invite-view')).toBeHidden();
});

test('invitation reads use version one and publication problems stay actionable without exposing server text',async({page,request})=>{
 await open(page,request);
 const calls=[];let error='';
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(op.action!=='invite.get')return route.fallback();
  calls.push(op);await route.fulfill({json:{id,owner,expires:Math.floor(Date.now()/1000)+300,version:4,
   state:'provisioning',thumbprint:deviceKey,device:'',error}});
 });
 await page.getByLabel('ID приглашения',{exact:true}).fill(id);
 for(const [code,expected] of [
  ['authorization_changed','Проверьте права получателя'],
  ['unsupported_capabilities','Клиент не поддерживает настройки'],
  ['temporarily_unavailable','Сервис временно недоступен'],
  ['synthetic-internal-reason','Не удалось подготовить конфигурацию'],
  ['','Конфигурация готовится'],
 ]){
  error=code;await page.locator('#invite-inspect').click();
  await expect(page.locator('#invite-detail')).toContainText(expected);
  if(code)await expect(page.locator('#invite-detail')).not.toContainText('Конфигурация готовится');
  await expect(page.locator('#invite-detail')).not.toContainText('synthetic-internal-reason');
  await expect(page.locator('#invite-revoke')).toBeEnabled();
  expect(calls.at(-1)).toEqual({version:1,action:'invite.get',requestId:expect.stringMatching(/^[A-Za-z0-9_-]{24,128}$/),payload:{id,version:1}});
 }
 expect(calls).toHaveLength(5);expect(new Set(calls.map(c=>c.requestId)).size).toBe(5);
});

test('expired invitation review blocks approval and revocation even when the final button was already open',async({page,request})=>{
 await open(page,request);await page.clock.install();
 const writes=[];let expires;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(!op.action.startsWith('invite.'))return route.fallback();
  if(op.action!=='invite.get'){writes.push(op.action);return route.abort('failed');}
  expires=await page.evaluate(()=>Math.floor(Date.now()/1000)+40);
  await route.fulfill({json:{id,owner,version:2,expires,state:'pending_approval',thumbprint:deviceKey,device:''}});
 });
 await page.locator('#invite-id').fill(id);
 for(const action of ['approve','revoke']){
  await page.locator('#invite-inspect').click();
  await expect(page.locator('#invite-pair-code')).toBeVisible();
  await page.locator('#invite-pair-code').fill('001024');
  await page.locator('#invite-'+action).click();await expect(page.locator('#invite-confirm')).toBeVisible();
  // Jump the wall clock without delivering the pending timer.
  await page.clock.setSystemTime(new Date(expires*1000));
  await page.locator('#invite-confirm-yes').evaluate(button=>button.click());
  await expect(page.locator('#invite-status')).toContainText('истёк');
  await expect(page.locator('#invite-pair-code')).toHaveValue('');
  await expect(page.locator('#invite-confirm')).toBeHidden();
  await expect(page.locator('#invite-inspect')).toBeEnabled();expect(writes).toEqual([]);
 }
 await page.locator('#invite-inspect').click();await expect(page.locator('#invite-revoke')).toBeVisible();
 await page.locator('#invite-revoke').click();await page.clock.fastForward(41000);
 await expect(page.locator('#invite-view')).toBeHidden();await expect(page.locator('#invite-confirm')).toBeHidden();
 expect(writes).toEqual([]);
});

test('invitation MFA and lost receipts require a fresh read before another phone confirmation',async({page,request})=>{
 await open(page,request,{reauthentication:true});
 const calls=[];let reply='challenge';
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(!op.action.startsWith('invite.'))return route.fallback();
  calls.push(op);
  if(op.action==='invite.get')return route.fulfill({json:{id,owner,version:3,expires:Math.floor(Date.now()/1000)+120,
    state:'pending_approval',thumbprint:deviceKey,device:''}});
  if(reply==='lost')return route.abort('failed');
  return route.fulfill({status:403,json:{code:reply==='challenge'?'catalog_reauthentication_required':'catalog_denied'}});
 });
 await page.locator('#invite-id').fill(id);
 for(const kind of ['challenge','lost','denied']){
  reply=kind;
  await page.locator('#invite-inspect').click();
  await page.locator('#invite-pair-code').fill('000681');
  await page.locator('#invite-approve').click();await page.locator('#invite-confirm-yes').click();
  if(kind==='denied'){
   await expect(page.locator('#workspace')).toBeHidden();
   await expect(page.locator('#invite-id')).toHaveValue('');
   await expect(page.locator('#status')).toContainText('Доступ отозван или недостаточно прав.');break;
  }
  await expect(page.locator('#invite-status')).toContainText(kind==='challenge'?'Подтвердите вход':'Операция не подтверждена');
  if(kind==='challenge')await expect(page.locator('#reauthentication-title')).toBeFocused();
  await expect(page.locator('#invite-retry')).toBeHidden();
  await expect(page.locator('#invite-view')).toBeHidden();await expect(page.locator('#invite-pair-code')).toHaveValue('');
  await expect(page.locator('#invite-id')).toHaveValue(id);await expect(page.locator('#invite-inspect')).toBeEnabled();
  expect(calls.at(-1).payload).toEqual({id,version:3,thumbprint:deviceKey,pairCode:'000681'});
 }
 expect(calls.map(c=>c.action)).toEqual(Array(3).fill(['invite.get','invite.approve']).flat());
});

test('expired invitation issue retry releases the form without a second write',async({page,request})=>{
 await open(page,request);await page.clock.install();let attempts=0;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='invite.issue')return route.fallback();
  attempts++;return route.abort('failed');
 });
 await propose(page);await page.locator('#invite-confirm-yes').click();
 await expect(page.locator('#invite-retry')).toBeVisible();await expect(page.locator('#invite-issue')).toBeDisabled();
 await page.clock.fastForward(601000);
 await expect(page.locator('#invite-retry')).toBeHidden();await expect(page.locator('#invite-issue')).toBeEnabled();
 await expect(page.locator('#invite-status')).toContainText('Срок запроса истёк');expect(attempts).toBe(1);
});
