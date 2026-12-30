import {test,expect} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const hash='A'.repeat(43);
async function openQuarantine(page,request,decide){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:393,height:852});
 const source={id:'source-a',owner:'synthetic-user',name:'Fixture',mode:'server',format:'uri',enabled:true,state:'quarantined',
  revision:3,networkModes:['wifi'],activeSnapshot:'old',candidateSnapshot:'new',validUntil:1800990000,refreshSeconds:3600,maxStaleSeconds:86400};
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON(),p=body.payload;
  if(body.action==='source.get')return route.fulfill({json:source});
  if(body.action==='source.snapshot'){
   const active=p.snapshot===source.activeSnapshot;
   const profiles=active?[{id:'previous',kind:'http',name:'Previous proxy'}]:
    Array.from({length:41},(_,i)=>({id:'member-'+i,kind:'vless',name:'Node '+i}));
   const snapshot={id:p.snapshot,sourceId:source.id,sourceRevision:source.revision,state:active?'active':'quarantined',observedAt:1790000000,
    count:profiles.length,hash,reason:active?'':'excessive_removal'};
   return route.fulfill({json:{snapshot,profiles}});
  }
  if(body.action==='source.review')return decide(route,body,source);
  return route.fallback();
 });
 await page.goto(origin+'/#sources-title');await page.locator('#owner').fill(source.owner);
 await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 await page.locator('#source-review-load').click();
 await expect(page.locator('#source-review-summary')).toContainText('Профилей было 1, стало 41');
 return source;
}

test('mobile source review compares both versions and retries the identical approved candidate',async({page,request})=>{
 const sent=[];
 await openQuarantine(page,request,async(route,body,source)=>{
  sent.push(route.request().postData());
  if(sent.length===1)return route.abort('failed');
  return route.fulfill({json:{id:'new',sourceId:source.id,sourceRevision:3,hash,state:'active'}});
 });
 await expect(page.locator('#source-review-approve')).toBeDisabled();
 await expect(page.locator('#source-review-changes li')).toHaveCount(40);
 await page.locator('#source-review-more').click();await expect(page.locator('#source-review-changes li')).toHaveCount(42);
 await expect(page.locator('#source-review-summary')).toContainText('значительная часть профилей');
 await expect(page.locator('#source-review-changes')).toContainText('Удалён · Previous proxy');
 await page.locator('#source-review-confirm').check();await page.locator('#source-review-approve').click();
 await expect(page.locator('#pending')).toBeVisible();await page.locator('#retry-save').click();
 await expect(page.locator('#source-review')).toBeHidden();await expect(page.locator('#pending')).toBeHidden();
 expect(sent).toHaveLength(2);expect(sent[1]).toBe(sent[0]);
 expect(JSON.parse(sent[0]).payload).toEqual({sourceId:'source-a',sourceRevision:3,candidate:'new',hash,active:'old',approve:true});
});

test('changed subscription review requires a fresh comparison before rejecting its successor',async({page,request})=>{
 const sent=[];
 await openQuarantine(page,request,async(route,body,source)=>{
  sent.push(body);
  if(sent.length===1){source.candidateSnapshot='newer';return route.fulfill({status:409,json:{code:'catalog_revision_conflict'}});}
  return route.fulfill({json:{id:'newer',sourceId:source.id,sourceRevision:3,hash,state:'rejected'}});
 });
 await page.locator('#source-review-confirm').check();await page.locator('#source-review-reject').click();
 await expect(page.locator('#source-review-comparison')).toBeHidden();await expect(page.locator('#pending')).toBeHidden();
 await page.locator('#source-review-load').click();await expect(page.locator('#source-review-confirm')).not.toBeChecked();
 await expect(page.locator('#source-review-reject')).toBeDisabled();
 await page.locator('#source-review-confirm').check();await page.locator('#source-review-reject').click();
 await expect(page.locator('#source-review')).toBeHidden();
 expect(sent.map(b=>[b.payload.candidate,b.payload.approve])).toEqual([['new',false],['newer',false]]);
 expect(sent[0].requestId).not.toBe(sent[1].requestId);
});

test('mobile source review blocks older candidates after revocation expiry or quota exhaustion',async({page,request})=>{
 const sent=[];
 const source=await openQuarantine(page,request,async(route,body,source)=>{
  sent.push(body.payload);
  return route.fulfill({json:{id:'new',sourceId:source.id,sourceRevision:3,hash,state:'rejected'}});
 });
 const check=page.locator('#source-review-confirm'),approve=page.locator('#source-review-approve');
 const summary=page.locator('#source-review-summary'),reject=page.locator('#source-review-reject');
 for(const [state,reason] of [['revoked','Доступ отозван'],['expired','Срок подписки истёк'],['quota_exhausted','Квота исчерпана']]){
  source.state=state;
  if(state==='revoked'){
   // Access changed after the comparison, before the first click.
   await check.check();await approve.click();
  }else await page.locator('#source-review-load').click();
  await expect(summary).toContainText(reason);
  await expect(summary).toContainText('Принять версию нельзя');
  await expect(page.locator('#source-version')).toContainText(reason);
  if(state==='revoked')await expect(page.locator('#source-version')).toContainText('Их отзыв не подтверждён.');
  else await expect(page.locator('#source-version')).not.toContainText('Их отзыв не подтверждён.');
  await expect(page.locator('#source-review-changes')).toContainText('Previous proxy');
  await expect(check).not.toBeChecked();
  await check.check();await expect(approve).toBeDisabled();
  await expect(reject).toBeEnabled();
  await expect(page.locator('#source-history')).toBeEnabled();
  expect(sent).toHaveLength(0);
 }
 await reject.click();
 await expect(page.locator('#source-review')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('Квота исчерпана');
 expect(sent).toEqual([{sourceId:source.id,sourceRevision:3,candidate:'new',hash,active:'old',approve:false}]);
});

test('mobile source approval retry stops after access is revoked and the candidate is cleared',async({page,request})=>{
 let sent=0;
 await openQuarantine(page,request,async(route,body,source)=>{
  sent++;source.state='revoked';source.candidateSnapshot='';
  return route.abort('failed');
 });
 await page.locator('#source-review-confirm').check();await page.locator('#source-review-approve').click();
 await expect(page.locator('#pending')).toBeVisible();await page.locator('#retry-save').click();
 await expect(page.locator('#pending')).toBeHidden();
 await expect(page.locator('#source-review')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('Доступ отозван');
 await expect(page.locator('#source-history')).toBeEnabled();
 expect(sent).toBe(1);
});

const boundSource={
 id:'source-bound',owner:'synthetic-user',name:'Provider subscription',mode:'resource',format:'uri',enabled:true,state:'active',
 revision:7,resourceId:'panel-a',externalUserId:'42',networkModes:['wifi'],validUntil:1800990000,refreshSeconds:3600,maxStaleSeconds:86400
};
async function sourceEditorPage(page,request){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#sources-title');
 await page.locator('#owner').fill(boundSource.owner);
 await page.locator('#load-sources').click();
 return page.getByRole('button',{name:'Настроить источник'}).first();
}
test('mobile source details distinguish stopped issuance from external profile revocation',async({page,request})=>{
 let detail={...boundSource,state:'revoked'};
 const calls=[];
 await page.route('**/control/action',async route=>{
  const {action}=route.request().postDataJSON();
  if(action.startsWith('source.'))calls.push(action);
  if(action==='source.list')return route.fulfill({json:{sources:[boundSource],next:''}});
  if(action==='source.get')return route.fulfill({json:detail});
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request),version=page.locator('#source-version');
 await edit.click();
 await expect(version).toBeVisible();
 await expect(version).toContainText('Доступ отозван. SYN443 не выдаёт профили из этого источника.');
 await expect(version).toContainText('Ранее выданные профили могут по-прежнему работать у провайдера. Их отзыв не подтверждён.');
 detail={...boundSource,revision:8};
 await edit.click();
 await expect(version).toHaveText('Версия источника: 8 · Активен');
 expect(calls).toEqual(['source.list','source.get','source.get']);
});
test('source provider types distinguish all fetch modes without entering writes',async({page,request})=>{
 const {resourceId,externalUserId,...base}=boundSource;
 const rows=[
  {...base,id:'server-feed',mode:'server',providerType:'subscription.url'},
  {...base,id:'device-feed',mode:'device',fetchDeviceId:'device-a',providerType:'subscription.url'},
  {...base,id:'file-feed',mode:'manual',providerType:'subscription.manual'},
  {...base,resourceId,externalUserId,providerType:'panel.remnawave'},
  {...base,id:'legacy-feed',mode:'server'}
 ];
 const labels=['Подписка по ссылке','Подписка по ссылке','Импорт из файла','Панель Remnawave','Подписка по ссылке'];
 const writes=[];
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='source.list')return route.fulfill({json:{sources:rows,next:''}});
  if(action==='source.get')return route.fulfill({json:rows.find(s=>s.id===payload.id)});
  if(action==='source.put'){
   writes.push(payload.source);
   const saved=rows.find(s=>s.id===payload.source.id);
   return route.fulfill({json:{...saved,revision:8,name:payload.source.name}});
  }
  return route.fallback();
 });
 await sourceEditorPage(page,request);
 for(const [index,source] of rows.entries()){
  const item=page.locator('#sources li').nth(index);
  await expect(item).toContainText(labels[index]);
  await item.getByRole('button',{name:'Настроить источник'}).click();
  await expect(page.locator('#source-id')).toHaveValue(source.id);
  await expect(page.locator('#source-provider-kind')).toHaveText(labels[index]);
  const agent=page.locator('#source-server-agent');
  if(source.mode==='server'&&source.providerType){
   await expect(agent).toBeVisible();await expect(agent).toContainText('SYN443-Server/1');
  }else await expect(agent).toBeHidden();
  await page.locator('#source-name').fill('Edited '+source.id);
  await page.locator('#save-source').click();
  await expect(page.locator('#source-version')).toContainText('Версия источника: 8');
  await expect(page.locator('#source-provider-kind')).toHaveText(labels[index]);
  await expect(page.locator('#sources li')).toHaveCount(rows.length);
  await expect(item).toContainText('Edited '+source.id);
  await expect(item).toContainText('v8');
  expect(writes[index]).toMatchObject({id:source.id,mode:source.mode,revision:7});
  expect(writes[index]).not.toHaveProperty('providerType');
 }
 expect(writes).toHaveLength(rows.length);
});
test('inconsistent source provider types reject list detail and save responses',async({page,request})=>{
 const valid={...boundSource,providerType:'panel.remnawave'};
 const attempts=[];
 let listed={...valid,providerType:'subscription.url'},detail={...valid,providerType:null};
 await page.route('**/control/action',async route=>{
  const {action}=route.request().postDataJSON();
  if(action==='source.list')return route.fulfill({json:{sources:[listed],next:''}});
  if(action==='source.get')return route.fulfill({json:detail});
  if(action==='source.put'){
   attempts.push(route.request().postData());
   return route.fulfill({json:{...valid,revision:8,providerType:attempts.length===1?'subscription.manual':valid.providerType}});
  }
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request);
 await expect(page.locator('#status')).toContainText('Проверьте');
 await expect(page.locator('#sources li')).toHaveCount(0);
 listed=valid;
 await page.locator('#load-sources').click();
 await edit.click();
 await expect(page.locator('#status')).toContainText('Проверьте');
 await expect(page.locator('#source-id')).toHaveValue('');
 detail=valid;
 await edit.click();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 await page.locator('#save-source').click();
 await expect(page.locator('#pending')).toBeVisible();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 await page.locator('#retry-save').click();
 await expect(page.locator('#pending')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8');
 expect(attempts).toHaveLength(2);
 expect(attempts[1]).toBe(attempts[0]);
 expect(JSON.parse(attempts[0]).payload.source).not.toHaveProperty('providerType');
});
test('source editor binds selection and retry to the owner and external pair',async({page,request})=>{
 let detail=boundSource;
 const attempts=[];
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action==='source.list')return route.fulfill({json:{sources:[boundSource],next:''}});
  if(body.action==='source.get')return route.fulfill({json:detail});
  if(body.action==='source.put'){
   attempts.push(route.request().postData());
   const reply={...body.payload.source,revision:8,state:'active'};
   if(attempts.length===1)reply.externalUserId='43';
   return route.fulfill({json:reply});
  }
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request);
 for(const change of [{id:'another'},{owner:'foreign'},{resourceId:'panel-b'},{externalUserId:'43'}]){
  detail={...boundSource,...change};
  await edit.click();
  await expect(page.locator('#status')).toContainText('Проверьте');
  await expect(page.locator('#source-id')).toHaveValue('');
 }
 detail=boundSource;
 await edit.click();
 await expect(page.locator('#source-resource')).toHaveValue('panel-a');
 await expect(page.locator('#source-resource')).toBeDisabled();
 await expect(page.locator('#source-external')).toHaveValue('42');
 await expect(page.locator('#source-external')).toBeDisabled();
 await page.locator('#source-name').fill('Edited display name');
 await page.locator('#save-source').click();
 await expect(page.locator('#pending')).toBeVisible();
 await expect(page.locator('#source-external')).toHaveValue('42');
 await expect(page.locator('#source-version')).toContainText('7');
 await page.locator('#retry-save').click();
 await expect(page.locator('#pending')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('8');
 expect(attempts).toHaveLength(2);
 expect(attempts[1]).toBe(attempts[0]);
 expect(JSON.parse(attempts[0]).payload.source).toMatchObject({id:boundSource.id,owner:boundSource.owner,resourceId:'panel-a',externalUserId:'42'});
});
test('source editor forgets a late selection when the listed owner changes',async({page,request})=>{
 let release,started;
 const arrived=new Promise(resolve=>{started=resolve;});
 const held=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action==='source.list')return route.fulfill({json:{sources:[boundSource],next:''}});
  if(body.action==='source.get'){started();await held;return route.fulfill({json:boundSource});}
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request);
 await edit.click();await arrived;
 try{await page.locator('#owner').fill('second-owner');}finally{release();}
 await expect(page.locator('#load-sources')).toBeEnabled();
 await expect(page.locator('#source-id')).toHaveValue('');
 await expect(page.locator('#source-external')).toHaveValue('');
 await expect(page.locator('#sources li')).toHaveCount(0);
});

test('dependency preview keeps a source draft and distinguishes unknown from unused profiles',async({page,request})=>{
 let detail={...boundSource,routeDependencies:{profileIds:['selected-profile'],incomplete:false}};
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action==='source.list')return route.fulfill({json:{sources:[boundSource],next:''}});
  if(body.action==='source.get')return route.fulfill({json:detail});
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request);await edit.click();
 const summary=page.locator('#source-dependencies-summary'),list=page.locator('#source-dependencies-profiles');
 await expect(list.getByRole('listitem')).toHaveText('selected-profile');
 await expect(summary).toContainText('замените эти профили');
 const ids=Array.from({length:65},(_,index)=>'profile-'+String(index+1).padStart(2,'0'));
 detail={...boundSource,routeDependencies:{profileIds:ids,incomplete:false}};
 await page.locator('#source-dependencies-refresh').click();
 await expect(list.getByRole('listitem')).toHaveCount(32);await page.locator('#source-dependencies-more').click();
 await expect(list.getByRole('listitem')).toHaveCount(64);await page.locator('#source-dependencies-more').click();
 await expect(list.getByRole('listitem')).toHaveCount(65);await expect(list.getByRole('listitem').last()).toHaveText('profile-65');
 await expect(page.locator('#source-dependencies-more')).toBeHidden();
 await page.locator('#source-name').fill('Unsaved source name');
 detail={...boundSource,routeDependencies:{profileIds:[],incomplete:true}};
 await page.locator('#source-dependencies-refresh').click();
 await expect(list).toBeHidden();await expect(summary).toContainText('ещё проверяется');
 await expect(summary).not.toContainText('не используются');
 await expect(page.locator('#source-name')).toHaveValue('Unsaved source name');
 detail={...boundSource,routeDependencies:{profileIds:[],incomplete:false}};
 await page.locator('#source-dependencies-refresh').click();await expect(summary).toContainText('не используются');
 detail={...boundSource,routeDependencies:{profileIds:['<invalid>'],incomplete:false}};
 await page.locator('#source-dependencies-refresh').click();await expect(summary).toContainText('пока неизвестны');
 await expect(list).toBeHidden();await page.locator('#new-source').click();await expect(page.locator('#source-dependencies')).toBeHidden();
});

test('mobile quarantine distinguishes an unreadable refresh from a reviewable source version',async({page,request})=>{
 const source={...boundSource,mode:'server',resourceId:'',externalUserId:'',state:'quarantined',activeSnapshot:'previous',candidateSnapshot:'previous'};
 const actions=[];
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  actions.push(body.action);
  if(body.action==='source.list')return route.fulfill({json:{sources:[source],next:''}});
  if(body.action==='source.get')return route.fulfill({json:source});
  return route.fallback();
 });
 const edit=await sourceEditorPage(page,request);
 await edit.click();
 await expect(page.locator('#source-version')).toContainText('Предыдущая версия профилей сохранена');
 await expect(page.locator('#source-version')).toContainText('истории обновлений');
 await expect(page.locator('#source-review')).toBeHidden();
 delete source.activeSnapshot;delete source.candidateSnapshot;
 await edit.click();
 await expect(page.locator('#source-version')).toContainText('Опубликованных профилей пока нет');
 await expect(page.locator('#source-version')).not.toContainText('сохранена');
 await expect(page.locator('#source-review')).toBeHidden();
 await page.locator('#new-source').click();
 await expect(page.locator('#source-version')).not.toContainText('карантине');
 expect(actions).not.toContain('source.review');
 expect(actions).not.toContain('source.snapshot');
});

test('mobile source job reads the nested receipt and rejects a substituted result',async({page,request})=>{
 const source=await openQuarantine(page,request,()=>{throw Error('unexpected review');});
 const queued={id:'a'.repeat(128),sourceId:source.id,sourceRevision:source.revision,kind:'fetch',phase:'queued',attempts:0,reason:''};
 const failed={...queued,phase:'failed',attempts:1,reason:'subscription_ambiguous',extra:'synthetic-untrusted-field'};
 let reply;
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='source.sync'){
   expect(payload).toEqual({id:source.id,revision:source.revision});
   return route.fulfill({json:queued});
  }
  if(action!=='job.get')return route.fallback();
  expect(payload).toEqual({id:queued.id});
  return route.fulfill({json:reply});
 });
 const panel=page.locator('#job-status'),refresh=page.locator('#source-job');
 await page.locator('#sync-source').click();
 await expect(panel).toContainText('В очереди');
 const view={job:failed,observedAt:1800000020,leaseExpiresAt:0};
 for(const invalid of [failed,{...view,job:{...failed,id:'other'}},{...view,job:{...failed,sourceId:'other'}},
                       {...view,job:{...failed,sourceRevision:2}},{...view,job:{...failed,attempts:9}}]){
  reply=view;
  await refresh.click();
  await expect(panel).toContainText('Карантин · В подписке есть одинаковые профили');
  await expect(panel).toContainText('Утвердить этот ответ нельзя');
  await expect(panel).toContainText(queued.id);
  await expect(panel).not.toContainText('synthetic-untrusted-field');
  expect(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
  reply=invalid;
  await refresh.click();
  await expect(refresh).toBeEnabled();
  await expect(panel).toBeEmpty();
 }
});

test('mobile quarantine distinguishes unsupported profile protocols fields and Xray metadata in history and job details',async({page,request})=>{
 const source=await openQuarantine(page,request,()=>{throw Error('unexpected review');});
 const cases=[
  ['subscription_unsupported_protocol','Протокол профиля не поддерживается. Запросите профиль с поддерживаемым протоколом'],
  ['subscription_unsupported_field','Параметр профиля не поддерживается. Сверьте параметры со списком поддерживаемых полей'],
  ['subscription_xray_user_metadata','В профиле Xray не поддерживаются поля level и email. Запросите экспорт без этих полей'],
 ];
 const jobs=cases.map(([reason],i)=>({
  id:String(i).repeat(128),sourceId:source.id,sourceRevision:source.revision,kind:'fetch',phase:'failed',attempts:1,reason,
  protocol:'synthetic-protocol',field:'synthetic-field',level:'synthetic-level',email:'synthetic-metadata',
  message:'<a href="#synthetic-link">synthetic-detail</a>'
 }));
 let current;
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='job.list'){
   expect(payload).toEqual({sourceId:source.id,after:''});
   return route.fulfill({json:{sourceId:source.id,next:'',jobs:jobs.map((job,i)=>({job,updatedAt:1800000020-i,nextAttemptAt:0}))}});
  }
  if(action==='source.sync'){
   expect(payload).toEqual({id:source.id,revision:source.revision});
   return route.fulfill({json:{id:current.id,sourceId:source.id,sourceRevision:source.revision,kind:'fetch',phase:'queued',attempts:0,reason:''}});
  }
  if(action==='job.get'){
   expect(payload).toEqual({id:current.id});
   return route.fulfill({json:{job:current,observedAt:1800000020,leaseExpiresAt:0}});
  }
  return route.fallback();
 });
 await page.locator('#source-history').click();
 const history=page.locator('#source-history-list'),items=history.locator('li'),panel=page.locator('#job-status');
 await expect(items).toHaveCount(cases.length);
 async function checkReceipt(section,message,id){
  await expect(section).toContainText('Карантин · '+message+'. Утвердить этот ответ нельзя.');
  await expect(section).toContainText(id);
  await expect(section).not.toContainText(/synthetic-|subscription_|Не поддерживается формат подписки/);
  await expect(section.locator('button,a')).toHaveCount(0);
  expect(await section.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 }
 for(const [i,[,message]] of cases.entries()){
  current=jobs[i];
  await checkReceipt(items.nth(i),message,current.id);
  await page.locator('#sync-source').click();
  await expect(panel).toContainText('В очереди');
  await page.locator('#source-job').click();
  await checkReceipt(panel,message,current.id);
 }
 expect(await history.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 await expect(page.locator('#source-review-approve')).toBeDisabled();
});

test('mobile quarantine receipts preserve the older parsed candidate during approval',async({page,request})=>{
 const decisions=[];
 const source=await openQuarantine(page,request,async(route,body,source)=>{
  decisions.push(body.payload);
  return route.fulfill({json:{id:'new',sourceId:source.id,sourceRevision:3,hash,state:'active'}});
 });
 const longId='q'.repeat(128);
 const reasons=['subscription_empty_response','subscription_invalid','subscription_unsupported','subscription_ambiguous','subscription_size_limit','subscription_access_denied','subscription_fetch_unavailable','subscription_access_denied'];
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action!=='job.list')return route.fallback();
  expect(payload).toEqual({sourceId:source.id,after:''});
  const jobs=reasons.map((reason,i)=>({job:{
   id:i===0?longId:'attempt-'+i,sourceId:source.id,sourceRevision:3,kind:'fetch',phase:i===7?'cancelled':'failed',
   attempts:1,reason,ignored:'synthetic-untrusted-data'
  },updatedAt:1800000020+i,nextAttemptAt:0}));
  return route.fulfill({json:{sourceId:source.id,jobs,next:''}});
 });
 await expect(page.locator('#source-version')).toContainText('сохранённую версию');
 await page.locator('#source-history').click();
 const history=page.locator('#source-history-list'),items=history.locator('li');
 await expect(items).toHaveCount(reasons.length);
 await expect(items.first()).toContainText(longId);
 const labels=['пустой ответ','прочитать подписку','Не поддерживается формат подписки, протокол или поле профиля','В подписке есть одинаковые профили или противоречивые параметры подключения','превысил допустимый размер','Не удалось получить доступ к источнику'];
 for(const [index,label] of labels.entries()){
  await expect(items.nth(index)).toContainText(label);
  await expect(items.nth(index)).toContainText('Утвердить этот ответ нельзя');
 }
 await expect(items.nth(6)).not.toContainText('Карантин');
 await expect(items.nth(7)).not.toContainText('Карантин');
 await expect(history).not.toContainText('synthetic-untrusted-data');
 await expect(history.locator('button,a')).toHaveCount(0);
 expect(await history.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 await expect(page.locator('#source-review-approve')).toBeDisabled();
 await page.locator('#source-review-confirm').check();
 await page.locator('#source-review-approve').click();
 await expect(page.locator('#source-review')).toBeHidden();
 expect(decisions).toEqual([{sourceId:source.id,sourceRevision:3,candidate:'new',hash,active:'old',approve:true}]);
});

test('mobile quarantine history rejects mismatched and nonterminal receipts without retaining stale data',async({page,request})=>{
 const source={...boundSource,state:'quarantined',activeSnapshot:'previous',candidateSnapshot:'previous'};
 let scenario='valid';
 await page.route('**/control/action',async route=>{
  const {action}=route.request().postDataJSON();
  if(action==='source.list')return route.fulfill({json:{sources:[source],next:''}});
  if(action==='source.get')return route.fulfill({json:source});
  if(action!=='job.list')return route.fallback();
  const job={id:'receipt-one',sourceId:source.id,sourceRevision:7,kind:'resource',phase:'failed',attempts:1,reason:'subscription_invalid'};
  if(scenario==='foreign')job.sourceId='foreign-source';
  if(scenario==='oversized')job.id='x'.repeat(129);
  const jobs=[{job,updatedAt:1800000020,nextAttemptAt:scenario==='retry'?1800000060:0}];
  return route.fulfill({json:{sourceId:source.id,jobs,next:''}});
 });
 const edit=await sourceEditorPage(page,request);
 await edit.click();
 const read=page.locator('#source-history'),items=page.locator('#source-history-list li');
 for(const bad of ['foreign','retry','oversized']){
  scenario='valid';
  await read.click();
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('receipt-one');
  scenario=bad;
  await read.click();
  await expect(read).toBeEnabled();
  await expect(items).toHaveCount(0);
  await expect(page.locator('#source-review')).toBeHidden();
 }
});

test('mobile device source history separates handset and server attempts',async({page,request})=>{
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:393,height:852});
 const rows=[
  {deviceAttempts:1,waitingForDevice:true,nextAttemptAt:1800000070},
  {deviceAttempts:8,waitingForDevice:true,nextAttemptAt:0},
  {deviceAttempts:8,nextAttemptAt:1800000000},
  {nextAttemptAt:0},
 ];
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action!=='job.list')return route.continue();
  const jobs=rows.map((fields,i)=>({...fields,updatedAt:1800000020,job:{
   id:'device-job-'+i,sourceId:payload.sourceId,sourceRevision:2,kind:'device',
   phase:'queued',attempts:i===2?1:0,reason:'',
  }}));
  return route.fulfill({json:{sourceId:payload.sourceId,jobs,next:'',observedAt:1800000020}});
 });
 await page.goto(origin+'/#sources-title');
 await page.locator('#owner').fill('synthetic-user');await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 await page.locator('#source-history').click();
 const items=page.locator('#source-history-list li');
 await expect(items).toHaveCount(4);
 await expect(items.nth(0)).toContainText('Ожидает загрузки с устройства');
 await expect(items.nth(0)).toContainText('попыток на устройстве 1/8');
 await expect(items.nth(0)).toContainText('не ранее');
 await expect(items.nth(1)).toContainText('попыток на устройстве 8/8');
 await expect(items.nth(1)).not.toContainText('не ранее');
 await expect(items.nth(2)).toContainText('Обработка на сервере');
 await expect(items.nth(2)).toContainText('на сервере 1/8');
 await expect(items.nth(3)).toContainText('попыток 0');
 await expect(items.nth(3)).not.toContainText('на устройстве');
});

const replacementNow=1800000000;
const replacementReads=[
 ['source.get',{id:boundSource.id}],
 ['configuration.draft.get',{id:'draft-a'}],
 ['source.get',{id:'next-source'}],
 ['source.snapshot',{id:'next-source',snapshot:'next-active'}],
 ['source.get',{id:'next-source'}],
];
async function replacementSection(page,section){
 await page.locator('#console-nav-toggle').click();
 await page.locator('#console-nav a[href="#'+section+'-title"]').click();
 await expect(page.locator('#'+section+'-title')).toBeFocused();
}
async function openReplacement(page,request,width,minimal=false){
 await request.post(origin+'/fixture/reset',{data:{chatEmpty:true}});
 await page.setViewportSize({width,height:820});
 await page.clock.setFixedTime(new Date(replacementNow*1000));
 const old={sourceId:boundSource.id,profileId:'old-profile'};
 const plan={schemaVersion:1,graph:{
  profiles:{primary:old,backup:old,similar:{...old,profileId:'old-profile-2'},foreign:{...old,sourceId:'other-source'}},
  chains:{work:{dialOrder:['similar','primary']}},
  balancers:{pool:{type:'selector',members:['backup','foreign'],default:'backup',interruptExisting:false}},final:'pool'},
  network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4',
   rules:[{id:'work-rule',match:{domainSuffixes:['example.invalid']},action:'route',outbound:'work',matchAll:false}]},
  activation:{timeoutSeconds:30,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
 if(minimal){
  plan.graph.chains=null;delete plan.graph.balancers;plan.graph.final='primary';delete plan.network.rules;
 }
 const data={
  source:{...boundSource,routeDependencies:{profileIds:['old-profile','old-profile-2','unused'],incomplete:false}},
  draft:{id:'draft-a',targetKind:'device',targetId:'device-a',revision:4,baseRevision:0,baseHash:'',plan},
  target:{...boundSource,id:'next-source',externalUserId:'43',revision:9,activeSnapshot:'next-active',validUntil:replacementNow+600},
  view:{snapshot:{id:'next-active',sourceId:'next-source',sourceRevision:9,state:'active',count:1,
   observedAt:replacementNow-60,validUntil:replacementNow+300,quota:{expiresAt:replacementNow+400}},
   profiles:[{id:'next-profile',kind:'http',name:'Synthetic proxy'}]},
 };
 const reads=[],writes=[];
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='source.list')return route.fulfill({json:{sources:[data.source],next:''}});
  if(action==='configuration.draft.get'||action==='source.get'||action==='source.snapshot'){
   reads.push([action,payload]);
   if(action==='configuration.draft.get')return route.fulfill({json:data.draft});
   if(action==='source.snapshot'){
    if(data.denied)return route.fulfill({status:403,json:{code:'catalog_denied'}});
    return route.fulfill({json:data.view});
   }
   if(payload.id===boundSource.id)return route.fulfill({json:data.source});
   const afterSnapshot=reads.at(-2)?.[0]==='source.snapshot';
   return route.fulfill({json:afterSnapshot&&data.head?data.head:data.target});
  }
  if(action.startsWith('source.')||action.startsWith('configuration.draft.')||
     action==='configuration.publish'||action==='configuration.layers.draft.put'||action==='configuration.preview.request'){
   writes.push(action);return route.fulfill({status:400,json:{}});
  }
  return route.fallback();
 });
 await page.goto(origin+'/#draft-title');
 await page.locator('#draft-id').fill(data.draft.id);await page.locator('#open-draft').click();
 const text=JSON.stringify(plan,null,2);
 await expect(page.locator('#plan')).toHaveValue(text);
 await replacementSection(page,'sources');
 await page.locator('#owner').fill(data.source.owner);await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).click();
 const field=id=>page.locator('#source-replace-'+id);
 await expect(field('profile')).toBeEnabled();
 await field('profile').selectOption(old.profileId);
 await field('source').fill(data.target.id);await field('target').fill('next-profile');
 await expect(field('preview')).toBeEnabled();
 reads.length=0;
 return {data,reads,writes,text,field};
}

test('source replacement preserves absent and null optional route maps',async({page,request})=>{
 const {reads,writes,text,field}=await openReplacement(page,request,360,true);
 await field('preview').click();
 await field('apply').click();
 await expect(field('status')).toContainText('Профиль заменён в личном черновике');
 const expected=JSON.parse(text);
 for(const tag of ['primary','backup'])expected.graph.profiles[tag]={sourceId:'next-source',profileId:'next-profile'};
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 expect(reads).toEqual(replacementReads);expect(writes).toEqual([]);
});

test('mobile source replacement edits only matching tags in the open draft without writing',async({page,request})=>{
 const {data,reads,writes,text,field}=await openReplacement(page,request,390);
 await expect(field('profile').locator('option')).toHaveText(['old-profile','old-profile-2']);
 await field('source').fill(boundSource.id);await expect(field('preview')).toBeDisabled();
 await field('source').fill(data.target.id);
 await field('preview').click();
 await expect(field('summary')).toContainText('draft-a (версия 4)');
 await expect(field('summary')).toContainText('source-bound/old-profile на next-source/next-profile');
 await expect(field('tags').locator('li')).toHaveText(['primary','backup']);
 await expect(page.locator('#plan')).toHaveValue(text);
 expect(reads).toEqual([]);
 await field('apply').click();
 await expect(field('status')).toContainText('Профиль заменён в личном черновике');
 await expect(field('review')).toBeHidden();
 expect(reads).toEqual(replacementReads);
 await page.locator('#source-replace a[href="#draft-title"]').click();
 await expect(page.locator('#draft-title')).toBeFocused();
 const expected=JSON.parse(text);
 for(const tag of ['primary','backup'])expected.graph.profiles[tag]={sourceId:'next-source',profileId:'next-profile'};
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 await expect(page.locator('#draft-version')).toContainText('Версия черновика: 4');
 await expect(page.locator('#save-draft')).toBeEnabled();
 expect(writes).toEqual([]);
});

test('mobile source replacement rejects stale dependencies drafts and target profiles',async({page,request})=>{
 const {data,reads,writes,text,field}=await openReplacement(page,request,320);
 const initial=structuredClone(data);
 for(const [name,count,change] of [
  ['source revision',1,d=>d.source.revision++],
  ['missing reference',1,d=>d.source.routeDependencies.profileIds=['old-profile-2']],
  ['partial dependencies',1,d=>d.source.routeDependencies.incomplete=true],
  ['new draft revision',2,d=>d.draft.revision++],
  ['changed draft recipient',2,d=>d.draft.targetId='device-b'],
  ['changed draft plan',2,d=>d.draft.plan.graph.final='foreign'],
  ['expired source',3,d=>d.target.validUntil=replacementNow],
  ['revoked source',3,d=>d.target.state='revoked'],
  ['similar profile only',4,d=>d.view.profiles[0].id='next-profile-2'],
  ['foreign snapshot',4,d=>d.view.snapshot.sourceId='other-source'],
  ['previous revision',4,d=>d.view.snapshot.sourceRevision--],
  ['partial profile list',4,d=>d.view.snapshot.count++],
  ['inactive snapshot',4,d=>d.view.snapshot.state='quarantined'],
  ['head advanced',5,d=>d.head={...d.target,activeSnapshot:'different'}],
  ['revision advanced',5,d=>d.head={...d.target,revision:d.target.revision+1}],
  ['profile deadline',5,d=>d.view.snapshot.validUntil=replacementNow],
  ['quota deadline',5,d=>d.view.snapshot.quota.expiresAt=replacementNow],
 ]){
  await test.step(name,async()=>{
   Object.assign(data,structuredClone(initial),{head:null});reads.length=0;
   await field('preview').click();await expect(field('apply')).toBeEnabled();
   change(data);
   await field('apply').click();
   await expect(field('status')).toContainText(count<=2?'Черновик или зависимости изменились':'Не удалось подтвердить замену');
   await expect(field('review')).toBeHidden();await expect(field('apply')).toBeDisabled();
   await expect(page.locator('#plan')).toHaveValue(text);
   expect(reads).toEqual(replacementReads.slice(0,count));
   expect(writes).toEqual([]);
  });
 }
});

test('mobile source replacement requires complete matching dependencies and a clean personal draft',async({page,request})=>{
 const {data,reads,writes,text,field}=await openReplacement(page,request,320);
 const dependencies=data.source.routeDependencies,refresh=page.locator('#source-dependencies-refresh');
 await field('preview').click();await expect(field('apply')).toBeEnabled();
 for(const invalid of [{...dependencies,incomplete:true},{profileIds:[],incomplete:false},
  {profileIds:['old-profile','old-profile'],incomplete:false},null]){
  data.source.routeDependencies=invalid;
  await refresh.click();await expect(refresh).toBeEnabled();
  await expect(page.locator('#source-replace')).toBeHidden();
  await expect(field('review')).toBeHidden();await expect(field('apply')).toBeDisabled();
 }
 data.source.routeDependencies={profileIds:['unrelated'],incomplete:false};
 await refresh.click();await expect(field('status')).toContainText('нет этих профилей');
 await expect(field('fields')).toBeHidden();
 data.source.routeDependencies=dependencies;
 await refresh.click();await expect(field('profile')).toBeEnabled();
 await replacementSection(page,'draft');
 const changed=JSON.parse(text);changed.network.dnsStrategy='ipv4_only';
 const unsaved=JSON.stringify(changed,null,2);
 await page.locator('#plan').fill(unsaved);
 await replacementSection(page,'sources');
 await expect(field('status')).toContainText('сначала сохраните');
 await expect(field('fields')).toBeHidden();
 await expect(page.locator('#plan')).toHaveValue(unsaved);
 await replacementSection(page,'draft');await page.locator('#open-draft').click();
 await expect(page.locator('#plan')).toHaveValue(text);
 await page.locator('#draft-id').fill('another-draft');
 await replacementSection(page,'sources');
 await expect(field('status')).toContainText('Откройте сохранённый личный черновик');
 await expect(field('fields')).toBeHidden();
 expect(reads.map(([action])=>action)).toEqual([...Array(6).fill('source.get'),'configuration.draft.get']);
 expect(writes).toEqual([]);
});

test('mobile source replacement ignores stale clicks and late reads after switching drafts',async({page,request})=>{
 const {data,reads,writes,text,field}=await openReplacement(page,request,390);
 await field('preview').click();
 const obsolete=await field('apply').evaluateHandle(button=>button.onclick);
 await replacementSection(page,'draft');
 data.draft={...data.draft,id:'draft-b',targetId:'device-b'};
 await page.locator('#draft-id').fill(data.draft.id);await page.locator('#open-draft').click();
 await expect(page.locator('#target-id')).toHaveValue('device-b');
 await replacementSection(page,'sources');
 await expect(field('review')).toBeHidden();
 await field('preview').click();await expect(field('summary')).toContainText('draft-b');
 reads.length=0;
 await obsolete.evaluate(invoke=>invoke());await obsolete.dispose();
 await expect(field('apply')).toBeEnabled();expect(reads).toEqual([]);

 // Hold the final verified response body even if the caller later aborts the request.
 await page.evaluate(()=>{
  const original=window.fetch.bind(window);
  let heads=0;
  window.fetch=async(url,options)=>{
   const response=await original(url,options);
   if(url!=='/control/action')return response;
   const {action,payload}=JSON.parse(options.body);
   if(action==='source.get'&&payload.id==='next-source'&&++heads===2){
    const read=response.json.bind(response);
    response.json=async()=>{
     const body=await read();
     await new Promise(resolve=>{window.releaseReplacement=resolve;});
     return body;
    };
   }
   return response;
  };
 });
 try{
  await field('apply').click();
  await page.waitForFunction(()=>typeof window.releaseReplacement==='function');
  await expect(field('apply')).toBeDisabled();
  await page.locator('#source-replace a[href="#draft-title"]').click();
  await expect(page.locator('#draft-title')).toBeFocused();
 }finally{await page.evaluate(()=>window.releaseReplacement?.());}
 await expect(page.locator('#open-draft')).toBeEnabled();
 await expect(page.locator('#plan')).toHaveValue(text);
 await expect(page.locator('#draft-id')).toHaveValue('draft-b');
 await replacementSection(page,'sources');
 await expect(field('review')).toBeHidden();
 await expect(field('status')).not.toContainText('Профиль заменён');
 const expected=structuredClone(replacementReads);expected[1][1].id='draft-b';
 expect(reads).toEqual(expected);expect(writes).toEqual([]);
});

test('mobile source replacement clears private data when profile access is lost',async({page,request})=>{
 const {data,reads,writes,field}=await openReplacement(page,request,320);
 await field('preview').click();await expect(field('apply')).toBeEnabled();
 data.denied=true;
 await field('apply').click();
 await expect(page.locator('#login')).toBeEnabled();
 await expect(page.locator('#status')).toContainText('Доступ отозван или недостаточно прав');
 await expect(page.locator('#workspace')).toBeHidden();
 for(const id of ['draft-id','plan','source-id','source-replace-source','source-replace-target']){
  await expect(page.locator('#'+id)).toHaveValue('');
 }
 await expect(field('summary')).toHaveText('');await expect(field('tags').locator('li')).toHaveCount(0);
 await expect(field('apply')).toBeDisabled();
 expect(reads).toEqual(replacementReads.slice(0,4));expect(writes).toEqual([]);
});
