import {readFileSync} from 'node:fs';
import {test,expect} from '@playwright/test';
const origin='http://127.0.0.1:17851';
async function state(request){return (await request.post(origin+'/fixture/state',{data:{}})).json();}
async function start(page,request,options={}){
 await request.post(origin+'/fixture/reset',{data:options});await page.goto(origin);
 await expect(page.locator('#load-inventory')).toBeEnabled();await page.locator('#inventory-device').fill('device-a');await page.locator('#load-inventory').click();
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 await expect(page.locator('#layer-from-device')).toBeEnabled();await page.locator('#layer-from-device').click();
 const proposal=JSON.parse(await page.locator('#layer-proposal').inputValue());
 expect(proposal.bundles[0].baseRevision).toBe(7);expect(proposal.bundles[0].baseHash).toBe('a'.repeat(64));
 expect(proposal.bundles[0].layers[0]).toEqual({id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null});
 const own=proposal.bundles[0].layers.find(l=>l.kind==='device');own.changes=[{path:'/network/dnsStrategy',operation:'set',value:'ipv4_only'}];
 await page.locator('#layer-proposal').fill(JSON.stringify(proposal,null,2));return proposal;
}
async function save(page){await page.locator('#layer-save').click();await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');}
async function preview(page){await page.locator('#layer-preview').click();await expect(page.locator('#layer-poll')).toBeEnabled();await page.locator('#layer-poll').click();}

test('publication preview shows server reviewed before and after and clears on editing',async({page,request})=>{
 await page.setViewportSize({width:390,height:844});
 await start(page,request,{publicationReview:true,internalRoutes:true,privateProbeTargets:true});
 await save(page);await preview(page);
 await expect(page.locator('#layer-impact > ul > li')).toContainText('путь к внутренней сети');
 await expect(page.locator('#layer-impact > ul > li')).toContainText('проверки по частным адресам');
 const diff=page.getByRole('region',{name:'До и после публикации'});
 await expect(diff.getByRole('heading',{name:/Устройство device-a .*версия/})).toBeVisible();
 await expect(diff.getByText('До: Предпочитать IPv4 · После: Только IPv4')).toBeVisible();
 await expect(diff.getByText('Значение изменилось и скрыто.')).toBeVisible();
 await expect(diff.getByText('Не показано изменений полей: 2')).toBeVisible();
 await expect(page.locator('#layer-impact')).toContainText('Назначенные слои: 2 → 2 · добавлено 0 · снято 0 · изменена версия или порядок 1');
 await expect(diff).not.toContainText('template-a');
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await page.locator('#layer-confirm').check();
 await expect(page.locator('#layer-publish')).toBeEnabled();
 const editor=page.locator('#layer-proposal');
 await editor.fill((await editor.inputValue())+' ');
 await expect(diff).toHaveCount(0);
 await expect(page.locator('#layer-publish')).toBeDisabled();
 expect((await state(request)).calls).not.toContain('configuration.publish');
});

test('publication preview rejects before and after for a different layer',async({page,request})=>{
 await start(page,request,{publicationReview:true,invalidPublicationReview:true});
 await save(page);await preview(page);
 await expect(page.locator('#layer-review')).toBeHidden();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await expect(page.getByRole('region',{name:'До и после публикации'})).toHaveCount(0);
 expect((await state(request)).calls).not.toContain('configuration.publish');
});

test('starting a layer edit for another device preserves the unsaved draft',async({page,request})=>{
 await page.setViewportSize({width:390,height:844});
 await start(page,request,{runtimeSecondDevice:true});
 const editor=page.locator('#layer-proposal'),draftId=page.locator('#layer-id');
 const edit=page.locator('#layer-from-device'),hint=page.locator('#layer-unsaved-hint');
 const text=await editor.inputValue(),id=await draftId.inputValue();
 await expect(edit).toBeDisabled();
 await expect(hint).toBeVisible();

 await page.locator('#console-nav-toggle').click();
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await page.locator('#inventory-device').fill('device-b');
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 await expect(edit).toBeDisabled();
 await expect(hint).toBeVisible();
 await page.evaluate(()=>document.getElementById('layer-from-device').onclick());
 await expect(page.locator('#status')).toContainText('Проверьте поля и структуру данных.');
 await expect(editor).toHaveValue(text);
 await expect(draftId).toHaveValue(id);
 expect((await state(request)).operations).toBe(0);

 await save(page);
 await expect(hint).toBeHidden();
 await expect(edit).toBeEnabled();
 await edit.click();
 const next=JSON.parse(await editor.inputValue());
 expect(next).toMatchObject({targetKind:'device',targetId:'device-b',draftRevision:1});
 expect(next.draftId).not.toBe(id);
 const server=await state(request);
 expect(server.layerDrafts).toHaveLength(1);
 expect(server.layerDrafts[0]).toMatchObject({id,proposal:{targetId:'device-a'}});
 expect(server.operations).toBe(1);
 expect(server.calls).not.toContain('configuration.preview.request');
 expect(server.calls).not.toContain('configuration.publish');
});

test('a published layer can be followed by a fresh device draft while later edits stay protected',async({page,request})=>{
 await page.setViewportSize({width:390,height:844});
 await start(page,request,{runtimeSecondDevice:true});
 await save(page);
 const editor=page.locator('#layer-proposal'),draftId=page.locator('#layer-id');
 const edit=page.locator('#layer-from-device'),hint=page.locator('#layer-unsaved-hint');
 const text=await editor.inputValue(),id=await draftId.inputValue();
 await preview(page);
 await page.locator('#layer-confirm').check();
 await page.locator('#layer-publish').click();
 await page.locator('#layer-poll').click();
 await expect(page.locator('#layer-result')).toContainText('Желаемая конфигурация опубликована.');
 await expect(editor).toHaveValue(text);
 await expect(draftId).toHaveValue(id);
 await expect(edit).toBeDisabled();
 await expect(page.locator('#layer-preview')).toBeDisabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();

 await page.locator('#console-nav-toggle').click();
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await page.locator('#inventory-device').fill('device-b');
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 await expect(edit).toBeEnabled();
 await expect(hint).toBeHidden();
 await expect(page.locator('#layer-preview')).toBeDisabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();

 const changed=JSON.parse(text);
 changed.approvalUntilMs++;
 await editor.fill(JSON.stringify(changed,null,2));
 await expect(edit).toBeDisabled();
 await expect(hint).toBeVisible();
 await editor.fill(text);
 await expect(edit).toBeEnabled();
 await edit.click();
 const next=JSON.parse(await editor.inputValue());
 expect(next).toMatchObject({targetKind:'device',targetId:'device-b',draftRevision:1});
 expect(next.draftId).not.toBe(id);
 await expect(edit).toBeDisabled();
 const server=await state(request);
 expect(server.operations).toBe(3);
 expect(server.layerDrafts).toHaveLength(1);
 expect(server.layerDrafts[0]).toMatchObject({id,proposal:{targetId:'device-a'}});
});

test('private layer discard requires confirmation and retains unsaved editor without publication',async({page,request})=>{
 await start(page,request);await save(page);await page.locator('#layer-list').click();
 const edited=JSON.parse(await page.locator('#layer-proposal').inputValue());edited.mode='home_wifi';
 const text=JSON.stringify(edited,null,2);await page.locator('#layer-proposal').fill(text);
 await expect(page.locator('#layer-discard')).toBeDisabled();await page.locator('#layer-discard-confirm').check();await page.locator('#layer-discard').click();
 await expect(page.locator('#layer-version')).toHaveText('Сохранённый черновик удалён');await expect(page.locator('#layer-proposal')).toHaveValue(text);
 await expect(page.locator('#layer-saved option')).toHaveCount(0);await expect(page.locator('#layer-preview')).toBeDisabled();await expect(page.locator('#layer-discard')).toBeDisabled();
 const s=await state(request);expect(s.layerDrafts).toHaveLength(0);expect(s.operations).toBe(2);expect(s.calls).not.toContain('configuration.preview.request');expect(s.calls).not.toContain('configuration.publish');
});

test('private layer discard lost acknowledgment retains exact operation until verified receipt',async({page,request})=>{
 await start(page,request,{discardFailOnce:true});await save(page);const text=await page.locator('#layer-proposal').inputValue();
 await page.locator('#layer-discard-confirm').check();await page.locator('#layer-discard').click();
 await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#discard-save')).toBeDisabled();
 await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');expect((await state(request)).operations).toBe(2);
 await page.locator('#retry-save').click();await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#layer-version')).toHaveText('Сохранённый черновик удалён');
 await expect(page.locator('#layer-proposal')).toHaveValue(text);const s=await state(request);expect(s.operations).toBe(2);expect(s.calls.filter(x=>x==='configuration.layers.draft.discard')).toHaveLength(2);
});

test('private layer discard conflicts and substituted receipts never clear the current editor',async({page,request})=>{
 for(const options of [{discardConflict:true},{discardMismatch:true}]){
  await start(page,request,options);await save(page);const text=await page.locator('#layer-proposal').inputValue();
  await page.locator('#layer-discard-confirm').check();await page.locator('#layer-discard').click();
  await expect(page.locator('#status')).toContainText(options.discardConflict?'Версия изменилась':'Проверьте поля');
  await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');await expect(page.locator('#layer-proposal')).toHaveValue(text);await expect(page.locator('#layer-publish')).toBeDisabled();
  const s=await state(request);expect(s.calls).not.toContain('configuration.publish');expect(s.calls).not.toContain('configuration.preview.request');
 }
});

test('private layer draft inventory lists metadata and reopens without implicit publication',async({page,request})=>{
 await start(page,request);await save(page);const before=await page.locator('#layer-proposal').inputValue();
 await page.locator('#layer-list').click();await expect(page.locator('#layer-saved option')).toHaveCount(1);
 await expect(page.locator('#layer-proposal')).toHaveValue(before);expect((await state(request)).operations).toBe(1);
 await page.locator('#layer-proposal').fill('{}');await page.locator('#layer-open-saved').click();
 await expect(page.locator('#layer-proposal')).toHaveValue(before);await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');
 const s=await state(request);expect(s.calls).toContain('configuration.layers.drafts.list');expect(s.calls).toContain('configuration.layers.draft.get');expect(s.calls).not.toContain('configuration.preview.request');expect(s.calls).not.toContain('configuration.publish');expect(s.operations).toBe(1);
});

test('private layer draft inventory rejects substituted duplicate oversized and unexpected metadata',async({page,request})=>{
 for(const options of [{draftListMismatch:true},{draftListDuplicate:true},{draftListExcess:true},{draftListExtra:true}]){
  await start(page,request,options);await save(page);const before=await page.locator('#layer-proposal').inputValue();
  await page.locator('#layer-list').click();await expect(page.locator('#status')).toContainText('Проверьте поля');
  await expect(page.locator('#layer-saved option')).toHaveCount(0);await expect(page.locator('#layer-open-saved')).toBeDisabled();await expect(page.locator('#layer-proposal')).toHaveValue(before);
  expect(await page.evaluate(()=>window.injected)).toBeUndefined();expect((await state(request)).operations).toBe(1);
 }
});

test('private layer draft inventory disappears on rights withdrawal and logout',async({page,request})=>{
 await start(page,request);await save(page);await page.locator('#layer-list').click();await expect(page.locator('#layer-saved option')).toHaveCount(1);
 await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#layer-list').click();await expect(page.locator('#status')).toContainText('Доступ отозван');
 await expect(page.locator('#layer-saved option')).toHaveCount(0);await expect(page.locator('#layer-proposal')).toHaveValue('');await expect(page.locator('#layer-list')).toBeDisabled();
 await start(page,request);await save(page);await page.locator('#layer-list').click();await expect(page.locator('#layer-saved option')).toHaveCount(1);
 await page.locator('#logout').click();await expect(page.locator('#layer-saved option')).toHaveCount(0);await expect(page.locator('#layer-list-status')).toHaveText('');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('empty private layer draft inventory preserves an unsaved proposal and does not invent a copy',async({page,request})=>{
 await start(page,request);const before=await page.locator('#layer-proposal').inputValue();await page.locator('#layer-list').click();
 await expect(page.locator('#layer-list-status')).toContainText('нет сохранённых');await expect(page.locator('#layer-saved option')).toHaveCount(0);
 await expect(page.locator('#layer-open-saved')).toBeDisabled();await expect(page.locator('#layer-proposal')).toHaveValue(before);expect((await state(request)).operations).toBe(0);
});

test('user impact preview validates device owners before showing private routes',async({page,request})=>{
 const reads=[];
 page.on('request',req=>{
  if(new URL(req.url()).pathname==='/control/group-network-impact')reads.push(req.postDataJSON());
 });
 for(const badOwner of [true,false]){
  const proposal=await start(page,request,{internalRoutes:true,opaqueOwners:true});
  const owner='u'.repeat(43);
  proposal.targetKind='user';proposal.targetId=owner;
  const first=proposal.bundles[0];
  first.layers.splice(1,0,{id:owner,kind:'user',priority:0,revision:1,changes:[],permissions:[]});
  const second=structuredClone(first);second.device=badOwner?'device-b':'device-c';
  second.baseRevision=0;second.baseHash='';
  second.layers.at(-1).id=second.device;
  proposal.bundles.push(second);
  await page.locator('#layer-proposal').fill(JSON.stringify(proposal));
  await save(page);await preview(page);
  if(badOwner){
   await expect(page.locator('#layer-job')).toContainText('"state": "ready"');
   await expect(page.locator('#status')).toContainText('Проверьте поля и структуру данных.');
   await expect(page.locator('#layer-preview')).toBeEnabled();
   await expect(page.locator('#layer-poll')).toBeDisabled();
   await expect(page.locator('#layer-review')).toBeHidden();
   await expect(page.locator('#layer-publish')).toBeDisabled();
   expect(reads).toHaveLength(0);
   continue;
  }
  const rows=page.locator('#layer-impact > ul > li');
  await expect(rows).toHaveCount(2);
  for(const [index,id] of ['device-a','device-c'].entries()){
   await expect(rows.nth(index)).toContainText(id+' · владелец '+owner);
   await expect(rows.nth(index)).toContainText('путь к внутренней сети');
   await expect(rows.nth(index)).not.toContainText('DNS может использовать NetBird');
   await expect(rows.nth(index)).not.toContainText('проверки по частным адресам');
  }
  expect(reads).toHaveLength(1);
  expect(reads[0]).toMatchObject({includeInternalRoutes:true,includeLiteralNetworks:true,includePrivateProbeTargets:true,bundles:proposal.bundles});
  await expect(page.locator('#layer-confirm')).not.toBeChecked();
  await expect(page.locator('#layer-publish')).toBeDisabled();
  expect((await state(request)).calls).not.toContain('configuration.publish');
 }
});

test('group publication review shows each owner and the network dependencies declared for that device',async({page,request})=>{
 const proposal=await start(page,request,{publicationReview:true});
 await page.route('**/control/group-network-impact',route=>{
  const {effectiveHash,bundles,includeLiteralNetworks,includeInternalRoutes,includePrivateProbeTargets}=route.request().postDataJSON();
  expect(includePrivateProbeTargets).toBe(true);
  expect(includeInternalRoutes).toBe(true);
  expect(includeLiteralNetworks).toBe(true);
  expect(bundles.map(bundle=>bundle.device)).toEqual(['device-a','device-b']);
  return route.fulfill({json:{effectiveHash,recipients:[
   {device:'device-b',netbird:true,overlayDns:true,homeProof:false,internalRoutes:true,privateProbeTargets:true,literalNetworks:{dnsAddress:true,routePrefix:true}},
   {device:'device-a',netbird:false,overlayDns:false,homeProof:false,internalRoutes:false,privateProbeTargets:false,literalNetworks:{dnsAddress:false,routePrefix:false}},
  ]}});
 });
 await page.setViewportSize({width:360,height:800});
 proposal.targetKind='group';proposal.targetId='guest-group';
 const first=proposal.bundles[0];
 first.layers.splice(1,0,{id:'guest-group',kind:'group',priority:12,revision:2,changes:[],permissions:[]});
 const second=structuredClone(first);second.device='device-b';second.baseRevision=0;second.baseHash='';
 first.layers[0].changes=[{path:'/graph/profiles',operation:'set',value:{entry:{sourceId:'synthetic-source',profileId:'synthetic-private-profile'}}}];
 second.layers[0].changes=[{path:'/graph/netbird',operation:'delete'},
  {path:'/network',operation:'set',value:{dnsServers:{home:{address:'dns.example.invalid'}},homeProof:{}}}];
 proposal.bundles.push(second);
 await page.locator('#layer-proposal').fill(JSON.stringify(proposal));
 await save(page);await preview(page);
 const review=page.locator('#layer-impact');
 await expect(review.getByRole('heading',{name:'Затронутые устройства (2)'})).toBeVisible();
 await expect(review.getByRole('region',{name:'До и после публикации'}).getByText('Приоритет группы: 0 → 12')).toBeVisible();
 const rows=review.locator(':scope > ul > li');
 await expect(rows).toHaveCount(2);
 await expect(rows.nth(0)).toContainText('В этих категориях частные зависимости не заданы.');
 await expect(rows.nth(0)).not.toContainText('DNS может использовать NetBird');
 await expect(rows.nth(0)).not.toContainText('путь к внутренней сети');
 await expect(rows.nth(0)).not.toContainText('проверки по частным адресам');
 await expect(rows.nth(1)).toContainText('проверки по частным адресам');
 await expect(rows.nth(1)).toContainText('путь к внутренней сети');
 await expect(rows.nth(1)).toContainText('В итоговой конфигурации: NetBird, DNS может использовать NetBird, DNS по частному адресу, маршруты к частным подсетям');
 await expect(rows.nth(0)).toContainText('device-a · владелец synthetic-user · исходная версия 7');
 await expect(rows.nth(1)).toContainText('device-b · владелец synthetic-second · первая конфигурация');
 await expect(rows.nth(0).getByText('Разделы предложения',{exact:false})).toContainText('Профили подписок');
 await expect(rows.nth(1).getByText('Разделы предложения',{exact:false})).toContainText('DNS-серверы');
 await expect(rows.nth(1)).toContainText('Признаки домашней сети');await expect(rows.nth(1)).toContainText('NetBird');
 await expect(review).not.toContainText('dns.example.invalid');await expect(review).not.toContainText('synthetic-private-profile');
 await rows.nth(1).locator('summary').click();await expect(rows.nth(1).getByText('Шаблон template-a',{exact:false})).toBeVisible();
 const confirmationScope='Публикация · Группа · guest-group · Устройств 2';
 await expect(review.locator(':scope > :last-child')).toHaveText(confirmationScope);
 await expect(page.locator('#layer-confirm')).toHaveAccessibleDescription(confirmationScope);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
 await expect(page.locator('#layer-publish')).toBeDisabled();expect((await state(request)).calls).not.toContain('configuration.publish');
});

test('group review can retry a mismatched impact without publishing or recreating the draft',async({page,request})=>{
 const proposal=await start(page,request);
 proposal.targetKind='group';proposal.targetId='guest-group';
 await page.locator('#layer-proposal').fill(JSON.stringify(proposal));
 const reads=[];
 const recipient={device:'device-a',netbird:false,overlayDns:false,homeProof:false,internalRoutes:false,
  privateProbeTargets:true,literalNetworks:{dnsAddress:false,routePrefix:false}};
 const invalid=[
  {...recipient,device:'another-device'},
  {...recipient,literalNetworks:{dnsAddress:'private-address',routePrefix:false}},
  {...recipient,internalRoutes:'false'},
  {...recipient,internalRoutes:undefined},
  {...recipient,privateProbeTargets:'false'},
  {...recipient,privateProbeTargets:undefined},
 ];
 await page.route('**/control/group-network-impact',route=>{
  const body=route.request().postDataJSON();
  reads.push(body);
  const attempt=reads.length;
  if(attempt===1)return route.fulfill({json:{effectiveHash:'0'.repeat(64),recipients:[recipient]}});
  // A previous server can reject an unknown option before projecting recipients.
  if(attempt===invalid.length+2)return route.fulfill({status:400,json:{}});
  return route.fulfill({json:{effectiveHash:body.effectiveHash,recipients:[invalid[attempt-2]??recipient]}});
 });
 await save(page);await preview(page);
 for(let failure=1;failure<=invalid.length+2;failure++){
  await expect(page.getByText('Не удалось сверить итоговые настройки устройств.',{exact:false})).toBeVisible();
  await expect(page.locator('#layer-review')).toBeHidden();
  await expect(page.locator('#layer-publish')).toBeDisabled();
  await expect(page.locator('#layer-poll')).toBeEnabled();
  expect(reads).toHaveLength(failure);
  await page.locator('#layer-poll').click();
 }
 await expect(page.locator('#layer-review')).toBeVisible();
 await expect(page.locator('#layer-impact > ul > li')).toContainText('В итоговой конфигурации: проверки по частным адресам');
 expect(reads).toHaveLength(invalid.length+3);
 expect(reads[0]).toMatchObject({includePrivateProbeTargets:true,includeInternalRoutes:true,includeLiteralNetworks:true,bundles:proposal.bundles});
 for(const retry of reads.slice(1))expect(retry).toEqual(reads[0]);
 await expect(page.locator('#layer-confirm')).not.toBeChecked();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 const observed=await state(request);
 expect(observed.calls.filter(call=>call==='configuration.layers.draft.put')).toHaveLength(1);
 expect(observed.calls.filter(call=>call==='configuration.preview.request')).toHaveLength(1);
 expect(observed.calls).not.toContain('configuration.publish');
});

test('a confirmed publication review expires while the administrator is reading it',async({page,request})=>{
 await page.clock.install();
 await start(page,request);await save(page);await preview(page);
 await page.locator('#layer-confirm').check();await expect(page.locator('#layer-publish')).toBeEnabled();
 await page.clock.fastForward(125000);
 await expect(page.locator('#layer-review')).toBeHidden();await expect(page.locator('#layer-impact')).toBeEmpty();
 await expect(page.locator('#layer-confirm')).not.toHaveAttribute('aria-describedby',/./);
 await expect(page.locator('#layer-publish')).toBeDisabled();await expect(page.locator('#layer-confirm')).not.toBeChecked();
 await expect(page.locator('#layer-preview')).toBeEnabled();expect((await state(request)).calls).not.toContain('configuration.publish');
});

test('layer editor preserves inheritance and requires explicit reviewed publication',async({page,request})=>{
 const proposal=await start(page,request);await save(page);await preview(page);
 await expect(page.locator('#layer-review')).toBeVisible();await expect(page.locator('#layer-impact')).toContainText('template-a');await expect(page.locator('#layer-impact')).toContainText('device-a');
 await expect(page.locator('#layer-confirm')).toHaveAccessibleDescription('Публикация · Устройство · device-a · Устройств 1');
 await expect(page.locator('#layer-publish')).toBeDisabled();expect((await state(request)).calls).not.toContain('configuration.publish');
 await page.locator('#layer-confirm').check();await page.locator('#layer-publish').click();
 await expect(page.locator('#layer-proposal')).toBeDisabled();await page.locator('#layer-poll').click();
 await expect(page.locator('#layer-result')).toContainText('Желаемая конфигурация опубликована. Активация Android ещё не подтверждена.');
 const s=await state(request);expect(s.operations).toBe(3);expect(s.layerDrafts).toHaveLength(1);expect(s.layerDrafts[0].proposal).toEqual(proposal);
 await page.setViewportSize({width:360,height:800});expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test('layer save lost acknowledgment replays one private revision and remains reopenable',async({page,request})=>{
 await start(page,request,{failSave:true});await page.locator('#layer-save').click();await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#layer-proposal')).toBeDisabled();
 await page.locator('#retry-save').click();await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');await expect(page.locator('#pending')).toBeHidden();
 await page.locator('#layer-proposal').fill('{}');await page.locator('#layer-load').click();await expect(page.locator('#layer-proposal')).toHaveValue(/"draftRevision": 1/);
 expect(JSON.parse(await page.locator('#layer-proposal').inputValue()).draftRevision).toBe(1);
 const s=await state(request);expect(s.operations).toBe(1);expect(s.layerDrafts[0].revision).toBe(1);expect(s.calls).not.toContain('configuration.publish');
});

test('layer publication lost acknowledgment reuses operation even after terminal commit',async({page,request})=>{
 const received=[];
 await page.route('**/control/action',route=>{
  const body=route.request().postDataJSON();
  if(body.action==='configuration.publish')received.push(body);
  return route.continue();
 });
 await start(page,request,{failPublish:true});await save(page);await preview(page);
 const comment=page.getByRole('textbox',{name:'Комментарий к публикации (необязательно)'});
 await comment.fill('  Synthetic publication note  ');
 await page.locator('#layer-confirm').check();await page.locator('#layer-publish').click();
 await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#discard-save')).toBeDisabled();await expect(comment).toBeDisabled();
 await page.locator('#retry-save').click();await expect(page.locator('#pending')).toBeHidden();
 await page.locator('#layer-poll').click();await expect(page.locator('#layer-result')).toContainText('Активация Android ещё не подтверждена');
 const cleared=page.locator('#layer-publish-comment');
 await expect(cleared).toBeHidden();await expect(cleared).toHaveValue('');
 expect(received).toHaveLength(2);expect(received[0].payload.comment).toBe('Synthetic publication note');
 expect(received[1]).toEqual(received[0]);
 const s=await state(request);expect(s.operations).toBe(3);expect(s.calls.filter(a=>a==='configuration.publish')).toHaveLength(2);
});
test('publication rejects over-budget UTF-8 text without sending a request',async({page,request})=>{
 await start(page,request);await save(page);await preview(page);await page.locator('#layer-confirm').check();
 const comment=page.getByRole('textbox',{name:'Комментарий к публикации (необязательно)'});
 await comment.fill('ё'.repeat(129));await page.locator('#layer-publish').click();
 await expect(comment).toBeFocused();
 expect(await comment.evaluate(input=>input.validity.customError)).toBe(true);
 expect((await state(request)).calls).not.toContain('configuration.publish');
 await comment.fill('ё'.repeat(128));
 expect(await comment.evaluate(input=>input.validity.customError)).toBe(false);
 await page.locator('#layer-publish').click();await expect(page.locator('#layer-poll')).toBeEnabled();
});

test('incompatible proxy chain keeps the private draft and cannot be published',async({page,request})=>{
 await start(page,request,{previewUnsupported:true});await save(page);await preview(page);
 await expect(page.locator('#status')).toContainText('Цепочка прокси не поддерживается.');
 await expect(page.locator('#layer-review')).toBeHidden();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 const s=await state(request);expect(s.calls).not.toContain('configuration.publish');expect(s.layerDrafts).toHaveLength(1);
});

test('layer conflict mismatched preview and expiry never enable publication',async({page,request})=>{
 for(const options of [{previewConflict:true},{previewMismatch:true},{previewExpired:true}]){
  await start(page,request,options);await save(page);await preview(page);await expect(page.locator('#layer-review')).toBeHidden();await expect(page.locator('#layer-publish')).toBeDisabled();
  const s=await state(request);expect(s.calls).not.toContain('configuration.publish');expect(s.layerDrafts).toHaveLength(1);
 }
});

test('layer edit invalidates review and authorization withdrawal erases private proposal',async({page,request})=>{
 await start(page,request);await save(page);await preview(page);await page.locator('#layer-confirm').check();await expect(page.locator('#layer-publish')).toBeEnabled();
 const text=await page.locator('#layer-proposal').inputValue();await page.locator('#layer-proposal').fill(text+' ');await expect(page.locator('#layer-review')).toBeHidden();await expect(page.locator('#layer-publish')).toBeDisabled();await expect(page.locator('#layer-confirm')).not.toBeChecked();
 await page.locator('#layer-proposal').fill(text);
 await preview(page);
 // Finish the second network review before testing revocation on load.
 // Otherwise the review can itself receive 403 and retire the session.
 await expect(page.locator('#layer-review')).toBeVisible();
 await expect(page.locator('#layer-confirm')).not.toBeChecked();
 await expect(page.locator('#layer-load')).toBeEnabled();
 await request.post(origin+'/fixture/revoke',{data:{}});
 await page.locator('#layer-load').click();
 await expect(page.locator('#status')).toContainText('Доступ отозван');await expect(page.locator('#layer-proposal')).toHaveValue('');await expect(page.locator('#layer-impact')).toHaveText('');await expect(page.locator('#layer-id')).toHaveValue('');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 await start(page,request);await save(page);
 let denied=0;
 await page.route('**/control/group-network-impact',async route=>{
  await request.post(origin+'/fixture/revoke',{data:{}});
  denied++;
  await route.continue();
 },{times:1});
 await preview(page);
 await expect(page.locator('#status')).toContainText('Доступ отозван');
 expect(denied).toBe(1);
 await expect(page.locator('#layer-review')).toBeHidden();
 await expect(page.locator('#layer-proposal')).toHaveValue('');
 await expect(page.locator('#layer-impact')).toHaveText('');
 await expect(page.locator('#layer-id')).toHaveValue('');
 await expect(page.locator('#layer-publish')).toBeDisabled();
 expect((await state(request)).calls).not.toContain('configuration.publish');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 await start(page,request);await save(page);await preview(page);
 await expect(page.locator('#layer-review')).toBeVisible();
 await page.locator('#logout').click();await expect(page.locator('#layer-proposal')).toHaveValue('');await expect(page.locator('#layer-impact')).toHaveText('');
});

test('layer comparison resolves conflict into a draft without silently saving or publishing',async({page,request})=>{
 await start(page,request);await save(page);await request.post(origin+'/fixture/advance',{data:{}});await page.locator('#layer-compare').click();
 await expect(page.locator('#layer-comparison')).toBeVisible();await expect(page.locator('#layer-conflicts')).toContainText('device/changes/network/dnsStrategy');await expect(page.locator('#layer-merge')).toBeDisabled();
 await page.locator('#layer-conflicts').getByRole('button',{name:'Оставить локальное'}).click();await expect(page.locator('#layer-merge')).toBeEnabled();
 expect((await state(request)).operations).toBe(1);await page.locator('#layer-merge').click();await expect(page.locator('#layer-comparison')).toBeHidden();
 const merged=JSON.parse(await page.locator('#layer-proposal').inputValue());expect(merged.bundles[0].baseRevision).toBe(8);expect(merged.bundles[0].baseHash).toBe('d'.repeat(64));expect(merged.bundles[0].layers.find(l=>l.kind==='device').revision).toBe(2);
 await expect(page.locator('#layer-preview')).toBeDisabled();expect((await state(request)).operations).toBe(1);
 await page.locator('#layer-save').click();await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 2');const s=await state(request);expect(s.operations).toBe(2);expect(s.calls).not.toContain('configuration.publish');
});

test('device edits preserve short and long active approvals and renew only expired assignments',async({page,request})=>{
 const now=1800000000000;
 await page.clock.setFixedTime(new Date(now));
 await request.post(origin+'/fixture/reset',{data:{}});
 let until;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='configuration.inventory.get')return route.continue();
  const original=await route.fetch(),view=await original.json();
  view.approvalUntilMs=until;
  await route.fulfill({response:original,json:view});
 });
 for(const remaining of [60001,3599999,3600000,7200000,-1]){
  until=now+remaining;
  const id=remaining>0?'device-a':'device-expired';
  await page.goto(origin);
  await expect(page.locator('#load-inventory')).toBeEnabled();
  await page.locator('#inventory-device').fill(id);await page.locator('#load-inventory').click();
  await page.getByRole('link',{name:'Открыть публикацию'}).click();
  await expect(page.locator('#layer-from-device')).toBeEnabled();
  await page.locator('#layer-from-device').click();
  const proposal=JSON.parse(await page.locator('#layer-proposal').inputValue());
  expect(proposal).toMatchObject({targetId:id,approvalUntilMs:remaining>0?until:now+3600000});
 }
 expect((await state(request)).operations).toBe(0);
});

test('unassigned device can stage its first layer draft from an explicit plan',async({page,request})=>{
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.goto(origin);
 await page.locator('#inventory-device').fill('device-unassigned');
 await page.locator('#load-inventory').click();
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 const first=page.locator('#layer-first-from-plan'),proposal=page.locator('#layer-proposal');
 await expect(first).toBeDisabled();
 await expect(page.locator('#layer-first-recipient')).toContainText('device-unassigned');
 await expect(proposal).toHaveValue('');
 await page.getByRole('link',{name:'Открыть планы'}).click();
 await expect(page.locator('#target-id')).toHaveValue('device-unassigned');
 const plan={
  schemaVersion:1,
  graph:{profiles:{},chains:{},balancers:{},final:'direct'},
  network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4'},
  activation:{timeoutSeconds:60,allowDegraded:false,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]},
 };
 await page.locator('#plan').fill(JSON.stringify(plan));
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
 await page.locator('#layer-first-mode').selectOption('home_wifi');
 const before=await page.evaluate(()=>Date.now());
 await first.click();
 const value=JSON.parse(await proposal.inputValue());
 expect(value.approvalUntilMs).toBeGreaterThanOrEqual(before+3600000);
 expect(value.approvalUntilMs).toBeLessThanOrEqual(await page.evaluate(()=>Date.now()+3600000));
 expect(value).toMatchObject({draftRevision:1,targetKind:'device',targetId:'device-unassigned',mode:'home_wifi'});
 expect(value.bundles[0]).toMatchObject({device:'device-unassigned',baseRevision:0,baseHash:''});
 const [layer]=value.bundles[0].layers;
 expect(layer).toMatchObject({kind:'template',priority:0,revision:1,permissions:[]});
 expect(Object.fromEntries(layer.changes.map(change=>[change.path.slice(1),change.value]))).toEqual(plan);
 await expect(first).toBeDisabled();
 await expect(page.locator('#layer-preview')).toBeDisabled();
 expect((await state(request)).operations).toBe(0);
 await save(page);
 await expect(page.locator('#layer-preview')).toBeEnabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 const saved=await state(request);
 expect(saved.layerDrafts).toHaveLength(1);
 expect(saved.calls).not.toContain('configuration.publish');
});

const detectorGrant={
 control:{address:'8.8.8.8',hostname:'control.example.invalid',port:443,path:'/generate_204'},
 comparisons:[
  {address:'1.1.1.1',hostname:'one.example.invalid',port:443,path:'/generate_204'},
  {address:'9.9.9.9',hostname:'two.example.invalid',port:443,path:'/generate_204'},
 ],
};
async function openBridgeDevice(page,id){
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await page.locator('#inventory-device').fill(id);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}
async function savePersonalDetectorPlan(page,revision=8,hash='d'.repeat(64)){
 await page.getByRole('link',{name:'Черновики',exact:true}).click();
 await page.locator('#draft-id').fill('detector-plan-a');
 await page.locator('#target-id').fill('device-a');
 await page.locator('#base-revision').fill(String(revision));
 await page.locator('#base-hash').fill(hash);
 await page.locator('#plan').fill(JSON.stringify({
  schemaVersion:1,
  graph:{profiles:{},chains:{},balancers:{},final:'direct'},
  network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4',cellularDetection:detectorGrant},
  adaptive:{metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}},
  activation:{timeoutSeconds:60,allowDegraded:false,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]},
 }));
 await page.locator('#save-draft').click();
 await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
}
async function startDetectorBridge(page,request,options={remoteChanged:true}){
 await request.post(origin+'/fixture/reset',{data:options});
 await page.goto(origin);
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await openBridgeDevice(page,'device-a');
 await savePersonalDetectorPlan(page,options.remoteChanged?8:7,(options.remoteChanged?'d':'a').repeat(64));
 return page.locator('#layer-from-cellular-plan');
}
async function meshSection(page,name){
 const menu=page.locator('#console-nav-toggle');
 const mobile=await menu.isVisible();
 if(mobile){
  await expect(menu).toHaveAttribute('aria-expanded','false');
  await menu.click({timeout:5000});
  await expect(menu).toHaveAttribute('aria-expanded','true');
 }
 const link=page.locator('#console-nav').getByRole('link',{name,exact:true});
 await expect(link).toBeVisible();
 await link.click({timeout:5000});
 // A disabled button can still match while its section is hidden. Wait
 // for hashchange to switch pages and close the previous mobile menu.
 await expect(page.locator('#section-context')).toHaveText(name);
 if(mobile)await expect(menu).toHaveAttribute('aria-expanded','false');
}
async function startMeshBridge(page,request,restore=false){
 page.setDefaultTimeout(8000);
 const direct={tag:'mesh',overlayId:'team',resourceId:'provider-a',networkId:'team-a',identityEpoch:5,
  managementUrl:'https://overlay.example.invalid',hostname:'desk',mode:'direct'};
 const reserve={...direct,restrictedDetour:'proxy',directReturnIPv4:'1.1.1.1',directIceTimeoutSeconds:20};
 const plan={schemaVersion:1,
  graph:{profiles:{proxy:{sourceId:'source-a',profileId:'profile-vless'}},chains:{},balancers:{},final:'proxy',
   netbird:restore?direct:reserve},
  network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4',cellularDetection:detectorGrant},
  adaptive:{metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}},
  activation:{timeoutSeconds:60,allowDegraded:false,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
 const own={id:'device-a',kind:'device',priority:0,revision:1,permissions:[{path:'/network/dnsStrategy',mode:'locked'}],
  changes:['graph','network','adaptive'].map(key=>({path:'/'+key,operation:'set',value:structuredClone(plan[key])}))};
 own.changes[0].value.netbird=restore?reserve:direct;
 // The assigned document and the personal draft may have different object key order.
 own.changes[1].value=Object.fromEntries(Object.entries(own.changes[1].value).reverse());
 let alter=()=>{};
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON()?.action!=='configuration.inventory.get')return route.continue();
  const response=await route.fetch(),view=await response.json();
  const active=view.layers.find(layer=>layer.kind==='device');
  Object.assign(active,structuredClone(own),{id:view.device});
  alter(active);
  await route.fulfill({response,json:view});
 });
 await request.post(origin+'/fixture/reset',{data:{remoteChanged:true,runtimeSecondDevice:true}});
 await page.setViewportSize({width:390,height:844});await page.goto(origin);
 await expect(page.locator('#load-inventory')).toBeEnabled();
 async function load(id){
  await page.locator('#inventory-device').fill(id);await page.locator('#load-inventory').click();
  await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 }
 await load('device-a');await meshSection(page,'Черновики');
 await page.locator('#draft-id').fill('mesh-plan-a');await page.locator('#target-id').fill('device-a');
 await page.locator('#base-revision').fill('8');await page.locator('#base-hash').fill('d'.repeat(64));
 await page.locator('#plan').fill(JSON.stringify(plan));
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 await meshSection(page,'Публикация');
 const bridge=page.locator('#layer-from-mesh-plan'),editor=page.locator('#layer-proposal');
 await expect(bridge).toBeEnabled();
 async function reload(change,id='device-a'){
  alter=change;await meshSection(page,'Устройства');await load(id);await meshSection(page,'Публикация');
  await expect(page.locator('#layer-from-device')).toBeEnabled();
 }
 async function refused(){
  const before=await editor.inputValue(),id=await page.locator('#layer-id').inputValue();
  await expect(bridge).toBeDisabled();
  await bridge.evaluate(button=>button.onclick());
  await expect(editor).toHaveValue(before);await expect(page.locator('#layer-id')).toHaveValue(id);
 }
 async function onlyPersonalSave(){
  const result=await state(request);
  expect(result.operations).toBe(1);expect(result.layerDrafts).toEqual([]);
  expect(result.drafts).toHaveLength(1);expect(result.drafts[0]).toMatchObject({id:'mesh-plan-a',targetKind:'device',targetId:'device-a',revision:1});
  expect(result.drafts[0].plan).toEqual(plan);
  expect(result.calls.filter(op=>op==='configuration.draft.put')).toHaveLength(1);
  for(const op of ['configuration.layers.draft.put','configuration.preview.request','configuration.publish'])
   expect(result.calls).not.toContain(op);
 }
 async function stage(){
  await expect(editor).toHaveValue('');await bridge.click();
  const draftId=await page.locator('#layer-id').inputValue(),expected=structuredClone(own);
  expect(draftId).not.toBe('');expect(draftId).not.toBe('mesh-plan-a');
  expected.revision++;expected.changes[0].value.netbird=plan.graph.netbird;
  expect(JSON.parse(await editor.inputValue())).toEqual({draftId,draftRevision:1,targetKind:'device',targetId:'device-a',
   mode:'wifi',approvalUntilMs:1800003600000,bundles:[{device:'device-a',baseRevision:8,baseHash:'d'.repeat(64),layers:[
    {id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null},expected,
   ]}]});
  await expect(page.locator('#layer-save')).toBeEnabled();await expect(page.locator('#layer-preview')).toBeDisabled();
  await expect(page.locator('#layer-publish')).toBeDisabled();await expect(bridge).toBeDisabled();
  await onlyPersonalSave();
 }
 return {bridge,editor,stage,reload,refused,onlyPersonalSave};
}
test('phone stages only the saved NetBird reserve in the existing device layer',async({page,request})=>{
 const {stage}=await startMeshBridge(page,request);
 await stage();
});
test('phone restores direct NetBird in the existing device layer without saving it',async({page,request})=>{
 const {stage}=await startMeshBridge(page,request,true);
 await stage();
});
test('phone refuses NetBird layer transfer across changed identity exits or detector',async({page,request})=>{
 const {bridge,reload,refused,onlyPersonalSave}=await startMeshBridge(page,request);
 for(const change of [
  own=>own.changes[0].value.netbird.identityEpoch++,
  own=>own.changes[0].value.netbird.networkId='another-network',
  own=>own.changes[0].value.profiles.proxy.profileId='another-profile',
  own=>own.changes[1].value.cellularDetection.control.address='8.8.4.4',
  own=>delete own.changes[1].value.cellularDetection,
  own=>own.changes[2].value.bindingsB64='different',
  own=>own.changes.splice(2,1),
  own=>own.changes[0].operation='delete',
  own=>own.changes.push({path:'/graph/netbird',operation:'delete'}),
  own=>Object.assign(own.changes[0].value.netbird,{restrictedDetour:'proxy',directReturnIPv4:'1.1.1.1',directIceTimeoutSeconds:20}),
 ]){
  await reload(change);await refused();
 }
 await reload(()=>{},'device-b');await refused();
 await reload(()=>{});await expect(bridge).toBeEnabled();
 await onlyPersonalSave();
});
test('phone protects unsaved plans and layers during NetBird transfer',async({page,request})=>{
 const {bridge,editor,refused,onlyPersonalSave}=await startMeshBridge(page,request);
 for(const [selector,replacement] of [['#plan',null],['#base-revision','7'],['#base-hash','b'.repeat(64)],['#draft-id','another-plan']]){
  await meshSection(page,'Черновики');
  const field=page.locator(selector),saved=await field.inputValue();
  await field.fill(replacement??saved+' ');await meshSection(page,'Публикация');await refused();
  await meshSection(page,'Черновики');await field.fill(saved);await meshSection(page,'Публикация');
  await expect(bridge).toBeEnabled();
 }
 await page.locator('#layer-from-device').click();
 const other=JSON.parse(await editor.inputValue());
 other.bundles[0].layers.find(layer=>layer.kind==='device').changes[1].value.dnsStrategy='ipv4_only';
 await editor.fill(JSON.stringify(other,null,2));await refused();
 expect(JSON.parse(await editor.inputValue())).toEqual(other);
 await onlyPersonalSave();
});
const profileLayerNow=1800000000;
const profileLayerReads=[
 ['configuration.draft.get',{id:'profiles-a'}],
 ['source.get',{id:'source-bound'}],
 ['source.get',{id:'next-source'}],
 ['source.snapshot',{id:'next-source',snapshot:'next-active'}],
 ['source.get',{id:'next-source'}],
 ['configuration.inventory.get',{id:'device-a'}],
];
async function startProfileBridge(page,request,width=390){
 await request.post(origin+'/fixture/reset',{data:{remoteChanged:true,runtimeSecondDevice:true,chatEmpty:true}});
 await page.setViewportSize({width,height:820});
 await page.clock.setFixedTime(new Date(profileLayerNow*1000));
 const old={sourceId:'source-bound',profileId:'old-profile'},next={sourceId:'next-source',profileId:'next-profile'};
 const plan={schemaVersion:1,graph:{
  profiles:{primary:next,backup:next,similar:{...old,profileId:'old-profile-2'},foreign:{...old,sourceId:'other-source'}},
  chains:{work:{dialOrder:['similar','primary']}},
  balancers:{pool:{type:'selector',members:['backup','foreign'],default:'backup',interruptExisting:false}},final:'pool'},
  network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4',
   rules:[{id:'work-rule',match:{domainSuffixes:['example.invalid']},action:'route',outbound:'work',matchAll:false}]},
  activation:{timeoutSeconds:30,allowDegraded:false,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
 const assigned=structuredClone(plan);
 for(const tag of ['primary','backup'])assigned.graph.profiles[tag]={...old};
 const own={id:'device-a',kind:'device',priority:0,revision:3,permissions:[{path:'/network/dnsStrategy',mode:'locked'}],
  changes:[{path:'/graph',operation:'set',value:assigned.graph}]};
 const source={id:old.sourceId,owner:'synthetic-user',name:'Synthetic source',mode:'resource',resourceId:'panel-a',
  externalUserId:'42',format:'uri',enabled:true,state:'active',revision:7,networkModes:['wifi'],
  validUntil:profileLayerNow+600,refreshSeconds:3600,maxStaleSeconds:86400};
 const previous={...source,routeDependencies:{profileIds:[old.profileId,'old-profile-2'],incomplete:false}};
 const target={...source,id:next.sourceId,externalUserId:'43',revision:9,activeSnapshot:'next-active'};
 const snapshot={snapshot:{id:target.activeSnapshot,sourceId:target.id,sourceRevision:target.revision,state:'active',count:1,
  observedAt:profileLayerNow-60,validUntil:profileLayerNow+300,quota:{known:false,used:0,limit:0,expiresAt:0}},
  profiles:[{id:next.profileId,kind:'http',name:'Synthetic proxy'}]};
 function card(view){
  const layer=view.layers.find(l=>l.kind==='device');
  Object.assign(layer,structuredClone(own),{id:view.device});
  view.currentRevision=view.revision;
  view.effective.document=structuredClone(assigned);
  for(const tag of Object.keys(assigned.graph.profiles))for(const field of ['sourceId','profileId']){
   view.effective.fields['/graph/profiles/'+tag+'/'+field]={kind:'device',layerId:view.device,revision:layer.revision};
  }
  return layer;
 }
 const reads=[],checks={};
 let checking=false,alterCard=()=>{};
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(checking)reads.push([action,payload]);
  if(action==='configuration.inventory.get'){
   if(checking&&checks.revoke)await request.post(origin+'/fixture/revoke',{data:{}});
   const response=await route.fetch();
   if(!response.ok())return route.fulfill({response});
   const view=await response.json(),layer=card(view);
   alterCard(view,layer);
   if(checking)checks.inventory?.(view,layer);
   return route.fulfill({response,json:view});
  }
  if(!checking)return route.continue();
  if(action==='configuration.draft.get'){
   const response=await route.fetch(),draft=await response.json();
   checks.draft?.(draft);
   return route.fulfill({response,json:draft});
  }
  if(action==='source.get'||action==='source.snapshot'){
   const key=action==='source.snapshot'?'snapshot':payload.id===old.sourceId?'previous':
    reads.at(-2)?.[0]==='source.snapshot'?'head':'target';
   const reply=structuredClone({previous,target,snapshot,head:target}[key]);
   checks[key]?.(reply);
   return route.fulfill({json:reply});
  }
  // No other action belongs to the transfer. Record even an unsuccessful write attempt.
  return route.fulfill({status:400,json:{}});
 });
 const bridge=page.locator('#layer-from-profile-plan'),review=page.locator('#layer-profile-review');
 const editor=page.locator('#layer-proposal'),id=page.locator('#layer-id');
 async function load(device){
  await page.locator('#inventory-device').fill(device);await page.locator('#load-inventory').click();
  await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 }
 await page.goto(origin);await expect(page.locator('#load-inventory')).toBeEnabled();
 await load('device-a');await meshSection(page,'Черновики');
 await page.locator('#draft-id').fill('profiles-a');await page.locator('#target-id').fill('device-a');
 await page.locator('#base-revision').fill('8');await page.locator('#base-hash').fill('d'.repeat(64));
 await page.locator('#plan').fill(JSON.stringify(plan));await page.locator('#save-draft').click();
 await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 await meshSection(page,'Публикация');
 await expect(bridge).toBeEnabled();await expect(editor).toHaveValue('');
 checking=true;
 async function reload(change,device='device-a'){
  checking=false;alterCard=change;
  await meshSection(page,'Устройства');await load(device);await meshSection(page,'Публикация');
  checking=true;
 }
 async function refused(){
  const raw=await editor.inputValue(),before=await id.inputValue();
  await expect(bridge).toBeDisabled();
  await bridge.dispatchEvent('click');
  await expect(editor).toBeEnabled();await expect(editor).toHaveValue(raw);await expect(id).toHaveValue(before);
  expect(reads).toEqual([]);
 }
 async function onlyPersonalSave(){
  const result=await state(request);
  expect(result.operations).toBe(1);expect(result.layerDrafts).toEqual([]);
  expect(result.drafts).toEqual([{id:'profiles-a',targetKind:'device',targetId:'device-a',revision:1,
   baseRevision:8,baseHash:'d'.repeat(64),savedAt:profileLayerNow,plan}]);
  expect(result.calls.filter(op=>op==='configuration.draft.put')).toHaveLength(1);
  for(const op of ['source.put','configuration.layers.draft.put','configuration.preview.request','configuration.publish'])
   expect(result.calls).not.toContain(op);
 }
 return {bridge,review,editor,id,reads,checks,plan,own,reload,refused,onlyPersonalSave};
}
test('phone stages one exact profile replacement across both device tags without writes',async({page,request})=>{
 const {bridge,review,editor,id,reads,plan,own,refused,onlyPersonalSave}=await startProfileBridge(page,request,320);
 await expect(bridge).toBeVisible();await expect(bridge).toHaveAccessibleName('Перенести замену профиля в слой');
 await expect(review).toBeVisible();
 for(const text of ['source-bound/old-profile','next-source/next-profile','primary','backup','device-a'])
  await expect(review).toContainText(text);
 await expect(review).not.toContainText('foreign');await expect(review).not.toContainText('similar');
 await expect(id).toHaveValue('');expect(reads).toEqual([]);
 await page.locator('#layer-profile-plan').screenshot({path:'test-results/console-visual/profile.png',animations:'disabled'});
 await bridge.click();
 await expect(id).not.toHaveValue('');
 const draftId=await id.inputValue(),expected=structuredClone(own);
 expect(draftId).not.toBe('profiles-a');
 expected.revision++;
 for(const tag of ['primary','backup'])expected.changes[0].value.profiles[tag]=plan.graph.profiles[tag];
 expect(JSON.parse(await editor.inputValue())).toEqual({draftId,draftRevision:1,targetKind:'device',targetId:'device-a',
  mode:'wifi',approvalUntilMs:1800003600000,bundles:[{device:'device-a',baseRevision:8,baseHash:'d'.repeat(64),layers:[
   {id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null},expected,
  ]}]});
 expect(reads).toEqual(profileLayerReads);
 await expect(page.locator('#layer-version')).toHaveText('Новый черновик слоёв');
 await expect(page.locator('#layer-save')).toBeEnabled();await expect(page.locator('#layer-preview')).toBeDisabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 reads.length=0;await refused();await onlyPersonalSave();
});

test('phone blocks profile transfer before reads for a mismatched layer or dirty editor',async({page,request})=>{
 const {bridge,editor,reads,reload,refused,onlyPersonalSave}=await startProfileBridge(page,request);
 const obsolete=await bridge.evaluateHandle(button=>button.onclick);
 // Alter the two copies together to isolate changes outside the one allowed pair.
 const bothGraphs=edit=>(view,layer)=>{
  edit(layer.changes[0].value);edit(view.effective.document.graph);
 };
 for(const [name,change] of [
  ['advanced head',v=>v.currentRevision++],
  ['different base hash',v=>v.hash='e'.repeat(64)],
  ['approval boundary',v=>v.approvalUntilMs=profileLayerNow*1000],
  ['unsupported network mode',v=>v.mode='unsupported'],
  ['inherited graph',v=>v.layers.pop()],
  ['deleted graph',(_,l)=>l.changes[0].operation='delete'],
  ['overlapping graph edit',(_,l)=>l.changes.push({path:'/graph/final',operation:'set',value:'pool'})],
  ['effective graph differs',v=>v.effective.document.graph.final='primary'],
  ['network differs',v=>v.effective.document.network.dnsStrategy='ipv4_only'],
  ['activation differs',v=>v.effective.document.activation.timeoutSeconds++],
  ['adaptive document',v=>v.effective.document.adaptive={metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}}],
  ['inherited source',v=>v.effective.fields['/graph/profiles/backup/sourceId']={kind:'template',layerId:'template-a',revision:2}],
  ['missing profile origin',v=>delete v.effective.fields['/graph/profiles/primary/profileId']],
  ['old layer revision',v=>v.effective.fields['/graph/profiles/backup/profileId'].revision--],
  ['other device layer',v=>v.effective.fields['/graph/profiles/primary/sourceId'].layerId='device-b'],
  ['two previous pairs',bothGraphs(g=>g.profiles.backup.profileId='another-profile')],
  ['one occurrence left behind',bothGraphs(g=>{for(const tag of ['primary','backup'])g.profiles[tag]={...g.profiles.foreign};})],
  ['chain reordered',bothGraphs(g=>g.chains.work.dialOrder.reverse())],
 ]){
  await test.step(name,async()=>{await reload(change);await refused();});
 }
 await reload(()=>{},'device-b');await refused();
 await reload(()=>{});await expect(bridge).toBeEnabled();
 await obsolete.evaluate(invoke=>invoke());await obsolete.dispose();
 await expect(editor).toBeEnabled();await expect(editor).toHaveValue('');expect(reads).toEqual([]);
 for(const [selector,replacement] of [['#plan',null],['#base-revision','7'],['#base-hash','b'.repeat(64)],['#draft-id','another-plan']]){
  await meshSection(page,'Черновики');
  const field=page.locator(selector),saved=await field.inputValue();
  await field.fill(replacement??saved+' ');await meshSection(page,'Публикация');await refused();
  await meshSection(page,'Черновики');await field.fill(saved);await meshSection(page,'Публикация');
  await expect(bridge).toBeEnabled();
 }
 await page.locator('#layer-from-device').click();
 await expect(editor).not.toHaveValue('');await refused();await onlyPersonalSave();
});

test('phone stops profile transfer on stale dependencies profiles or device ownership',async({page,request})=>{
 const {bridge,editor,id,reads,checks,onlyPersonalSave}=await startProfileBridge(page,request);
 // The old JSON number fields have already rounded these distinct byte counts to the same value.
 const limit='9223372036854775807',oneLeft='9223372036854775806';
 const quota=used=>view=>{
  view.snapshot.quota={known:true,used:Number(used),limit:Number(limit),expiresAt:0};
  view.trafficBytes={used,limit};
 };
 const deviceSource=(owner,fetchDeviceId)=>source=>{
  delete source.resourceId;delete source.externalUserId;
  Object.assign(source,{mode:'device',owner,fetchDeviceId});
 };
 const order=['draft','previous','target','snapshot','head','inventory'];
 for(const [name,step,mutate,count=order.indexOf(step)+1] of [
  ['saved revision advanced','draft',d=>d.revision++],
  ['changed recipient','draft',d=>d.targetId='device-b'],
  ['saved profile changed','draft',d=>d.plan.graph.profiles.backup.profileId='different'],
  ['incomplete dependencies','previous',s=>s.routeDependencies.incomplete=true],
  ['similar dependency only','previous',s=>s.routeDependencies.profileIds=['old-profile-2']],
  ['wrong network','target',s=>s.networkModes=['cellular']],
  ['source bound to a different owner','target',deviceSource('other-user','device-a')],
  ['source bound to a different device','target',deviceSource('synthetic-user','device-b')],
  ['source validity boundary','target',s=>s.validUntil=profileLayerNow],
  ['similar profile only','snapshot',s=>s.profiles[0].id='next-profile-2'],
  ['previous snapshot revision','snapshot',s=>s.snapshot.sourceRevision--],
  ['snapshot stale at boundary','snapshot',s=>s.snapshot.observedAt=profileLayerNow-86400,5],
  ['quota expired at boundary','snapshot',s=>s.snapshot.quota.expiresAt=profileLayerNow,5],
  ['exact byte quota exhausted','snapshot',quota(limit),5],
  ['changed head','head',s=>s.activeSnapshot='new-head'],
  ['network mode withdrawn','head',s=>s.networkModes=['cellular']],
  ['network mode changed on device','inventory',v=>v.mode='cellular'],
  ['device owner changed','inventory',v=>v.owner='different-user'],
  ['device changed','inventory',v=>v.device='device-b'],
  ['historical device','inventory',v=>v.historical=true],
  ['device advanced','inventory',v=>v.currentRevision++],
  ['expired approval','inventory',v=>v.approvalUntilMs=profileLayerNow*1000],
  ['profile now inherited','inventory',v=>delete v.effective.fields['/graph/profiles/backup/sourceId']],
 ]){
  await test.step(name,async()=>{
   reads.length=0;checks[step]=mutate;
   await expect(bridge).toBeEnabled();await bridge.click();
   await expect(editor).toBeEnabled();
   await expect(page.locator('#layer-profile-status')).not.toHaveText('');
   expect(reads).toEqual(profileLayerReads.slice(0,count));
   await expect(editor).toHaveValue('');await expect(id).toHaveValue('');
   await expect(page.locator('#layer-publish')).toBeDisabled();
   delete checks[step];
  });
 }
 reads.length=0;checks.snapshot=quota(oneLeft);
 await bridge.click();await expect(id).not.toHaveValue('');
 expect(reads).toEqual(profileLayerReads);
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await onlyPersonalSave();
});

test('phone clears profile transfer data after access is revoked',async({page,request})=>{
 const {bridge,review,reads,checks,onlyPersonalSave}=await startProfileBridge(page,request,320);
 await expect(review).toContainText('old-profile');
 checks.revoke=true;await bridge.click();
 await expect(page.locator('#login')).toBeEnabled();
 await expect(page.locator('#status')).toContainText('Доступ отозван или недостаточно прав');
 await expect(page.locator('#workspace')).toBeHidden();
 for(const field of ['draft-id','plan','layer-id','layer-proposal'])await expect(page.locator('#'+field)).toHaveValue('');
 await expect(review).toHaveText('');await expect(bridge).toBeDisabled();
 expect(reads).toEqual(profileLayerReads);await onlyPersonalSave();
});

test('phone discards a late profile transfer after leaving publication',async({page,request})=>{
 const {bridge,editor,id,plan,reads,onlyPersonalSave}=await startProfileBridge(page,request);
 // Suspend the decoded final response, so even aborting fetch cannot make this test pass on its own.
 await page.evaluate(()=>{
  const original=window.fetch.bind(window);
  window.fetch=async(url,options)=>{
   const response=await original(url,options);
   if(url==='/control/action'&&JSON.parse(options.body).action==='configuration.inventory.get'){
    const read=response.json.bind(response);
    response.json=async()=>{
     const body=await read();
     await new Promise(resolve=>{window.releaseProfileLayer=resolve;});
     return body;
    };
   }
   return response;
  };
 });
 try{
  await bridge.click();
  await page.waitForFunction(()=>typeof window.releaseProfileLayer==='function');
  await expect(bridge).toBeDisabled();
  await meshSection(page,'Черновики');
 }finally{await page.evaluate(()=>window.releaseProfileLayer?.());}
 await expect(page.locator('#open-draft')).toBeEnabled();
 await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 await expect(page.locator('#draft-id')).toHaveValue('profiles-a');
 await meshSection(page,'Публикация');
 await expect(editor).toHaveValue('');await expect(id).toHaveValue('');
 expect(reads).toEqual(profileLayerReads);await onlyPersonalSave();
});

for(const whole of [false,true]){
 test(`saved cellular plan stages only the exact device layer ${whole?'with a whole network change':'with separate fields'}`,async({page,request})=>{
  const existingNetwork={schemaVersion:1,dnsStrategy:'prefer_ipv4',modeSelection:{preferredMode:'WIFI',userModes:[],maxOverrideMinutes:0}};
  if(whole)await page.route('**/control/action',async route=>{
   if(route.request().postDataJSON()?.action!=='configuration.inventory.get')return route.continue();
   const original=await route.fetch(),result=await original.json();
   result.layers.find(layer=>layer.kind==='device').changes=[{path:'/network',operation:'set',value:existingNetwork}];
   await route.fulfill({response:original,json:result});
  });
  const bridge=await startDetectorBridge(page,request);
  await expect(bridge).toBeEnabled();
  await bridge.click();
  const proposal=JSON.parse(await page.locator('#layer-proposal').inputValue());
  expect(proposal).toMatchObject({targetKind:'device',targetId:'device-a',draftRevision:1,mode:'wifi',approvalUntilMs:1800003600000});
  expect(proposal.bundles).toHaveLength(1);
  const [bundle]=proposal.bundles;
  expect(bundle).toMatchObject({device:'device-a',baseRevision:8,baseHash:'d'.repeat(64)});
  expect(bundle.layers).toEqual([
   {id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null},
   {id:'device-a',kind:'device',priority:0,revision:2,permissions:[],changes:whole
    ?[{path:'/network',operation:'set',value:{...existingNetwork,cellularDetection:detectorGrant}}]
    :[{path:'/network/dnsStrategy',operation:'set',value:'ipv6_only'},
      {path:'/network/cellularDetection',operation:'set',value:detectorGrant}]},
  ]);
  expect((await state(request)).operations).toBe(1);
  await expect(page.locator('#layer-preview')).toBeDisabled();
  await save(page);
  await preview(page);
  await expect(page.locator('#layer-review')).toBeVisible();
  await expect(page.locator('#layer-publish')).toBeDisabled();
  await page.locator('#layer-confirm').check();
  await expect(page.locator('#layer-publish')).toBeEnabled();
  expect((await state(request)).calls).not.toContain('configuration.publish');
 });
}
test('cellular plan bridge requires an existing device layer rather than creating one',async({page,request})=>{
 const bridge=await startDetectorBridge(page,request,{});
 await expect(bridge).toBeDisabled();
 await page.evaluate(()=>document.getElementById('layer-from-cellular-plan').onclick());
 await expect(page.locator('#layer-proposal')).toHaveValue('');
 expect((await state(request)).operations).toBe(1);
});
test('cellular plan bridge refuses stale plans and a different selected device',async({page,request})=>{
 const bridge=await startDetectorBridge(page,request,{remoteChanged:true,runtimeSecondDevice:true});
 await expect(bridge).toBeEnabled();
 await page.getByRole('link',{name:'Черновики',exact:true}).click();
 const raw=page.locator('#plan');
 await raw.fill((await raw.inputValue())+' ');
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
 await expect(bridge).toBeDisabled();
 await page.getByRole('link',{name:'Черновики',exact:true}).click();
 await page.locator('#open-draft').click();
 await expect(page.locator('#status')).toContainText('Личный черновик загружен.');
 await page.locator('#base-revision').fill('7');
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
 await expect(bridge).toBeDisabled();
 await page.getByRole('link',{name:'Черновики',exact:true}).click();
 await page.locator('#base-revision').fill('8');
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
 await expect(bridge).toBeEnabled();
 await openBridgeDevice(page,'device-b');
 await page.getByRole('link',{name:'Открыть публикацию',exact:true}).click();
 await expect(bridge).toBeDisabled();
 await page.evaluate(()=>document.getElementById('layer-from-cellular-plan').onclick());
 await expect(page.locator('#layer-proposal')).toHaveValue('');
 expect((await state(request)).operations).toBe(1);
});
test('cellular plan bridge cannot bypass a denied device-layer save',async({page,request})=>{
 const bridge=await startDetectorBridge(page,request);
 await bridge.click();
 const proposal=page.locator('#layer-proposal');
 expect(JSON.parse(await proposal.inputValue()).targetId).toBe('device-a');
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON()?.action==='configuration.layers.draft.put')return route.fulfill({status:403,json:{}});
  await route.continue();
 });
 await page.locator('#layer-save').click();
 await expect(page.locator('#status')).toContainText('Доступ отозван или недостаточно прав.');
 await expect(proposal).toHaveValue('');
 await expect(page.locator('#layer-preview')).toBeDisabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 const server=await state(request);
 expect(server.operations).toBe(1);
 expect(server.layerDrafts).toHaveLength(0);
 expect(server.calls).not.toContain('configuration.publish');
});

async function openPublishedHistory(page,request,firstPublication=false){
 await request.post(origin+'/fixture/reset',{data:{runtimeSecondDevice:true}});
 if(firstPublication){
  await page.route('**/control/action',async route=>{
   if(route.request().postDataJSON()?.action!=='configuration.inventory.get')return route.continue();
   const {historical,publication,...view}=publishedView(1);
   const layers=[{id:view.device,kind:'device',revision:2,priority:0,
    changes:[{path:'/network/dnsStrategy',operation:'set',value:'ipv4_only'}]}];
   await route.fulfill({json:{...view,policyRevision:0,layers}});
  });
 }
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.locator('#inventory-device').fill('device-a');
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#inventory-history summary').click();
}
function publishedView(revision,includePublication=true){
 const newer=revision===7;
 const layer={kind:'device',layerId:'device-a',revision:2};
 const publication={authorRef:(newer?'a':'b').repeat(42)+'A',publishedAtMs:1800000000000+revision*1000,
  ...(newer?{comment:'Literal <b>change</b>'}:{})};
 return {device:'device-a',owner:'synthetic-user',historical:true,state:'assigned',revision,
  hash:(newer?'a':'b').repeat(64),currentRevision:revision===1?1:7,mode:newer?'wifi':'home_wifi',approvalUntilMs:1800003600000,
  ...(includePublication?{publication}:{}),
  ...(newer?{previous:{revision:6,hash:'b'.repeat(64)}}:{}),
  effective:{document:{network:{dnsStrategy:newer?'ipv6_only':'ipv4_only'}},fields:{'/network/dnsStrategy':layer},restrictions:[]}};
}
test('mobile device card compares two bound publications without saving or publishing',async({page,request})=>{
 await openPublishedHistory(page,request);
 const reads=[];
 let includePublication=true;
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action!=='configuration.history.get')return route.continue();
  reads.push(body.payload);
  await route.fulfill({json:publishedView(body.payload.revision,includePublication)});
 });
 await page.locator('#inventory-history-load').click();
 await expect(page.locator('#inventory-history-status')).toHaveText('Версии 6 → 7. Изменений: 2.');
 await expect(page.locator('#inventory-history-diff li')).toHaveText(['Изменено · /network/dnsStrategy','Изменено · Режим сети']);
 const publications=page.locator('#inventory-history-publications li');
 await expect(publications).toHaveCount(2);
 for(const [index,revision] of [6,7].entries()){
  const {authorRef,publishedAtMs}=publishedView(revision).publication;
  await expect(publications.nth(index)).toContainText('Версия '+revision);
  await expect(publications.nth(index)).toContainText('ID автора '+authorRef);
  await expect(publications.nth(index).locator('time')).toHaveAttribute('datetime',new Date(publishedAtMs).toISOString());
 }
 await expect(publications.first()).not.toContainText('Комментарий');
 await expect(publications.last()).toContainText('Комментарий · Literal <b>change</b>');
 await expect(publications.last().locator('b')).toHaveCount(0);
 expect(reads).toEqual([
  {id:'device-a',revision:7,hash:'a'.repeat(64),includePrevious:true,includePublication:true,includePublicationComment:true},
  {id:'device-a',revision:6,hash:'b'.repeat(64),includePublication:true,includePublicationComment:true}
 ]);
 includePublication=false;
 await page.locator('#inventory-history-load').click();
 await expect(page.locator('#inventory-history-status')).toHaveText('Версии 6 → 7. Изменений: 2.');
 await expect(publications).toHaveCount(0);
 const result=await state(request);expect(result.calls).not.toContain('configuration.publish');
});
test('first published configuration shows its attribution without a fabricated predecessor',async({page,request})=>{
 await openPublishedHistory(page,request,true);
 const reads=[];
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action!=='configuration.history.get')return route.fallback();
  reads.push(body.payload);
  await route.fulfill({json:publishedView(1)});
 });
 const load=page.locator('#inventory-history-load');
 await expect(load).toHaveText('Сведения о публикации');
 await load.click();
 await expect(page.locator('#inventory-history-status')).toHaveText('Опубликована версия 1.');
 await expect(page.locator('#inventory-history-publications li')).toContainText('ID автора '+publishedView(1).publication.authorRef);
 await expect(page.locator('#inventory-history-diff li')).toHaveCount(0);
 expect(reads).toEqual([{id:'device-a',revision:1,hash:'b'.repeat(64),includePrevious:true,includePublication:true,includePublicationComment:true}]);
});
test('publication comparison clears denied, stale and wrong-device history',async({page,request})=>{
 await openPublishedHistory(page,request);
 let response='denied',arrived,release;
 const waiting=new Promise(done=>{arrived=done;});
 const pause=new Promise(done=>{release=done;});
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action!=='configuration.history.get')return route.continue();
  if(body.payload.revision===7)return route.fulfill({json:publishedView(7)});
  if(response==='denied')return route.fulfill({status:404,body:'{}'});
  if(response==='wrong')return route.fulfill({json:{...publishedView(6),device:'device-b'}});
  if(response==='advanced')return route.fulfill({json:{...publishedView(6),currentRevision:8}});
  arrived();await pause;
  await route.fulfill({json:publishedView(6)}).catch(()=>{});
 });
 const load=page.locator('#inventory-history-load'), status=page.locator('#inventory-history-status');
 await load.click();await expect(status).toContainText('Нет доступа');
 response='wrong';await load.click();await expect(status).toContainText('Не удалось сравнить');
 response='advanced';await load.click();await expect(status).toContainText('новая версия');
 await expect(page.locator('#inventory-history-diff li')).toHaveCount(0);
 await expect(page.locator('#inventory-history-publications li')).toHaveCount(0);
 response='delayed';await load.click();await waiting;
 await page.locator('#inventory-device').fill('device-b');await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 release();
 await expect(status).toBeEmpty();await expect(page.locator('#inventory-history-diff li')).toHaveCount(0);
 await expect(page.locator('#inventory-history-publications li')).toHaveCount(0);
});

function decisionPublication(revision,until){
 const view=publishedView(revision);
 const newer=revision===7;
 const routeFailover={networkMode:'wifi',intent:'INTERNAL',selector:'internal-fallback',decisionRevision:'m4-confirmed-v1',
  decisionProgram:{revision:newer?5:4,confirmations:newer?6:3,minSwitchIntervalMs:newer?120000:60000},
  decisionRollout:{id:'synthetic-current-cohort',basisPoints:newer?1000:2000},probeCooldown:newer};
 const network={...view.effective.document.network,routeFailover};
 const template={id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:[]};
 const device={id:view.device,kind:'device',priority:0,revision:newer?4:3,
  changes:[{path:'/network',operation:'set',value:network}],permissions:[]};
 return {...view,approvalUntilMs:until,mode:'wifi',layers:[template,device],
  effective:{...view.effective,document:{network}}};
}
function pausedDecisionCard(at){
 const {historical,publication,previous,...card}=decisionPublication(7,at+20000);
 card.effective.document.network.routeFailover.decisionRollout.paused=true;
 return {...card,policyRevision:23,publicationSource:'matches_desired',
  issuedSettings:{revision:23,algorithmRevision:'m1-local-v1',offlineUntilMs:at+14000,
   outbounds:[{tag:'direct',type:'direct'}]},
  activation:{state:'reported',policyRevision:23,activePolicyRevision:23,outcome:'committed',receivedAtMs:at-100},
  reportTiming:{observedAtMs:at,validUntilMs:at+10000}};
}
async function prepareRolloutGroup(page,request,options={}){
 const proposal=await start(page,request,options);
 proposal.mode='wifi';proposal.targetKind='group';proposal.targetId='synthetic-wifi-rollout';
 proposal.approvalUntilMs=Date.now()+3600000;
 const first=proposal.bundles[0];
 first.layers.splice(1,0,{id:proposal.targetId,kind:'group',priority:12,revision:2,changes:[],permissions:[]});
 for(const device of ['device-b','device-c','device-d'])proposal.bundles.push({...structuredClone(first),device,baseRevision:0,baseHash:''});
 await page.route('**/control/group-network-impact',route=>{
  const {effectiveHash,bundles,includePrivateProbeTargets}=route.request().postDataJSON();
  expect(includePrivateProbeTargets).toBe(true);
  return route.fulfill({json:{effectiveHash,recipients:bundles.map(({device})=>({device,netbird:false,overlayDns:false,homeProof:false,internalRoutes:false,
   privateProbeTargets:false,literalNetworks:{dnsAddress:false,routePrefix:false}}))}});
 });
 await page.locator('#layer-proposal').fill(JSON.stringify(proposal));
 await save(page);await preview(page);
 const panel=page.locator('#layer-rollout-coverage');
 await expect(panel).toBeHidden();
 return panel;
}
async function publishRolloutGroup(page,request,options={}){
 const panel=await prepareRolloutGroup(page,request,options);
 await page.locator('#layer-confirm').check();
 await page.locator('#layer-publish').click();
 await expect(page.locator('#layer-poll')).toBeEnabled();
 await page.locator('#layer-poll').click();
 await expect(page.locator('#layer-result')).toContainText('Желаемая конфигурация опубликована.');
 return panel;
}
function cohortCoverage(overrides={}){
 const comparable=overrides.comparable??2;
 return {health:{online:comparable,recovering:0,other:0,recentActivation:0},
  eligible:2,issued:2,committed:2,degraded:0,rolledBack:0,missingActivation:0,comparable:2,
  differentBuild:0,differentNetwork:0,unknownRuntime:0,...overrides};
}
function rolloutReport(state,build,control,treatment){
 return {state,build,control,treatment,ineligible:0,unselected:0,superseded:0,observedAtMs:Date.now(),
  minSamplesPerArm:2,minApprovalAgeMs:900000};
}
test('group Wi-Fi rollout coverage uses the exact confirmed receipt and neutral aggregate states',async({page,request})=>{
 await page.setViewportSize({width:390,height:844});
 const payloads=[];
 await page.route('**/control/action',route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.rollout.preflight')return route.continue();
  payloads.push(op.payload);
  const {build}=op.payload;
  if(build===203)return route.fulfill({json:rolloutReport('insufficient_coverage',build,
   cohortCoverage({comparable:1,differentBuild:1}),cohortCoverage({comparable:1,unknownRuntime:1}))});
  if(build===204)return route.fulfill({json:rolloutReport('activation_failure',build,
   cohortCoverage(),cohortCoverage({committed:1,comparable:1,rolledBack:1}))});
  if(build===207||build===208)return route.fulfill({json:rolloutReport('snapshot_ready',build,cohortCoverage(),
   cohortCoverage({health:{online:build===207?1:2,recovering:1,other:0,recentActivation:2}}))});
  if(build===206)return route.fulfill({json:rolloutReport('insufficient_coverage',build,cohortCoverage(),cohortCoverage())});
  return route.fulfill({json:rolloutReport('snapshot_ready',build,cohortCoverage(),cohortCoverage())});
 });
 const panel=await publishRolloutGroup(page,request);
 await expect(panel).toBeVisible();
 const build=panel.getByLabel('Номер сборки Android'),read=panel.getByRole('button',{name:'Загрузить наблюдения'});
 await expect(read).toBeDisabled();
 await build.fill('1e3');await expect(read).toBeDisabled();
 await build.fill('203');await read.click();
 await expect(panel.getByRole('status')).toHaveText('Недостаточно сопоставимых наблюдений');
 await expect(panel.getByRole('row',{name:/Другая сборка/}).getByRole('cell')).toHaveText(['1','0']);
 await expect(panel.getByRole('row',{name:/Состояние неизвестно/}).getByRole('cell')).toHaveText(['0','1']);
 expect(payloads).toEqual([{device:'device-a',revision:8,hash:'d'.repeat(64),build:203,detail:'health'}]);
 await expect(panel).not.toContainText(/device-a|device-b|synthetic-wifi-rollout/);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
 await build.fill('204');await expect(panel.getByRole('table')).toHaveCount(0);await read.click();
 await expect(panel.getByRole('status')).toHaveText('Есть ошибки применения политики');
 await expect(panel.getByRole('row',{name:/Откат/}).getByRole('cell')).toHaveText(['0','1']);
 expect(payloads[1]).toEqual({...payloads[0],build:204});
 await build.fill('205');await read.click();
 await expect(panel.getByRole('status')).toHaveText('Есть сопоставимые наблюдения');
 await build.fill('206');await read.click();
 await expect(panel.getByRole('status')).toHaveText('Недостаточно сопоставимых наблюдений');
 await expect(panel).toContainText('после утверждения должно пройти не менее 900 с');
 await expect(panel).toContainText('Это условие может ещё не выполняться.');
 await expect(panel.getByRole('row',{name:/Сопоставимые наблюдения/}).getByRole('cell')).toHaveText(['2','2']);
 await build.fill('207');await read.click();
 await expect(panel.getByRole('status')).toContainText('без подтверждённого подключения VPN');
 await expect(panel.getByRole('row',{name:/Восстановление VPN/}).getByRole('cell')).toHaveText(['0','1']);
 await expect(panel.getByRole('row',{name:/вскоре после применения/}).getByRole('cell')).toHaveText(['0','2']);
 await expect(panel).toContainText('15 мин после подтверждения применения');
 await build.fill('208');await read.click();
 await expect(panel.getByRole('status')).toHaveText('Наблюдения для этой конфигурации недоступны.');
 await expect(panel.getByRole('table')).toHaveCount(0);
});
test('group Wi-Fi rollout coverage rejects an unmatched publication receipt',async({page,request})=>{
 const panel=await publishRolloutGroup(page,request,{badRolloutReceipt:true});
 await expect(panel).toBeHidden();
 expect((await state(request)).calls).not.toContain('configuration.rollout.preflight');
});
test('group Wi-Fi rollout coverage discards a late response after navigation',async({page,request})=>{
 let seen,receive;
 const started=new Promise(resolve=>{seen=resolve;}),delayed=new Promise(resolve=>{receive=resolve;});
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.rollout.preflight')return route.continue();
  seen();await delayed;
  await route.fulfill({json:rolloutReport('snapshot_ready',op.payload.build,cohortCoverage(),cohortCoverage())}).catch(()=>{});
 });
 const panel=await publishRolloutGroup(page,request);
 await panel.getByLabel('Номер сборки Android').fill('203');
 await panel.getByRole('button',{name:'Загрузить наблюдения'}).click();
 await started;
 await expect(panel.getByRole('status')).toHaveText('Загружаем наблюдения…');
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await expect(panel).toBeHidden();
 receive();
 await page.getByRole('link',{name:'Публикация',exact:true}).click();
 await expect(panel).toBeVisible();
 await expect(panel.getByRole('status')).toBeEmpty();
 await expect(panel.getByRole('table')).toHaveCount(0);
});
test('group Wi-Fi rollout coverage discards a late response after an editor change',async({page,request})=>{
 let seen,receive,finish;
 const started=new Promise(resolve=>{seen=resolve;}),delayed=new Promise(resolve=>{receive=resolve;});
 const finished=new Promise(resolve=>{finish=resolve;});
 const payloads=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.rollout.preflight')return route.continue();
  payloads.push(op.payload);seen();await delayed;
  await route.fulfill({json:rolloutReport('snapshot_ready',op.payload.build,cohortCoverage(),cohortCoverage())}).catch(()=>{});
  finish();
 });
 const panel=await publishRolloutGroup(page,request);
 await panel.getByLabel('Номер сборки Android').fill('203');
 await panel.getByRole('button',{name:'Загрузить наблюдения'}).click();
 await started;
 const editor=page.locator('#layer-proposal'),proposal=JSON.parse(await editor.inputValue());
 proposal.targetId='synthetic-next-wifi-rollout';
 await editor.fill(JSON.stringify(proposal));
 await expect(panel).toBeHidden();
 receive();
 await finished;
 await page.evaluate(()=>new Promise(requestAnimationFrame));
 await expect(page.locator('#layer-save')).toBeEnabled();
 await expect(panel.getByRole('table')).toHaveCount(0);
 expect(payloads).toEqual([{device:'device-a',revision:8,hash:'d'.repeat(64),build:203,detail:'health'}]);
 await expect(editor).toHaveValue(JSON.stringify(proposal));
});
test('group Wi-Fi rollout publication cannot restore coverage after an editor change',async({page,request})=>{
 for(const stage of ['submission','poll']){
  const panel=await prepareRolloutGroup(page,request);
  let seen,receive;
  const started=new Promise(resolve=>{seen=resolve;}),delayed=new Promise(resolve=>{receive=resolve;});
  const handler=async route=>{
   const op=route.request().postDataJSON();
   const intercepted=stage==='submission'?op.action==='configuration.publish':op.action==='configuration.request.get';
   if(!intercepted)return route.continue();
   const response=await route.fetch();
   seen();await delayed;
   await route.fulfill({response});
  };
  await page.route('**/control/action',handler);
  await page.locator('#layer-confirm').check();
  await page.locator('#layer-publish').click();
  if(stage==='poll'){
   await expect(page.locator('#layer-poll')).toBeEnabled();
   await page.locator('#layer-poll').click();
  }
  await started;
  const field=stage==='submission'?'#layer-id':'#layer-proposal';
  // Simulate an already queued input event arriving after the form was locked.
  await page.locator(field).evaluate(element=>{
   element.value=element.id==='layer-id'?'synthetic-next-draft':element.value+' ';
   element.dispatchEvent(new Event('input',{bubbles:true}));
  });
  receive();
  if(stage==='submission'){
   await expect(page.locator('#layer-poll')).toBeEnabled();
   await page.locator('#layer-poll').click();
  }
  await expect(page.locator('#layer-result')).toContainText('Желаемая конфигурация опубликована.');
  await expect(panel).toBeHidden();
  await expect(panel.getByRole('table')).toHaveCount(0);
  expect((await state(request)).calls).not.toContain('configuration.rollout.preflight');
  await page.unroute('**/control/action',handler);
 }
});
async function openPauseCard(page,request,reply){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:390,height:844});
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
 await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.inventory.get')return route.continue();
  const result=reply(op.payload);
  return route.fulfill({status:result?200:403,json:result||{error:'denied'}});
 });
 await page.goto(origin+'/#device=device-a');
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
}
test('mobile rollout pause separates approved issuance and exact device confirmation',async({page,request})=>{
 const card=pausedDecisionCard(1800000000000),payloads=[];
 let next={...card,publicationSource:'different_revision'};
 await openPauseCard(page,request,payload=>{payloads.push(payload);return next;});
 const meta=page.locator('#inventory-meta'),reload=page.locator('#load-inventory');
 await expect(meta).toContainText('Пауза утверждена · конфигурация 7');
 await expect(meta).toContainText('Ожидается политика из утверждённой конфигурации.');
 await expect(meta).not.toContainText('Пауза подтверждена');
 next={...card,issuedSettings:{...card.issuedSettings,algorithmRevision:'m4-confirmed-v1',decisionProgramRevision:5}};
 await reload.click();
 await expect(meta).toContainText('Выдача базового алгоритма не подтверждена.');
 await expect(meta).not.toContainText('Пауза подтверждена');
 next={...card,activation:{...card.activation,outcome:'rolled_back',activePolicyRevision:22}};
 await reload.click();
 await expect(meta).toContainText('Базовый алгоритм выдан · политика 23');
 await expect(meta).toContainText('Устройство откатило выданную политику.');
 next={...card,activation:{...card.activation,outcome:'degraded'}};
 await reload.click();
 await expect(meta).toContainText('Базовая политика применена с ограничениями.');
 await expect(meta).not.toContainText('Пауза подтверждена');
 const zero=structuredClone(card);
 zero.effective.document.network.routeFailover.decisionRollout={id:'synthetic-current-cohort',basisPoints:0};
 next=zero;
 await reload.click();
 await expect(meta).toContainText('Пауза подтверждена · политика 23');
 expect(payloads).toEqual(Array.from({length:5},()=>({id:'device-a',includeReportExpiry:true})));
 const results=await state(request);
 expect(results.operations).toBe(0);
 expect(results.calls).not.toContain('configuration.publish');
});
test('mobile rollout pause expires approval issuance and confirmation without new reads',async({page,request})=>{
 const card=pausedDecisionCard(1800000000000);
 let reads=0;
 await openPauseCard(page,request,()=>{reads++;return card;});
 const meta=page.locator('#inventory-meta');
 await expect(meta).toContainText('Пауза подтверждена · политика 23');
 // The device report can age before the issued policy, and its approval may outlast both.
 await page.clock.fastForward(10000);
 await expect(meta).toContainText('Действующего подтверждения паузы нет.');
 await expect(meta).toContainText('Базовый алгоритм выдан · политика 23');
 await page.clock.fastForward(4000);
 await expect(meta).toContainText('Срок выданной базовой политики истёк.');
 await expect(meta).toContainText('Пауза утверждена · конфигурация 7');
 await page.clock.fastForward(6000);
 await expect(meta).toContainText('Срок утверждения паузы истёк.');
 await expect(meta).not.toContainText('Пауза подтверждена');
 expect(reads).toBe(1);
});
test('mobile rollout pause clears after missing foreign or denied device evidence',async({page,request})=>{
 const card=pausedDecisionCard(1800000000000),payloads=[];
 let next={...card,reportTiming:undefined};
 await openPauseCard(page,request,payload=>{payloads.push(payload);return next;});
 const meta=page.locator('#inventory-meta'),reload=page.locator('#load-inventory');
 await expect(meta).toContainText('Базовый алгоритм выдан · политика 23');
 await expect(meta).toContainText('Подтверждение пока недоступно.');
 next=card;
 await reload.click();
 await expect(meta).toContainText('Пауза подтверждена · политика 23');
 await page.locator('#inventory-device').fill('device-b');
 await expect(meta).not.toContainText('Пауза подтверждена');
 await reload.click();
 await expect(page.locator('#inventory-status')).toHaveText('Карточка не соответствует выбранному устройству.');
 await expect(meta).not.toContainText('Пауза тестового алгоритма');
 next=null;
 await page.locator('#inventory-device').fill('device-a');
 await reload.click();
 await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(meta).not.toContainText('Пауза тестового алгоритма');
 expect(payloads.map(value=>value.id)).toEqual(['device-a','device-a','device-b','device-a']);
});
test('mobile algorithm rollback stages a current-base draft with only historical decision thresholds',async({page,request})=>{
 await openPublishedHistory(page,request);
 const until=Date.now()+20*60*1000,head=decisionPublication(7,until),prior=decisionPublication(6,until-60000);
 const calls=[];
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='configuration.history.get'){
   calls.push([action,payload]);return route.fulfill({json:payload.revision===7?head:prior});
  }
  if(action==='configuration.inventory.get'){
   calls.push([action,payload]);return route.fulfill({json:{...head,historical:false}});
  }
  return route.continue();
 });
 const rollback=page.locator('#inventory-history-decision-rollback');
 await expect(rollback).toBeHidden();
 await page.locator('#inventory-history-load').click();
 await expect(rollback).toBeEnabled();
 expect(calls).toHaveLength(2);
 await rollback.click();
 const editor=page.locator('#layer-proposal');
 await expect(editor).toBeVisible();
 await expect(editor).toBeFocused();
 await expect(editor).toBeInViewport();
 await expect(editor).not.toHaveValue('');
 const draft=JSON.parse(await editor.inputValue());
 expect(draft).toMatchObject({draftRevision:1,targetKind:'device',targetId:head.device,mode:head.mode,approvalUntilMs:until});
 expect(draft.bundles).toHaveLength(1);
 const [bundle]=draft.bundles;
 expect(bundle).toMatchObject({device:head.device,baseRevision:7,baseHash:head.hash});
 expect(bundle.layers[0]).toEqual(head.layers[0]);
 const expected=structuredClone(head.layers[1]);expected.revision=5;
 expected.changes[0].value.routeFailover.decisionProgram={revision:6,confirmations:3,minSwitchIntervalMs:60000};
 expect(bundle.layers[1]).toEqual(expected);
 await expect(page.locator('#layer-preview')).toBeDisabled();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 expect(calls.map(([action])=>action)).toEqual(['configuration.history.get','configuration.history.get','configuration.inventory.get']);
 expect(calls[2][1]).toEqual({id:head.device});
 const saved=await state(request);
 expect(saved.operations).toBe(0);
 expect(saved.calls).not.toContain('configuration.publish');
});
test('a late history preflight cannot redirect a later visit or create a draft',async({page,request})=>{
 await openPublishedHistory(page,request);
 const until=Date.now()+20*60*1000,head=decisionPublication(7,until),prior=decisionPublication(6,until-60000);
 let release,started=false;
 const held=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='configuration.history.get')return route.fulfill({json:payload.revision===7?head:prior});
  if(action!=='configuration.inventory.get')return route.continue();
  started=true;await held;
  return route.fulfill({json:{...head,historical:false}});
 });
 try{
  await page.locator('#inventory-history-load').click();
  await page.locator('#inventory-history-decision-rollback').click();
  await expect.poll(()=>started).toBe(true);
  await meshSection(page,'Телеметрия');
  await meshSection(page,'Устройства');
  await expect(page.locator('#inventory-title')).toBeFocused();
  release();
  await expect(page.locator('#load-inventory')).toBeEnabled();
  await expect(page.locator('#inventory-title')).toBeFocused();
  await expect(page.locator('#layer-proposal')).toHaveValue('');
  await meshSection(page,'Публикация');
  await expect(page.locator('#layer-title')).toBeFocused();
  expect((await state(request)).operations).toBe(0);
 }finally{release();}
});

test('algorithm rollback refuses a foreign predecessor and advanced head without replacing an unsaved draft',async({page,request})=>{
 await openPublishedHistory(page,request);
 const until=Date.now()+20*60*1000,head=decisionPublication(7,until),prior=decisionPublication(6,until);
 let wrong=true,preflights=0;
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='configuration.history.get')return route.fulfill({json:payload.revision===7?head:
   wrong?{...prior,device:'device-b'}:prior});
  if(action==='configuration.inventory.get'){preflights++;return route.fulfill({json:{...head,historical:false,revision:8,currentRevision:8}});}
  return route.continue();
 });
 const compare=page.locator('#inventory-history-load'), rollback=page.locator('#inventory-history-decision-rollback');
 await compare.click();
 await expect(rollback).toBeHidden();
 await expect(page.locator('#inventory-history-status')).toContainText('Не удалось сравнить');
 wrong=false;
 await compare.click();
 await expect(rollback).toBeEnabled();
 await rollback.click();
 await expect(page.locator('#status')).toContainText('Версия изменилась.');
 await expect(rollback).toBeHidden();
 const editor=page.locator('#layer-proposal');
 await expect(editor).toHaveValue('');
 expect(preflights).toBe(1);
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 await editor.fill('Несохранённый черновик');
 await page.evaluate(()=>{location.hash='#inventory-title';});
 await compare.click();
 await expect(rollback).toBeVisible();
 await expect(rollback).toBeDisabled();
 await expect(editor).toHaveValue('Несохранённый черновик');
 expect(preflights).toBe(1);
});

for(const [kind,target,width] of [['device','device-a',1200],['group','group-a',393]]){
 test(`first-device staging keeps an opened ${kind} plan bound to its recipient`,async({page,request})=>{
  await request.post(origin+'/fixture/reset',{data:{}});
  await page.setViewportSize({width,height:850});
  async function openPublication(){
   const menu=page.locator('#console-nav-toggle');
   if(await menu.isVisible() && await menu.getAttribute('aria-expanded')==='false')await menu.click();
   await page.getByRole('link',{name:'Публикация',exact:true}).click();
  }
  const saved={id:'saved-source',targetKind:kind,targetId:target,revision:1,baseRevision:0,baseHash:'',
   plan:{schemaVersion:1,graph:{profiles:{private:{sourceId:'source-a',profileId:'profile-a'}},chains:{},balancers:{},final:'private'},
    network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4'},
    activation:{timeoutSeconds:30,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}}};
  await page.route('**/control/action',async route=>{
   const operation=route.request().postDataJSON();
   if(operation.action==='configuration.draft.get'&&operation.payload.id===saved.id)
    return route.fulfill({status:200,contentType:'application/json',json:saved});
   return route.fallback();
  });
  await page.goto(origin);
  await page.locator('#inventory-device').fill('device-unassigned');
  await page.locator('#load-inventory').click();
  await page.getByRole('link',{name:'Открыть публикацию'}).click();
  await page.locator('#layer-first-plan').click();
  await page.locator('#draft-id').fill(saved.id);
  await page.locator('#open-draft').click();
  await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
  await openPublication();
  const first=page.locator('#layer-first-from-plan');
  await expect(first).toBeDisabled();
  await expect(page.locator('#layer-first-recipient')).toContainText('device-unassigned');
  await page.locator('#layer-first-plan').click();
  await expect(page.locator('#target-id')).toHaveValue(target);
  await expect(page.locator('#target-kind')).toHaveValue(kind);
  expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(saved.plan);
  await page.locator('#target-kind').selectOption('device');
  await page.locator('#target-id').fill('device-unassigned');
  await openPublication();
  await expect(first).toBeDisabled();
  await expect(page.locator('#layer-proposal')).toHaveValue('');
  expect((await state(request)).operations).toBe(0);
 });
}

const referencePlans=JSON.parse(readFileSync(new URL('../docs/examples/first-device-reference-plans.json',import.meta.url),'utf8'));
const commonReference={source:'source-a',profile:'source-a_vless',health:'https://health.example.invalid/generate_204',dns:'resolver.example.invalid'};
const homeReference={management:'https://overlay.example.invalid',overlay:'personal',resource:'overlay-cloud',network:'network-a',epoch:'2',suffix:'home.example.invalid',prefix:'192.0.2.0/24'};
async function newReference(page,request){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:393,height:850});await page.goto(origin+'/#draft-title');
 await page.locator('#new-draft').click();await page.locator('#target-id').fill('device-a');
 await page.locator('#reference-inputs summary').click();
}
async function fillReference(page,fields){
 for(const [name,value] of Object.entries(fields))await page.locator('#reference-'+name).fill(value);
}
for(const kind of ['invited','personal']){
 test(`phone creates an independent ${kind} reference plan without saving`,async({page,request})=>{
  await newReference(page,request);await fillReference(page,commonReference);
  if(kind==='personal'){
   await page.locator('#reference-kind').selectOption('personal');
   await fillReference(page,homeReference);
   await page.locator('#reference-prefix').fill('192.0.2.1/24');await page.locator('#reference-apply').click();
   await expect(page.locator('#reference-prefix')).toBeFocused();await expect(page.locator('#plan')).toHaveValue('');
   await page.locator('#reference-prefix').fill(homeReference.prefix);
  }
  await page.locator('#reference-apply').click();
  expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(referencePlans[kind]);
  await expect(page.locator('#target-id')).toBeDisabled();await expect(page.locator('#target-kind')).toBeDisabled();
  await expect(page.locator('#reference-inputs')).toBeHidden();
  expect((await state(request)).operations).toBe(0);
  await page.locator('#new-draft').click();
  await expect(page.locator('#plan')).toHaveValue('');await expect(page.locator('#target-id')).toBeEnabled();
  await page.locator('#target-id').fill('device-b');await page.locator('#reference-inputs summary').click();
  await expect(page.locator('#reference-kind')).toHaveValue('invited');
  for(const name of [...Object.keys(commonReference),...Object.keys(homeReference)])await expect(page.locator('#reference-'+name)).toHaveValue('');
 });
}
async function personalReference(page,request){
 await newReference(page,request);await fillReference(page,commonReference);
 await page.locator('#reference-kind').selectOption('personal');await fillReference(page,homeReference);
 const mode=page.locator('#reference-netbird-mode'),seconds=page.locator('#reference-ice-timeout');
 await expect(mode).toHaveValue('direct');await expect(seconds).toBeEnabled();await expect(seconds).toHaveValue('');
 await expect(page.locator('#reference-ice-help')).toContainText('8 секунд');
 return {mode,seconds};
}
test('phone validates direct NetBird ICE timeout before preparing a personal plan',async({page,request})=>{
 const apply=page.locator('#reference-apply'),plan=page.locator('#plan');
 for(const value of ['2','30']){
  const {seconds}=await personalReference(page,request);
  if(value==='2'){
   for(const invalid of ['0','1','31','300','02','-2','+8','2.5','8e0',' 8']){
    await seconds.fill(invalid);await apply.click();
    await expect(seconds).toBeFocused();await expect(plan).toHaveValue('');
    await expect(page.locator('#status')).toContainText('целое число секунд от 2 до 30');
   }
  }
  await seconds.fill(value);await apply.click();
  const expected=structuredClone(referencePlans.personal);
  expected.graph.netbird.directIceTimeoutSeconds=Number(value);
  expect(JSON.parse(await plan.inputValue())).toEqual(expected);
  expect((await state(request)).operations).toBe(0);
 }
});
test('phone prepares a personal NetBird plan through the selected VLESS profile',async({page,request})=>{
 const {mode,seconds}=await personalReference(page,request);
 await seconds.fill('17');await mode.selectOption('vless');
 await expect(seconds).toBeDisabled();await expect(page.locator('#reference-ice-help')).toBeHidden();
 await expect(page.locator('#reference-vless-note')).toBeVisible();
 await expect(page.locator('#reference-vless-note')).toContainText('Сервер должен подтвердить');
 await mode.selectOption('direct');
 await expect(seconds).toBeEnabled();await expect(seconds).toHaveValue('17');
 await expect(page.locator('#reference-vless-note')).toBeHidden();
 await mode.selectOption('vless');await page.locator('#reference-apply').click();
 const expected=structuredClone(referencePlans.personal);
 Object.assign(expected.graph.netbird,{mode:'vless',detour:'internet'});
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 expect((await state(request)).operations).toBe(0);
});
test('phone resets NetBird transport and ICE when the recipient or template changes',async({page,request})=>{
 const {mode,seconds}=await personalReference(page,request);
 const kind=page.locator('#reference-kind');
 await seconds.fill('15');await mode.selectOption('vless');await kind.selectOption('invited');
 await expect(mode).toHaveValue('direct');await expect(seconds).toHaveValue('');
 await expect(page.locator('#reference-personal')).toBeHidden();
 await kind.selectOption('personal');await fillReference(page,homeReference);
 await seconds.fill('30');await mode.selectOption('vless');
 await page.locator('#target-id').fill('device-b');await page.locator('#reference-inputs summary').click();
 await expect(kind).toHaveValue('invited');await expect(mode).toHaveValue('direct');await expect(seconds).toHaveValue('');
 await fillReference(page,commonReference);await page.locator('#reference-apply').click();
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(referencePlans.invited);
 expect((await state(request)).operations).toBe(0);
});
test('reference wizard clears private input when the recipient or template changes',async({page,request})=>{
 await newReference(page,request);await fillReference(page,commonReference);
 await page.locator('#reference-kind').selectOption('personal');await fillReference(page,homeReference);
 await page.locator('#reference-kind').selectOption('invited');
 for(const name of Object.keys(homeReference))await expect(page.locator('#reference-'+name)).toHaveValue('');
 await page.locator('#target-id').fill('device-b');
 await page.locator('#reference-inputs summary').click();
 for(const name of Object.keys(commonReference))await expect(page.locator('#reference-'+name)).toHaveValue('');
 await page.locator('#target-kind').selectOption('group');await expect(page.locator('#reference-inputs')).toBeHidden();
 await page.locator('#plan').fill('{"existing":true}');
 await page.locator('#target-kind').selectOption('device');
 await expect(page.locator('#reference-inputs')).toBeHidden();
 await expect(page.locator('#plan')).toHaveValue('{"existing":true}');expect((await state(request)).operations).toBe(0);
});
