import {test,expect} from '@playwright/test';

const origin='http://127.0.0.1:17851';
const field='/network/dnsStrategy';
const capability={version:1,fields:[field],targetKinds:['group','template']};
const source={device:'device-a',baseRevision:7,baseHash:'a'.repeat(64),draftId:'phone-draft',draftRevision:3};
const dns=value=>({path:field,operation:'set',value});
const inherited=[
 {kind:'template',id:'template-a',revision:2,priority:0,changes:[],permissions:null},
 {kind:'group',id:'group-a',revision:4,priority:12,changes:[],permissions:[]},
];
function phoneDraft(now){
 const own={kind:'device',id:source.device,revision:5,priority:0,changes:[dns('ipv4_only')],permissions:[]};
 return {id:source.draftId,revision:3,savedAtMs:now,proposal:{
  draftId:source.draftId,draftRevision:3,targetKind:'device',targetId:source.device,mode:'wifi',approvalUntilMs:now+3600000,
  bundles:[{device:source.device,baseRevision:7,baseHash:source.baseHash,layers:[...inherited,own]}],
 }};
}
function prepared(input,now){
 const layers=structuredClone(inherited),selected=layers.find(l=>l.kind===input.targetKind);
 const target={kind:selected.kind,id:selected.id,revision:selected.revision,hash:'c'.repeat(64)};
 selected.revision++;selected.changes.push(dns('ipv4_only'));
 const override={kind:'device',id:'device-b',revision:5,priority:0,changes:[dns('prefer_ipv6')],permissions:[]};
 return {version:1,observedAtMs:now,expiresAtMs:now+60000,source:{...source},target,
  field,value:'ipv4_only',recipients:[
   {device:source.device,before:'prefer_ipv4',after:'ipv4_only',effectiveChanged:true},
   {device:'device-b',before:'prefer_ipv6',after:'prefer_ipv6',effectiveChanged:false},
  ],proposal:{draftId:input.targetDraftId,draftRevision:1,targetKind:target.kind,targetId:target.id,mode:'wifi',
   approvalUntilMs:now+3600000,bundles:[
    {device:source.device,baseRevision:7,baseHash:source.baseHash,layers},
    {device:'device-b',baseRevision:4,baseHash:'b'.repeat(64),layers:[...layers,override]},
   ]}};
}

// The browser never calculates effects. Supply the two advisory reads and a
// phone draft. Use the ordinary fixture for saved copies, retries and jobs.
async function open(page,request,options={}){
 await request.post(origin+'/fixture/reset',{data:{failSave:!!options.lost}});
 const seen={writes:[],reads:[],previews:0,publishes:0,protocols:[]};
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  switch(action){
  case 'configuration.layers.draft.get':
   if(payload.id===source.draftId)return route.fulfill({json:phoneDraft(await page.evaluate(()=>Date.now()))});
   break;
  case 'configuration.protocol.get':
   seen.protocols.push(payload);
   return route.fulfill({json:{version:1,configurationRequestVersion:1,promotionPrepare:capability,
    ...(!options.legacy&&{promotionDraftCreate:capability})}});
  case 'configuration.promotion.prepare':{
   seen.reads.push(payload);
   // The synthetic server shares the browser clock across fastForward and retries.
   const result=prepared(payload,await page.evaluate(()=>Date.now()));
   options.alter?.(result);
   seen.prepared=structuredClone(result);
   return route.fulfill({json:result});
  }
  case 'configuration.layers.draft.put':
   seen.writes.push(route.request().postData());
   if(options.reject)return route.fulfill({status:options.reject,json:{}});
   break;
  case 'configuration.preview.request':seen.previews++;break;
  case 'configuration.publish':seen.publishes++;break;
  }
  return route.continue();
 });
 await page.route('**/control/group-network-impact',route=>{
  const {effectiveHash,bundles,includePrivateProbeTargets}=route.request().postDataJSON();
  expect(includePrivateProbeTargets).toBe(true);
  return route.fulfill({json:{effectiveHash,recipients:bundles.map(b=>({device:b.device,netbird:false,overlayDns:false,homeProof:false,internalRoutes:false,
   privateProbeTargets:false,literalNetworks:{dnsAddress:false,routePrefix:false}}))}});
 });
 await page.goto(origin);
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.locator('#inventory-device').fill('device-a');await page.locator('#load-inventory').click();
 await page.getByRole('link',{name:'Открыть публикацию'}).click();
 await page.locator('#layer-id').fill(source.draftId);await page.locator('#layer-load').click();
 await expect(page.locator('#promotion-source')).toContainText('Только IPv4');
 await expect(page.locator('#promotion-target')).toHaveValue('');
 await expect(page.locator('#promotion-prepare')).toBeDisabled();
 return seen;
}
async function prepare(page,kind='group'){
 await page.locator('#promotion-target').selectOption(kind+':'+kind+'-a');
 await page.locator('#promotion-prepare').click();
 await expect(page.locator('#promotion-prepare')).toBeEnabled();
}
async function confirmEffects(page){
 const confirm=page.locator('#promotion-confirm');
 await expect(confirm).toBeEnabled();
 await expect(confirm).not.toBeChecked();
 await confirm.check();
}
async function copy(page){
 await expect(page.locator('#promotion-copy')).toBeDisabled();
 await confirmEffects(page);
 await page.locator('#promotion-copy').click();
}

for(const kind of ['group','template']){
 test('phone DNS copy reviews the full '+kind+' before separate preview and publication',async({page,request})=>{
  if(kind==='group')await page.setViewportSize({width:390,height:844});
  const seen=await open(page,request,{lost:kind==='template'});
  await prepare(page,kind);
  await expect(page.locator('#promotion-effects li')).toHaveText([
   'device-a · Предпочитать IPv4 → Только IPv4','device-b · без изменений (Предпочитать IPv6)',
  ]);
  expect(seen.protocols).toEqual([{includePromotionPrepare:true,includePromotionDraftCreate:true}]);
  const {proposal,version,source:binding,target,value,recipients}=seen.prepared;
  expect(seen.reads).toEqual([{sourceDevice:source.device,sourceBaseRevision:7,sourceBaseHash:source.baseHash,
   sourceDraftId:source.draftId,sourceDraftRevision:3,targetKind:kind,targetId:kind+'-a',targetDraftId:proposal.draftId,
   field,expectedValue:'ipv4_only'}]);
  expect(proposal.draftId).not.toBe(source.draftId);
  expect(seen.writes).toHaveLength(0);
  await expect(page.locator('#layer-preview')).toBeDisabled();
  await copy(page);
  if(kind==='template'){
   await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#discard-save')).toBeDisabled();
   await page.locator('#retry-save').click();
  }
  await expect(page.locator('#layer-id')).toHaveValue(proposal.draftId);
  expect(JSON.parse(await page.locator('#layer-proposal').inputValue())).toEqual(proposal);
  await expect(page.locator('#layer-promotion')).toBeHidden();
  expect(seen.writes).toHaveLength(kind==='template'?2:1);
  expect(new Set(seen.writes).size).toBe(1);
  expect(JSON.parse(seen.writes[0]).payload).toEqual({draft:{id:proposal.draftId,revision:0,proposal,savedAtMs:0},
   promotion:{version,source:binding,target,field,value,recipients}});
  const state=await (await request.post(origin+'/fixture/state',{data:{}})).json();
  expect(state.operations).toBe(1);expect(state.layerDrafts).toHaveLength(1);
  expect(seen.previews).toBe(0);expect(seen.publishes).toBe(0);
  await page.locator('#layer-preview').click();await page.locator('#layer-poll').click();
  await expect(page.locator('#layer-impact')).toContainText('device-b');
  await expect(page.locator('#layer-impact')).not.toContainText('проверки по частным адресам');
  await expect(page.locator('#layer-publish')).toBeDisabled();
  await page.locator('#layer-confirm').check();await page.locator('#layer-publish').click();
  await page.locator('#layer-poll').click();
  await expect(page.locator('#layer-result')).toContainText('Активация Android ещё не подтверждена');
  expect(seen.previews).toBe(1);expect(seen.publishes).toBe(1);
 });
}

test('a preparation-only server cannot cause an unguarded copy',async({page,request})=>{
 const seen=await open(page,request,{legacy:true});await prepare(page);
 await expect(page.locator('#promotion-status')).toContainText('не поддерживает');
 await expect(page.locator('#promotion-review')).toBeHidden();
 expect(seen.reads).toHaveLength(0);expect(seen.writes).toHaveLength(0);
});

test('changed source text, target and malformed effects invalidate confirmation before any save',async({page,request})=>{
 const options={},seen=await open(page,request,options);await prepare(page);
 await confirmEffects(page);
 await page.locator('#promotion-target').selectOption('template:template-a');
 await expect(page.locator('#promotion-confirm')).not.toBeChecked();
 await expect(page.locator('#promotion-effects li')).toHaveCount(0);
 for(const alter of [
  v=>v.source.draftRevision++,v=>v.target.revision++,v=>v.expiresAtMs=v.observedAtMs,
  v=>v.recipients.pop(),v=>v.recipients[1].device='device-a',v=>v.recipients[0].effectiveChanged=false,
  v=>v.proposal.bundles[1].layers[1].changes.push(dns('prefer_ipv6')),v=>v.recipients[1].extra='untrusted',
 ]){
  options.alter=alter;await prepare(page);
  await expect(page.locator('#promotion-review')).toBeHidden();
  await expect(page.locator('#promotion-effects li')).toHaveCount(0);
  await expect(page.locator('#promotion-copy')).toBeDisabled();
 }
 options.alter=null;await prepare(page);await confirmEffects(page);
 const editor=page.locator('#layer-proposal');
 await editor.fill((await editor.inputValue())+' ');
 await expect(page.locator('#layer-promotion')).toBeHidden();
 await expect(page.locator('#promotion-effects li')).toHaveCount(0);
 expect(seen.writes).toHaveLength(0);
});

for(const reject of [403,409]){
 test('guarded copy rejection '+reject+' does not downgrade or retain a review',async({page,request})=>{
  const seen=await open(page,request,{reject});await prepare(page);await copy(page);
  await expect(page.locator('#status')).toContainText(reject===403?'Доступ отозван':'Перенос отклонён');
  await expect(page.locator('#layer-id')).toHaveValue(reject===403?'':source.draftId);
  await expect(page.locator('#promotion-effects li')).toHaveCount(0);
  await expect(page.locator('#promotion-copy')).toBeDisabled();
  await expect(page.locator('#pending')).toBeHidden();
  expect(seen.writes).toHaveLength(1);expect(JSON.parse(seen.writes[0]).payload.promotion).toBeDefined();
  expect(seen.previews).toBe(0);expect(seen.publishes).toBe(0);
 });
}

test('recipient review expires on the original clock and is cleared when leaving publication',async({page,request})=>{
 await page.clock.install();
 const seen=await open(page,request);await prepare(page);
 const first=seen.prepared;
 await confirmEffects(page);
 await page.clock.fastForward(61000);
 await expect(page.locator('#promotion-status')).toContainText('Срок проверки истёк');
 await expect(page.locator('#promotion-effects li')).toHaveCount(0);
 await expect(page.locator('#promotion-copy')).toBeDisabled();
 await prepare(page);
 await expect(page.locator('#promotion-review')).toBeVisible();
 expect(seen.reads).toHaveLength(2);
 expect(seen.prepared.observedAtMs).toBeGreaterThanOrEqual(first.expiresAtMs);
 expect(seen.prepared.proposal.draftId).not.toBe(first.proposal.draftId);
 await confirmEffects(page);
 await expect(page.locator('#promotion-copy')).toBeEnabled();
 await page.evaluate(()=>{location.hash='#inventory-title';});
 await expect(page.locator('#promotion-effects li')).toHaveCount(0);
 await expect(page.locator('#promotion-confirm')).not.toBeChecked();
 expect(seen.writes).toHaveLength(0);
});

// The prepare reply can fit while the larger guarded write exceeds the
// receipt limit. Pad a non-target fixture layer with multibyte text so a
// character-count check cannot pass the over-limit case.
function fitGuardedWrite(result,bytes){
 const {version,source,target,field,value,recipients,proposal}=result;
 const extra={path:'/graph/profiles',operation:'set',value:''};
 proposal.bundles[1].layers.at(-1).changes.push(extra);
 const raw=JSON.stringify({version:1,action:'configuration.layers.draft.put',requestId:'0'.repeat(36),
  payload:{draft:{id:proposal.draftId,revision:0,proposal,savedAtMs:0},promotion:{version,source,target,field,value,recipients}}});
 const remaining=bytes-Buffer.byteLength(raw);
 extra.value=bytes>262144?'я'.repeat(Math.floor(remaining/2))+'x'.repeat(remaining%2):'x'.repeat(remaining);
}

test('guarded DNS copy measures the complete UTF-8 request before offering confirmation',async({page,request})=>{
 let bytes=262145;
 const seen=await open(page,request,{alter:result=>fitGuardedWrite(result,bytes)});
 await prepare(page);
 expect(Buffer.byteLength(JSON.stringify(seen.prepared))).toBeLessThanOrEqual(262144);
 await expect(page.locator('#promotion-status')).toContainText('превышает 256 КиБ');
 await expect(page.locator('#promotion-review')).toBeHidden();
 await expect(page.locator('#promotion-confirm')).toBeDisabled();
 await expect(page.locator('#promotion-copy')).toBeDisabled();
 await expect(page.locator('#layer-id')).toHaveValue(source.draftId);
 expect(seen.writes).toHaveLength(0);
 bytes=262144;
 await prepare(page);await copy(page);
 await expect(page.locator('#layer-id')).toHaveValue(seen.prepared.proposal.draftId);
 expect(seen.writes).toHaveLength(1);
 expect(Buffer.byteLength(seen.writes[0])).toBe(bytes);
 expect(seen.previews).toBe(0);expect(seen.publishes).toBe(0);
});
