import {equal,mergeDeviceProposal,prepareDecisionRollback,prepareDeviceRestore} from './layer-merge.js';
const $=id=>document.getElementById(id);
const networkModeLabels={home_wifi:'Домашний Wi-Fi',wifi:'Wi-Fi',cellular_restricted:'Мобильная сеть с ограничениями',cellular:'Мобильная сеть'};
const sourceImportPath='/control/source/import';
const assignedRouteResultPath='/control/route-diagnostic/result';
const routeConditionsPreviewPath='/control/route-check-profile/conditions';
const sourceImportBytes=10*1024*1024;
const jobStates={queued:'В очереди',running:'Выполняется',succeeded:'Завершено',failed:'Ошибка',cancelled:'Отменено',dead_letter:'Истёк срок или лимит повторов'};
const recipientKinds={user:'Пользователь',device:'Устройство',group:'Группа'};
let authenticated=false,busy=false,pending=null,revision=0,opened=null,next='',listedOwner='';
let sessionEpoch=0;
let pendingKind='draft',sourceRevision=0,sourceIdentity=null,sourceJob='',sourceHistoryNext='';
let reviewEpoch=0,reviewAvailable=false,sourceReview=null,reviewChanges=[],reviewOffset=0;
let sourceSnapshotEpoch=0,sourceReadEpoch=0,sourceDetailLoading=false;
let layerInventory=null,layerRevision=0,layerOpened=null,layerSaved=null,layerJob=null,layerPreview=null,layerReviewTimer=null;
let layerPublishedEditor=null;
let pendingPublication=null,groupPublication=null,rolloutRead=null;
let layerComparison=null;
let layerDraftInventory=null;
const layerDraftBytes=262144;
const promotionField='/network/dnsStrategy',promotionValues=['prefer_ipv4','prefer_ipv6','ipv4_only','ipv6_only'];
let promotionEditor=null,promotionSource=null,promotionReview=null,promotionTimer=null,promotionEpoch=0;
let assignmentRequest=null,assignmentChoice=null,assignmentTimer=null,assignmentSourceChoices='';
let inventoryEpoch=0,cardExpiries=[],cardReceiptTimer;
let sectionVisit=0,historyEditorFocus=null;
let profileTransfer=null;
let revocationRead=null,revocationReview=null,revocationTimer;
let historyRequest=null,historyDecisionRollback=null,historyDeviceRestore=null;
let diagnosticWindow=null,diagnosticRequest=null,diagnosticRetry=null,diagnosticTimer;
let diagnosticResultRequest=null,diagnosticResultClock=null,diagnosticResultTimer;
let supportStatusActions=false,supportStatusRequest=null,supportStatusRetry=null,supportStatusTerminal='';
let supportReconnectActions=false,supportReconnectRequest=null,supportReconnectRetry=null;
let supportArchiveActions=false,supportArchiveDownloads=false,supportArchiveRequest=null,supportArchiveRetry=null,supportArchiveDownload=null,supportArchiveGet=null;
let assignedRouteActions=false,assignedRouteRead=null,assignedRouteSubmit=null,assignedRouteView=null;
let assignedRouteRetry=null,assignedRouteUnknown=false,assignedRouteTimer;
let assignedRouteResults=false,assignedRouteReceipt=null,assignedRouteResultRequest=null,assignedRouteResultReauth=null;
let assignedRouteResultClock=null,assignedRouteResultTimer,assignedRouteExpiredReceipt=null;
let sourceShares=null;
let providerContext=null,providerEpoch=0;
let providerEdit=null;
let devicesNext='',devicePrefix='',deviceIds=new Set(),devicesEpoch=0;
let deviceOwner='',usersNext='',userRead=null;
const userPrefix=/^[A-Za-z0-9_-]{1,43}$/;
const ownerId=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
const reportExpiries=new Map();
let reportExpiryTimer;
const deviceFavorites=new Set();
const buildComparisonLimit=32;
let buildTargets=[],buildComparison=null,buildExpiryTimer;
let reauthenticationAvailable=false,reauthenticationNeeded=false,reauthenticationIssuer='',reauthenticationFocus=false;
let runtimeReport=null,runtimeClock=null,runtimeTimer=null,runtimeEpoch=0;
let legacyRuntimeRead=false;
let runtimeRefreshTimer=null,runtimeRequest=null,runtimePolling=false,runtimeLastStarted=0;
let boundsDraft=null,boundsEpoch=0;
let cohortRequest=null,cohortInputs=null;
let explanationEpoch=0,explanationContext='';
let replayEpoch=0;
let routeProfileEdit=null;
let routeConditionsPreviewRequest=null;
const runtimeRefreshMs=60000;
const rolloutColumns={
 eligible:'Допущены',issued:'Политика выдана',committed:'Применена',
 degraded:'Применена с ограничениями',rolledBack:'Откат',missingActivation:'Нет отчёта о применении',
 comparable:'Сопоставимые наблюдения',differentBuild:'Другая сборка',
 differentNetwork:'Другая сеть',unknownRuntime:'Состояние неизвестно'
};
const sourceFields=['source-id','source-owner','source-name','source-mode','source-device','source-format','source-resource','source-external','source-until','source-refresh','source-stale','source-modes','source-enabled','source-secret-operation','source-secret'];
const sourceProviderTypes={server:'subscription.url',device:'subscription.url',manual:'subscription.manual',resource:'panel.remnawave'};
const sourceProviderLabels={'subscription.url':'Подписка по ссылке','subscription.manual':'Импорт из файла','panel.remnawave':'Панель Remnawave'};
const formFields=['draft-id','target-kind','target-id','base-revision','base-hash','plan'];
function status(message,tone='info'){
 const banner=$('status');
 banner.textContent=message;
 banner.dataset.tone=tone;
}
function setNavExpanded(expanded){
 $('console-nav-toggle').setAttribute('aria-expanded',String(expanded));
 $('console-shell').classList.toggle('mobile-nav-expanded',expanded);
 document.querySelector('.console-content').inert=expanded;
}
function setDesktopNavExpanded(expanded){
 $('desktop-nav-toggle').setAttribute('aria-expanded',String(expanded));
 $('console-shell').classList.toggle('desktop-nav-collapsed',!expanded);
}
// A response from a previous visit must not redirect or focus the new one,
// even if the user has already navigated back to the same section.
function inventoryVisit(){
 const visit=sectionVisit,session=sessionEpoch,hash=location.hash;
 return ()=>authenticated&&session===sessionEpoch&&visit===sectionVisit&&hash===location.hash&&
  !document.hidden&&$('inventory-title').getClientRects().length>0&&!$('inventory-title').closest('[inert]');
}
function updateSectionNav(focus=false){
 const links=Array.from($('console-nav').querySelectorAll('a'));
 const current=links.find(link=>link.hash===location.hash)||links[0];
 const heading=$(current.hash.slice(1));
 $('console-nav-current').textContent=current.textContent.trim();
 $('section-context').textContent=current.textContent.trim();
 for(const section of $('workspace').querySelectorAll('.workspace-page')){
  section.hidden=section.getAttribute('aria-labelledby')!==heading.id;
 }
 if(focus&&authenticated){
  const intent=historyEditorFocus,editor=$('layer-proposal');
  historyEditorFocus=null;
  if(heading.id==='layer-title'&&intent&&intent.session===sessionEpoch&&intent.id===$('layer-id').value&&
     !document.hidden&&!editor.disabled){
   editor.focus({preventScroll:true});
   editor.scrollIntoView({block:'center'});
  }else{
   if(location.hash==='#workspace')$('workspace').focus({preventScroll:true});
   else heading.focus({preventScroll:true});
   window.scrollTo(0,0);
  }
 }
 syncRuntimeVisibility();
 if(heading.id!=='inventory-title'){clearBuildComparison();clearSupportStatus();clearSupportReconnect();clearSupportArchive();clearAssignedRoute();}
 else {supportStatusControls();supportReconnectControls();supportArchiveControls();assignedRouteControls();}
 if(heading.id!=='layer-title')clearRolloutRead();
}
function actionButton(){
 const button=document.createElement('button');
 button.type='button';
 button.className='pf-v6-c-button pf-m-secondary';
 return button;
}
function inventoryBadge(id,text,tone='neutral'){
 const badge=$(id);
 badge.textContent=text;
 badge.dataset.tone=tone;
}
const deviceID=/^[A-Za-z0-9_-]{1,64}$/;
function linkedDevice(){
 const prefix='#device=';
 const id=location.hash.startsWith(prefix)?location.hash.slice(prefix.length):'';
 return deviceID.test(id)?id:'';
}
const confirmedDecision='m4-confirmed-v1';
function issuedProgramSuffix(issued){
 const revision=issued.decisionProgramRevision;
 if(issued.algorithmRevision===confirmedDecision&&Number.isSafeInteger(revision)&&revision>0)return ' · программа №'+revision;
 return '';
}
const supportedPolicyAlgorithms=new Set(['m1-local-v1',confirmedDecision,'m4-graph-tcp-v1']);
const routeCheckMethods={tcp:'TCP',tls:'TLS',https_204:'HTTPS 204',https_status:'Код ответа HTTPS',https_body:'Содержимое ответа HTTPS',ssh_banner:'SSH banner',https_exit_ip:'IP выхода по HTTPS',https_exit_country:'Страна выхода по HTTPS'};
const exitCountryLabels={RU:'Россия',NON_RU:'За пределами России'};
function sameRouteCheck(a,b){
 return a?.method===b.method&&a.target===b.target&&a.expected_ip===b.expected_ip&&
  a.expected_exit_class===b.expected_exit_class&&a.http_method===b.http_method&&a.expected_status===b.expected_status&&
  a.expected_body_sha256===b.expected_body_sha256;
}
// Validate the original route target. Browser URL parsing can silently rewrite
// numeric hosts, paths, escapes and empty ports before the operator sees them.
function validRouteCheckTarget(method,target){
 if(!target||target.length>2048||/[^!-~]/.test(target))return false;
 const socket=method==='tcp'||method==='ssh_banner';
 if(!socket&&!target.startsWith('https://'))return false;
 const address=socket?target:target.slice('https://'.length);
 const parts=/^(\[[0-9a-fA-F:.]+\]|[a-z0-9.-]+)(?::([0-9]{1,5}))?([/?].*)?$/.exec(address);
 if(!parts)return false;
 const [,host,port,suffix='']=parts;
 if(socket&&(!port||suffix))return false;
 if(port!==undefined&&(Number(port)<1||Number(port)>65535))return false;
 if(host.startsWith('[')){
  if(!host.includes(':')||host.length>47)return false;
  // Only use the browser to check the isolated IPv6 literal.
  try{new URL('https://'+host+'/');}catch{return false;}
 }else{
  const labels=host.split('.');
  if(host.length>253||!labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))return false;
  if(labels.length===4&&labels.every(label=>/^[0-9]+$/.test(label))){
   if(labels.some(label=>Number(label)>255))return false;
  }else if(labels.length>1&&!/^[a-z]/.test(labels.at(-1)))return false;
 }
 if(method==='https_exit_country')return suffix===''||suffix==='/';
 // Square brackets are allowed in the query only. Preserve every valid escape.
 return !/%(?![0-9a-fA-F]{2})/.test(suffix)&&!/[^\w.!~*'():@&=+$,;/%?\[\]-]/.test(suffix)&&
  !/[\[\]]/.test(suffix.split('?',1)[0]);
}
function validProbeHTTPS(target){
 if(!/^https:\/\/(?:\[[0-9a-fA-F:.]+\]|[a-z0-9.-]+)(?::[0-9]{1,5})?(?:[/?]|$)/.test(target)||
    /[\\#]|%(?![0-9a-f]{2})/i.test(target))return false;
 try{
  const url=new URL(target);
  return url.port!=='0'&&!url.hostname.endsWith('.');
 }catch{return false;}
}
const referenceFields=['source','profile','health','dns'];
const personalFields=['management','overlay','resource','network','epoch','suffix','prefix','netbird-mode','ice-timeout'];
let referenceTarget=null,referenceRecipient=null;
function resetReferenceFields(fields){
 for(const field of fields)$('reference-'+field).value=field==='netbird-mode'?'direct':'';
}
function currentReferenceTarget(){
 if(!authenticated||opened||referenceRecipient||revision!==0||$('plan').value.trim()||$('target-kind').value!=='device'||
    !deviceID.test($('target-id').value)||$('base-revision').value!=='0'||$('base-hash').value)return null;
 return profileSubject();
}
function updateReferenceForm(){
 const target=currentReferenceTarget();
 if(target!==referenceTarget){
  resetReferenceFields([...referenceFields,...personalFields]);
  $('reference-kind').value='invited';$('reference-inputs').open=false;referenceTarget=target;
 }
 $('reference-inputs').hidden=target===null;
 $('reference-controls').disabled=target===null||busy||!!pending;
 const personal=$('reference-kind').value==='personal';
 $('reference-personal').hidden=!personal;$('reference-personal').disabled=!personal;
 const direct=$('reference-netbird-mode').value==='direct';
 $('reference-direct-note').hidden=!direct;$('reference-vless-note').hidden=direct;
 $('reference-ice-timeout').disabled=!personal||!direct;$('reference-ice-help').hidden=!direct;
}
function referenceDomain(value){
 const labels=value.split('.');
 return value.length<=253&&labels.length>=2&&labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))&&/[a-z]/.test(labels.at(-1));
}
function referencePrefix(value){
 const parts=value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
 if(!parts||parts.slice(1).some(part=>String(Number(part))!==part))return false;
 const octets=parts.slice(1,5).map(Number),bits=Number(parts[5]);
 return octets.every(o=>o<=255)&&bits>=1&&bits<=32&&octets.reduce((address,octet)=>address*256+octet,0)%2**(32-bits)===0;
}
function buildReferencePlan(){
 const field=(key,validate,message)=>{
  const el=$('reference-'+key),value=el.value.trim();
  if(!validate(value)){el.focus();throw Error(message);}
  return value;
 };
 const sourceId=field('source',v=>/^[A-Za-z0-9_-]{1,48}$/.test(v),'Введите ID источника подписки.');
 const profileId=field('profile',v=>/^[A-Za-z0-9_-]{1,128}$/.test(v),'Введите ID профиля из выбранного источника.');
 const target=field('health',v=>validProbeHTTPS(v)&&!v.includes('?'),'Введите HTTPS-адрес проверки без параметров.');
 const resolver=field('dns',referenceDomain,'Введите имя TLS-сервера DNS.');
 const graph={profiles:{internet:{sourceId,profileId}},chains:{},balancers:{},final:'internet'};
 const network={schemaVersion:1,requiredNetworks:['tcp'],dnsServers:{resolver:{transport:'tls',address:resolver,port:853,serverName:resolver,outbound:'internet'}},dnsFinal:'resolver',dnsStrategy:'prefer_ipv4'};
 if($('reference-kind').value==='personal'){
  const managementUrl=field('management',v=>validProbeHTTPS(v)&&new URL(v).origin===v,'Введите HTTPS-адрес сервера NetBird без пути и параметров.');
  const overlayId=field('overlay',v=>deviceID.test(v),'Введите ID оверлея.');
  const resourceId=field('resource',v=>deviceID.test(v),'Введите ID ресурса NetBird.');
  const networkId=field('network',v=>deviceID.test(v),'Введите ID сети NetBird.');
  const epoch=field('epoch',v=>/^[1-9]\d{0,15}$/.test(v)&&Number.isSafeInteger(Number(v)),'Введите положительную версию идентичности.');
  const suffix=field('suffix',referenceDomain,'Введите внутренний DNS-суффикс без точки в начале и конце.');
  const prefix=field('prefix',referencePrefix,'Введите адрес сети IPv4 с длиной префикса от 1 до 32.');
  const mode=field('netbird-mode',v=>v==='direct'||v==='vless','Выберите способ подключения NetBird.');
  graph.netbird={tag:'home',overlayId,resourceId,networkId,identityEpoch:Number(epoch),managementUrl,mode};
  if(mode==='vless')graph.netbird.detour=graph.final;
  else{
   const seconds=$('reference-ice-timeout');
   if(seconds.value!==''){
    if(!validIceTimeout(seconds.value)){seconds.focus();throw Error('Введите целое число секунд от 2 до 30 или оставьте поле пустым.');}
    graph.netbird.directIceTimeoutSeconds=Number(seconds.value);
   }
  }
  network.dnsServers.home={transport:'netbird',outbound:'home'};
  network.dnsRules=[{id:'private-names',match:{domainSuffixes:[suffix]},server:'home'}];
  network.rules=[{id:'private-network',ipPrefixes:[prefix],matchAll:false,action:'route',outbound:'home'}];
 }
 return {schemaVersion:1,graph,network,activation:{timeoutSeconds:60,allowDegraded:false,checks:[{id:'internet',type:'https_204',target,required:true}]}};
}
$('reference-kind').onchange=()=>{resetReferenceFields(personalFields);updateReferenceForm();};
$('reference-netbird-mode').onchange=updateReferenceForm;
$('reference-apply').onclick=()=>{
 if(busy||pending||!referenceTarget||currentReferenceTarget()!==referenceTarget)return;
 try{
  const plan=buildReferencePlan();
  referenceRecipient=$('target-id').value;
  if(!$('draft-id').value.trim())$('draft-id').value=crypto.randomUUID();
  $('plan').value=JSON.stringify(plan,null,2);
  $('plan').dispatchEvent(new Event('input',{bubbles:true}));controls();$('plan').focus();
  status('План подготовлен для выбранного устройства. Проверьте настройки и сохраните черновик.');
 }catch(error){status(error.message,'error');}
};

function routeDraft(){
 const value=JSON.parse($('plan').value),graph=value.graph,network=value.network;
 if(!graph||!network||Array.isArray(graph)||Array.isArray(network)||typeof graph!=='object'||typeof network!=='object')throw Error('invalid');
 const tags=new Set();
 for(const kind of ['profiles','chains','balancers'])for(const tag of Object.keys(graph[kind]||{}))if(/^[A-Za-z0-9_-]{1,64}$/.test(tag))tags.add(tag);
 if(typeof graph.netbird?.tag==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(graph.netbird.tag))tags.add(graph.netbird.tag);
 if(value.adaptive){
  const a=value.adaptive;
  if(typeof a!=='object'||Array.isArray(a)||Object.keys(a).sort().join(',')!=='bindingsB64,groups,metadataB64'||
    typeof a.metadataB64!=='string'||typeof a.bindingsB64!=='string'||!a.groups||typeof a.groups!=='object'||Array.isArray(a.groups))throw Error('invalid');
  const managed=Object.values(a.groups);
  if(managed.length<1||managed.length>16||new Set(managed).size!==managed.length||managed.some(tag=>typeof tag!=='string'||
    !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(tag)||tag==='direct'||tag.startsWith('syn443_')||tags.has(tag)))throw Error('invalid');
  for(const tag of managed)tags.add(tag);
 }
 tags.add('direct');
 const checks=network.routeChecks??[];
 if(!Array.isArray(checks)||checks.length>16||checks.some(row=>{
  if(!row||typeof row.outbound!=='string')return true;
  if(Object.hasOwn(row,'profile'))return Object.hasOwn(row,'checks')||row.profile?.schemaVersion!==2||typeof row.profile.id!=='string';
  return !Array.isArray(row.checks)||row.checks.length>4;
 }))throw Error('invalid');
 return {value,network,tags,checks};
}
const homeFields = ['address','hostname','port','pin'];
let networkDocument, networkSubject;
function validIceTimeout(value){return /^(?:[2-9]|[12]\d|30)$/.test(value);}
function meshExits(graph){
 const exits=new Set();
 for(const part of ['profiles','chains','balancers']){
  for(const tag of Object.keys(graph[part]||{})){
   if(/^[A-Za-z0-9_-]{1,64}$/.test(tag)&&tag!=='direct'&&!tag.startsWith('syn443_')&&tag!==graph.netbird.tag)exits.add(tag);
  }
 }
 return [...exits].sort();
}
function publicMeshAddress(value){
 if(!value||value.includes(':')||numericCellularAddress(value)!==value||privateHomeAddress(value))return false;
 // Mirror the control plane's public IPv4 ranges. Signing validates the
 // destination again, independently of this local form.
 const [a,b,c]=value.split('.').map(Number);
 return a>0&&a<224&&a!==127&&!(a===100&&b>=64&&b<=127)&&!(a===169&&b===254)&&
  !(a===192&&b===0&&(c===0||c===2))&&!(a===198&&(b===18||b===19||b===51&&c===100))&&
  !(a===203&&b===0&&c===113);
}
function meshReturnOrigin(value){
 if(typeof value!=='string'||!value.startsWith('https://'))return false;
 const host=value.slice(8);
 return certificateDNSName(host)&&/^[a-z]/.test(host.split('.').at(-1));
}
function meshHasDetection(state){
 const grant=state.network.cellularDetection;
 const object=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
 return !!state.value.adaptive&&!state.network.routeFailover&&object(grant)&&object(grant.control)&&
  Array.isArray(grant.comparisons)&&grant.comparisons.length===2&&grant.comparisons.every(object);
}
function toggleMeshMode(){
 const mode=$('mesh-mode').value, fixed=mode==='vless', reserve=mode==='restricted';
 $('mesh-direct').hidden=fixed;
 $('mesh-emergency').hidden=mode==='direct';
 $('mesh-ice').disabled=fixed;
 $('mesh-detour').disabled=mode==='direct';
 $('mesh-reserve').hidden=!reserve;
 $('mesh-return').disabled=!reserve;
 if(reserve)$('mesh-mode').setAttribute('aria-describedby','mesh-reserve-note');
 else $('mesh-mode').removeAttribute('aria-describedby');
 $('mesh-feedback').textContent='';
}
function showMeshPath(state,changed){
 const form=$('mesh-path'), graph=state?.value.graph, node=graph?.netbird;
 const enabled=!!node&&typeof node.tag==='string'&&['direct','vless'].includes(node.mode);
 form.hidden=!enabled;
 form.disabled=!enabled||busy||!!pending;
 if(!changed&&enabled)return;
 const exit=$('mesh-detour');
 exit.replaceChildren(new Option('Выберите выход',''));
 if(enabled)for(const tag of meshExits(graph))exit.add(new Option(tag,tag));
 const reserve=enabled&&node.mode==='direct'&&Object.hasOwn(node,'restrictedDetour');
 exit.value=reserve?node.restrictedDetour||'':enabled&&node.mode==='vless'?node.detour||'':'';
 $('mesh-mode').value=reserve?'restricted':enabled?node.mode:'direct';
 $('mesh-return').value=reserve&&typeof node.directReturnIPv4==='string'?node.directReturnIPv4:'';
 $('mesh-ice').value=enabled&&node.mode==='direct'&&Number.isInteger(node.directIceTimeoutSeconds)?String(node.directIceTimeoutSeconds):'';
 toggleMeshMode();
}
$('mesh-mode').onchange=toggleMeshMode;
$('mesh-apply').onclick=()=>{
 if(!authenticated||busy||pending||networkDocument!==$('plan').value||networkSubject!==profileSubject()||$('mesh-path').disabled)return;
 const state=routeDraft(), node=state.value.graph.netbird;
 const mode=$('mesh-mode').value, seconds=$('mesh-ice').value, exit=$('mesh-detour').value;
 const notice=$('mesh-feedback');
 if(!node||!['direct','restricted','vless'].includes(mode))return;
 if(mode==='restricted'&&!meshHasDetection(state)){
  notice.textContent='Сначала настройте проверку мобильной сети для адаптивного выбора маршрута.';return;
 }
 if(mode!=='vless'&&seconds!==''&&!validIceTimeout(seconds)){
  notice.textContent='Введите целое число секунд от 2 до 30 или оставьте поле пустым.';
  $('mesh-ice').focus();return;
 }
 if(mode!=='direct'&&!meshExits(state.value.graph).includes(exit)){
  notice.textContent='Укажите выход для VLESS в этом черновике.';
  $('mesh-detour').focus();return;
 }
 const address=$('mesh-return').value;
 if(mode==='restricted'){
  if(!meshReturnOrigin(node.managementUrl)){
   notice.textContent='Для возврата нужен HTTPS-адрес управления NetBird с DNS-именем без порта и пути.';return;
  }
  if(!publicMeshAddress(address)){
   notice.textContent='Введите публичный IPv4-адрес сервера управления NetBird.';
   $('mesh-return').focus();return;
  }
 }
 // A reserve is a property of a direct node, never a third wire mode.
 // Keep exactly one detour type without touching the managed identity.
 delete node.detour;
 delete node.restrictedDetour;
 delete node.directReturnIPv4;
 delete node.directIceTimeoutSeconds;
 node.mode=mode==='vless'?'vless':'direct';
 if(mode==='vless')node.detour=exit;
 else{
  if(seconds!=='')node.directIceTimeoutSeconds=Number(seconds);
  if(mode==='restricted'){
   node.restrictedDetour=exit;
   node.directReturnIPv4=address;
  }
 }
 const next=JSON.stringify(state.value,null,2);
 if(new TextEncoder().encode(next).length>262144){notice.textContent='План превышает допустимый размер.';return;}
 $('plan').value=next;
 $('plan').dispatchEvent(new Event('input',{bubbles:true}));
 // Keep the inactive setting only while editing this exact local document.
 // A different subject, new JSON, logout or reloaded draft resets both fields.
 if(mode==='vless'&&validIceTimeout(seconds))$('mesh-ice').value=seconds;
 if(mode==='direct'&&exit)$('mesh-detour').value=exit;
 notice.textContent='Путь NetBird записан в черновик. Сохраните его и проверьте перед публикацией.';
};
function showHomeProof(current, changed) {
 const form=$('home-proof'), enabled=!!current?.value.adaptive;
 form.hidden=!enabled;
 form.disabled=!enabled||busy||!!pending;
 const proof=current?.network.homeProof;
 $('home-remove').disabled=!enabled||!Object.hasOwn(current.network,'homeProof');
 if(!changed)return;
 const values=enabled&&proof&&typeof proof==='object'?proof:{};
 for(const key of homeFields) {
  const value=key==='pin'?values.spkiSha256:values[key];
  $('home-'+key).value=typeof value==='string'||key==='port'&&Number.isInteger(value)?String(value):'';
 }
 $('home-feedback').textContent='';
}
const supportedModes=['HOME_WIFI','WIFI','CELLULAR_RESTRICTED','CELLULAR'];
function updateDurationControl() {
 const permitted=supportedModes.some(mode=>$('mode-allow-'+mode).checked);
 $('mode-minutes').disabled=!permitted;
}
function showModeSelection(current,changed) {
 const form=$('mode-selection'), enabled=!!current?.value.adaptive;
 form.hidden=!enabled;
 form.disabled=!enabled||busy||!!pending;
 const rule=current?.network.modeSelection;
 $('mode-remove').disabled=!enabled||!rule;
 if(!changed)return;
 $('mode-preferred').value=rule?.preferredMode??'AUTO';
 for(const mode of supportedModes)$('mode-allow-'+mode).checked=Array.isArray(rule?.userModes)&&rule.userModes.includes(mode);
 $('mode-minutes').value=rule?.maxOverrideMinutes>0?String(rule.maxOverrideMinutes):'60';
 $('mode-feedback').textContent='';
 updateDurationControl();
}
for(const mode of supportedModes)$('mode-allow-'+mode).onchange=updateDurationControl;
function changeModeSelection(remove) {
 if(!authenticated||busy||pending||networkDocument!==$('plan').value||networkSubject!==profileSubject())return;
 const state=routeDraft();
 if(!state.value.adaptive)return;
 const notice=$('mode-feedback');
 if(remove) delete state.network.modeSelection;
 else {
  const preferredMode=$('mode-preferred').value;
  const userModes=supportedModes.filter(mode=>$('mode-allow-'+mode).checked);
  const minutes=$('mode-minutes').value.trim();
  if(!state.network.homeProof&&(preferredMode==='HOME_WIFI'||userModes.includes('HOME_WIFI'))){
   notice.textContent='Сначала укажите узел для проверки домашнего Wi-Fi.';
   (preferredMode==='HOME_WIFI'?$('mode-preferred'):$('mode-allow-HOME_WIFI')).focus();return;
  }
  if(userModes.length&&(!/^[1-9][0-9]{0,3}$/.test(minutes)||Number(minutes)>1440)){
   notice.textContent='Выберите срок от 1 до 1440 минут.';$('mode-minutes').focus();return;
  }
  state.network.modeSelection={preferredMode,userModes,maxOverrideMinutes:userModes.length?Number(minutes):0};
 }
 const next=JSON.stringify(state.value,null,2);
 if(new TextEncoder().encode(next).length>262144){notice.textContent='План превышает допустимый размер.';return;}
 $('plan').value=next;drawRouteChecks();
 notice.textContent=remove?'Назначение режима удалено из черновика.':'Назначение режима записано в черновик.';
}
$('mode-apply').onclick=()=>changeModeSelection(false);
$('mode-remove').onclick=()=>changeModeSelection(true);
function privateHomeAddress(raw) {
 if(raw.includes(':')) {
  if(!/^f[cd][0-9a-f]{2}:[0-9a-f:]+$/i.test(raw))return false;
  try {return !!new URL('https://['+raw+']/').hostname;}catch{return false;}
 }
 if(!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(raw))return false;
 const [first,second,...rest]=raw.split('.').map(Number);
 return [first,second,...rest].every(n=>n<=255)&&(first===10||first===172&&second>=16&&second<=31||first===192&&second===168);
}
function certificateDNSName(value) {
 const labels=value.split('.');
 return value.length<=253&&labels.length>=2&&!value.endsWith('.localhost')&&!/^\d+$/.test(labels.at(-1))&&
  labels.every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}
function certificateKeyPin(value) {
 return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
}
function updateHomeProof(remove) {
 if(!authenticated||busy||pending)return;
 const state=routeDraft();
 if(!state.value.adaptive||networkDocument!==$('plan').value||networkSubject!==profileSubject())return;
 const notice=$('home-feedback');
 if(remove) {
  const mode=state.network.modeSelection;
  if(mode?.preferredMode==='HOME_WIFI'||Array.isArray(mode?.userModes)&&mode.userModes.includes('HOME_WIFI')){
   notice.textContent='Сначала уберите домашний режим из настроек выбора сети.';return;
  }
  delete state.network.homeProof;
 }
 else {
  const [address,hostname,port,pin]=homeFields.map(key=>$('home-'+key).value.trim());
  let field,message;
  if(!privateHomeAddress(address)){field='address';message='Введите частный IPv4-адрес или IPv6 ULA.';}
  else if(!certificateDNSName(hostname)){field='hostname';message='Введите DNS-имя из сертификата в нижнем регистре.';}
  else if(!/^[1-9]\d{0,4}$/.test(port)||Number(port)>65535){field='port';message='Укажите порт от 1 до 65535.';}
  else if(!certificateKeyPin(pin)){field='pin';message='Нужен SHA-256 от открытого ключа в формате base64url без дополнения.';}
  if(field){notice.textContent=message;$('home-'+field).focus();return;}
  state.network.homeProof={hostname,address,port:Number(port),spkiSha256:pin};
 }
 const next=JSON.stringify(state.value,null,2);
 if(new TextEncoder().encode(next).length>262144){notice.textContent='План превышает допустимый размер.';return;}
 $('plan').value=next;
 drawRouteChecks();
 notice.textContent=remove?'Узел удалён из черновика.':'Узел записан в черновик.';
}
$('home-apply').onclick=()=>updateHomeProof(false);
$('home-remove').onclick=()=>updateHomeProof(true);
const cellularRows=['control','comparison-1','comparison-2'];
const cellularFields=['address','hostname','port','path','pin'];
function cellularInput(row,field){
 return $('cellular-'+row+'-'+field);
}
function showCellularDetection(current,changed) {
 const form=$('cellular-detection'),enabled=!!current?.value.adaptive;
 form.hidden=!enabled;
 form.disabled=!enabled||busy||!!pending;
 $('cellular-remove').disabled=!enabled||!Object.hasOwn(current.network,'cellularDetection');
 if(!enabled)$('cellular-endpoints').open=false;
 if(!changed)return;
 const grant=current?.network.cellularDetection;
 const rows=[grant?.control,grant?.comparisons?.[0],grant?.comparisons?.[1]];
 for(const [index,row] of cellularRows.entries())for(const field of cellularFields){
  const value=rows[index]?.[field==='pin'?'spkiSha256':field];
  cellularInput(row,field).value=enabled&&(typeof value==='string'||field==='port'&&Number.isInteger(value))?String(value):'';
 }
 $('cellular-feedback').textContent='';
}
function numericCellularAddress(value) {
 if(/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value))
  return value.split('.').every(o=>Number(o)<=255)?value:null;
 if(value.length>45||!value.includes(':')||!/^[0-9a-f:.]+$/i.test(value))return null;
 try{
  const host=new URL('https://['+value+']/').hostname;
  return host.startsWith('[::ffff:')?null:host;
 }catch{return null;}
}
function updateCellularDetection(remove) {
 if(!authenticated||busy||pending||networkDocument!==$('plan').value||networkSubject!==profileSubject())return;
 const form=$('cellular-detection');
 if(form.hidden||form.disabled)return;
 const state=routeDraft(),notice=$('cellular-feedback');
 if(remove&&state.value.graph.netbird?.restrictedDetour){
  notice.textContent='Сначала отключите резерв через VLESS в настройках NetBird.';return;
 }
 if(remove)delete state.network.cellularDetection;
 else{
  const addresses=new Set(),hostnames=new Set(),endpoints=[];
  for(const row of cellularRows){
   const [address,hostname,port,path,pin]=cellularFields.map(field=>cellularInput(row,field).value.trim());
   // Server draft validation owns address ranges and the publication capability.
   const parsedAddress=numericCellularAddress(address);
   let field,message;
   if(!parsedAddress){field='address';message='Введите числовой IPv4- или IPv6-адрес без зоны.';}
   else if(addresses.has(parsedAddress)){field='address';message='Укажите разные IP-адреса для трёх узлов.';}
   else if(!certificateDNSName(hostname)){field='hostname';message='Введите DNS-имя из сертификата в нижнем регистре.';}
   else if(hostnames.has(hostname)){field='hostname';message='Укажите разные TLS-имена для трёх узлов.';}
   else if(!/^[1-9]\d{0,4}$/.test(port)||Number(port)>65535){field='port';message='Укажите порт от 1 до 65535.';}
   else if(path.length>128||!/^\/[a-z0-9._~/-]*$/i.test(path)||path.includes('//')||path.split('/').some(p=>p==='.'||p==='..')){
    field='path';message='Введите путь HTTPS без параметров, фрагмента и переходов между каталогами.';
   }else if(pin&&!certificateKeyPin(pin)){field='pin';message='Введите SHA-256 ключа в формате base64url без дополнения.';}
   if(field){notice.textContent=message;cellularInput(row,field).focus();return;}
   addresses.add(parsedAddress);hostnames.add(hostname);
   const endpoint={address,hostname,port:Number(port),path};
   if(pin)endpoint.spkiSha256=pin;
   endpoints.push(endpoint);
  }
  const [control,...comparisons]=endpoints;
  state.network.cellularDetection={control,comparisons};
 }
 const next=JSON.stringify(state.value,null,2);
 if(new TextEncoder().encode(next).length>262144){notice.textContent='План превышает допустимый размер.';return;}
 $('plan').value=next;drawRouteChecks();
 notice.textContent=remove?'Проверки мобильной сети удалены из черновика.':'Проверки мобильной сети записаны в черновик.';
}
$('cellular-apply').onclick=()=>updateCellularDetection(false);
$('cellular-remove').onclick=()=>updateCellularDetection(true);
$('cellular-detection').onkeydown=event=>{
 if(event.key==='Enter'&&event.target.tagName==='INPUT'){event.preventDefault();updateCellularDetection(false);}
};
// Unsubmitted parameters belong to one route in the current private draft.
const probeEntryDefaults={
 'route-check-method':'tcp','route-check-target':'','route-check-ip':'',
 'route-check-verb':'HEAD','route-check-status':'200','route-check-digest':'','route-check-country-class':'',
};
const probeEntries=new Map();
let probeEntrySubject=null,probeEntryPath='';
function selectProbeEntry(subject,path,tags){
 const newSubject=path?subject:null;
 if(newSubject===probeEntrySubject&&path===probeEntryPath)return;
 if(newSubject!==probeEntrySubject){
  probeEntries.clear();
 }else if(probeEntryPath&&tags.has(probeEntryPath)){
  const entry={required:$('route-check-required').checked};
  for(const id of Object.keys(probeEntryDefaults))entry[id]=$(id).value;
  probeEntries.set(probeEntryPath,entry);
 }
 for(const tag of probeEntries.keys())if(!tags?.has(tag))probeEntries.delete(tag);
 probeEntrySubject=newSubject;probeEntryPath=path;
 const entry=probeEntries.get(path);
 for(const [id,initial] of Object.entries(probeEntryDefaults))$(id).value=entry?.[id]??initial;
 $('route-check-required').checked=entry?.required===true;
}
function drawRouteChecks(){
 updateReferenceForm();
 const draft=authenticated?$('plan').value:null;
 const subject=profileSubject(), changed=networkDocument!==draft||networkSubject!==subject;
 networkDocument=draft;networkSubject=subject;
 const context=JSON.stringify([authenticated,$('draft-id').value,$('target-kind').value,$('target-id').value]);
 if(explanationContext!==context)$('cohort-device').value='';
 if(explanationContext!==context||boundsDraft!==draft){explanationContext=context;resetExplanation(true);clearCohortPreview();}
 $('cohort-preview').hidden=true;
 $('route-explanation').hidden=true;
 $('explain-run').disabled=true;
 if(boundsDraft!==draft){boundsDraft=draft;boundsEpoch++;$('route-bounds-result').replaceChildren();closeRouteProfile();}
 $('route-profile-open').disabled=true;
 $('route-bounds').hidden=true;$('route-bounds-preview').disabled=true;
 const editor=$('route-check-editor'),select=$('route-check-path'),list=$('route-check-list');
 $('route-profile-note').hidden=true;
 $('route-check-add').disabled=true;
 const cooldown=$('route-reserve-cooldown');cooldown.checked=false;cooldown.disabled=true;
 const rollout=$('route-cooldown-rollout');rollout.hidden=true;
 drawDeviceRollout('route-rollout',null);
 const decision=$('route-decision');decision.value='';decision.disabled=true;
 $('route-decision-rollout').hidden=true;
 drawDeviceRollout('route-decision',null);
 const prior=select.value;select.replaceChildren();list.replaceChildren();editor.disabled=true;
 let state;
 if(authenticated){try{state=routeDraft();}catch{ /* An incomplete raw draft has no editable fields. */ }}
 showHomeProof(state,changed);
 showMeshPath(state,changed);
 showModeSelection(state,changed);
 showCellularDetection(state,changed);
 if(!state){selectProbeEntry(null,'',null);return;}
 $('route-explanation').hidden=false;
 const addressContext=$('explain-address-context');
 addressContext.disabled=!$('explain-address').value.trim()||!!$('explain-domain').value.trim();
 if(addressContext.disabled)addressContext.value='';
 $('explain-run').disabled=busy||!!pending||!['domain','address','application'].some(key=>$('explain-'+key).value.trim());
 if(state.value.adaptive){$('route-bounds').hidden=false;$('route-bounds-preview').disabled=busy||!!pending;}
 for(const tag of [...state.tags].sort()){const option=document.createElement('option');option.value=tag;option.textContent=tag;select.append(option);}
 if(state.tags.has(prior))select.value=prior;
 else if(state.tags.has(state.value.graph.final))select.value=state.value.graph.final;
 const selected=state.checks.find(row=>row.outbound===select.value);
 selectProbeEntry(JSON.stringify([subject,revision]),select.value,state.tags);
 $('route-check-exit').hidden=$('route-check-method').value!=='https_exit_ip';
 $('route-check-http').hidden=$('route-check-method').value!=='https_status';
 $('route-check-content').hidden=$('route-check-method').value!=='https_body';
 $('route-check-country').hidden=$('route-check-method').value!=='https_exit_country';
 if(routeProfileEdit&&routeProfileEdit.path!==select.value)closeRouteProfile();
 $('route-profile-open').disabled=busy||!!pending||!(selected?.profile||selected?.checks?.length);
 if(selected)$('route-check-required').checked=selected.required===true;
 $('route-profile-note').hidden=!selected?.profile;
 for(const id of ['route-check-method','route-check-target','route-check-ip','route-check-verb','route-check-status','route-check-digest','route-check-country-class','route-check-add']){
  $(id).disabled=!!selected?.profile;
 }
 editor.disabled=busy||!!pending||!state.tags.size;
 const failover=internalFailoverPlan(state);
 if(failover){
  cooldown.disabled=editor.disabled;cooldown.checked=failover.probeCooldown===true;rollout.hidden=!cooldown.checked;
  drawDeviceRollout('route-rollout',failover.probeCooldownRollout);
  decision.disabled=editor.disabled;
  decision.value=failover.decisionRevision===confirmedDecision?confirmedDecision:'';
  $('route-decision-rollout').hidden=!decision.value;
  if(decision.value){
   drawDeviceRollout('route-decision',failover.decisionRollout);
   const program=failover.decisionProgram;
   $('program-revision').value=program?.revision??'';
   $('program-confirmations').value=program?.confirmations??3;
   $('program-interval').value=program?.minSwitchIntervalMs??60000;
  }
  updateCohortButton();
 }
 for(const row of state.checks){
  if(row.profile){
   const li=document.createElement('li');
   li.textContent=`${row.outbound} · Профиль ${row.profile.id}${row.required===true?' · обязательная':''}`;
   list.append(li);
   continue;
  }
  for(const item of row.checks){
   if(!item||typeof item.method!=='string'||typeof item.target!=='string')continue;
   const li=document.createElement('li'),remove=actionButton();
   const method=Object.hasOwn(routeCheckMethods,item.method)?routeCheckMethods[item.method]:item.method;
   let expected='';
   if(item.method==='https_exit_ip'&&typeof item.expected_ip==='string')expected=` · ${item.expected_ip}`;
   if(item.method==='https_body')expected=' · GET · 200 · SHA-256';
   if(item.method==='https_status')expected=` · ${item.http_method} · ${item.expected_status}`;
   if(item.method==='https_exit_country'&&Object.hasOwn(exitCountryLabels,item.expected_exit_class))expected=` · ${exitCountryLabels[item.expected_exit_class]}`;
   li.textContent=`${row.outbound} · ${method} · ${item.target}${expected}${row.required===true?' · обязательная':''} `;
   remove.type='button';remove.textContent='Удалить проверку';
   remove.onclick=()=>work(async()=>{
    const current=routeDraft(),group=current.checks.find(r=>r.outbound===row.outbound);
    const index=group?.checks.findIndex(c=>sameRouteCheck(c,item));
    if(!group||index===undefined||index<0)throw Error('invalid');
    group.checks.splice(index,1);
    if(!group.checks.length)current.checks.splice(current.checks.indexOf(group),1);
    applyRouteChecks(current);
   });
   li.append(remove);list.append(li);
  }
 }
}
function drawDeviceRollout(prefix,existing){
 const valid=typeof existing?.id==='string'&&Number.isSafeInteger(existing.basisPoints)&&existing.basisPoints>=0&&existing.basisPoints<=10000;
 $(prefix+'-id').value=valid?existing.id:'';
 $(prefix+'-share').value=valid?String(existing.basisPoints/100):'';
 $(prefix+'-control').value=valid&&Number.isSafeInteger(existing.controlBasisPoints)?String(existing.controlBasisPoints/100):'';
 $(prefix+'-pause').checked=valid&&existing.paused===true;
}
function rolloutFields(prefix){
 const share=$(prefix+'-share'),control=$(prefix+'-control');
 return {id:$(prefix+'-id').value.trim(),share:share.value,control:control.value,paused:$(prefix+'-pause').checked,valid:share.validity.valid&&control.validity.valid};
}
function readDeviceRollout(fields){
 const {id,share,control,paused,valid}=fields;
 if(!valid)throw Error('invalid');
 if(!id&&!share&&!control&&!paused)return null;
 const percentage=value=>/^\d{1,3}(\.\d{1,2})?$/.test(value)&&Number(value)<=100;
 if(!/^[a-z0-9][a-z0-9._-]{0,47}$/.test(id)||!percentage(share)||(control&&!percentage(control)))throw Error('invalid');
 const result={id,basisPoints:Math.round(Number(share)*100)};
 if(control!=='')result.controlBasisPoints=Math.round(Number(control)*100);
 if(paused)result.paused=true;
 return result;
}
const cohortFeatures=[
 {key:'decision',prefix:'route-decision',section:'route-decision-rollout',label:'Алгоритм переключения'},
 {key:'probeCooldown',prefix:'route-rollout',section:'route-cooldown-rollout',label:'Пауза проверок резервного маршрута'}
];
function enteredCohorts(){
 return cohortFeatures.filter(({prefix,section})=>!$(section).hidden&&
  ($(prefix+'-pause').checked||['id','share','control'].some(field=>$(prefix+'-'+field).value!=='')));
}
function clearCohortPreview(){
 cohortRequest?.abort();cohortRequest=null;
 $('cohort-result').replaceChildren();
}
function updateCohortButton(){
 const group=$('cohort-preview'),features=enteredCohorts();
 const inputs=JSON.stringify([$('cohort-device').value,...features.map(({key,prefix})=>[key,rolloutFields(prefix)])]);
 if(inputs!==cohortInputs){clearCohortPreview();cohortInputs=inputs;}
 group.hidden=!features.length;
 $('cohort-run').disabled=group.hidden||busy||!!pending||!!cohortRequest||!$('cohort-device').value.trim();
}
function internalFailoverPlan(state){
 const failover=state.network.routeFailover;
 return failover?.networkMode==='wifi'&&failover.intent==='INTERNAL'&&state.tags.has(failover.selector)?failover:null;
}
function applyRouteChecks(state){
 if(state.checks.length)state.network.routeChecks=state.checks;
 else delete state.network.routeChecks;
 const serialized=JSON.stringify(state.value,null,2);
 if(new TextEncoder().encode(serialized).length>262144)throw Error('size');
 $('plan').value=serialized;
 status('Проверки изменены в черновике. Сохраните его, чтобы не потерять правки.');
}
function closeRouteProfile(){
 clearRouteConditionsPreview();
 routeProfileEdit=null;
 $('route-profile-editor').hidden=true;
 $('route-profile-json').value='';
}
function flatProfile(profile){
 const {stages}=profile;
 const leafRefs=value=>Array.isArray(value)&&value.every(v=>v&&Object.keys(v).length===1&&typeof v.leaf==='string');
 if(leafRefs(stages))return {mode:'sequence',refs:stages};
 if(!Array.isArray(stages)||stages.length!==1||!stages[0]||Object.keys(stages[0]).length!==1)return null;
 const operator=Object.keys(stages[0])[0];
 if(!['all','any','quorum'].includes(operator))return null;
 const expr=stages[0][operator],refs=operator==='quorum'?expr?.of:expr;
 return leafRefs(refs)?{mode:operator,refs,minimum:operator==='quorum'?expr.k:1}:null;
}
function profileView(){
 const mode=$('route-profile-mode').value;
 $('route-profile-threshold').hidden=mode!=='quorum';
 $('route-profile-timing').hidden=mode==='custom';
 $('route-profile-advanced').hidden=mode!=='custom';
 routeConditionsPreviewControls();
}
function profileCandidate(edit,mode=$('route-profile-mode').value){
 if(mode==='custom')return $('route-profile-json').value;
 if(!edit.flat)throw Error('invalid');
 const deadline=$('route-profile-deadline').valueAsNumber,refs=edit.flat.refs;
 if(!Number.isInteger(deadline)||deadline<1||deadline>12000)throw Error('invalid');
 let stages=refs;
 if(mode!=='sequence'){
  if(refs.length<2)throw Error('invalid');
  if(mode==='quorum'){
   const k=$('route-profile-count').valueAsNumber;
   if(!Number.isInteger(k)||k<1||k>refs.length)throw Error('invalid');
   stages=[{quorum:{k,of:refs}}];
  }else if(mode==='all'||mode==='any')stages=[{[mode]:refs}];
  else throw Error('invalid');
 }
 return JSON.stringify({...edit.profile,deadlineMs:deadline,stages});
}
function profileSubject(){
 return JSON.stringify(['draft-id','target-kind','target-id'].map(id=>$(id).value));
}
function routeConditionsPreviewContext(edit){
 return authenticated&&!!edit&&routeProfileEdit===edit&&!$('route-profile-editor').hidden&&!document.hidden&&
  edit.epoch===boundsEpoch&&edit.subject===profileSubject()&&$('route-check-path').value===edit.path;
}
function routeConditionsPreviewControls(){
 const blocked=!routeConditionsPreviewContext(routeProfileEdit)||busy||!!pending;
 const button=$('route-profile-preview');button.disabled=blocked;
 // An in-flight preview remains focusable; a second activation has no effect.
 button.setAttribute('aria-disabled',String(blocked||!!routeConditionsPreviewRequest));
 button.textContent=routeConditionsPreviewRequest?'Готовим предпросмотр…':'Предпросмотр условий';
 $('route-profile-preview-cancel').disabled=!routeConditionsPreviewRequest;
}
function clearRouteConditionsPreview(){
 const owner=routeConditionsPreviewRequest;routeConditionsPreviewRequest=null;owner?.controller.abort();
 $('route-profile-preview-view').hidden=true;
 $('route-profile-preview-leaves').replaceChildren();$('route-profile-preview-conditions').replaceChildren();
 $('route-profile-preview-notice').textContent='';
}
async function routeConditionsHash(raw){
 const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw));
 return [...new Uint8Array(digest)].map(byte=>byte.toString(16).padStart(2,'0')).join('');
}
async function readRouteConditionsPreviewJSON(response,signal){
 const length=response.headers.get('Content-Length'),type=response.headers.get('Content-Type')||'';
 if(response.status!==200||!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(type)||!response.body||
  length!==null&&(!/^[0-9]+$/.test(length)||Number(length)>1024)){
  await response.body?.cancel().catch(()=>{});throw Error('invalid_preview');
 }
 const reader=response.body.getReader(),chunks=[];let size=0;
 try{
  for(;;){
   if(signal.aborted)throw Error('cancelled');
   const {done,value}=await reader.read();if(done)break;
   size+=value.byteLength;if(size>1024)throw Error('invalid_preview');chunks.push(value);
  }
  if(signal.aborted)throw Error('cancelled');
  const bytes=new Uint8Array(size);let offset=0;
  for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
function routeConditionsPreviewLabels(value,owner){
 const exact=(object,keys)=>closedObject(object,keys)&&Object.keys(object).length===keys.length;
 if(!exact(value,['schemaVersion','requestHash','leafCount','gates','stages'])||value.schemaVersion!==1||
  value.requestHash!==owner.requestHash||!Number.isInteger(value.leafCount)||value.leafCount!==owner.profile.leaves.length||
  value.leafCount<1||value.leafCount>4||!Array.isArray(value.gates)||value.gates.length>4||
  !Array.isArray(value.stages)||value.stages.length>4||value.gates.length+value.stages.length===0)throw Error('invalid_preview');
 const references=new Set();let nodes=0;
 const reference=number=>{
  if(!Number.isInteger(number)||number<1||number>value.leafCount||references.has(number))throw Error('invalid_preview');
  references.add(number);return number;
 };
 const condition=(node,depth)=>{
  if(++nodes>7||depth>4)throw Error('invalid_preview');
  if(exact(node,['leaf']))return 'проверка '+reference(node.leaf);
  if(!exact(node,['required','of'])||!Array.isArray(node.of)||node.of.length<2||node.of.length>4||
   !Number.isInteger(node.required)||node.required<1||node.required>node.of.length)throw Error('invalid_preview');
  const label=node.required===1?'хотя бы одно из':node.required===node.of.length?'все из':`не менее ${node.required} из ${node.of.length}`;
  return `${label} (${node.of.map(child=>condition(child,depth+1)).join('; ')})`;
 };
 const lines=[];
 if(value.gates.length)lines.push('Сначала обязательны проверки: '+value.gates.map(reference).join(', '));
 value.stages.forEach((node,index)=>lines.push(`Этап ${index+1}: ${condition(node,1)}`));
 if(references.size!==value.leafCount||lines.some(line=>line.length>256))throw Error('invalid_preview');
 return lines;
}
async function previewRouteConditions(){
 const edit=routeProfileEdit;
 if(routeConditionsPreviewRequest||!routeConditionsPreviewContext(edit)||busy||pending)return;
 clearRouteConditionsPreview();
 let raw,profile;
 try{
  raw=profileCandidate(edit);if(!raw||new TextEncoder().encode(raw).length>24000)throw Error('invalid_preview');
  profile=JSON.parse(raw);if(!Array.isArray(profile.leaves)||profile.leaves.length<1||profile.leaves.length>4)throw Error('invalid_preview');
 }catch{$('route-profile-preview-notice').textContent='Проверьте профиль и допустимый общий тайм-аут.';return;}
 const owner={edit,raw,profile,epoch:boundsEpoch,session:sessionEpoch,subject:profileSubject(),path:edit.path,
  location:location.hash,controller:new AbortController(),requestHash:''};
 routeConditionsPreviewRequest=owner;routeConditionsPreviewControls();
 const current=()=>{
  if(routeConditionsPreviewRequest!==owner||!routeConditionsPreviewContext(edit)||owner.controller.signal.aborted||
   owner.epoch!==boundsEpoch||owner.session!==sessionEpoch||owner.subject!==profileSubject()||
   owner.path!==$('route-check-path').value||owner.location!==location.hash)return false;
  try{return profileCandidate(edit)===raw;}catch{return false;}
 };
 const notice=$('route-profile-preview-notice');notice.textContent='Готовим описание условий…';
 const discard=()=>{if(routeConditionsPreviewRequest===owner){clearRouteConditionsPreview();routeConditionsPreviewControls();}};
 try{
  owner.requestHash=await routeConditionsHash(raw);if(!current()){discard();return;}
  const value=await request(routeConditionsPreviewPath,raw,owner.controller.signal);
  if(!current()){discard();return;}const lines=routeConditionsPreviewLabels(value,owner);if(!current()){discard();return;}
  const methods={tcp:'TCP',tls:'TLS',https_204:'HTTPS 204',https_status:'HTTPS статус',https_body:'Содержимое ответа HTTPS',ssh_banner:'SSH',https_exit_ip:'IP выхода',https_exit_country:'Страна выхода'};
  const leaves=[...profile.leaves].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  for(const [index,leaf] of leaves.entries())textItem($('route-profile-preview-leaves'),`Проверка ${index+1}: ${methods[leaf.check?.method]||'Назначенная проверка'}`);
  for(const line of lines)textItem($('route-profile-preview-conditions'),line);
  $('route-profile-preview-view').hidden=false;notice.textContent='Предпросмотр готов. Черновик не изменён.';
 }catch(error){
  if(!current()){discard();return;}
  notice.textContent=error.message==='timeout'?'Предпросмотр не получен вовремя. Повторите действие явно.':'Предпросмотр недоступен. Проверьте профиль и повторите действие.';
 }finally{
  if(routeConditionsPreviewRequest===owner){routeConditionsPreviewRequest=null;routeConditionsPreviewControls();}
 }
}
function openRouteProfile(){
 const current=routeDraft(),path=$('route-check-path').value;
 const row=current.checks.find(r=>r.outbound===path);
 if(!authenticated||busy||pending||!row)return;
 let profile;
 if(row.profile){
  profile={...row.profile,revision:row.profile.revision+1};
 }else{
  const leaves=row.checks.map((check,index)=>({id:'check-'+(index+1),check}));
  const gates=leaves.filter(l=>['tls','https_exit_ip','https_exit_country'].includes(l.check.method)).map(l=>l.id);
  const stages=leaves.filter(l=>!gates.includes(l.id)).map(l=>({leaf:l.id}));
  profile={schemaVersion:2,id:('health-'+path.toLowerCase()).slice(0,64),revision:1,deadlineMs:12000,leaves,gates,stages};
 }
 const flat=flatProfile(profile);
 routeProfileEdit={path,profile,flat,epoch:boundsEpoch,subject:profileSubject(),mode:flat?.mode||'custom'};
 const mode=$('route-profile-mode');
 for(const option of mode.options)option.disabled=option.value!=='custom'&&(!flat||(option.value!=='sequence'&&flat.refs.length<2));
 mode.value=flat?.mode||'custom';
 $('route-profile-count').value=String(flat?.minimum||1);
 $('route-profile-deadline').value=String(profile.deadlineMs);
 $('route-profile-json').value=JSON.stringify(profile,null,2);
 $('route-profile-editor').hidden=false;
 profileView();mode.focus();
}
$('route-profile-open').onclick=openRouteProfile;
$('route-profile-cancel').onclick=()=>{closeRouteProfile();$('route-profile-open').focus();};
$('route-profile-mode').onchange=()=>{
 const edit=routeProfileEdit,select=$('route-profile-mode');
 if(!edit)return;
 clearRouteConditionsPreview();
 if(select.value==='custom'&&edit.mode!=='custom'){
  try{$('route-profile-json').value=JSON.stringify(JSON.parse(profileCandidate(edit,edit.mode)),null,2);}
  catch{select.value=edit.mode;status('Проверьте тайм-аут и минимальное число успешных проверок.','danger');return;}
 }
 edit.mode=select.value;profileView();
};
$('route-profile-json').oninput=()=>{
 clearRouteConditionsPreview();routeConditionsPreviewControls();
 for(const option of $('route-profile-mode').options)option.disabled=option.value!=='custom';
};
$('route-profile-preview').onclick=()=>void previewRouteConditions();
$('route-profile-preview-cancel').onclick=()=>{
 if(!routeConditionsPreviewRequest)return;
 clearRouteConditionsPreview();routeConditionsPreviewControls();
 $('route-profile-preview-notice').textContent='Предпросмотр отменён.';
 if(!$('route-profile-preview').disabled)$('route-profile-preview').focus();
};
for(const id of ['route-profile-count','route-profile-deadline'])$(id).addEventListener('input',()=>{clearRouteConditionsPreview();routeConditionsPreviewControls();});
for(const id of ['draft-id','target-id','target-kind'])$(id).addEventListener('input',()=>{clearRouteConditionsPreview();routeConditionsPreviewControls();});
for(const name of ['hashchange','pagehide','syn443-console-session-ended'])window.addEventListener(name,()=>{clearRouteConditionsPreview();routeConditionsPreviewControls();});
document.addEventListener('visibilitychange',()=>{if(document.hidden){clearRouteConditionsPreview();routeConditionsPreviewControls();}else routeConditionsPreviewControls();});
$('route-profile-apply').onclick=()=>work(async()=>{
 const edit=routeProfileEdit;
 if(!edit||edit.subject!==profileSubject())return;
 const raw=profileCandidate(edit);
 if(!raw||new TextEncoder().encode(raw).length>24000)throw Error('invalid');
 const report=await request('/control/route-check-profile',raw);
 if(!authenticated||routeProfileEdit!==edit||edit.epoch!==boundsEpoch||
    edit.subject!==profileSubject()||$('route-check-path').value!==edit.path)return;
 if(report?.valid!==true)throw Error('invalid');
 const profile=JSON.parse(raw),current=routeDraft(),row=current.checks.find(r=>r.outbound===edit.path);
 if(!row||profile.revision!==edit.profile.revision||(row.profile&&profile.id!==row.profile.id))throw Error('invalid');
 delete row.checks;row.profile=profile;
 applyRouteChecks(current);closeRouteProfile();
});
function controls(){
 $('route-replay-run').disabled=!authenticated||busy;
 $('refresh-runtime').disabled=busy||!!runtimeRequest||!authenticated||!layerInventory;
 $('reauthentication').hidden=!authenticated||!reauthenticationNeeded;
 $('reauthentication-unavailable').hidden=reauthenticationAvailable;
 $('reauthentication-start').disabled=busy||!authenticated||!reauthenticationAvailable;
 $('invite-reauth').hidden=!authenticated||!reauthenticationAvailable;
 $('invite-reauth').disabled=busy;
 $('reauthentication-check').disabled=busy||!authenticated;
 deviceSearchControls();
 for(const id of ['refresh-devices','more-devices'])$(id).disabled=busy||!authenticated||!!pending||(id==='more-devices'&&!devicesNext);
 for(const button of $('device-rows').querySelectorAll('button'))button.disabled=busy||!authenticated||!!pending;
 $('login').disabled=busy||authenticated;$('logout').disabled=busy||!authenticated;
 $('login').hidden=authenticated;$('logout').hidden=!authenticated;
 for(const id of ['workspace','console-navigation','skip-workspace','desktop-nav-toggle','console-nav-toggle'])$(id).hidden=!authenticated;
 $('signin').hidden=authenticated;
 if(!authenticated){
  setNavExpanded(false);
  setDesktopNavExpanded(true);
 }
 $('console-shell').classList.toggle('signed-in',authenticated);
 for(const id of ['load-sources','load-inventory','open-draft','save-draft','new-draft','new-source','save-source'])$(id).disabled=busy||!authenticated||!!pending;
 revocationControls();
 telemetryModeControls();
 for(const id of sourceFields)$(id).disabled=busy||!authenticated||!!pending||sourceIdentity&&['source-id','source-owner','source-mode','source-resource','source-external'].includes(id);
 const sourceMode=$('source-mode').value,deviceSource=sourceMode==='device';
 $('source-provider-kind').textContent=sourceProviderLabels[sourceProviderTypes[sourceMode]];
 $('source-server-agent').hidden=sourceMode!=='server'||!sourceIdentity?.providerType;
 $('source-device-settings').hidden=!deviceSource;
 $('source-device').disabled=$('source-device').disabled||!deviceSource||!!sourceIdentity?.fetchDeviceId;
 $('source-device').required=deviceSource;
 updateProviderControls();
 const reviewBlocked=busy||!authenticated||!!pending||!reviewAvailable;
 $('source-review-load').disabled=reviewBlocked;
 $('source-review-confirm').disabled=reviewBlocked||!sourceReview;
 const decisionBlocked=reviewBlocked||!sourceReview||!$('source-review-confirm').checked;
 $('source-review-approve').disabled=decisionBlocked||sourceReview.blocked;
 $('source-review-reject').disabled=decisionBlocked;
 $('sync-source').disabled=busy||!authenticated||!!pending||!canStartSourceSync();$('source-job').disabled=busy||!authenticated||!!pending||!sourceJob;
 $('source-history').disabled=busy||!authenticated||!!pending||!sourceIdentity;
 $('source-history-more').disabled=$('source-history').disabled||!sourceHistoryNext;
 $('source-import-file').disabled=busy||!authenticated||!!pending||!canRefreshSource()||sourceIdentity.mode!=='manual';
 $('source-import').disabled=$('source-import-file').disabled||!$('source-import-file').files.length;
 $('source-shares-load').disabled=$('source-history').disabled;
 const sharesBlocked=$('source-shares-load').disabled||!sourceShares;
 for(const id of ['source-shares-kind','source-shares-id','source-shares-add','source-shares-confirm'])$(id).disabled=sharesBlocked;
 $('source-shares-save').disabled=sharesBlocked||!$('source-shares-confirm').checked||!sharesChanged();
 for(const button of $('source-shares-list').querySelectorAll('button'))button.disabled=sharesBlocked;
 $('more-sources').disabled=busy||!authenticated||!next||!!pending;
 for(const id of ['inventory-device',...formFields])$(id).disabled=busy||!authenticated||!!pending;
 if(referenceRecipient){$('target-kind').disabled=true;$('target-id').disabled=true;}
 $('owner').disabled=!authenticated||!!pending||busy&&!sourceDetailLoading;
 $('pending').hidden=!pending;for(const id of ['retry-save','discard-save'])$(id).disabled=busy||!authenticated;
 if(pending&&['layer-preview','layer-publish','layer-discard','layer-copy'].includes(pendingKind))$('discard-save').disabled=true;
 for(const button of $('sources').querySelectorAll('button'))button.disabled=busy||!authenticated||!!pending;
 $('source-dependencies-refresh').disabled=busy||!authenticated||!!pending||!sourceIdentity;
 $('source-secret').disabled=busy||!authenticated||!!pending||$('source-secret-operation').value!=='replace';
 const withdrawFetch=['server','device'].includes($('source-mode').value)&&$('source-secret-operation').value==='delete';
 $('source-withdraw-hint').hidden=!withdrawFetch;
 if(withdrawFetch&&$('source-enabled').checked)$('save-source').disabled=true;
 $('source-resource-disabled').hidden=!sourceIdentity?.resourceDisabled;
 if(sourceIdentity?.minimumRevision){
  for(const id of [...sourceFields,'save-source','source-history','source-shares-load','inspect-provider'])$(id).disabled=true;
 }
 if(sourceIdentity?.resourceDisabled){
  for(const id of sourceFields)if(id!=='source-enabled'||!sourceIdentity.enabled)$(id).disabled=true;
  if(!retiringSource())$('save-source').disabled=true;
 }
 retirementControls();
 layerControls();
 rolloutReadControls();
 diagnosticWindowControls();
 supportStatusControls();
 supportReconnectControls();
 supportArchiveControls();
 assignedRouteControls();
 drawRouteChecks();
 routeConditionsPreviewControls();
 sourceReplacementControls();
}
function clearInventory(){
 retireProfileTransfer();
 clearDeviceRevocation();
 $('inventory-application').textContent='';
 legacyRuntimeRead=false;
 inventoryEpoch++;clearTimeout(cardReceiptTimer);cardExpiries=[];
 historyRequest?.abort();historyRequest=null;
 historyDecisionRollback=null;historyDeviceRestore=null;
 $('inventory-history').open=false;$('inventory-history').hidden=true;$('inventory-history-load').disabled=false;
 for(const id of ['inventory-history-decision-rollback','inventory-history-device-restore']){$(id).hidden=true;$(id).disabled=true;}
 $('inventory-history-status').textContent='';$('inventory-history-diff').replaceChildren();
 $('inventory-history-publications').replaceChildren();$('inventory-history-publications').hidden=true;
 clearRuntime();
 $('issued-path').hidden=true;
 $('issued-path-select').onchange=null;
 for(const id of ['issued-path-select','issued-path-note','issued-path-steps'])$(id).replaceChildren();
 layerInventory=null;
 clearDiagnosticWindow();
 clearSupportStatus();
 clearSupportReconnect();
 clearSupportArchive();
 clearAssignedRoute();
 for(const id of ['inventory-meta','inventory-layers','inventory-effective','inventory-fields','inventory-restrictions','inventory-issued-config','inventory-state','inventory-issued','inventory-issued-algorithm','inventory-report','inventory-report-time'])$(id).replaceChildren();
 for(const id of ['inventory-state','inventory-issued','inventory-report'])delete $(id).dataset.tone;
 $('inventory-issued-algorithm').hidden=true;
 $('inventory-assignment-note').replaceChildren();
 $('inventory-assignment-note').hidden=true;
 $('inventory-report-time').removeAttribute('datetime');$('inventory-report-time').hidden=true;
 $('inventory-details').open=false;$('inventory-view').hidden=true;$('inventory-issued-settings').hidden=true;$('inventory-issued-settings').open=false;
}
function erase(){
 sessionEpoch++;
 historyEditorFocus=null;
 window.dispatchEvent(new Event('syn443-console-session-ended'));
 reauthenticationAvailable=false;reauthenticationNeeded=false;reauthenticationIssuer='';reauthenticationFocus=false;
 supportStatusActions=false;
 supportReconnectActions=false;
 supportArchiveActions=false;supportArchiveDownloads=false;
 assignedRouteActions=false;assignedRouteResults=false;
 clearCohortPreview();$('cohort-device').value='';
 clearUserLookup(true);setDeviceOwner('');
 resetReplay();clearDevices(true);clearInventory();clearLayers();clearTelemetry();referenceRecipient=null;pending=null;revision=0;opened=null;next='';listedOwner='';clearSource();
 for(const id of ['owner','inventory-device','draft-id','target-id','base-hash','plan','route-check-target','route-check-ip','route-check-digest','route-check-country-class'])$(id).value='';
 $('target-kind').value='device';$('base-revision').value='0';$('draft-version').textContent='Новый черновик';
 clearSourceSnapshot();
 for(const id of ['sources','inventory-status'])$(id).replaceChildren();
}
async function request(path,body,signal,readHeaders,expectedStatus,recipientRead=false){
 const epoch=sessionEpoch,checkSession=()=>{if(epoch!==sessionEpoch)throw Error('stale_session');};
 const raw=typeof body==='string'?body:JSON.stringify(body);
 if(path===sourceImportPath?raw.length>14*1024*1024+65536:new TextEncoder().encode(raw).length>278528)throw Error('size');
 if(path===assignedRouteResultPath&&new TextEncoder().encode(raw).length>4096)throw Error('size');
 if(recipientRead&&(path!=='/control/action'||new TextEncoder().encode(raw).length>1024))throw Error('size');
 const controller=new AbortController(),abort=()=>controller.abort();
 if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});
 let timedOut=false,endedSession=false;
 const deadline=setTimeout(()=>{timedOut=true;abort();},15000);
 try{
 const response=await fetch(path,{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json','X-Syn443-CSRF':'1'},body:raw,signal:controller.signal});
 checkSession();
 if(signal?.aborted)throw Error('cancelled');
 if(response.status===401&&path==='/session'&&!authenticated)throw Error('anonymous');
 if(response.status===403&&(path==='/control/action'||path===sourceImportPath||path===assignedRouteResultPath)){
  let challenge;
  try{
   if(path===assignedRouteResultPath)challenge=await readAssignedRouteResultJSON(response,controller.signal,128);
   else{const text=await response.text();if(text.length<=128)challenge=JSON.parse(text);}
  }catch{}
  checkSession();
  if(signal?.aborted)throw Error('cancelled');
  if(challenge&&typeof challenge==='object'&&Object.keys(challenge).length===1&&challenge.code==='catalog_reauthentication_required'){
   reauthenticationNeeded=true;reauthenticationFocus=true;throw Error('reauth');
  }
 }
 // A denied retained-result grant does not invalidate the console session.
 if(response.status===403&&path===assignedRouteResultPath)throw Error('result_unavailable');
 if(response.status===401||response.status===403){authenticated=false;endedSession=true;erase();throw Error(response.status===401?'login':'denied');}
 if(response.status===413)throw Error(path===sourceImportPath?'importSize':'size');
 if(response.status===400&&path==='/control/route-explanation'){
  let data;
  try{const text=await response.text();if(text.length<=128)data=JSON.parse(text);}catch{}
  checkSession();
  if(signal?.aborted)throw Error('cancelled');
  if(data?.code==='dns_rule_conflict'&&Object.keys(data).length===1)throw Error('dns_rule_conflict');
 }
 if(!response.ok)throw Error(response.status===409?'conflict':response.status===400?'invalid':response.status===404?'not_found':'network');
 if(expectedStatus!==undefined&&response.status!==expectedStatus)throw Error('invalid_reply');
 const value=recipientRead?await readAssignedRouteResultJSON(response,controller.signal,1024):path===assignedRouteResultPath?await readAssignedRouteResultJSON(response,controller.signal):path===routeConditionsPreviewPath?await readRouteConditionsPreviewJSON(response,controller.signal):await response.json();
 checkSession();
 if(signal?.aborted)throw Error('cancelled');
 readHeaders?.(response.headers);
 return value;
 }catch(error){
  // The current denial remains visible even though it invalidates its own epoch.
  if(!endedSession)checkSession();
  // A deadline while reading a denial body does not erase the status already received.
  if(timedOut&&!['anonymous','login','denied','reauth'].includes(error.message))throw Error('timeout');
  throw error;
 }
 finally{clearTimeout(deadline);signal?.removeEventListener('abort',abort);}
}
// Retained results and exact recipient reads have separate, small response bounds.
async function readAssignedRouteResultJSON(response,signal,limit=4096){
 if(!Number.isInteger(limit)||limit<1||limit>4096||response.headers.get('Content-Type')!=='application/json'||!response.body){
  if(response.body)await response.body.cancel().catch(()=>{});
  throw Error('invalid_reply');
 }
 const reader=response.body.getReader(),chunks=[];let bytes=0;
 try{
  for(;;){
   if(signal.aborted)throw Error('cancelled');
   const {done,value}=await reader.read();if(done)break;
   bytes+=value.byteLength;if(bytes>limit||bytes>4096)throw Error('invalid_reply');chunks.push(value);
  }
  const body=new Uint8Array(bytes);let offset=0;
  for(const chunk of chunks){body.set(chunk,offset);offset+=chunk.byteLength;}
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));}catch{throw Error('invalid_reply');}
 }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
const envelope=(action,payload)=>JSON.stringify({version:1,action,requestId:crypto.randomUUID(),payload});
export async function sendInvitation(body,signal){
 if(!authenticated)throw Error('login');
 const read=JSON.parse(body).action==='invite.recipient.get';
 try{return await request('/control/action',body,signal,undefined,read?200:undefined,read);}
 catch(error){
  if(!authenticated&&error.message==='login')status('Сессия завершена. Войдите снова.','danger');
  if(!authenticated&&error.message==='denied')status('Доступ отозван или недостаточно прав.','danger');
  throw error;
 }
 finally{
  controls();
  if(!signal?.aborted&&reauthenticationFocus&&authenticated){
   reauthenticationFocus=false;$('reauthentication-title').focus();
  }
 }
}
const action=(name,payload,signal)=>request('/control/action',envelope(name,payload),signal);
let telemetryEpoch=0;
function telemetryModeControls(){
 const compare=$('telemetry-compare').checked;
 $('telemetry-hour').disabled=!authenticated;
 $('telemetry-compare').disabled=!authenticated;
 $('telemetry-baseline').disabled=!authenticated||!compare;
 $('telemetry-baseline-fields').hidden=!compare;
 $('telemetry-pair-help').hidden=!compare;
 $('telemetry-submit-label').textContent=compare?'Сравнить часы':'Загрузить сводку';
 $('load-telemetry').disabled=busy||!authenticated;
}
function clearTelemetry(){
 telemetryEpoch++;
 $('telemetry-status').textContent='';
 $('telemetry-rows').replaceChildren();$('telemetry-view').hidden=true;
 $('telemetry-pair-rows').replaceChildren();$('telemetry-pair').hidden=true;
}
function validTelemetryHour(hour){
 if(!/^\d{4}-\d{2}-\d{2}T\d{2}:00Z$/.test(hour))return false;
 const time=Date.parse(hour);
 return Number.isFinite(time)&&new Date(time).toISOString().slice(0,16)+'Z'===hour;
}
const telemetryModes={...networkModeLabels,unknown:'Неизвестная сеть'};
const telemetryCodes={
 network:['available','lost','changed','not_validated','captive'],
 vpn:['online','degraded','recovering','off','permission_revoked'],
 probe:['ok','dns_timeout','dns_failure','tcp_timeout','tls_timeout','tls_failure','transport_eof','target_failure','capacity','cancelled','unknown'],
 route:['confirmed_failure','reserve_verified','reselected','quarantined','revalidated'],
 policy:['prepared','committed','rolled_back','expired','revoked'],
 engine:['started','restarted','java_crash','native_crash','unexpected_exit'],
 overlay:['direct','relay','degraded','unavailable']
};
function verifiedTelemetryRows(report,hour){
 if(report?.schemaVersion!==1||report.hourStartMs!==Date.parse(hour)||!Array.isArray(report.rows)||report.rows.length>256||report.available!==(report.rows.length>0))throw Error('network');
 const rows=new Map();
 let total=0;
 for(const row of report.rows){
  if(!row||typeof row.kind!=='string'||!Object.hasOwn(telemetryCodes,row.kind)||!telemetryCodes[row.kind].includes(row.code)||
   typeof row.mode!=='string'||!Object.hasOwn(telemetryModes,row.mode)||
   ![row.events,row.timed,row.duration].every(Number.isSafeInteger)||row.events<=0||row.timed<0||row.timed>row.events||row.duration<0||row.duration>row.timed*600000)throw Error('network');
  const p95=row.durationP95Ms;
  if(p95!==undefined&&(!Number.isSafeInteger(p95)||!row.timed||p95<0||p95>Math.min(600000,row.duration)||(row.timed===1&&p95!==row.duration)))throw Error('network');
  const bucket=[row.kind,row.code,row.mode].join('/');
  if(rows.has(bucket)||row.events>100000-total)throw Error('network');
  total+=row.events;
  const {baselineReselections:baseline=0,conservativeReselections:conservative=0,adaptiveReselections:adaptive=0}=row;
  if(![baseline,conservative,adaptive].every(Number.isSafeInteger)||baseline<0||conservative<0||adaptive<0||
    baseline>row.events||conservative>row.events-baseline||adaptive>row.events-baseline-conservative||
    ((baseline||conservative||adaptive)&&(row.kind!=='route'||row.code!=='reselected')))throw Error('network');
  rows.set(bucket,{kind:row.kind,code:row.code,mode:row.mode,events:row.events,timed:row.timed,duration:row.duration,p95,baseline,conservative,adaptive});
 }
 return rows;
}
function showTelemetryHour(data,hour){
 const rows=document.createDocumentFragment();
 for(const row of data.values()){
  const {baseline,conservative,adaptive,p95}=row;
  const legacyCounts='Базовый: '+baseline+', консервативный: '+conservative;
  const counts=adaptive?(baseline||conservative?legacyCounts+', адаптивный: '+adaptive:'адаптивный: '+adaptive):
    (baseline||conservative?legacyCounts:'—');
  const tr=document.createElement('tr');
  for(const value of [row.kind,row.code,row.mode,row.events,row.timed,row.timed?Math.round(row.duration/row.timed)+' мс':'—',p95===undefined?'—':p95+' мс',counts]){
   const cell=document.createElement('td');cell.textContent=value;tr.append(cell);
  }
  rows.append(tr);
 }
 $('telemetry-rows').append(rows);$('telemetry-view').hidden=false;
 $('telemetry-status').textContent='Сводка за '+hour;
}
function showTelemetryComparison(before,after,baseline,hour){
 const tables=document.createDocumentFragment();
 for(const key of [...new Set([...before.keys(),...after.keys()])].sort()){
  const a=before.get(key),b=after.get(key),group=a??b;
  const table=document.createElement('table');
  table.createCaption().textContent=telemetryModes[group.mode]+' · '+group.kind+' / '+group.code;
  const head=table.createTHead().insertRow();
  for(const title of ['Показатель','База','Час','Изменение']){
   const cell=document.createElement('th');cell.scope='col';cell.textContent=title;head.append(cell);
  }
  const body=table.createTBody();
  for(const [field,label] of [['events','События'],['timed','С замером'],['p95','p95, мс']]){
   const row=body.insertRow(),title=document.createElement('th');
   title.scope='row';title.textContent=label;row.append(title);
   const left=a?.[field],right=b?.[field];
   row.insertCell().textContent=left??'—';row.insertCell().textContent=right??'—';
   const delta=left===undefined||right===undefined?null:right-left;
   row.insertCell().textContent=delta===null?'—':(delta>0?'+':'')+delta;
  }
  tables.append(table);
 }
 $('telemetry-pair-rows').append(tables);$('telemetry-pair').hidden=false;
 $('telemetry-status').textContent='База '+baseline+' · Выбранный час '+hour;
}
function resetTelemetryHours(){
 $('telemetry-hour').value=new Date(Math.floor(Date.now()/3600000-2)*3600000).toISOString().slice(0,16);
 $('telemetry-baseline').value='';
 $('telemetry-compare').checked=false;
 telemetryModeControls();
}
resetTelemetryHours();
window.addEventListener('syn443-console-session-ended',resetTelemetryHours);
for(const id of ['telemetry-hour','telemetry-baseline']){
 $(id).oninput=clearTelemetry;
 $(id).onchange=clearTelemetry;
 $(id).oninvalid=clearTelemetry;
}
$('telemetry-compare').onchange=()=>{
 clearTelemetry();
 const hour=$('telemetry-hour').value+'Z';
 if($('telemetry-compare').checked&&!$('telemetry-baseline').value&&validTelemetryHour(hour)){
  $('telemetry-baseline').value=new Date(Date.parse(hour)-3600000).toISOString().slice(0,16);
 }
 telemetryModeControls();
};
window.addEventListener('pagehide',clearTelemetry);
window.addEventListener('hashchange',()=>{if(location.hash!=='#telemetry-title')clearTelemetry();});
$('telemetry-form').onsubmit=event=>{
 event.preventDefault();
 if(!authenticated||busy)return;
 clearTelemetry();
 const hour=$('telemetry-hour').value+'Z',epoch=telemetryEpoch,session=sessionEpoch;
 const compare=$('telemetry-compare').checked,baseline=compare?$('telemetry-baseline').value+'Z':'';
 const current=()=>authenticated&&session===sessionEpoch&&epoch===telemetryEpoch&&
  $('telemetry-hour').value+'Z'===hour&&$('telemetry-compare').checked===compare&&(!compare||$('telemetry-baseline').value+'Z'===baseline);
 if(!validTelemetryHour(hour)||(compare&&!validTelemetryHour(baseline))){$('telemetry-status').textContent='Укажите начало часа без минут.';return;}
 if(compare&&Date.parse(baseline)>=Date.parse(hour)){$('telemetry-status').textContent='Базовый час должен быть раньше выбранного.';return;}
 void work(async()=>{
  try{
   let before;
   if(compare){
    $('telemetry-status').textContent='Загружаем две сводки…';
    const baseReport=await action('telemetry.summary.get',{hour:baseline});
    if(!current())return;
    before=verifiedTelemetryRows(baseReport,baseline);
   }
   const report=await action('telemetry.summary.get',{hour});
   if(!current())return;
   const data=verifiedTelemetryRows(report,hour);
   if(compare){
    if(!before.size||!data.size){
     $('telemetry-status').textContent=!before.size&&!data.size?'За оба часа нет готовых сводок.':
      !before.size?'За базовый час нет готовой сводки.':'За выбранный час нет готовой сводки.';
     return;
    }
    showTelemetryComparison(before,data,baseline,hour);
   }else if(data.size)showTelemetryHour(data,hour);
   else $('telemetry-status').textContent='За этот час нет готовой сводки.';
  }catch(error){
   // request() has already erased this workspace on a current session denial.
   // Let work() announce it once in the visible sign-in banner.
   if(['login','denied'].includes(error.message))throw error;
   if(!current())return;
   $('telemetry-status').textContent=({not_found:'Нет доступа к сводкам или просмотр выключен.',invalid:'Час недоступен. Выберите завершившийся час за последние 180 суток.'})[error.message]||'Не удалось загрузить сводку.';
  }
 });
};
async function work(fn){if(busy)return;busy=true;controls();try{await fn();}catch(error){if(error.message==='stale_session')return;status(({groupImpact:'Не удалось сверить итоговые настройки устройств. Повторите проверку задания перед публикацией.',timeout:'Сервер не ответил вовремя. Повторите действие.',anonymous:'Войдите с административной учётной записью.',login:'Сессия завершена. Войдите снова.',denied:'Доступ отозван или недостаточно прав.',linked_card_denied:'Карточка недоступна. После входа введите ID и нажмите «Статус доступа».',reauth:'Для операции нужно подтвердить вход. Правки и подготовленный запрос остаются в этой вкладке.',popup:'Разрешите новую вкладку для Keycloak и повторите подтверждение входа.',conflict:'Версия изменилась. Откройте текущий черновик перед новой правкой.',controlShare:'Для одного идентификатора раскатки задайте одинаковую долю контрольной группы.',invalid:'Проверьте поля и структуру данных.',size:'Данные превышают допустимый размер.',importSize:'Файл подписки или запрос превышает допустимый размер.'})[error.message]||'Сервер недоступен. Правка остаётся только в памяти этой вкладки.',error.message==='anonymous'?'info':'danger');}finally{busy=false;controls();if(reauthenticationFocus&&authenticated){reauthenticationFocus=false;$('reauthentication-title').focus();}}}

function sessionCapabilities(value){
 clearDeviceRevocation();
 clearSourceReplacement();
 if(!value||value.authenticated!==true)throw Error('invalid');
 const available=value.reauthenticationAvailable===true;
 if(available&&(typeof value.reauthenticationFresh!=='boolean'||typeof value.reauthenticationIssuer!=='string'))throw Error('invalid');
 if(available){
  const issuer=new URL(value.reauthenticationIssuer);
  if(issuer.username||issuer.password||issuer.search||issuer.hash||issuer.protocol!=='https:'&&!(issuer.protocol==='http:'&&issuer.hostname==='127.0.0.1'))throw Error('invalid');
 }
 reauthenticationAvailable=available;reauthenticationIssuer=available?value.reauthenticationIssuer:'';
 supportStatusActions=value.supportStatusActions===true;
 if(!supportStatusActions)clearSupportStatus();
 supportReconnectActions=value.supportReconnectActions===true;
 if(!supportReconnectActions)clearSupportReconnect();
 supportArchiveActions=value.supportArchiveActions===true;
 supportArchiveDownloads=value.supportArchiveDownloads===true;
 if(!supportArchiveActions&&!supportArchiveDownloads)clearSupportArchive();
 else if(!supportArchiveActions)clearSupportArchiveState();
 assignedRouteActions=value.supportRouteDiagnosticActions===true;
 assignedRouteResults=value.supportRouteDiagnosticResults===true;
 if(!assignedRouteActions&&!assignedRouteResults)clearAssignedRoute();
 else if(!assignedRouteResults)clearAssignedRouteResult();
 return available&&value.reauthenticationFresh===true;
}
async function beginReauthentication(){
 if(!reauthenticationAvailable||!reauthenticationNeeded)throw Error('invalid');
 const popup=window.open('about:blank','_blank');if(!popup){reauthenticationFocus=true;throw Error('popup');}
 popup.opener=null;
 try{
  const device=$('inventory-device').value.trim();
  const value=await request('/reauth',deviceID.test(device)?{device}:{});
  const url=new URL(value.url),expected=new URL(reauthenticationIssuer+'/protocol/openid-connect/auth');
  if(url.origin!==expected.origin||url.pathname!==expected.pathname||url.username||url.password||url.hash||url.searchParams.get('prompt')!=='login'||url.searchParams.get('max_age')!=='0'||url.searchParams.get('redirect_uri')!==location.origin+'/callback')throw Error('invalid');
  popup.location.replace(url.href);
  $('reauthentication-status').textContent='Подтвердите вход в новой вкладке. Затем вернитесь сюда и нажмите «Проверить вход». Изменение не отправляется повторно автоматически.';
 }catch(error){popup.close();if(error.message!=='stale_session')reauthenticationFocus=true;throw error;}
}
async function checkReauthentication(){
 const fresh=sessionCapabilities(await request('/session',{}));
 if(fresh){
  const interrupted=resetSupportStatusRead();
  if(interrupted&&supportStatusMutation(interrupted.kind)){
   supportStatusRetry=interrupted;
   $('device-support-status-notice').textContent='Ответ прежней сессии не подтверждён. Повторите отправку при необходимости.';
  }
  if(!supportStatusRetry)$('device-support-status-notice').textContent='';
  const reconnect=resetSupportReconnectRead();
  if(reconnect){
   supportReconnectRetry=reconnect;
   reconnectField('notice').textContent='Ответ прежней сессии не подтверждён. Повторите отправку при необходимости.';
  }
  const archive=resetSupportArchiveRead();
  if(archive){
   supportArchiveRetry=archive;
   archiveField('notice').textContent='Ответ прежней сессии не подтверждён. Повторите запрос при необходимости.';
  }
  resetAssignedRouteRead();
  if(assignedRouteSubmit){assignedRouteSubmit.controller.abort();assignedRouteSubmit=null;assignedRouteUnknown=true;}
  if(!assignedRouteRetry)clearAssignedRouteView();
  resumeAssignedRouteResultAfterMFA();
  reauthenticationNeeded=false;status('Вход подтверждён. Проверьте правки и повторите выбранную операцию.');
 }
 else $('reauthentication-status').textContent='Свежий вход с подтверждением ещё не получен. Завершите вход в новой вкладке или повторите его.';
}
function textItem(list,text){const item=document.createElement('li');item.textContent=text;list.append(item);return item;}
function inventoryPair(list,name,value){const term=document.createElement('dt');term.textContent=name;const detail=document.createElement('dd');detail.textContent=value;list.append(term,detail);return detail;}
// Check the projected graph, not the editor draft or the device's live path.
// A selector may be a prefix or the exit. Every possible exit must be VLESS.
function issuedReservePath(byTag,start,validTag){
 const cache=new Map();
 function visit(tag,depth){
  if(depth>16||!byTag.has(tag))return null;
  if(cache.has(tag))return cache.get(tag);
  cache.set(tag,null);
  const row=byTag.get(tag);
  let height=1,hops=0,vless=row.type==='vless';
  if(row.type==='selector'){
   const members=row.outbounds;
   if(row.detour||!Array.isArray(members)||!members.length||members.length>16||
    new Set(members).size!==members.length||!members.every(validTag)||
    row.default!==undefined&&!members.includes(row.default))return null;
   vless=true;
   for(const member of members){
    const child=visit(member,depth+1);
    if(!child)return null;
    height=Math.max(height,1+child.height);hops=Math.max(hops,child.hops);vless=vless&&child.vless;
   }
  }else if(['http','socks','ssh','vless'].includes(row.type)){
   hops=1;
   if(row.detour){
    const prefix=visit(row.detour,depth+1);
    if(!prefix)return null;
    height+=prefix.height;hops+=prefix.hops;
   }
  }else if(row.type!=='direct'||tag!=='direct'||row.detour)return null;
  if(height>16||hops>3)return null;
  const path={height,hops,vless};cache.set(tag,path);return path;
 }
 return byTag.size<=64&&validTag(start)&&start!=='direct'&&!start.startsWith('syn443_')&&visit(start,1)?.vless===true;
}
function issuedNetBird(issued,byTag,validTag){
 const overlay=issued.netbird,peers=issued.outbounds.filter(row=>row.type==='netbird');
 if(peers.length!==1||overlay?.tag!==peers[0].tag)return;
 const {tag,transport}=overlay,peer=peers[0],view={tag,transport};
 const bound=[overlay.overlayId,overlay.resourceId,overlay.networkId].every(validTag);
 if(transport==='direct'&&!peer.detour){
  if(Object.hasOwn(overlay,'restrictedDetour')){
   if(!bound||tag==='direct'||tag.startsWith('syn443_')||!issuedReservePath(byTag,overlay.restrictedDetour,validTag))return;
   view.restrictedDetour=overlay.restrictedDetour;
  }
 }else if(transport!=='vless'||!peer.detour||Object.hasOwn(overlay,'restrictedDetour'))return;
 if(bound)Object.assign(view,{networkId:overlay.networkId,resourceId:overlay.resourceId,overlayId:overlay.overlayId});
 return view;
}
// Project the same safe summary into the expandable JSON. Never echo extra
// peer, credential, probe target or provider fields from a newer response.
function issuedMeshSummary(issued,overlay,validTag){
 const view={revision:issued.revision};
 for(const key of ['algorithmRevision','routeFinal','dnsFinal'])if(validTag(issued[key]))view[key]=issued[key];
 for(const key of ['decisionProgramRevision','offlineUntilMs','routeRuleCount'])if(Number.isSafeInteger(issued[key]))view[key]=issued[key];
 view.outbounds=issued.outbounds.map(row=>{
  const item={type:row.type,tag:row.tag};
  for(const key of ['detour','default'])if(validTag(row[key]))item[key]=row[key];
  if(Array.isArray(row.outbounds)&&row.outbounds.length<=256&&row.outbounds.every(validTag))item.outbounds=row.outbounds;
  return item;
 });
 if(overlay)view.netbird=overlay;
 const gate=issued.activation;
 if(Number.isSafeInteger(gate?.timeoutSeconds)&&typeof gate.allowDegraded==='boolean'&&
    Array.isArray(gate.checks)&&gate.checks.every(c=>validTag(c?.type)&&typeof c.required==='boolean')){
  view.activation={timeoutSeconds:gate.timeoutSeconds,allowDegraded:gate.allowDegraded,
   checks:gate.checks.map(({type,required})=>({type,required}))};
 }
 return view;
}
function showIssuedPaths(issued){
 const rows=issued.outbounds,byTag=new Map(),validTag=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(v);
 const mesh=issued.netbird!==undefined||rows.some(row=>row?.type==='netbird'),raw=$('inventory-issued-config');
 raw.textContent=mesh?'Сводка маршрутов недоступна.':JSON.stringify(issued,null,2);
 const labels={direct:'Прямое соединение',block:'Блокировка',http:'HTTP',socks:'SOCKS',ssh:'SSH',vless:'VLESS',
  netbird:'NetBird',selector:'Селектор',urltest:'Балансер',dns:'DNS','syn443-adaptive':'Адаптивный выбор'};
 if(rows.length>256)return;
 for(const row of rows){
  if(!row||!validTag(row.tag)||typeof row.type!=='string'||!Object.hasOwn(labels,row.type)||byTag.has(row.tag)||
    row.detour!==undefined&&!validTag(row.detour))return;
  byTag.set(row.tag,row);
 }
 const overlay=mesh?issuedNetBird(issued,byTag,validTag):null;
 if(mesh)raw.textContent=JSON.stringify(issuedMeshSummary(issued,overlay,validTag),null,2);
 const select=$('issued-path-select'),note=$('issued-path-note'),steps=$('issued-path-steps');
 for(const row of rows)select.add(new Option(row.tag===issued.routeFinal?row.tag+' (основной выход)':row.tag,row.tag));
 if(byTag.has(issued.routeFinal))select.value=issued.routeFinal;
 function chain(tag){
  const route=[],seen=new Set();
  while(tag){
   const row=byTag.get(tag);
   if(!row||seen.has(tag))return null;
   seen.add(tag);route.push(row);
   if(row.type==='netbird'&&issued.netbird?.tag===tag&&!overlay&&Object.hasOwn(issued.netbird,'restrictedDetour'))break;
   tag=row.detour;
  }
  return route.reverse();
 }
 const dynamicHop=row=>['selector','urltest','syn443-adaptive'].includes(row.type);
 function appendHop(list,row){
  const item=textItem(list,row.tag+' · '+labels[row.type]);
  if(dynamicHop(row)&&Array.isArray(row.outbounds)&&row.outbounds.length&&row.outbounds.length<=256&&row.outbounds.every(validTag)){
   const choices=document.createElement('span');choices.textContent=' · варианты: '+row.outbounds.join(', ');item.append(choices);
  }
  return item;
 }
 function draw(){
  steps.replaceChildren();
  const route=chain(select.value);
  if(!route){note.textContent='Порядок соединения неизвестен: в описании нет звена или оно повторяется.';return;}
  const reserve=overlay?.restrictedDetour&&route.some(row=>row.tag===overlay.tag)?chain(overlay.restrictedDetour):null;
  const dynamic=route.some(dynamicHop)||reserve?.some(dynamicHop);
  note.textContent=dynamic?'Конкретный маршрут выбирает устройство.':'Порядок соединения от устройства до выбранного выхода.';
  for(const row of route){
   const item=appendHop(steps,row);
   if(row.type==='netbird'){
    const detail=document.createElement('span');
    const transport=reserve?'основной путь напрямую, резерв при ограничениях через VLESS':
      overlay?.transport==='direct'?'прямое соединение':overlay?.transport==='vless'?'через VLESS ('+row.detour+')':null;
    let text=transport?' · транспорт по политике: '+transport:' · транспорт не указан в сохранённой сводке';
    if(overlay?.networkId)
     text+=' · сеть: '+overlay.networkId+' · ресурс: '+overlay.resourceId+' · подключение: '+overlay.overlayId;
    detail.textContent=text;item.append(detail);
    if(reserve){
     const list=document.createElement('ol');list.setAttribute('aria-label','Резервный путь NetBird');
     for(const hop of reserve)appendHop(list,hop);
     appendHop(list,row);item.append(list);
    }
   }
  }
 }
 $('issued-path').hidden=false;select.onchange=draw;draw();
}
function clearProviderEditor(){
 providerEdit=null;
 $('provider-editor').open=false;
 $('provider-editor').hidden=true;
 $('provider-edit-name').value='';
 $('provider-edit-enabled').checked=false;
 $('provider-impact-confirm').checked=false;
 $('provider-impact-text').textContent='';
 $('provider-impact').hidden=true;
}
function updateProviderControls(){
 const visible=authenticated&&$('source-mode').value==='resource';
 const id=$('source-resource').value.trim();
 const context=visible?JSON.stringify([$('source-id').value,$('source-owner').value,id]):null;
 if(context!==providerContext){
  providerContext=context;providerEpoch++;$('provider-details').replaceChildren();clearProviderEditor();
 }
 $('provider-settings').hidden=!visible;
 $('inspect-provider').disabled=!visible||busy||!!pending||!/^[A-Za-z0-9_-]{1,48}$/.test(id);
 if(!providerEdit)return;
 const name=$('provider-edit-name').value.trim(),enabled=$('provider-edit-enabled').checked;
 const toggled=enabled!==providerEdit.resource.enabled;
 $('provider-impact').hidden=!toggled;
 if(toggled){
  const state=enabled?'будет разрешена':'будет остановлена';
  $('provider-impact-text').textContent=`Синхронизация ${state}. Связанные источники: ${providerEdit.impact.sources}.`;
 }
 const blocked=!visible||busy||!!pending||!!sourceIdentity?.minimumRevision;
 for(const field of ['provider-edit-name','provider-edit-enabled','provider-impact-confirm'])$(field).disabled=blocked;
 $('provider-edit-save').disabled=blocked||!name||new TextEncoder().encode(name).length>256||
  (toggled?!$('provider-impact-confirm').checked:name===providerEdit.resource.name);
}
async function inspectProvider(){
 const id=$('source-resource').value.trim(),epoch=providerEpoch;
 const details=$('provider-details');details.replaceChildren();clearProviderEditor();
 const {resource,impact}=await action('resource.get',{id});
 if(!authenticated||providerEpoch!==epoch)return;
 const names={'panel.remnawave':'Remnawave','panel.x-ui':'x-ui','panel.3x-ui':'3x-ui','overlay.tailscale':'Tailscale','overlay.zerotier':'ZeroTier'};
 if(!resource||resource.id!==id||typeof resource.name!=='string'||!resource.name||resource.name.length>256||
  !Object.hasOwn(names,resource.providerType)||typeof resource.apiVersion!=='string'||resource.apiVersion.length>64||
  typeof resource.enabled!=='boolean'||!Number.isSafeInteger(resource.revision)||resource.revision<1||
  !Number.isSafeInteger(resource.lastSync)||resource.lastSync<0||resource.lastSync>8640000000000||
  !impact||!Number.isSafeInteger(impact.sources)||impact.sources<0)throw Error('invalid');
 const planned=resource.providerType!=='panel.remnawave';
 const expected=planned?'not_implemented':resource.enabled?'unknown':'disabled';
 if(resource.state!==expected||planned&&resource.enabled||!planned&&resource.apiVersion!=='3.4')throw Error('invalid');
 const rows=document.createDocumentFragment();
 inventoryPair(rows,'Название',resource.name);
 inventoryPair(rows,'Провайдер',names[resource.providerType]);
 if(resource.apiVersion)inventoryPair(rows,'Версия API',resource.apiVersion);
 inventoryPair(rows,'Состояние',planned?'Поддержка запланирована':resource.enabled?'Включён':'Отключён');
 inventoryPair(rows,'Ревизия ресурса',resource.revision);
 inventoryPair(rows,'Связанные источники',impact.sources);
 if(!planned)inventoryPair(rows,'Последняя попытка синхронизации',resource.lastSync?inventoryDate(resource.lastSync*1000):'Нет данных');
 details.append(rows);
 if(!planned&&typeof impact.hash==='string'&&/^[A-Za-z0-9_-]{43}$/.test(impact.hash)){
  providerEdit={resource,impact,epoch};
  $('provider-edit-name').value=resource.name;$('provider-edit-enabled').checked=resource.enabled;
  $('provider-editor').hidden=false;
 }
}
async function saveProvider(){
 if(!providerEdit||providerEdit.epoch!==providerEpoch||pending)throw Error('invalid');
 const {resource,impact}=providerEdit,name=$('provider-edit-name').value.trim(),enabled=$('provider-edit-enabled').checked;
 if(!name||new TextEncoder().encode(name).length>256||enabled===resource.enabled&&name===resource.name||
  enabled!==resource.enabled&&!$('provider-impact-confirm').checked)throw Error('invalid');
 const draft={id:resource.id,providerType:resource.providerType,apiVersion:resource.apiVersion,revision:resource.revision,name,enabled};
 pendingKind='resource';pending=envelope('resource.put',{resource:draft,secret:{operation:'keep'},impactHash:impact.hash});
 await retry();
}
function inventoryOrigin(origin){return origin&&typeof origin==='object'&&!Array.isArray(origin)&&typeof origin.layerId==='string'&&typeof origin.kind==='string'&&Number.isSafeInteger(origin.revision)&&origin.revision>=0;}
function inventoryDate(milliseconds){const date=new Date(milliseconds);if(!Number.isFinite(date.getTime()))throw Error('invalid');return date.toISOString();}
function expireCardReceipt(){
 clearTimeout(cardReceiptTimer);
 let remaining=Infinity;
 const mono=performance.now(),wall=Date.now();
 cardExpiries=cardExpiries.filter(expiry=>{
  const delay=Math.min(expiry.mono-mono,expiry.wall-wall);
  if(delay<=0){expiry.apply();return false;}
  remaining=Math.min(remaining,delay);
  return true;
 });
 if(Number.isFinite(remaining)&&!document.hidden){
  cardReceiptTimer=setTimeout(expireCardReceipt,Math.min(2147483647,Math.ceil(remaining)));
 }
}
function watchCardExpiry(startMono,startWall,duration,apply){
 cardExpiries.push({mono:startMono+duration,wall:startWall+duration,apply});
 expireCardReceipt();
}
function showDecisionPause(meta,view,startMono,startWall){
 const failover=view.effective?.document?.network?.routeFailover,rollout=failover?.decisionRollout;
 if(view.state!=='assigned'||view.mode!=='wifi'||failover?.networkMode!=='wifi'||
   failover.decisionRevision!==confirmedDecision||!rollout||typeof rollout!=='object'||Array.isArray(rollout)||
   typeof rollout.id!=='string'||!/^[a-z0-9][a-z0-9._-]{0,47}$/.test(rollout.id)||
   !Number.isInteger(rollout.basisPoints)||rollout.basisPoints<0||rollout.basisPoints>10000||
   (Object.hasOwn(rollout,'controlBasisPoints')&&(!Number.isInteger(rollout.controlBasisPoints)||
     rollout.controlBasisPoints<0||rollout.controlBasisPoints>10000))||
   (Object.hasOwn(rollout,'paused')&&typeof rollout.paused!=='boolean')||
   (rollout.paused!==true&&rollout.basisPoints!==0))return;
 const desired=inventoryPair(meta,'Пауза тестового алгоритма','Пауза утверждена · конфигурация '+view.revision);
 const issuance=inventoryPair(meta,'Выдача базового алгоритма','Ожидается политика из утверждённой конфигурации.');
 const application=inventoryPair(meta,'Применение паузы на устройстве','Подтверждение пока недоступно.');
 const {issuedSettings:issued,activation:report,reportTiming:timing,policyRevision}=view;
 const observed=timing?.observedAtMs??startWall;
 const current=observed+Math.max(0,performance.now()-startMono,Date.now()-startWall);
 watchCardExpiry(startMono,startWall,view.approvalUntilMs-observed,()=>{
  desired.textContent='Срок утверждения паузы истёк.';
  issuance.textContent='Нужна новая утверждённая конфигурация.';
  application.textContent='Действующего подтверждения паузы нет.';
 });
 if(view.approvalUntilMs<=current||view.publicationSource!=='matches_desired')return;
 issuance.textContent='Выдача базового алгоритма не подтверждена.';
 if(policyRevision<1||issued?.revision!==policyRevision||issued.algorithmRevision!=='m1-local-v1'||
   Object.hasOwn(issued,'decisionProgramRevision')||!Number.isSafeInteger(issued.offlineUntilMs)||
   issued.offlineUntilMs<=current)return;
 issuance.textContent='Базовый алгоритм выдан · политика '+policyRevision;
 if(timing&&timing.validUntilMs>current&&report?.state==='reported'&&report.policyRevision===policyRevision&&
   report.receivedAtMs<=timing.observedAtMs){
  if(report.outcome==='rolled_back')application.textContent=report.activePolicyRevision===0?
    'Устройство откатило выданную политику. Активной политики нет.':'Устройство откатило выданную политику.';
  else if(report.activePolicyRevision===policyRevision){
   if(report.outcome==='committed')application.textContent='Пауза подтверждена · политика '+policyRevision;
   if(report.outcome==='degraded')application.textContent='Базовая политика применена с ограничениями.';
  }
  if(timing.validUntilMs<Math.min(view.approvalUntilMs,issued.offlineUntilMs))
   watchCardExpiry(startMono,startWall,timing.validUntilMs-observed,()=>{
    application.textContent='Действующего подтверждения паузы нет.';
   });
 }
 if(issued.offlineUntilMs<view.approvalUntilMs)watchCardExpiry(startMono,startWall,issued.offlineUntilMs-observed,()=>{
  issuance.textContent='Срок выданной базовой политики истёк.';
  application.textContent='Действующего подтверждения паузы нет.';
 });
}
function showDesiredApplication(view,startMono,startWall,publication){
 const output=$('inventory-application'),report=view.activation,timing=view.reportTiming;
 // A fresh activation receipt belongs to the current desired revision. A later
 // publication for this same device cannot confirm the operator's earlier one.
 if(publication&&(view.revision!==publication.revision||view.currentRevision!==publication.revision||view.hash!==publication.hash)){
  output.textContent=`Не удалось сверить публикацию версии ${publication.revision} с текущей конфигурацией. Применение этой версии не подтверждено.`;
  return;
 }
 if(view.state==='unassigned'){output.textContent='Управляемые слои не назначены.';return;}
 const observed=timing?.observedAtMs??startWall;
 const elapsed=Math.max(0,performance.now()-startMono,Date.now()-startWall);
 if(view.state!=='assigned'||view.approvalUntilMs<=observed+elapsed){output.textContent='Срок назначения истёк.';return;}

 let text='Ожидается выдача желаемой конфигурации.';
 let confirmed=false;
 if(view.publicationSource==='matches_desired'){
  text='Актуальное подтверждение применения ещё не получено.';
  const currentReport=view.policyRevision>0&&report?.state==='reported'&&timing&&
   timing.validUntilMs>observed+elapsed&&report.policyRevision===view.policyRevision&&
   report.receivedAtMs<=timing.observedAtMs;
  if(currentReport&&report.outcome==='rolled_back'){
   text=report.activePolicyRevision===0?'Откат на устройстве · активной политики нет':
    'Откат на устройстве · активная политика '+report.activePolicyRevision;
   confirmed=true;
  }else if(currentReport&&report.activePolicyRevision===view.policyRevision&&['committed','degraded'].includes(report.outcome)){
   text=report.outcome==='committed'?'Желаемая конфигурация применена.':'Желаемая конфигурация применена с ограничениями.';
   confirmed=true;
  }
 }
 output.textContent=text;
 // Registration can fire immediately. Write the terminal lease status last.
 if(confirmed&&timing.validUntilMs<view.approvalUntilMs)watchCardExpiry(startMono,startWall,timing.validUntilMs-observed,()=>{
  output.textContent='Подтверждение применения устарело. Обновите карточку.';
 });
 watchCardExpiry(startMono,startWall,view.approvalUntilMs-observed,()=>{output.textContent='Срок назначения истёк.';});
}
// The receipt identifies the attempted policy. A rollback can name a different
// active revision, and an archived receipt can even match the issued number.
function consistentActivation(report){
 // Each result describes the attempted revision. Only a rollback may have
 // no active policy, and it cannot leave the rejected revision active.
 return report.outcome==='rolled_back'?report.activePolicyRevision<report.policyRevision:
  report.activePolicyRevision===report.policyRevision;
}
function rollbackDetail(report){
 return report.outcome==='rolled_back'&&report.activePolicyRevision===0?' · на момент отчёта активной политики не было':'';
}
function policyReportResult(report){
 return `${deviceOutcomes[report.outcome]} · политика ${report.policyRevision}${rollbackDetail(report)}`;
}
// A receipt may arrive between the server's observation and the database read.
// Keep its receipt date and exclude it from the current outcome count.
function laterPolicySnapshot(report,observed){
 if(report.state!=='reported'||report.receivedAtMs<=observed)return '';
 return `Снимок от ${inventoryDate(report.receivedAtMs)} · ${policyReportResult(report)}`;
}
function historicalPolicyReport(issued,report){
 const pending=issued>0&&issued!==report.policyRevision?`Применение политики ${issued} не подтверждено. `:'';
 const result=report.outcome==='rolled_back'?`Откат политики ${report.policyRevision}`:
  `Политика ${report.policyRevision} ${deviceOutcomes[report.outcome].toLowerCase()}`;
 return pending+deviceReportStates.historical+' · '+result+rollbackDetail(report);
}
function showInventory(view,startMono,startWall,publication){
 if(!view||typeof view!=='object'||Array.isArray(view)||view.historical)throw Error('invalid');
 const {device,owner,state,revision,hash,policyRevision,layers,effective}=view;
 if(typeof device!=='string'||!device||device.length>64||typeof owner!=='string'||!['assigned','unassigned','expired'].includes(state)||!Number.isSafeInteger(revision)||revision<0||typeof hash!=='string'||hash.length>64||!Number.isSafeInteger(policyRevision)||policyRevision<0||!Array.isArray(layers)||effective!==undefined&&effective!==null&&(typeof effective!=='object'||Array.isArray(effective)))throw Error('invalid');
 const assigned=state==='assigned'||state==='expired';
 if(!assigned&&(revision!==0||hash!==''||layers.length||effective))throw Error('invalid');
 if(assigned&&(revision<1||!/^[0-9a-f]{64}$/.test(hash)||!effective||typeof view.mode!=='string'||!view.mode||!Number.isSafeInteger(view.approvalUntilMs)||view.approvalUntilMs<1))throw Error('invalid');
 const stateLabel={assigned:`Назначены · версия ${revision}`,unassigned:'Слои не назначены',expired:`Срок назначения истёк · версия ${revision}`};
 inventoryBadge('inventory-state',stateLabel[state],{assigned:'success',unassigned:'neutral',expired:'warning'}[state]);
 inventoryBadge('inventory-issued',policyRevision?`Версия ${policyRevision}`:'Ещё не выдана',policyRevision?'info':'neutral');
 inventoryBadge('inventory-report','Отчёт ещё не получен');
 const meta=$('inventory-meta');meta.replaceChildren();
 inventoryPair(meta,'Устройство',device);inventoryPair(meta,'Владелец',owner);
 inventoryPair(meta,'Желаемая версия',String(revision));inventoryPair(meta,'Хэш желаемой конфигурации',hash||'-');
 inventoryPair(meta,'Версия выданной политики',String(policyRevision));
 if(view.publicationSource!==undefined){
  const labels={not_issued:'Политика ещё не выдана',unlinked:'Источник не зафиксирован',matches_desired:'Соответствует желаемой',different_revision:'Выдана из другой ревизии'};
  if(typeof view.publicationSource!=='string'||!Object.hasOwn(labels,view.publicationSource))throw Error('invalid');
  inventoryPair(meta,'Источник выданной политики',labels[view.publicationSource]);
 }
 const report=view.activation,timing=view.reportTiming;
 if(Object.hasOwn(view,'reportTiming')&&(
  !closedObject(timing,['observedAtMs','validUntilMs'])||report?.state!=='reported'||
  !Number.isSafeInteger(timing.observedAtMs)||timing.observedAtMs<1||
  !Number.isSafeInteger(timing.validUntilMs)||timing.validUntilMs<=timing.observedAtMs
 ))throw Error('invalid');
 if(report){
  if(!['not_issued','awaiting_report','reported','historical'].includes(report.state))throw Error('invalid');
  if(['reported','historical'].includes(report.state)){
   if(!Object.hasOwn(deviceOutcomes,report.outcome)||!Number.isSafeInteger(report.policyRevision)||report.policyRevision<1||!Number.isSafeInteger(report.activePolicyRevision)||report.activePolicyRevision<0||!Number.isSafeInteger(report.receivedAtMs)||report.receivedAtMs<1)throw Error('invalid');
   if(!consistentActivation(report)||report.state==='reported'&&report.policyRevision!==policyRevision)throw Error('invalid');
   const result=policyReportResult(report);
   const historical=historicalPolicyReport(policyRevision,report);
   const snapshot=timing&&laterPolicySnapshot(report,timing.observedAtMs);
   const summary=snapshot||(report.state==='historical'?historical:timing?result:result+' · при загрузке карточки');
   const tone=snapshot?'neutral':report.state==='historical'?'warning':{committed:'success',degraded:'warning',rolled_back:'danger'}[report.outcome];
   inventoryBadge('inventory-report',summary,tone);
   const time=$('inventory-report-time');
   time.dateTime=inventoryDate(report.receivedAtMs);
   time.textContent=new Intl.DateTimeFormat('ru',{
    year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',timeZoneName:'short',
   }).format(report.receivedAtMs);
   time.hidden=false;
   const detail=inventoryPair(meta,'Отчёт устройства',summary);
   if(timing&&!snapshot){
    watchCardExpiry(startMono,startWall,timing.validUntilMs-timing.observedAtMs,()=>{
     inventoryBadge('inventory-report',historical,'warning');
     detail.textContent=historical;
    });
   }
   inventoryPair(meta,'Активная политика на момент отчёта',report.activePolicyRevision?String(report.activePolicyRevision):'Нет');
   inventoryPair(meta,'Получен',inventoryDate(report.receivedAtMs));
  }else{
   const label=report.state==='not_issued'?'Политика ещё не выдана':'Ожидаем результат применения';
   inventoryBadge('inventory-report',label,report.state==='not_issued'?'neutral':'info');
   inventoryPair(meta,'Отчёт устройства',label);
  }
 }
  showDesiredApplication(view,startMono,startWall,publication);
  if(assigned){inventoryPair(meta,'Режим сети',view.mode);if(view.approvalUntilMs>0)inventoryPair(meta,'Подтверждение действительно до',inventoryDate(view.approvalUntilMs));}
 const layerList=$('inventory-layers');layerList.replaceChildren();
 for(const layer of layers){
  if(!layer||typeof layer!=='object'||Array.isArray(layer)||typeof layer.id!=='string'||typeof layer.kind!=='string'||!Number.isSafeInteger(layer.priority)||!Number.isSafeInteger(layer.revision)||layer.revision<1||layer.changes!=null&&!Array.isArray(layer.changes)||layer.permissions!=null&&!Array.isArray(layer.permissions))throw Error('invalid');
  textItem(layerList,`${layer.kind} · ${layer.id} · приоритет ${layer.priority} · версия ${layer.revision} · изменений ${layer.changes?.length||0} · разрешений ${layer.permissions?.length||0}`);
 }
 if(!layerList.children.length)textItem(layerList,'Наследованные слои отсутствуют.');
 const documentNode=$('inventory-effective');
 if(effective){if(effective.document===undefined)throw Error('invalid');documentNode.textContent=JSON.stringify(effective.document,null,2);}else documentNode.textContent='Настройки из управляемых слоёв отсутствуют.';
 const issued=view.issuedSettings;
 if(issued!=null){
  if(typeof issued!=='object'||Array.isArray(issued)||issued.revision!==policyRevision||!Array.isArray(issued.outbounds)||!issued.outbounds.length)throw Error('invalid');
  if(supportedPolicyAlgorithms.has(issued.algorithmRevision)){
   const algorithm=$('inventory-issued-algorithm');
   algorithm.textContent='Алгоритм '+issued.algorithmRevision+issuedProgramSuffix(issued);
   algorithm.hidden=false;
  }
  showIssuedPaths(issued);
  $('inventory-issued-settings').hidden=false;
 }
 showDecisionPause(meta,view,startMono,startWall);
 if(state==='unassigned'&&policyRevision>0){
  const note=$('inventory-assignment-note');
  note.textContent=`Сервер выдал политику версии ${policyRevision}.`+(issued?' Подробнее в разделе «Настройки выданной политики».':'');
  note.hidden=false;
 }
 const fieldList=$('inventory-fields');fieldList.replaceChildren();
 const origins=effective&&effective.fields;
 if(origins!==undefined&&origins!==null&&(typeof origins!=='object'||Array.isArray(origins)))throw Error('invalid');
 if(origins)for(const path of Object.keys(origins)){
  const origin=origins[path];if(!inventoryOrigin(origin))throw Error('invalid');
  textItem(fieldList,`${path} ← ${origin.kind} · ${origin.layerId} · версия ${origin.revision}`);
 }
 if(!fieldList.children.length)textItem(fieldList,'Источники полей не возвращены.');
 const restrictionList=$('inventory-restrictions');restrictionList.replaceChildren();
 const restrictions=effective&&effective.restrictions;
 if(restrictions!==undefined&&restrictions!==null&&!Array.isArray(restrictions))throw Error('invalid');
 for(const restriction of restrictions||[]){
  const permission=restriction&&restriction.permission,origin=restriction&&restriction.origin;
  if(!permission||typeof permission!=='object'||Array.isArray(permission)||typeof permission.path!=='string'||typeof permission.mode!=='string'||!inventoryOrigin(origin))throw Error('invalid');
  let text=`${permission.path} · режим ${permission.mode}`;
  if(Array.isArray(permission.choices))text+=` · вариантов ${permission.choices.length}`;
  if(Number.isSafeInteger(permission.minimum))text+=` · минимум ${permission.minimum}`;
  if(Number.isSafeInteger(permission.maximum))text+=` · максимум ${permission.maximum}`;
  text+=` · источник ${origin.kind} · ${origin.layerId} · версия ${origin.revision}`;
  textItem(restrictionList,text);
 }
 if(!restrictionList.children.length)textItem(restrictionList,'Ограничения не возвращены.');
 $('inventory-view').hidden=false;
}
function userSearchControls(){
 const blocked=busy||!authenticated||!!pending,query=$('user-search').value;
 const valid=!query||userPrefix.test(query);
 $('user-search').disabled=blocked;
 $('user-search').setAttribute('aria-invalid',String(!valid));
 $('search-users').disabled=blocked||!!userRead||!valid;
 $('cancel-users').hidden=!userRead;
 $('more-users').hidden=!usersNext;
 $('more-users').disabled=blocked||!!userRead||!usersNext;
 $('clear-device-owner').disabled=blocked||!deviceOwner;
 for(const button of $('user-rows').querySelectorAll('button'))button.disabled=blocked||!!userRead;
}
function clearUserLookup(close=false){
 const prior=userRead;userRead=null;prior?.controller.abort();
 usersNext='';
 $('user-rows').replaceChildren();$('user-rows').hidden=true;
 $('users-status').textContent='';
 if(close){$('user-picker').open=false;$('user-search').value='';}
 userSearchControls();
}
function setDeviceOwner(owner){
 if(owner!==''&&!ownerId(owner))throw Error('invalid');
 if(owner!==deviceOwner)clearSourceReplacement();
 deviceOwner=owner;
 $('invite-owner').dataset.selectedOwner=owner;
 $('device-owner-scope').hidden=!owner;
 $('device-owner-label').textContent=owner?'Устройства пользователя '+owner:'';
 $('search-devices-label').textContent=owner?'Найти по началу ID у пользователя':'Найти по началу ID во всей базе';
}
function clearDeviceSelection(){
 clearInventory();clearDraftInventory();
 $('inventory-device').value='';$('inventory-status').textContent='';
 if(linkedDevice())history.replaceState(null,'','/#inventory-title');
}
async function selectDeviceOwner(owner){
 if(!authenticated||pending)return;
 clearUserLookup(true);
 clearDeviceSelection();
 setDeviceOwner(owner);
 // A different owner starts with a fresh first page. Keep per-tab favorites,
 // including those outside this owner's results, but reset the visible filters.
 $('device-search').value='';$('device-filter').value='all';$('device-favorites-only').checked=false;
 const here=inventoryVisit();
 await loadDevices(false,'');
 if(here()&&deviceOwner===owner&&$('devices-disclosure').open){
  (owner?$('device-owner-label'):$('devices-disclosure').querySelector('summary')).focus();
 }
}
async function loadUsers(more=false){
 const prefix=$('user-search').value,after=more?usersNext:'';
 if(busy||!authenticated||pending||userRead||!$('user-picker').open||!$('devices-disclosure').open||
    prefix&&!userPrefix.test(prefix)||more&&!ownerId(after))return;
 const here=inventoryVisit();
 if(!here())return;
 clearUserLookup();
 const read={controller:new AbortController(),session:sessionEpoch};
 userRead=read;userSearchControls();
 $('users-status').textContent='Ищем пользователей…';
 const current=()=>userRead===read&&authenticated&&read.session===sessionEpoch&&here()&&
  $('user-picker').open&&$('devices-disclosure').open&&$('user-search').value===prefix;
 try{
  const page=await action('configuration.users.list',prefix?{after,prefix}:{after},read.controller.signal);
  if(!current())return;
  if(!closedObject(page,['users','next','observedAtMs'])||!Array.isArray(page.users)||page.users.length>32||
     typeof page.next!=='string'||!Number.isSafeInteger(page.observedAtMs)||page.observedAtMs<1)throw Error('invalid_reply');
  let previous=after;
  for(const row of page.users){
   if(!closedObject(row,['owner'])||!ownerId(row.owner)||row.owner<=previous||
      !row.owner.toLowerCase().startsWith(prefix.toLowerCase()))throw Error('invalid_reply');
   previous=row.owner;
  }
  if(page.next&&(page.users.length!==32||page.next!==previous))throw Error('invalid_reply');
  const list=$('user-rows'),fragment=document.createDocumentFragment();
  for(const {owner} of page.users){
   const item=document.createElement('li'),button=actionButton();
   button.textContent=owner;
   button.setAttribute('aria-label','Показать устройства пользователя '+owner);
   button.onclick=()=>{
    if(!authenticated||pending||busy||userRead||!list.contains(button)||!$('user-picker').open||
       !$('devices-disclosure').open||$('user-search').value!==prefix)return;
    void work(()=>selectDeviceOwner(owner));
   };
   item.append(button);fragment.append(item);
  }
  list.replaceChildren(fragment);list.hidden=!page.users.length;
  usersNext=page.next;
  $('users-status').textContent=page.users.length?
   'Пользователей на странице: '+page.users.length+'. Выберите ID, чтобы открыть устройства.':
   'Доступных пользователей не найдено.';
  if(more&&current())(list.querySelector('button')||$('user-search')).focus();
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){
    status(error.message==='login'?'Сессия завершена. Войдите снова.':'Доступ отозван или недостаточно прав.','danger');
    controls();
   }
   return;
  }
  $('users-status').textContent=error.message==='invalid_reply'?'Сервер вернул некорректный список. Пользователи скрыты.':
   error.message==='reauth'?'Подтвердите вход и повторите поиск.':'Поиск пользователей недоступен. Повторите попытку.';
  if(error.message==='reauth')controls();
 }finally{
  if(userRead===read){userRead=null;userSearchControls();}
 }
}
function clearDevices(dropPreferences=false){
 devicesEpoch++;clearTimeout(reportExpiryTimer);reportExpiries.clear();
 clearBuildComparison();
 buildTargets=[];
 $('build-incidents').hidden=true;$('build-incidents').open=false;
 $('build-incidents-scope').textContent='';
 $('policy-incidents').hidden=true;$('policy-incidents').open=false;
 $('policy-incidents-title').textContent='Применение политик';$('policy-incidents-scope').textContent='';$('policy-incidents-rows').replaceChildren();
 devicesNext='';deviceIds=new Set();$('device-rows').replaceChildren();$('devices-status').textContent='';$('devices-region').hidden=true;$('more-devices').hidden=true;
 if(dropPreferences){
  devicePrefix='';
  $('device-filters').hidden=true;
  $('clear-device-prefix').hidden=true;
  deviceFavorites.clear();
  $('device-search').value='';
  $('device-filter').value='all';
  $('device-favorites-only').checked=false;
 }
}
function deviceSearchControls(){
 userSearchControls();
 const query=$('device-search').value.trim(),blocked=busy||!authenticated||!!pending;
 $('build-incidents-load').disabled=blocked||!buildTargets.length||buildTargets.length>buildComparisonLimit;
 $('search-all-devices').disabled=blocked||!deviceID.test(query)||query.toLowerCase()===devicePrefix.toLowerCase();
 $('clear-device-prefix').hidden=!devicePrefix;
 $('clear-device-prefix').disabled=blocked;
}
function renderPolicyIncidents(groups,unissued){
 const panel=$('policy-incidents'),body=$('policy-incidents-rows');
 body.replaceChildren();
 let issued=0,observed=0,affected=0;
 const rows=document.createDocumentFragment();
 const groupOrder=panel.open?[...groups].sort(([a],[b])=>b-a):groups;
 for(const [version,counts] of groupOrder){
  issued+=counts.total;observed+=counts.current;affected+=counts.affected;
  if(!panel.open)continue;
  const tr=document.createElement('tr'),heading=document.createElement('th');
  heading.scope='row';heading.textContent=String(version);tr.append(heading);
  for(const value of [counts.total,counts.current,counts.current?counts.affected:'Нет данных',counts.historical,counts.waiting,counts.snapshot]){
   const cell=document.createElement('td');cell.textContent=String(value);tr.append(cell);
  }
  rows.append(tr);
 }
 body.append(rows);panel.hidden=issued+unissued===0;
 $('policy-incidents-title').textContent=observed?
  `Проблемы применения: ${affected} из ${observed} устройств с актуальным отчётом`:
  'Применение политик: актуальных отчётов нет';
 $('policy-incidents-scope').textContent=`Среди загруженных устройств в выборке: ${issued+unissued}. Выдана политика: ${issued}. Без выданной политики: ${unissued}.`;
}
function clearBuildComparison(){
 clearTimeout(buildExpiryTimer);
 buildComparison?.controller.abort();
 buildComparison=null;
 for(const name of ['build','revision']){
  $(name+'-incidents-status').textContent='';
  $(name+'-incidents-view').hidden=true;
  $(name+'-incidents-rows').replaceChildren();
 }
}
function setBuildScope(targets,mode){
 if(targets.length!==buildTargets.length||targets.some(({id,issued},index)=>
  id!==buildTargets[index].id||issued!==buildTargets[index].issued))clearBuildComparison();
 buildTargets=targets;
 $('build-incidents').hidden=!targets.length;
 // Application trouble is an outcome filter. Keep the same baseline as the policy table.
 const scope=mode==='attention'?' Фильтр проблем применения не сужает выборку.':'';
 const limit=targets.length>buildComparisonLimit?
  ` Уточните поиск или выберите избранное, чтобы осталось до ${buildComparisonLimit} устройств.`:'';
 $('build-incidents-scope').textContent=`В выборке из загруженного списка: ${targets.length}.${scope}${limit}`;
}
function vpnComparisonGroup(groups,key){
 const group=groups.get(key)??{total:0,known:0,affected:0,offline:0,unknown:0,stale:0,different:0,unversioned:0,missing:0};
 groups.set(key,group);
 group.total++;
 return group;
}
function countVpnPhase(group,phase){
 if(phase==='unknown'){group.unknown++;return;}
 group.known++;
 if(phase==='blocked'||phase==='recovering')group.affected++;
 if(phase==='no_network')group.offline++;
}
function renderVpnGroups(name,groups){
 const rows=document.createDocumentFragment();
 let known=0,affected=0;
 for(const [key,group] of [...groups].sort(([a],[b])=>b-a)){
  const row=document.createElement('tr'),heading=document.createElement('th');
  heading.scope='row';heading.textContent=key?String(key):'Нет выдачи';row.append(heading);
  known+=group.known;affected+=group.affected;
  const values=[group.total,group.known,group.known?group.affected:'Нет данных',group.known?group.offline:'Нет данных',group.unknown];
  if(name==='revision')values.push(group.different,group.unversioned);
  values.push(group.stale);
  if(name==='revision')values.push(group.missing);
  for(const value of values){
   const cell=document.createElement('td');cell.textContent=String(value);row.append(cell);
  }
  rows.append(row);
 }
 $(name+'-incidents-rows').replaceChildren(rows);
 $(name+'-incidents-view').hidden=!groups.size;
 return {known,summary:known?`Блокировка или восстановление VPN: ${affected} из ${known} устройств с известным статусом.`:''};
}
function renderBuildComparison(){
 clearTimeout(buildExpiryTimer);
 if(!buildComparison?.complete)return;
 const builds=new Map(),revisions=new Map();
 let next=Infinity,missing=0,stale=0;
 for(const sample of buildComparison.samples){
  // Every selected device has an inventory row, even when its build is unknown.
  const revision=vpnComparisonGroup(revisions,sample.issued);
  if(sample.missing){missing++;revision.missing++;continue;}
  const build=vpnComparisonGroup(builds,sample.build);
  const remaining=Math.min(sample.mono-performance.now(),sample.wall-Date.now());
  if(sample.expired||remaining<=0){
   sample.expired=true;
   stale++;build.stale++;revision.stale++;
   continue;
  }
  next=Math.min(next,remaining);
  countVpnPhase(build,sample.phase);
  // An ordinal belongs to one device. Never assign a different issue's phase to this one.
  if(!sample.revision)revision.unversioned++;
  else if(sample.revision!==sample.issued)revision.different++;
  else countVpnPhase(revision,sample.phase);
 }
 const build=renderVpnGroups('build',builds),revision=renderVpnGroups('revision',revisions);
 const summary=build.summary||'Актуальных данных о состоянии VPN нет.';
 $('build-incidents-status').textContent=`${summary} Устаревших отчётов: ${stale}. Без отчёта: ${missing}.`;
 const unissued=revisions.get(0)?.total??0,eligible=buildComparison.samples.length-unissued;
 const coverage=eligible?`Охват по выданным политикам: ${revision.known} из ${eligible}. ${revision.summary||'Нет свежих отчётов с совпадающим номером и известным статусом.'}`:'В выборке нет устройств с выданной политикой.';
 $('revision-incidents-status').textContent=`${coverage} Без выдачи в списке: ${unissued}.`;
 if(Number.isFinite(next)&&!document.hidden)buildExpiryTimer=setTimeout(renderBuildComparison,Math.max(1,Math.ceil(next)));
}
async function compareBuilds(){
 const targets=buildTargets;
 if(!authenticated||pending||!targets.length||targets.length>buildComparisonLimit||!$('build-incidents').open)return;
 clearBuildComparison();
 const owner={controller:new AbortController(),samples:[],complete:false};
 buildComparison=owner;
 const statusNode=$('build-incidents-status');
 // One audited read at a time, with one shared time budget for the whole sample.
 const deadline=setTimeout(()=>owner.controller.abort(),15000);
 try{
  for(const {id,issued} of targets){
   statusNode.textContent=`Получаем отчёт ${owner.samples.length+1} из ${targets.length}…`;
   const mono=performance.now(),wall=Date.now();
   const view=await action('configuration.runtime.get',{id},owner.controller.signal);
   if(buildComparison!==owner||!authenticated)return;
   if(owner.controller.signal.aborted)throw Error('timeout');
   const checked=checkedRuntime(view,id);
   if(checked&&checked.report.version!==1)throw Error('invalid');
   owner.samples.push(checked?{
    issued,revision:checked.report.policyRevision,build:checked.report.build,phase:checked.report.phase,
    mono:mono+checked.remaining,wall:wall+checked.remaining,expired:checked.remaining===0
   }:{issued,missing:true});
  }
  owner.complete=true;
  renderBuildComparison();
 }catch(error){
  if(error.message==='reauth')clearBuildComparison();
  if(['login','denied','reauth'].includes(error.message))throw error;
  if(buildComparison!==owner)return;
  clearBuildComparison();
  statusNode.textContent=error.message==='invalid'?'Получен некорректный отчёт. Сравнение отменено.':
   'Не удалось получить всю выборку. Попробуйте ещё раз или уточните поиск.';
 }finally{clearTimeout(deadline);}
}
function filterDevices(){
 // Recheck both clocks even if a sleeping tab delayed the expiry timer.
 updateDeviceReportAges();
 const query=$('device-search').value.trim().toLowerCase(),mode=$('device-filter').value;
 const favoritesOnly=$('device-favorites-only').checked;
 const focused=document.activeElement?.closest('#device-rows tr');
 const regionFocused=document.activeElement===$('devices-region');
 const targets=[];
 const policyGroups=new Map();let unissued=0,visible=0;
 for(const row of $('device-rows').children){
  const id=row.dataset.id;
  const inScope=id.toLowerCase().includes(query)&&(!favoritesOnly||deviceFavorites.has(id));
  row.hidden=!inScope||mode==='attention'&&row.dataset.attention!=='true';
  if(inScope){
   const version=Number(row.dataset.policyRevision);
   targets.push({id,issued:version});
   if(!version)unissued++;
   else{
    const counts=policyGroups.get(version)??{total:0,current:0,affected:0,historical:0,waiting:0,snapshot:0};
    counts.total++;
    if(row.dataset.reportState==='reported'){
     counts.current++;if(row.dataset.attention==='true')counts.affected++;
    }else if(row.dataset.reportState==='historical')counts.historical++;
    else if(row.dataset.reportState==='snapshot')counts.snapshot++;
    else counts.waiting++;
    policyGroups.set(version,counts);
   }
  }
  if(!row.hidden)visible++;
 }
 renderPolicyIncidents(policyGroups,unissued);
 setBuildScope(targets,mode);
 $('devices-region').hidden=visible===0;
 $('device-filters').hidden=!deviceIds.size&&!devicePrefix&&!deviceOwner;
 deviceSearchControls();
 if(!deviceIds.size&&devicePrefix){
  $('devices-status').textContent=`Доступных устройств с началом ID «${devicePrefix}» нет.`;
 }else if(!deviceIds.size){
  $('devices-status').textContent=deviceOwner?'У пользователя нет доступных устройств.':'Доступных устройств нет. Проверьте назначение и срок доступа.';
 }else if(!query&&mode==='all'&&!favoritesOnly){
  $('devices-status').textContent=`Загружено устройств: ${deviceIds.size}.`;
 }else{
  $('devices-status').textContent=`Найдено среди загруженных: ${visible} из ${deviceIds.size}.`+(devicesNext?' Можно загрузить ещё.':'');
 }
 if(mode==='attention'&&deviceIds.size)$('devices-status').textContent+=' Учитываются только актуальные отчёты.';
 if(!document.hidden&&(focused?.hidden||regionFocused&&!visible)){
  $(focused&&favoritesOnly&&!deviceFavorites.has(focused.dataset.id)?'device-favorites-only':'device-filter').focus();
 }
 if(devicePrefix&&deviceIds.size)$('devices-status').textContent+=` В базе выбран префикс «${devicePrefix}».`;
}
function favoriteButton(id){
 const button=actionButton();
 button.type='button';
 button.setAttribute('aria-label',`Избранное для ${id}`);
 const update=()=>{
  const saved=deviceFavorites.has(id);
  button.textContent=saved?'В избранном':'В избранное';
  button.setAttribute('aria-pressed',String(saved));
 };
 button.onclick=()=>{
  if(!authenticated||busy||pending||!deviceIds.has(id))return;
  if(deviceFavorites.has(id))deviceFavorites.delete(id);else deviceFavorites.add(id);
  update();filterDevices();
 };
 update();
 return button;
}
const deviceReportStates={not_issued:'Политика не выдана',awaiting_report:'Ожидается отчёт',historical:'Архивный отчёт',reported:'Отчёт о выданной политике'};
const deviceOutcomes={committed:'Применена',degraded:'Применена с ограничениями',rolled_back:'Откат'};
const closedObject=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).every(k=>keys.includes(k));
const safeRevision=v=>Number.isSafeInteger(v)&&v>=0;
// Both clocks are anchored before the request. A slow reply or a sleeping tab
// must not grant a new lease. Once expired, a row stays historical until reload.
function expireDeviceReports(){
 if(reportExpiries.size)filterDevices();
}
function updateDeviceReportAges(){
 clearTimeout(reportExpiryTimer);
 let next=Infinity;
 for(const [tr,receipt] of reportExpiries){
  const remaining=Math.min(receipt.mono-performance.now(),receipt.wall-Date.now());
  if(remaining>0){next=Math.min(next,remaining);continue;}
  tr.cells[3].textContent=receipt.historical;
  tr.dataset.attention='false';tr.dataset.reportState='historical';reportExpiries.delete(tr);
 }
 if(Number.isFinite(next)&&!document.hidden)reportExpiryTimer=setTimeout(expireDeviceReports,Math.min(2147483647,Math.max(1,Math.ceil(next))));
}
async function loadDevices(more=false,prefix=devicePrefix){
 const owner=deviceOwner;
 if(owner&&!ownerId(owner)||prefix&&!deviceID.test(prefix))throw Error('invalid');
 clearBuildComparison();
 const after=more?devicesNext:'';
 if(more&&!after)throw Error('invalid');
 if(!more){
  if(owner&&$('inventory-device').value)clearDeviceSelection();
  clearDevices();devicePrefix=prefix;
 }
 const epoch=devicesEpoch;
 $('devices-disclosure').open=true;
 $('devices-status').textContent='Загружаем устройства…';
 try{
  const payload=prefix?{after,prefix}:{after};
  if(owner)payload.owner=owner;
  const startMono=performance.now(),startWall=Date.now();
  let page;
  try{page=await action('configuration.devices.list',{...payload,includeReportExpiry:true});}
  catch(error){
   // Only the original unfiltered-by-owner protocol has a legacy variant.
   if(owner||error.message!=='invalid'||epoch!==devicesEpoch||!authenticated)throw error;
   page=await action('configuration.devices.list',payload);
  }
  if(epoch!==devicesEpoch||deviceOwner!==owner||!authenticated)return;
  if(!closedObject(page,['devices','next','observedAtMs','reportExpiry'])||Object.hasOwn(page,'reportExpiry')&&page.reportExpiry!==true||!Array.isArray(page.devices)||page.devices.length>32||typeof page.next!=='string'||page.next&&!deviceID.test(page.next)||!Number.isSafeInteger(page.observedAtMs)||page.observedAtMs<1)throw Error('invalid');
  const seen=more?new Set(deviceIds):new Set();let previous=after;
  for(const row of page.devices){
   if(!closedObject(row,['device','policyRevision','desiredRevision','report','reportValidUntilMs'])||typeof row.device!=='string'||!deviceID.test(row.device)||row.device<=previous||seen.has(row.device)||!safeRevision(row.policyRevision)||!safeRevision(row.desiredRevision))throw Error('invalid');
   const report=row.report;
   if(!closedObject(report,['state','policyRevision','outcome','activePolicyRevision','receivedAtMs'])||!Object.hasOwn(deviceReportStates,report.state)||!safeRevision(report.activePolicyRevision)||!safeRevision(report.policyRevision??0)||!safeRevision(report.receivedAtMs??0))throw Error('invalid');
   if(['historical','reported'].includes(report.state)){
    if(!Object.hasOwn(deviceOutcomes,report.outcome)||!report.policyRevision||!report.receivedAtMs||!consistentActivation(report)||report.state==='reported'&&report.policyRevision!==row.policyRevision)throw Error('invalid');
   }else if(report.policyRevision||report.outcome||report.receivedAtMs||report.activePolicyRevision||report.state==='not_issued'&&row.policyRevision!==0||report.state==='awaiting_report'&&row.policyRevision===0)throw Error('invalid');
   if(page.reportExpiry===true&&report.state==='reported'){
    if(!Number.isSafeInteger(row.reportValidUntilMs)||row.reportValidUntilMs<=page.observedAtMs)throw Error('invalid');
   }else if(Object.hasOwn(row,'reportValidUntilMs'))throw Error('invalid');
   if(prefix&&!row.device.toLowerCase().startsWith(prefix.toLowerCase()))throw Error('invalid');
   previous=row.device;seen.add(row.device);
  }
  if(page.next&&(page.devices.length!==32||page.next!==previous))throw Error('invalid');
  // Validate the complete page before exposing any row or attaching actions.
  const fragment=document.createDocumentFragment();
  for(const row of page.devices){
   const tr=document.createElement('tr'),cell=document.createElement('td'),open=actionButton();
   open.type='button';open.textContent=row.device;open.setAttribute('aria-label',`Открыть устройство ${row.device}`);
   open.onclick=()=>work(async()=>{
    if(!authenticated||pending||epoch!==devicesEpoch||owner!==deviceOwner||!deviceIds.has(row.device))return;
    const field=$('inventory-device');
    if(field.value.trim()!==row.device)clearDraftInventory();
    field.value=row.device;
    // Remove an obsolete deep link without storing the newly selected device in history.
    if(linkedDevice()&&linkedDevice()!==row.device)history.replaceState(null,'','/#inventory-title');
    await loadInventory(true);
   });
   cell.append(open,favoriteButton(row.device));tr.append(cell);
   tr.dataset.id=row.device;
   tr.dataset.policyRevision=String(row.policyRevision);
   const report=row.report,late=laterPolicySnapshot(report,page.observedAtMs);
   const legacy=report.state==='reported'&&!page.reportExpiry;
   tr.dataset.reportState=late||legacy?'snapshot':report.state;
   tr.dataset.attention=String(tr.dataset.reportState==='reported'&&['degraded','rolled_back'].includes(report.outcome));
   const snapshot=legacy&&!late?' · при загрузке '+inventoryDate(page.observedAtMs):'';
   const label=late||(report.state==='historical'?historicalPolicyReport(row.policyRevision,report):
    report.state==='reported'?`${deviceReportStates.reported} ${report.policyRevision} · ${deviceOutcomes[report.outcome]}${rollbackDetail(report)}${snapshot}`:deviceReportStates[report.state]);
   for(const value of [row.desiredRevision?String(row.desiredRevision):'Слои не назначены',row.policyRevision?String(row.policyRevision):'Не выдана',label,report.receivedAtMs?inventoryDate(report.receivedAtMs):'—']){const td=document.createElement('td');td.textContent=value;tr.append(td);}
   if(tr.dataset.reportState==='reported'){
    const duration=row.reportValidUntilMs-page.observedAtMs;
    reportExpiries.set(tr,{mono:startMono+duration,wall:startWall+duration,historical:historicalPolicyReport(row.policyRevision,report)});
   }
   fragment.append(tr);
  }
  if(!more)$('device-rows').replaceChildren();$('device-rows').append(fragment);
  deviceIds=seen;devicesNext=page.next;$('more-devices').hidden=!devicesNext;
  // Absence from one owner's page says nothing about favorites belonging to others.
  if(!devicesNext&&!owner){
   const searchedPrefix=prefix.toLowerCase();
   for(const id of deviceFavorites){
    if(id.toLowerCase().startsWith(searchedPrefix)&&!seen.has(id))deviceFavorites.delete(id);
   }
  }
  filterDevices();
 }catch(error){
  if(epoch!==devicesEpoch||owner!==deviceOwner||!authenticated){if(['login','denied'].includes(error.message))throw error;return;}
  clearDevices(!owner);
  if(owner){
   clearDeviceSelection();
   $('devices-status').textContent='Не удалось получить устройства пользователя. Фильтр сохранён. Обновите список или сбросьте фильтр.';
  }else $('devices-status').textContent=error.message==='invalid'?'Сервер вернул некорректный список. Устройства скрыты.':'Список устройств недоступен. Можно открыть карточку по ID.';
  if(['login','denied'].includes(error.message))throw error;
 }
}
function historicalFields(view, expected, device, owner) {
 if(view?.historical!==true||view.device!==device||view.owner!==owner||view.revision!==expected.revision||
    view.hash!==expected.hash||!Number.isSafeInteger(view.currentRevision)||view.currentRevision<view.revision||
    !['assigned','expired'].includes(view.state)||!Object.hasOwn(networkModeLabels,view.mode)||
    !Number.isSafeInteger(view.approvalUntilMs)||view.approvalUntilMs<1)throw Error('invalid');
 const value=view.effective;
 const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
 if(!object(value?.document)||!object(value.fields)||!Array.isArray(value.restrictions??[]))throw Error('invalid');
 const validPath=p=>typeof p==='string'&&p.length<=512&&/^([/][A-Za-z][A-Za-z0-9_-]{0,63}){1,16}$/.test(p);
 const fields=new Map([['Режим сети',view.mode],['Срок назначения',view.approvalUntilMs]]);
 for(const [path,origin] of Object.entries(value.fields)){
  if(!validPath(path)||!inventoryOrigin(origin))throw Error('invalid');
  let setting=value.document;
  for(const part of path.slice(1).split('/')){
   if(!object(setting)||!Object.hasOwn(setting,part))throw Error('invalid');
   setting=setting[part];
  }
  fields.set(path,{setting,origin});
 }
 for(const row of value.restrictions??[]){
  const path=row?.permission?.path;
  if(!validPath(path)||!inventoryOrigin(row.origin))throw Error('invalid');
  const key='Ограничения '+path;
  fields.set(key,[...(fields.get(key)??[]),row]);
 }
 return fields;
}
const diagnosticDurations=new Set([60,300,600,900]);
const diagnosticCounterNames=['lifecycle','recovery','network','dns','transport','engine','engine_failure'];
const diagnosticResultRetentionMs=24*60*60*1000;
const diagnosticStates={
 none:'Для устройства нет запроса.',
 requested:'Запрос создан. Сбор данных не подтверждён.',
 expired:'Срок запроса истёк.',
 canceled:'Запрос отменён.',
};
function diagnosticWindowControls(){
 const blocked=!authenticated||busy||!!pending||!layerInventory||!!diagnosticRequest;
 $('diagnostic-window-read').disabled=blocked;
 const createBlocked=blocked||!!diagnosticRetry||diagnosticWindow?.state==='requested';
 $('diagnostic-window-duration').disabled=createBlocked;
 $('diagnostic-window-create').disabled=createBlocked;
 $('diagnostic-window-cancel').hidden=diagnosticWindow?.state!=='requested';
 $('diagnostic-window-cancel').disabled=blocked||!!diagnosticRetry||diagnosticWindow?.state!=='requested';
 $('diagnostic-window-retry').hidden=!diagnosticRetry;
 $('diagnostic-window-retry').disabled=blocked||!diagnosticRetry;
 const resultAvailable=!!diagnosticWindow?.windowId&&['requested','expired'].includes(diagnosticWindow.state);
 $('diagnostic-window-result-load').hidden=!resultAvailable;
 $('diagnostic-window-result-load').disabled=blocked||!resultAvailable||!!diagnosticResultRequest||!!diagnosticRetry;
}
const supportStatusID=/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const supportStatusDevice=/^[A-Za-z0-9_-]{8,64}$/;
const supportStatusDurations=new Set([60,300,600,900]);
const supportStatusStates={
 requested:'Запрос создан. Снимок ещё не принят.',
 completed:'Снимок принят сервером.',
 canceled:'Запрос отменён.',
 expired:'Срок запроса истёк.',
};
const supportStatusPhases={
 off:'Выключен',starting:'Подключался',online:'Работал',recovering:'Восстанавливался',
 no_network:'Ожидал сеть',blocked:'Доступ ограничен',unknown:'Неизвестно',
};
const supportStatusNetworks={none:'Нет сети',wifi:'Wi-Fi',cellular:'Мобильная сеть',unknown:'Неизвестно'};
const supportStatusTimeFields=['requested-at','expires-at','captured-after','captured-before','accepted-at'];
const supportStatusMutation=kind=>kind==='request'||kind==='cancel';
function foregroundSupportDevice(enabled){
 const visible=!$('inventory-title').closest('.workspace-page').hidden&&!$('inventory-view').hidden;
 const device=layerInventory?.device;
 return enabled&&authenticated&&visible&&typeof device==='string'&&supportStatusDevice.test(device)&&
  $('inventory-device').value.trim()===device?layerInventory:null;
}
function supportStatusSelection(){return foregroundSupportDevice(supportStatusActions);}
function supportStatusControls(){
 const selected=supportStatusSelection();
 const blocked=!selected||busy||!!pending||!!supportStatusRequest;
 const frozen=!!supportStatusRetry;
 const command=$('device-support-status-command').value.trim();
 const addressed=supportStatusID.test(command);
 const terminal=addressed&&supportStatusTerminal===command;
 $('device-support-status').hidden=!selected;
 $('device-support-status-device').textContent=selected?.device??'';
 for(const field of ['duration','request-confirm','command'])$('device-support-status-'+field).disabled=blocked||frozen;
 $('device-support-status-cancel-confirm').disabled=blocked||frozen||!addressed||terminal;
 $('device-support-status-request').disabled=blocked||frozen||!$('device-support-status-request-confirm').checked;
 for(const kind of ['get','result-read'])$('device-support-status-'+kind).disabled=blocked||frozen||!addressed;
 $('device-support-status-cancel').disabled=blocked||frozen||!addressed||terminal||!$('device-support-status-cancel-confirm').checked;
 $('device-support-status-retry').hidden=!frozen;
 $('device-support-status-retry').disabled=blocked||!frozen;
}
function clearSupportStatusReview(){
 supportStatusTerminal='';
 for(const id of ['metadata','result'])$('device-support-status-'+id).hidden=true;
 for(const id of ['state','result-facts'])$('device-support-status-'+id).replaceChildren();
 for(const id of supportStatusTimeFields){
  const time=$('device-support-status-'+id);time.textContent='';time.removeAttribute('datetime');
 }
}
function resetSupportStatusRead(){
 const prior=supportStatusRequest;supportStatusRequest=null;prior?.controller.abort();
 clearSupportStatusReview();
 return prior?.operation;
}
function clearSupportStatus(){
 resetSupportStatusRead();supportStatusRetry=null;
 $('device-support-status').open=false;
 $('device-support-status-notice').textContent='';
 $('device-support-status-command').value='';
 $('device-support-status-duration').value='300';
 for(const id of ['request-confirm','cancel-confirm'])$('device-support-status-'+id).checked=false;
 supportStatusControls();
}
function supportStatusTimestamp(value){
 return Number.isSafeInteger(value)&&value>0&&Number.isFinite(new Date(value).getTime());
}
function showSupportStatusTime(field,value){
 const time=$('device-support-status-'+field);
 time.dateTime=inventoryDate(value);
 time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'medium'}).format(value);
}
function showSupportStatusReply(value,operation){
 const exact=(v,keys)=>closedObject(v,keys)&&Object.keys(v).length===keys.length;
 const common=['schemaVersion','targetDevice','commandId'];
 if(value?.schemaVersion!==1||value.targetDevice!==operation.device||typeof value.commandId!=='string'||
  !supportStatusID.test(value.commandId)||operation.command&&value.commandId!==operation.command)throw Error('invalid');
 if(operation.kind!=='result-read'){
  if(!exact(value,[...common,'state','requestedAtMs','expiresAtMs'])||!Object.hasOwn(supportStatusStates,value.state)||
   !supportStatusTimestamp(value.requestedAtMs)||!supportStatusTimestamp(value.expiresAtMs)||
   value.expiresAtMs-value.requestedAtMs<60000||value.expiresAtMs-value.requestedAtMs>900000||
   (value.expiresAtMs-value.requestedAtMs)%1000!==0||
   operation.kind==='request'&&value.expiresAtMs-value.requestedAtMs!==operation.ttl*1000||
   operation.kind==='cancel'&&value.state!=='canceled')throw Error('invalid');
  clearSupportStatusReview();
  if(value.state!=='requested')supportStatusTerminal=value.commandId;
  $('device-support-status-command').value=value.commandId;
  $('device-support-status-state').textContent=supportStatusStates[value.state];
  showSupportStatusTime('requested-at',value.requestedAtMs);
  showSupportStatusTime('expires-at',value.expiresAtMs);
  $('device-support-status-metadata').hidden=false;
  return;
 }
 const {snapshot,capturedAfterMs,capturedBeforeMs,acceptedAtMs}=value;
 const snapshotFields=['build','phase','policyRevision','engineKnown','engineActive','network'];
 if(!exact(value,[...common,'capturedAfterMs','capturedBeforeMs','acceptedAtMs','snapshot'])||!exact(snapshot,snapshotFields)||
  ![capturedAfterMs,capturedBeforeMs,acceptedAtMs].every(supportStatusTimestamp)||
  capturedBeforeMs<capturedAfterMs||capturedBeforeMs-capturedAfterMs>50000||
  acceptedAtMs<capturedAfterMs||acceptedAtMs-capturedAfterMs>120000||capturedBeforeMs-acceptedAtMs>30000||
  !Number.isSafeInteger(snapshot.build)||snapshot.build<1||snapshot.build>2100000000||
  !Number.isSafeInteger(snapshot.policyRevision)||snapshot.policyRevision<0||
  !Object.hasOwn(supportStatusPhases,snapshot.phase)||!Object.hasOwn(supportStatusNetworks,snapshot.network)||
  typeof snapshot.engineKnown!=='boolean'||typeof snapshot.engineActive!=='boolean'||
  snapshot.engineActive&&(!snapshot.engineKnown||snapshot.policyRevision===0)||
  snapshot.phase==='off'&&(!snapshot.engineKnown||snapshot.engineActive)||
  snapshot.phase==='online'&&(!snapshot.engineKnown||!snapshot.engineActive))throw Error('invalid');
 clearSupportStatusReview();
 supportStatusTerminal=value.commandId;
 for(const [field,time] of [['captured-after',capturedAfterMs],['captured-before',capturedBeforeMs],['accepted-at',acceptedAtMs]])
  showSupportStatusTime(field,time);
 const facts=$('device-support-status-result-facts');
 inventoryPair(facts,'VPN в момент снимка',supportStatusPhases[snapshot.phase]);
 inventoryPair(facts,'Движок',snapshot.engineKnown?(snapshot.engineActive?'Активен':'Неактивен'):'Неизвестно');
 inventoryPair(facts,'Сеть',supportStatusNetworks[snapshot.network]);
 inventoryPair(facts,'Сборка',String(snapshot.build));
 inventoryPair(facts,'Ревизия политики',snapshot.policyRevision===0?'Не указана':String(snapshot.policyRevision));
 $('device-support-status-result').hidden=false;
}
async function supportStatusRun(kind){
 const known=['request','get','cancel','result-read','retry'];
 if(!known.includes(kind)||$('device-support-status-'+kind).disabled)return;
 const selected=supportStatusSelection();
 if(!selected)return;
 const command=$('device-support-status-command').value.trim();
 const ttl=Number($('device-support-status-duration').value);
 if(kind==='request'&&!supportStatusDurations.has(ttl))return;
 const operation=kind==='retry'?supportStatusRetry:{
  kind,device:selected.device,command:kind==='request'?'':command,ttl,
  body:envelope(kind==='result-read'?'support.status.result.read':'support.status.'+kind,
   kind==='request'?{schemaVersion:1,action:'runtime.status.v1',targetDevice:selected.device,ttlSeconds:ttl}:
    {schemaVersion:1,targetDevice:selected.device,commandId:command}),
 };
 if(!operation||operation.device!==selected.device)return;
 const owner={selected,operation,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 supportStatusRequest=owner;supportStatusRetry=null;
 clearSupportStatusReview();
 for(const id of ['request-confirm','cancel-confirm'])$('device-support-status-'+id).checked=false;
 const notice=$('device-support-status-notice');
 notice.textContent='Отправляем запрос…';
 supportStatusControls();
 const current=()=>supportStatusRequest===owner&&supportStatusSelection()===owner.selected&&
  inventoryEpoch===owner.epoch&&sessionEpoch===owner.session;
 try{
  const value=await request('/control/action',operation.body,owner.controller.signal);
  if(!current())return;
  showSupportStatusReply(value,operation);
  notice.textContent='';
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){
    status('Вход завершён или нет доступа к статусу VPN.','danger');controls();
   }
   return;
  }
  const uncertain=['timeout','network','reauth'].includes(error.message)||error instanceof TypeError;
  if(uncertain&&supportStatusMutation(operation.kind))supportStatusRetry=operation;
  notice.textContent=({
   reauth:'Подтвердите вход и повторите действие.',
   conflict:'Запрос изменился. Проверьте его состояние.',
   invalid:'Ответ не соответствует запросу или выбранному устройству.',
   not_found:'Результат недоступен.',
  })[error.message]||'Не удалось подтвердить ответ сервера.';
 }finally{
  if(current()){
   supportStatusRequest=null;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
const reconnectField=field=>$('device-support-reconnect-'+field);
const reconnectPurpose='runtime.reconnect.suggest.v1';
const reconnectStates={
 requested:'Предложение создано. Пользователь ещё не ответил.',
 completed:'Предложение рассмотрено пользователем.',
 canceled:'Предложение отменено.',
 expired:'Срок предложения истёк.',
};
function supportReconnectControls(){
 const selected=foregroundSupportDevice(supportReconnectActions);
 const blocked=!selected||busy||!!pending||!!supportReconnectRequest||reauthenticationNeeded;
 const frozen=!!supportReconnectRetry;
 $('device-support-reconnect').hidden=!selected;
 reconnectField('device').textContent=selected?.device??'';
 for(const field of ['duration','confirm'])reconnectField(field).disabled=blocked||frozen;
 reconnectField('request').disabled=blocked||frozen||!reconnectField('confirm').checked||
  !supportStatusDurations.has(Number(reconnectField('duration').value));
 reconnectField('retry').hidden=!frozen;
 reconnectField('retry').disabled=blocked||!frozen;
}
function resetSupportReconnectRead(){
 const prior=supportReconnectRequest;supportReconnectRequest=null;prior?.controller.abort();
 reconnectField('metadata').hidden=true;
 reconnectField('state').textContent='';
 for(const field of ['requested-at','expires-at']){
  const time=reconnectField(field);time.textContent='';time.removeAttribute('datetime');
 }
 return prior?.operation;
}
function clearSupportReconnect(){
 resetSupportReconnectRead();supportReconnectRetry=null;
 $('device-support-reconnect').open=false;
 reconnectField('notice').textContent='';
 reconnectField('duration').value='300';
 reconnectField('confirm').checked=false;
 supportReconnectControls();
}
function showSupportReconnectReply(value,operation){
 const fields=['schemaVersion','action','targetDevice','commandId','state','requestedAtMs','expiresAtMs'];
 if(!closedObject(value,fields)||Object.keys(value).length!==fields.length||value.schemaVersion!==1||
  value.action!==reconnectPurpose||value.targetDevice!==operation.device||
  typeof value.commandId!=='string'||!supportStatusID.test(value.commandId)||!Object.hasOwn(reconnectStates,value.state)||
  ![value.requestedAtMs,value.expiresAtMs].every(supportStatusTimestamp)||
  value.expiresAtMs-value.requestedAtMs!==operation.ttl*1000)throw Error('invalid_reply');
 reconnectField('state').textContent=reconnectStates[value.state];
 for(const [field,stamp] of [['requested-at',value.requestedAtMs],['expires-at',value.expiresAtMs]]){
  const time=reconnectField(field);
  time.dateTime=inventoryDate(stamp);
  time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'medium'}).format(stamp);
 }
 reconnectField('metadata').hidden=false;
}
async function supportReconnectRun(retry){
 if(reconnectField(retry?'retry':'request').disabled||!$('device-support-reconnect').open||document.hidden)return;
 const selected=foregroundSupportDevice(supportReconnectActions);
 if(!selected)return;
 const ttl=Number(reconnectField('duration').value);
 if(!retry&&!supportStatusDurations.has(ttl))return;
 const operation=retry?supportReconnectRetry:{device:selected.device,ttl,
  body:envelope('support.reconnect.suggest',{schemaVersion:1,action:reconnectPurpose,targetDevice:selected.device,ttlSeconds:ttl})};
 if(!operation||operation.device!==selected.device)return;
 const owner={selected,operation,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 resetSupportReconnectRead();
 supportReconnectRequest=owner;supportReconnectRetry=null;
 reconnectField('confirm').checked=false;
 const notice=reconnectField('notice');
 notice.textContent='Отправляем предложение…';
 supportReconnectControls();
 const current=()=>supportReconnectRequest===owner&&foregroundSupportDevice(supportReconnectActions)===selected&&
  inventoryEpoch===owner.epoch&&sessionEpoch===owner.session;
 try{
  const value=await request('/control/action',operation.body,owner.controller.signal);
  if(!current())return;
  showSupportReconnectReply(value,operation);
  notice.textContent='';
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или нет доступа к предложению.','danger');controls();}
   return;
  }
  if(['timeout','network','reauth','invalid_reply'].includes(error.message)||error instanceof TypeError||error instanceof SyntaxError)
   supportReconnectRetry=operation;
  notice.textContent=({
   reauth:'Подтвердите вход и повторите отправку.',
   conflict:'Есть ожидающее предложение или конфликт запроса.',
   invalid_reply:'Ответ не соответствует предложению или выбранному устройству.',
   invalid:'Сервер отклонил параметры предложения.',
  })[error.message]||'Не удалось подтвердить отправку предложения.';
 }finally{
  if(current()){
   supportReconnectRequest=null;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
// A confirmed command reference is retained only in this owned card, not as authority.
function assignedRouteReceiptCurrent(){
 const receipt=assignedRouteReceipt;
 return !!receipt&&foregroundSupportDevice(assignedRouteResults)===receipt.selected&&
  inventoryEpoch===receipt.epoch&&sessionEpoch===receipt.session&&receipt.device===receipt.selected.device;
}
function assignedRouteResultContext(){
 return assignedRouteReceiptCurrent()&&$('device-assigned-route').open&&!document.hidden;
}
function assignedRouteResultControls(){
 assignedRouteField('result-section').hidden=!assignedRouteResults;
 const blocked=!assignedRouteResultContext()||busy||!!pending||!!assignedRouteRead||!!assignedRouteSubmit||
  !!assignedRouteResultRequest||reauthenticationNeeded||assignedRouteReceipt?.state==='canceled'||assignedRouteExpiredReceipt===assignedRouteReceipt;
 assignedRouteField('result-load').disabled=blocked;
 assignedRouteField('result-cancel').disabled=!assignedRouteResultRequest;
 if(!assignedRouteReceipt&&!assignedRouteResultRequest)assignedRouteField('result-notice').textContent='В этой карточке ещё нет подтверждённого запроса проверки.';
}
function clearAssignedRouteResult({forgetReceipt=false,preserveReauth=false}={}){
 const prior=assignedRouteResultRequest;assignedRouteResultRequest=null;prior?.controller.abort();
 if(!preserveReauth)assignedRouteResultReauth=null;
 clearTimeout(assignedRouteResultTimer);assignedRouteResultTimer=null;assignedRouteResultClock=null;
 assignedRouteField('result-view').hidden=true;assignedRouteField('result-checks').replaceChildren();
 for(const name of ['outcome','policy','profile','notice'])assignedRouteField('result-'+name).textContent='';
 for(const name of ['accepted','until']){
  const time=assignedRouteField('result-'+name);time.textContent='';time.removeAttribute('datetime');
 }
 if(forgetReceipt){assignedRouteReceipt=null;assignedRouteExpiredReceipt=null;}
}
function resumeAssignedRouteResultAfterMFA(){
 // Called only after the existing server-verified same-owner fresh-MFA check.
 const paused=assignedRouteResultReauth;
 clearAssignedRouteResult();
 if(paused&&assignedRouteReceipt===paused.receipt&&assignedRouteResultContext())
  assignedRouteField('result-notice').textContent='Вход подтверждён. Нажмите «Загрузить сохранённый результат».';
}
const assignedRouteResultOutcomes={TRUE:'Проверка пройдена',FALSE:'Выявлена проблема',UNKNOWN:'Недостаточно данных',SKIPPED:'Пропущена'};
const assignedRouteResultCodes={
 TRUE:{ok:'Успешно'},
 FALSE:{dial_failed:'Соединение не установлено',check_timeout:'Истекло время ожидания',tls_failed:'Ошибка TLS',
  ssh_banner_mismatch:'Ответ SSH не соответствует проверке',request_failed:'Запрос не выполнен',response_failed:'Ответ не получен',
  http_response_mismatch:'Ответ HTTP не соответствует проверке',exit_evidence_invalid:'Точка выхода не подтверждена',
  exit_ip_mismatch:'Адрес выхода не соответствует проверке',exit_country_mismatch:'Страна выхода не соответствует проверке'},
 UNKNOWN:{probe_unavailable:'Проверка недоступна',cancelled:'Проверка отменена',check_timeout:'Истекло время ожидания',
  unsupported:'Проверка не поддерживается',outbound_unavailable:'Назначенный маршрут недоступен'},
 SKIPPED:{not_checked:'Не выполнялась'},
};
function decodeAssignedRouteResult(value,receipt){
 const exact=(v,keys)=>closedObject(v,keys)&&Object.keys(v).length===keys.length;
 const fields=['schemaVersion','action','targetDevice','commandId','routeRef','state','observation','acceptedAtMs','retainedUntilMs','outcome','checks'];
 const refFields=['policyRevision','contentHash','outboundTag','profileId','profileRevision'];
 if(!exact(value,fields)||value.schemaVersion!==1||value.action!==assignedRoutePurpose||value.targetDevice!==receipt.device||
  value.commandId!==receipt.command||value.state!=='completed'||value.observation!=='retained'||
  !exact(value.routeRef,refFields)||refFields.some(key=>value.routeRef[key]!==receipt.routeRef[key])||
  !supportStatusTimestamp(value.acceptedAtMs)||!supportStatusTimestamp(value.retainedUntilMs)||value.retainedUntilMs<=value.acceptedAtMs||
  !['TRUE','FALSE','UNKNOWN'].includes(value.outcome)||!Array.isArray(value.checks)||value.checks.length<1||value.checks.length>4||value.checks.length!==receipt.checkCount)throw Error('invalid_reply');
 for(const check of value.checks){
  if(!exact(check,['outcome','code'])||!Object.hasOwn(assignedRouteResultCodes,check.outcome)||
   !Object.hasOwn(assignedRouteResultCodes[check.outcome],check.code))throw Error('invalid_reply');
 }
 if(value.outcome!=='UNKNOWN'&&!value.checks.some(check=>check.outcome===value.outcome))throw Error('invalid_reply');
 return value;
}
function expireAssignedRouteResult(){
 clearTimeout(assignedRouteResultTimer);
 const clock=assignedRouteResultClock;
 if(!clock)return;
 if(!assignedRouteResultContext()||clock.receipt!==assignedRouteReceipt){clearAssignedRouteResult();assignedRouteResultControls();return;}
 const age=Math.max(0,performance.now()-clock.mono,Date.now()-clock.wall),remaining=clock.remaining-age;
 if(remaining<=0){
  assignedRouteExpiredReceipt=clock.receipt;clearAssignedRouteResult();
  assignedRouteField('result-notice').textContent='Срок хранения результата истёк.';assignedRouteResultControls();return;
 }
 assignedRouteResultTimer=setTimeout(expireAssignedRouteResult,Math.min(2147483647,Math.ceil(remaining)));
}
function showAssignedRouteResult(value,owner,observedAt){
 const remaining=value.retainedUntilMs-observedAt;
 if(remaining<=0){assignedRouteExpiredReceipt=owner.receipt;throw Error('result_expired');}
 assignedRouteField('result-outcome').textContent=assignedRouteResultOutcomes[value.outcome];
 assignedRouteField('result-policy').textContent=String(value.routeRef.policyRevision);
 assignedRouteField('result-profile').textContent=String(value.routeRef.profileRevision);
 for(const [name,stamp] of [['accepted',value.acceptedAtMs],['until',value.retainedUntilMs]]){
  const time=assignedRouteField('result-'+name);time.dateTime=inventoryDate(stamp);
  time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'medium'}).format(stamp);
 }
 const list=assignedRouteField('result-checks');list.replaceChildren();
 value.checks.forEach((check,index)=>textItem(list,`Проверка ${index+1}: ${assignedRouteResultOutcomes[check.outcome]} · ${assignedRouteResultCodes[check.outcome][check.code]}`));
 assignedRouteResultClock={receipt:owner.receipt,remaining,mono:performance.now(),wall:Date.now()};
 assignedRouteField('result-view').hidden=false;assignedRouteField('result-notice').textContent='Сохранённый результат загружен.';
 expireAssignedRouteResult();
}
function assignedRouteResultBody(receipt){
 return JSON.stringify({action:'support.route-diagnostic.result.read',payload:{action:assignedRoutePurpose,commandId:receipt.command,
  schemaVersion:1,targetDevice:receipt.device},requestId:crypto.randomUUID(),version:1});
}
async function loadAssignedRouteResult(){
 if(assignedRouteField('result-load').disabled||!assignedRouteResultContext())return;
 const receipt=assignedRouteReceipt;
 clearAssignedRouteResult();
 const owner={receipt,selected:receipt.selected,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 assignedRouteResultRequest=owner;
 const current=()=>assignedRouteResultRequest===owner&&assignedRouteReceipt===receipt&&assignedRouteResultContext()&&
  owner.selected===layerInventory&&inventoryEpoch===owner.epoch&&sessionEpoch===owner.session;
 const notice=assignedRouteField('result-notice');notice.textContent='Загружаем сохранённую проверку…';assignedRouteControls();
 try{
  const started=performance.now();let serverDate=NaN;
  const value=await request(assignedRouteResultPath,assignedRouteResultBody(receipt),owner.controller.signal,headers=>{serverDate=Date.parse(headers.get('Date'));});
  if(!current())return;
  if(!Number.isFinite(serverDate))throw Error('invalid_reply');
  const decoded=decodeAssignedRouteResult(value,receipt);
  const observedAt=Math.max(Date.now(),serverDate+1000+performance.now()-started);
  if(!current())return;
  showAssignedRouteResult(decoded,owner,observedAt);
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или доступ к сохранённому результату закрыт.','danger');controls();}
   return;
  }
  if(error.message==='reauth'){
   assignedRouteResultReauth={receipt};notice.textContent='Подтвердите вход и отдельно загрузите результат.';
  }else notice.textContent=({invalid_reply:'Сохранённый результат не соответствует запросу.',
   result_expired:'Срок хранения результата истёк.',timeout:'Сервер не ответил вовремя. Автоматического повтора нет.'})[error.message]||
    'Сохранённый результат недоступен. Автоматического повтора нет.';
 }finally{
  if(assignedRouteResultRequest===owner){
   assignedRouteResultRequest=null;controls();
   if(reauthenticationFocus&&authenticated){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
const assignedRouteField=field=>$('device-assigned-route-'+field);
const assignedRoutePurpose='runtime.diagnostics.route.v1';
const assignedRouteID=/^[a-z][a-z0-9._-]{0,63}$/;
function assignedRouteContext(selected,epoch,session){
 return foregroundSupportDevice(assignedRouteActions)===selected&&inventoryEpoch===epoch&&sessionEpoch===session&&
  $('device-assigned-route').open&&!document.hidden;
}
function assignedRouteAge(view){return Math.max(0,performance.now()-view.startMono,Date.now()-view.startWall);}
function assignedRouteLive(view){
 return !!view&&assignedRouteContext(view.selected,view.epoch,view.session)&&view.policyRevision===view.selected.policyRevision&&
  view.validUntilMs>view.observedAtMs+assignedRouteAge(view)&&assignedRouteAge(view)<180000;
}
function assignedRouteOption(){
 const value=assignedRouteField('profile').value;
 return assignedRouteLive(assignedRouteView)&&/^(0|[1-9][0-9]?)$/.test(value)?assignedRouteView.options[Number(value)]:null;
}
function assignedRouteControls(){
 const selected=foregroundSupportDevice(assignedRouteActions||assignedRouteResults);
 const base=!foregroundSupportDevice(assignedRouteActions)||busy||!!pending||!!assignedRouteResultRequest||reauthenticationNeeded;
 const frozen=!!assignedRouteRetry,reading=!!assignedRouteRead,sending=!!assignedRouteSubmit;
 $('device-assigned-route').hidden=!selected;
 assignedRouteField('request-fields').hidden=!assignedRouteActions;
 assignedRouteField('device').textContent=selected?.device??'';
 assignedRouteField('load').disabled=base||sending||frozen;
 assignedRouteField('cancel-read').disabled=!reading;
 assignedRouteField('load').textContent=reading?'Загрузить профили заново':assignedRouteView?'Обновить профили проверки':'Загрузить профили проверки';
 const usable=assignedRouteLive(assignedRouteView)&&assignedRouteView.options.length>0;
 assignedRouteField('profile').disabled=base||reading||sending||frozen||assignedRouteUnknown||!usable;
 assignedRouteField('duration').disabled=assignedRouteField('profile').disabled;
 assignedRouteField('confirm').disabled=assignedRouteField('profile').disabled||!assignedRouteOption();
 assignedRouteField('request').disabled=assignedRouteField('confirm').disabled||!assignedRouteField('confirm').checked||
  !supportStatusDurations.has(Number(assignedRouteField('duration').value));
 assignedRouteField('retry').hidden=!frozen;
 assignedRouteField('retry').disabled=base||reading||sending||!frozen||!assignedRouteLive(assignedRouteRetry?.view);
 assignedRouteResultControls();
}
function resetAssignedRouteRead(){const prior=assignedRouteRead;assignedRouteRead=null;prior?.controller.abort();}
function clearAssignedRouteReceipt(){
 assignedRouteField('metadata').hidden=true;assignedRouteField('state').textContent='';assignedRouteField('command').value='';
 assignedRouteField('expires-at').textContent='';assignedRouteField('expires-at').removeAttribute('datetime');
}
function clearAssignedRouteView(){
 clearTimeout(assignedRouteTimer);assignedRouteTimer=null;assignedRouteView=null;
 const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Сначала загрузите профили';
 assignedRouteField('profile').replaceChildren(placeholder);assignedRouteField('profile').value='';
 assignedRouteField('coverage').textContent='';assignedRouteField('confirm').checked=false;clearAssignedRouteReceipt();
}
function clearAssignedRoute(){
 clearAssignedRouteResult({forgetReceipt:true});
 resetAssignedRouteRead();assignedRouteSubmit?.controller.abort();assignedRouteSubmit=null;assignedRouteRetry=null;assignedRouteUnknown=false;
 clearAssignedRouteView();$('device-assigned-route').open=false;assignedRouteField('duration').value='300';assignedRouteField('notice').textContent='';
 assignedRouteControls();
}
function decodeAssignedRouteView(value,owner){
 if(!value||value.device!==owner.selected.device||value.policyRevision!==owner.policyRevision||!Number.isSafeInteger(value.policyRevision)||value.policyRevision<0)throw Error('invalid_reply');
 const projection=value.routeDiagnosticOptions,common=['schemaVersion','state','observedAtMs','eligibleCount','complete','options'];
 if(!projection||!closedObject(projection,[...common,'validUntilMs'])||common.some(k=>!Object.hasOwn(projection,k))||projection.schemaVersion!==1||
  !supportStatusTimestamp(projection.observedAtMs)||!Number.isInteger(projection.eligibleCount)||projection.eligibleCount<0||projection.eligibleCount>16||
  typeof projection.complete!=='boolean'||!Array.isArray(projection.options)||projection.options.length>16)throw Error('invalid_reply');
 if(projection.state==='unavailable'){
  if(projection.complete||projection.eligibleCount!==0||projection.options.length!==0||Object.hasOwn(projection,'validUntilMs'))throw Error('invalid_reply');
  return {...owner,options:[],observedAtMs:projection.observedAtMs,validUntilMs:0,state:'unavailable',eligibleCount:0};
 }
 if(!['available','bounded'].includes(projection.state)||!supportStatusTimestamp(projection.validUntilMs)||
  projection.validUntilMs<=projection.observedAtMs||value.policyRevision<1||
  !value.activation||value.activation.state!=='reported'||!['committed','degraded'].includes(value.activation.outcome)||
  value.activation.policyRevision!==value.policyRevision||value.activation.activePolicyRevision!==value.policyRevision||
  (projection.state==='available'?(!projection.complete||projection.options.length!==projection.eligibleCount||projection.eligibleCount<1):
   (projection.complete||projection.eligibleCount<=projection.options.length)))throw Error('invalid_reply');
 const seen=new Set();let contentHash;
 const options=projection.options.map(option=>{
  const ref=option?.routeRef;
  if(!closedObject(option,['routeRef','checkCount'])||Object.keys(option).length!==2||!Number.isInteger(option.checkCount)||option.checkCount<1||option.checkCount>4||
   !closedObject(ref,['contentHash','outboundTag','policyRevision','profileId','profileRevision'])||Object.keys(ref).length!==5||
   ref.policyRevision!==value.policyRevision||typeof ref.contentHash!=='string'||!/^[0-9a-f]{64}$/.test(ref.contentHash)||
   typeof ref.outboundTag!=='string'||!assignedRouteID.test(ref.outboundTag)||typeof ref.profileId!=='string'||!assignedRouteID.test(ref.profileId)||
   !Number.isSafeInteger(ref.profileRevision)||ref.profileRevision<1)throw Error('invalid_reply');
  if(contentHash!==undefined&&contentHash!==ref.contentHash)throw Error('invalid_reply');contentHash=ref.contentHash;
  const stamp=JSON.stringify([ref.policyRevision,ref.contentHash,ref.outboundTag,ref.profileId,ref.profileRevision]);
  if(seen.has(stamp))throw Error('invalid_reply');seen.add(stamp);
  return Object.freeze({routeRef:Object.freeze({...ref}),checkCount:option.checkCount});
 });
 if(new TextEncoder().encode(JSON.stringify(projection)).length>4096)throw Error('invalid_reply');
 return Object.freeze({...owner,options:Object.freeze(options),observedAtMs:projection.observedAtMs,validUntilMs:projection.validUntilMs,
  state:projection.state,eligibleCount:projection.eligibleCount});
}
async function loadAssignedRouteOptions(){
 if(assignedRouteField('load').disabled||!$('device-assigned-route').open||document.hidden)return;
 const selected=foregroundSupportDevice(assignedRouteActions);if(!selected)return;
 resetAssignedRouteRead();clearAssignedRouteView();assignedRouteRetry=null;assignedRouteUnknown=false;
 const owner={selected,policyRevision:selected.policyRevision,epoch:inventoryEpoch,session:sessionEpoch,
  startMono:performance.now(),startWall:Date.now(),controller:new AbortController()};
 assignedRouteRead=owner;assignedRouteField('notice').textContent='Загружаем назначенные профили…';assignedRouteControls();
 const current=()=>assignedRouteRead===owner&&assignedRouteContext(selected,owner.epoch,owner.session)&&selected.policyRevision===owner.policyRevision;
 try{
  const reply=await action('configuration.inventory.get',{id:selected.device,includeRouteDiagnosticOptions:true},owner.controller.signal);
  if(!current())return;
  const view=decodeAssignedRouteView(reply,owner);
  if(view.state!=='unavailable'&&!assignedRouteLive(view))throw Error('expired_view');
  assignedRouteView=view;
  const select=assignedRouteField('profile');
  view.options.forEach((option,index)=>{const item=document.createElement('option');item.value=String(index);item.textContent=`Профиль ${index+1} · проверок: ${option.checkCount}`;select.append(item);});
  assignedRouteField('coverage').textContent=view.state==='unavailable'?'Профили текущей активированной политики недоступны.':
   view.state==='bounded'?`Показано ${view.options.length} из ${view.eligibleCount} профилей политики ${view.policyRevision}. Это не весь список.`:
    `Показаны все назначенные профили политики ${view.policyRevision}: ${view.eligibleCount}.`;
  assignedRouteField('notice').textContent='';
  if(view.state!=='unavailable')assignedRouteTimer=setTimeout(()=>{
   if(assignedRouteView!==view)return;
   resetAssignedRouteRead();assignedRouteSubmit?.controller.abort();assignedRouteSubmit=null;assignedRouteRetry=null;assignedRouteUnknown=false;
   clearAssignedRouteView();assignedRouteField('notice').textContent='Срок профилей истёк. Загрузите их заново.';assignedRouteControls();
  },Math.max(0,Math.min(180000,view.validUntilMs-view.observedAtMs)-assignedRouteAge(view)));
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или доступ к профилям закрыт.','danger');controls();}
   return;
  }
  clearAssignedRouteView();assignedRouteField('notice').textContent=error.message==='expired_view'?'Срок профилей истёк. Загрузите их заново.':
   error.message==='reauth'?'Подтвердите вход, затем явно загрузите профили.':'Не удалось подтвердить назначенные профили. Обновите карточку или повторите загрузку.';
 }finally{
  if(assignedRouteRead===owner){assignedRouteRead=null;controls();if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}}
 }
}
function assignedRouteRequestBody(device,ttl,option){
 // Canonical key order only; every reference value is the exact backend option.
 const routeRef=Object.fromEntries(Object.keys(option.routeRef).sort().map(key=>[key,option.routeRef[key]]));
 return JSON.stringify({action:'support.route-diagnostic.request',payload:{action:assignedRoutePurpose,routeRef,schemaVersion:1,targetDevice:device,ttlSeconds:ttl},
  requestId:crypto.randomUUID(),version:1});
}
function showAssignedRouteReply(value,operation,owner){
 const fields=['schemaVersion','action','targetDevice','commandId','state','requestedAtMs','expiresAtMs'];
 if(!closedObject(value,fields)||Object.keys(value).length!==fields.length||value.schemaVersion!==1||value.action!==assignedRoutePurpose||
  value.targetDevice!==operation.device||typeof value.commandId!=='string'||!supportStatusID.test(value.commandId)||!['requested','completed','canceled'].includes(value.state)||
  !supportStatusTimestamp(value.requestedAtMs)||!supportStatusTimestamp(value.expiresAtMs)||value.expiresAtMs-value.requestedAtMs!==operation.ttl*1000)throw Error('invalid_reply');
 clearAssignedRouteResult({forgetReceipt:true});
 assignedRouteReceipt=Object.freeze({selected:owner.selected,epoch:owner.epoch,session:owner.session,
  command:value.commandId,device:value.targetDevice,state:value.state,routeRef:operation.routeRef,checkCount:operation.checkCount});
 assignedRouteField('command').value=value.commandId;
 assignedRouteField('state').textContent={requested:'Запрос создан. Для запуска нужно согласие на устройстве.',completed:'Запрос обработан. Результат не загружен.',canceled:'Запрос отменён.'}[value.state];
 assignedRouteField('expires-at').dateTime=inventoryDate(value.expiresAtMs);
 assignedRouteField('expires-at').textContent=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'medium'}).format(value.expiresAtMs);
 assignedRouteField('metadata').hidden=false;
}
async function submitAssignedRoute(retry){
 if(assignedRouteField(retry?'retry':'request').disabled||!$('device-assigned-route').open||document.hidden)return;
 const selected=foregroundSupportDevice(assignedRouteActions),option=assignedRouteOption(),ttl=Number(assignedRouteField('duration').value);
 const operation=retry?assignedRouteRetry:option&&supportStatusDurations.has(ttl)?Object.freeze({device:selected.device,ttl,view:assignedRouteView,routeRef:option.routeRef,checkCount:option.checkCount,body:assignedRouteRequestBody(selected.device,ttl,option)}):null;
 if(!selected||!operation||operation.device!==selected.device||operation.view!==assignedRouteView||!assignedRouteLive(operation.view))return;
 const owner={selected,operation,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 clearAssignedRouteResult({forgetReceipt:true});
 assignedRouteSubmit=owner;assignedRouteRetry=null;assignedRouteField('confirm').checked=false;clearAssignedRouteReceipt();
 assignedRouteField('notice').textContent='Отправляем запрос проверки…';assignedRouteControls();
 const current=()=>assignedRouteSubmit===owner&&assignedRouteContext(selected,owner.epoch,owner.session)&&assignedRouteView===operation.view&&assignedRouteLive(operation.view);
 try{
  const value=await request('/control/action',operation.body,owner.controller.signal);
  if(!current())return;showAssignedRouteReply(value,operation,owner);assignedRouteField('notice').textContent='';
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или доступ к запросу закрыт.','danger');controls();}
   return;
  }
  if(error.message==='reauth'){
   assignedRouteRetry=operation;assignedRouteField('notice').textContent='Подтвердите вход и явно повторите этот запрос.';
  }else{
   assignedRouteUnknown=true;assignedRouteField('notice').textContent=error.message==='conflict'?'Сервер сообщил о конфликте запроса. Повтора не будет.':
    'Подтверждение запроса не получено. Состояние запуска неизвестно; повтора не будет.';
  }
 }finally{
  if(assignedRouteSubmit===owner){assignedRouteSubmit=null;controls();if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}}
 }
}
const archiveField=field=>$('device-support-archive-'+field);
const archivePurpose='diagnostic.archive.upload.v1';
const archiveDurations=new Set([60,300,900]);
const archiveCommandID=/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const archiveStates={pending:'Сервер ожидает архив от устройства.',stored:'Архив сохранён на сервере.',expired:'Срок запроса архива истёк.'};
function supportArchiveControls(){
 const selected=foregroundSupportDevice(supportArchiveActions||supportArchiveDownloads);
 const blocked=!selected||busy||!!pending||!!supportArchiveRequest||!!supportArchiveDownload||!!supportArchiveGet||reauthenticationNeeded;
 const command=archiveField('download-command');
 archiveField('request-fields').hidden=!supportArchiveActions;
 archiveField('download-fields').hidden=!supportArchiveDownloads;
 command.disabled=blocked;
 const addressed=archiveCommandID.test(command.value);
 archiveField('download').disabled=blocked||!supportArchiveDownloads||!addressed;
 const retry=!!supportArchiveRetry;
 archiveField('get').hidden=!supportArchiveActions;
 archiveField('get').disabled=blocked||!supportArchiveActions||!addressed||retry;
 $('device-support-archive').hidden=!selected;
 archiveField('device').textContent=selected?.device??'';
 archiveField('duration').disabled=blocked||retry||!supportArchiveActions;
 archiveField('confirm').disabled=blocked||retry||!supportArchiveActions;
 archiveField('request').disabled=blocked||retry||!supportArchiveActions||!archiveField('confirm').checked||
  !archiveDurations.has(Number(archiveField('duration').value));
 archiveField('retry').hidden=!retry;
 archiveField('retry').disabled=blocked||!retry;
}
function clearSupportArchiveState(){
 const prior=supportArchiveGet;
 supportArchiveGet=null;
 prior?.controller.abort();
 archiveField('state').textContent='';
 if(prior)archiveField('notice').textContent='';
}
function resetSupportArchiveRead(){
 const prior=supportArchiveRequest;
 clearSupportArchiveState();
 supportArchiveDownload?.controller.abort();
 supportArchiveDownload=null;
 supportArchiveRequest=null;
 prior?.controller.abort();
 if(!supportArchiveRetry)archiveField('notice').textContent='';
 archiveField('metadata').hidden=true;
 const time=archiveField('expires-at');
 time.textContent='';
 time.removeAttribute('datetime');
 return prior?.operation;
}
function clearSupportArchive(){
 resetSupportArchiveRead();
 supportArchiveRetry=null;
 $('device-support-archive').open=false;
 archiveField('notice').textContent='';
 archiveField('duration').value='300';
 archiveField('download-command').value='';
 archiveField('confirm').checked=false;
 supportArchiveControls();
}
function showSupportArchiveReply(value,operation){
 const keys=['schemaVersion','action','targetDevice','commandId','state','requestedAtMs','expiresAtMs'];
 if(!closedObject(value,keys)||Object.keys(value).length!==keys.length||value.schemaVersion!==1||
  value.action!==archivePurpose||value.targetDevice!==operation.device||value.state!=='pending'||
  typeof value.commandId!=='string'||!supportStatusID.test(value.commandId)||
  ![value.requestedAtMs,value.expiresAtMs].every(supportStatusTimestamp)||
  value.expiresAtMs-value.requestedAtMs!==operation.ttl*1000)throw Error('invalid_reply');
 const time=archiveField('expires-at');
 time.dateTime=inventoryDate(value.expiresAtMs);
 time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'short',timeStyle:'medium'}).format(value.expiresAtMs);
 archiveField('metadata').hidden=false;
 archiveField('download-command').value=value.commandId;
}
async function supportArchiveRun(retry){
 if(archiveField(retry?'retry':'request').disabled||!$('device-support-archive').open||document.hidden)return;
 const selected=foregroundSupportDevice(supportArchiveActions);
 const ttl=Number(archiveField('duration').value);
 if(!selected||!retry&&!archiveDurations.has(ttl))return;
 const operation=retry?supportArchiveRetry:{device:selected.device,ttl,
  body:JSON.stringify({action:'support.archive.request',payload:{action:archivePurpose,schemaVersion:1,
   targetDevice:selected.device,ttlSeconds:ttl},requestId:crypto.randomUUID(),version:1})};
 if(!operation||operation.device!==selected.device)return;
 const owner={selected,operation,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 resetSupportArchiveRead();
 // A new request or retry supersedes the prior selection even if the reply
 // never arrives. Download-only reauthentication keeps its explicit ID.
 archiveField('download-command').value='';
 supportArchiveRequest=owner;
 supportArchiveRetry=null;
 archiveField('confirm').checked=false;
 const notice=archiveField('notice');
 notice.textContent='Отправляем запрос…';
 supportArchiveControls();
 const current=()=>supportArchiveRequest===owner&&foregroundSupportDevice(supportArchiveActions)===selected&&
  inventoryEpoch===owner.epoch&&sessionEpoch===owner.session;
 try{
  const value=await request('/control/action',operation.body,owner.controller.signal);
  if(!current())return;
  showSupportArchiveReply(value,operation);
  notice.textContent='';
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или доступ к запросу закрыт.','danger');controls();}
   return;
  }
  if(['timeout','network','reauth','invalid_reply'].includes(error.message)||error instanceof TypeError||error instanceof SyntaxError)
   supportArchiveRetry=operation;
  notice.textContent=({
   reauth:'Подтвердите вход и повторите запрос.',
   conflict:'Для устройства уже есть запрос или возник конфликт.',
   invalid_reply:'Ответ не соответствует выбранному устройству или запросу.',
   invalid:'Сервер отклонил параметры запроса.',
  })[error.message]||'Не удалось подтвердить запрос архива.';
 }finally{
  if(current()){
   supportArchiveRequest=null;
   controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
async function readSupportArchiveState(){
 const panel=$('device-support-archive');
 if(!supportArchiveActions||archiveField('get').disabled||!panel.open||document.hidden)return;
 const selected=foregroundSupportDevice(supportArchiveActions),commandId=archiveField('download-command').value;
 if(!selected||!archiveCommandID.test(commandId))return;
 const targetDevice=selected.device;
 const owner={epoch:inventoryEpoch,session:sessionEpoch,revision:selected.revision,controller:new AbortController()};
 resetSupportArchiveRead();
 supportArchiveGet=owner;
 supportArchiveControls();
 const notice=archiveField('notice');
 notice.textContent='Проверяем состояние запроса…';
 const current=()=>supportArchiveGet===owner&&foregroundSupportDevice(supportArchiveActions)===selected&&
  inventoryEpoch===owner.epoch&&sessionEpoch===owner.session&&selected.revision===owner.revision&&
  selected.device===targetDevice&&archiveField('download-command').value===commandId&&panel.open&&!document.hidden;
 try{
  const body=JSON.stringify({action:'support.archive.get',payload:{commandId,targetDevice},requestId:crypto.randomUUID(),version:1});
  const value=await request('/control/action',body,owner.controller.signal);
  if(!current())return;
  const keys=['commandId','state','targetDevice'];
  if(!closedObject(value,keys)||Object.keys(value).length!==keys.length||value.commandId!==commandId||
   value.targetDevice!==targetDevice||typeof value.state!=='string'||!Object.hasOwn(archiveStates,value.state))throw Error('invalid_reply');
  archiveField('state').textContent=archiveStates[value.state];
  notice.textContent='';
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или доступ к запросу закрыт.','danger');controls();}
   return;
  }
  notice.textContent=error.message==='reauth'?'Подтвердите вход и нажмите «Обновить состояние» ещё раз.':
   'Не удалось подтвердить состояние запроса архива.';
 }finally{
  if(supportArchiveGet===owner){
   if(!current())notice.textContent='';
   supportArchiveGet=null;
   controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
async function downloadSupportArchive(){
 const panel=$('device-support-archive');
 if(!supportArchiveDownloads||archiveField('download').disabled||!panel.open||document.hidden)return;
 const selected=foregroundSupportDevice(supportArchiveDownloads),command=archiveField('download-command').value;
 if(!selected||!archiveCommandID.test(command))return;
 const owner={selected,command,epoch:inventoryEpoch,session:sessionEpoch,controller:new AbortController()};
 supportArchiveDownload=owner;supportArchiveControls();
 const notice=archiveField('notice');
 const current=()=>supportArchiveDownload===owner&&foregroundSupportDevice(supportArchiveDownloads)===selected&&
  inventoryEpoch===owner.epoch&&sessionEpoch===owner.session&&panel.open&&!document.hidden;
 const timer=setTimeout(()=>owner.controller.abort(),10000);
 notice.textContent='Проверяем доступ к архиву…';
 try{
  const raw=JSON.stringify({action:'support.archive.download',payload:{commandId:command,targetDevice:selected.device},
   requestId:crypto.randomUUID(),version:1});
  const response=await fetch('/control/archive/download',{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',
   headers:{'Content-Type':'application/json','X-Syn443-CSRF':'1'},body:raw,signal:owner.controller.signal});
  if(!current()||owner.controller.signal.aborted)return;
  if(response.status===403){
   let challenge;
   try{const body=await response.text();if(body.length<=128)challenge=JSON.parse(body);}catch{}
   if(!current()||owner.controller.signal.aborted)return;
   if(challenge?.code==='catalog_reauthentication_required'&&Object.keys(challenge).length===1){
    reauthenticationNeeded=true;reauthenticationFocus=true;
    notice.textContent='Подтвердите вход и нажмите «Скачать архив» ещё раз.';
    return;
   }
  }
  if(!response.ok){notice.textContent='Архив недоступен.';return;}
  const size=Number(response.headers.get('Content-Length'));
  if(response.headers.get('Content-Type')!=='application/zip'||
   response.headers.get('Content-Disposition')!=='attachment; filename="syn443-support.zip"'||
   !Number.isSafeInteger(size)||size<22||size>524288)throw Error('invalid_reply');
  const blob=await response.blob();
  if(!current()||owner.controller.signal.aborted)return;
  if(blob.size!==size)throw Error('invalid_reply');
  const url=URL.createObjectURL(blob),link=document.createElement('a');
  try{
   link.href=url;link.download='syn443-support.zip';link.hidden=true;
   document.body.append(link);link.click();
   notice.textContent='Архив передан браузеру для сохранения.';
  }finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),0);}
 }catch{
  if(current())notice.textContent='Не удалось скачать архив. Повторите попытку.';
 }finally{
  clearTimeout(timer);
  if(supportArchiveDownload===owner){
   supportArchiveDownload=null;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
function clearDiagnosticResult(){
 diagnosticResultRequest?.abort();diagnosticResultRequest=null;diagnosticResultClock=null;
 clearTimeout(diagnosticResultTimer);
 $('diagnostic-window-result').hidden=true;
 $('diagnostic-window-result-status').textContent='';
 const time=$('diagnostic-window-result-time');
 time.textContent='';time.removeAttribute('datetime');
 for(const name of diagnosticCounterNames)$('diagnostic-counter-'+name).textContent='';
}
function expireDiagnosticResult(){
 if(!diagnosticResultClock)return;
 clearTimeout(diagnosticResultTimer);
 const {mono,wall,remaining}=diagnosticResultClock;
 const elapsed=Math.max(0,performance.now()-mono,Date.now()-wall);
 if(elapsed<remaining){diagnosticResultTimer=setTimeout(expireDiagnosticResult,remaining-elapsed);return;}
 clearDiagnosticResult();diagnosticWindowControls();
}
function diagnosticResultReply(value,selectedWindow,selected,observedAt){
 const keys=['device','windowId','receivedAtMs','counters'];
 if(!closedObject(value,keys)||Object.keys(value).length!==keys.length||value.device!==selected.device||
    value.windowId!==selectedWindow.windowId||!Number.isSafeInteger(value.receivedAtMs)||value.receivedAtMs<selectedWindow.requestedAtMs||
    value.receivedAtMs>=selectedWindow.expiresAtMs||value.receivedAtMs>observedAt||
    !closedObject(value.counters,diagnosticCounterNames)||Object.keys(value.counters).length!==diagnosticCounterNames.length)throw Error('invalid');
 const counts=diagnosticCounterNames.map(name=>value.counters[name]);
 if(counts.some(count=>!Number.isSafeInteger(count)||count<0||count>4096)||
    counts.reduce((total,count)=>total+count,0)>4096)throw Error('invalid');
 return value;
}
function clearDiagnosticWindow(){
 diagnosticRequest?.abort();diagnosticRequest=null;diagnosticRetry=null;
 clearDiagnosticResult();
 $('diagnostic-window').open=false;
 $('diagnostic-window-duration').value='300';
 showDiagnosticWindow(null);
}
function expireDiagnosticWindow(){
 if(diagnosticWindow?.state!=='requested')return;
 const elapsed=Math.max(0,performance.now()-diagnosticWindow.sampleMono,Date.now()-diagnosticWindow.sampleWall);
 const remaining=diagnosticWindow.remaining-elapsed;
 clearTimeout(diagnosticTimer);
 if(remaining>0){diagnosticTimer=setTimeout(expireDiagnosticWindow,remaining);return;}
 diagnosticWindow.state='expired';
 $('diagnostic-window-status').textContent=diagnosticStates.expired;
 diagnosticWindowControls();
}
function showDiagnosticWindow(value,observedAt){
 diagnosticWindow=value;clearTimeout(diagnosticTimer);
 const time=$('diagnostic-window-time');
 time.replaceChildren();time.removeAttribute('datetime');
 $('diagnostic-window-expiry').hidden=!value?.expiresAtMs;
 $('diagnostic-window-status').textContent=value?diagnosticStates[value.state]:'';
 if(value?.expiresAtMs){
  time.dateTime=inventoryDate(value.expiresAtMs);
  time.textContent=new Intl.DateTimeFormat('ru',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
   second:'2-digit',timeZoneName:'short'}).format(value.expiresAtMs);
  diagnosticWindow.remaining=Math.max(0,value.expiresAtMs-observedAt);
  diagnosticWindow.sampleMono=performance.now();
  diagnosticWindow.sampleWall=Date.now();
 }
 expireDiagnosticWindow();diagnosticWindowControls();
}
function diagnosticWindowReply(value,operation){
 if(!closedObject(value,['device','state','windowId','requestedAtMs','expiresAtMs'])||value.device!==operation.payload.id||
    !Object.hasOwn(diagnosticStates,value.state))throw Error('invalid');
 if(value.state==='none'){
  if(operation.action!=='get'||Object.keys(value).length!==2)throw Error('invalid');
 }else if(typeof value.windowId!=='string'||!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value.windowId)||
    !Number.isSafeInteger(value.requestedAtMs)||!Number.isSafeInteger(value.expiresAtMs)||value.requestedAtMs<1||
    value.expiresAtMs<=value.requestedAtMs||value.expiresAtMs-value.requestedAtMs>900000||
    !Number.isFinite(new Date(value.expiresAtMs).getTime()))throw Error('invalid');
 if(operation.action==='cancel'&&(value.windowId!==operation.payload.windowId||!['canceled','expired'].includes(value.state)))throw Error('invalid');
 if(operation.action==='create'&&value.expiresAtMs-value.requestedAtMs>operation.payload.ttlSeconds*1000)throw Error('invalid');
 return value;
}
async function runDiagnosticWindow(kind){
 expireDiagnosticWindow();
 if(!authenticated||busy||pending||!layerInventory||diagnosticRequest)return;
 const selected=layerInventory,epoch=inventoryEpoch,payload={id:selected.device};
 if(kind==='create'){
  if(diagnosticRetry||diagnosticWindow?.state==='requested')return;
  payload.ttlSeconds=Number($('diagnostic-window-duration').value);
  if(!diagnosticDurations.has(payload.ttlSeconds))return;
 }
 if(kind==='cancel'){
  if(diagnosticRetry||diagnosticWindow?.state!=='requested')return;
  payload.windowId=diagnosticWindow.windowId;
 }
 const operation=kind==='retry'?diagnosticRetry:{action:kind,payload,body:envelope('diagnostics.window.'+kind,payload)};
 if(!operation||operation.payload.id!==selected.device)return;
 clearDiagnosticResult();
 const controller=new AbortController();diagnosticRequest=controller;
 const current=()=>authenticated&&diagnosticRequest===controller&&inventoryEpoch===epoch&&layerInventory===selected;
 const notice=$('diagnostic-window-status');
 notice.textContent=operation.action==='get'?'Проверяем запрос…':'Отправляем действие…';
 diagnosticWindowControls();
 try{
  const started=performance.now();
  let serverDate=NaN;
  const result=await request('/control/action',operation.body,controller.signal,headers=>{serverDate=Date.parse(headers.get('Date'));});
  if(!current())return;
  const value=diagnosticWindowReply(result,operation);
  diagnosticRetry=null;
  const observedAt=Number.isFinite(serverDate)?serverDate+1000+performance.now()-started:Date.now();
  showDiagnosticWindow(value,observedAt);
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или нет доступа к диагностическим окнам.','danger');controls();}
   return;
  }
  if(operation.action!=='get')diagnosticRetry=error.message==='conflict'?null:operation;
  showDiagnosticWindow(null);
  notice.textContent=({
   conflict:'Запрос уже существует или состояние изменилось. Проверьте текущий запрос.',
   reauth:'Подтвердите вход и повторите действие.',
   timeout:'Сервер не ответил. Проверьте состояние или повторите действие.',
   invalid:'Ответ не соответствует выбранному устройству или запросу.',
  })[error.message]||'Не удалось получить состояние запроса. Проверьте его снова.';
 }finally{
  if(current()){
   diagnosticRequest=null;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
async function loadDiagnosticResult(){
 expireDiagnosticWindow();
 if($('diagnostic-window-result-load').disabled||!layerInventory||!diagnosticWindow?.windowId)return;
 const selected=layerInventory,epoch=inventoryEpoch,selectedWindow=diagnosticWindow;
 clearDiagnosticResult();
 const controller=new AbortController();diagnosticResultRequest=controller;
 const current=()=>authenticated&&diagnosticResultRequest===controller&&inventoryEpoch===epoch&&layerInventory===selected&&diagnosticWindow===selectedWindow;
 const notice=$('diagnostic-window-result-status');
 notice.textContent='Загружаем результат…';
 diagnosticWindowControls();
 try{
  const started=performance.now();
  let serverDate=NaN;
  const result=await request('/control/action',envelope('diagnostics.window.result.read',{id:selected.device,windowId:selectedWindow.windowId}),
   controller.signal,headers=>{serverDate=Date.parse(headers.get('Date'));});
  if(!current())return;
  const observedAt=Number.isFinite(serverDate)?serverDate+1000+performance.now()-started:Date.now();
  const value=diagnosticResultReply(result,selectedWindow,selected,observedAt);
  const remaining=value.receivedAtMs+diagnosticResultRetentionMs-observedAt;
  if(remaining<=0){notice.textContent='Результат этого окна недоступен.';return;}
  const time=$('diagnostic-window-result-time');
  time.dateTime=inventoryDate(value.receivedAtMs);
  time.textContent=new Intl.DateTimeFormat('ru',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
   second:'2-digit',timeZoneName:'short'}).format(value.receivedAtMs);
  for(const name of diagnosticCounterNames)$('diagnostic-counter-'+name).textContent=String(value.counters[name]);
  diagnosticResultClock={remaining,mono:performance.now(),wall:Date.now()};
  $('diagnostic-window-result').hidden=false;
  notice.textContent='Результат загружен.';
  expireDiagnosticResult();
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){status('Вход завершён или нет доступа к результату диагностики.','danger');controls();}
   return;
  }
  notice.textContent=({
   reauth:'Подтвердите вход и загрузите результат снова.',
   not_found:'Результат этого окна недоступен.',
   invalid:'Ответ не соответствует выбранному устройству или окну.',
  })[error.message]||'Не удалось загрузить результат. Повторите попытку.';
 }finally{
  if(current()){
   diagnosticResultRequest=null;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}
  }
 }
}
for(const action of ['read','create','cancel','retry'])
 $('diagnostic-window-'+action).onclick=()=>void runDiagnosticWindow(action==='read'?'get':action);
$('diagnostic-window-result-load').onclick=()=>void loadDiagnosticResult();
for(const kind of ['request','get','cancel','result-read','retry'])
 $('device-support-status-'+kind).onclick=()=>void supportStatusRun(kind);
for(const field of ['duration','request-confirm','cancel-confirm'])
 $('device-support-status-'+field).onchange=supportStatusControls;
$('device-support-status-command').oninput=()=>{
 resetSupportStatusRead();supportStatusRetry=null;
 $('device-support-status-cancel-confirm').checked=false;
 $('device-support-status-notice').textContent='';
 supportStatusControls();
};
window.addEventListener('pagehide',clearSupportStatus);
reconnectField('duration').onchange=()=>{reconnectField('confirm').checked=false;supportReconnectControls();};
reconnectField('confirm').onchange=supportReconnectControls;
reconnectField('request').onclick=()=>void supportReconnectRun(false);
reconnectField('retry').onclick=()=>void supportReconnectRun(true);
archiveField('duration').onchange=()=>{archiveField('confirm').checked=false;supportArchiveControls();};
archiveField('confirm').onchange=supportArchiveControls;
archiveField('request').onclick=()=>void supportArchiveRun(false);
archiveField('download-command').oninput=()=>{
 if(!supportArchiveRequest&&!supportArchiveDownload)resetSupportArchiveRead();
 supportArchiveControls();
};
archiveField('get').onclick=()=>void readSupportArchiveState();
archiveField('download').onclick=()=>void downloadSupportArchive();
archiveField('retry').onclick=()=>void supportArchiveRun(true);
$('device-support-archive').ontoggle=event=>{if(!event.currentTarget.open)clearSupportArchive();};
assignedRouteField('load').onclick=()=>void loadAssignedRouteOptions();
assignedRouteField('cancel-read').onclick=()=>{resetAssignedRouteRead();clearAssignedRouteView();assignedRouteField('notice').textContent='Загрузка отменена.';assignedRouteControls();};
for(const field of ['profile','duration'])assignedRouteField(field).onchange=()=>{
 if(assignedRouteField(field).disabled)return;
 assignedRouteField('confirm').checked=false;clearAssignedRouteReceipt();assignedRouteControls();
};
assignedRouteField('confirm').onchange=assignedRouteControls;
assignedRouteField('request').onclick=()=>void submitAssignedRoute(false);
assignedRouteField('retry').onclick=()=>void submitAssignedRoute(true);
assignedRouteField('result-load').onclick=loadAssignedRouteResult;
assignedRouteField('result-cancel').onclick=()=>{
 if(assignedRouteField('result-cancel').disabled)return;
 clearAssignedRouteResult();assignedRouteField('result-notice').textContent='Загрузка результата прервана.';
 controls();if(!assignedRouteField('result-load').disabled)assignedRouteField('result-load').focus();
};
$('device-assigned-route').ontoggle=event=>{if(!event.currentTarget.open)clearAssignedRoute();else assignedRouteControls();};
window.addEventListener('pagehide',clearAssignedRoute);
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden){assignedRouteControls();return;}
 // Only a server-rejected MFA operation survives a tab switch for Keycloak.
 // No work can run while hidden, and its original expiry timer is unchanged.
 if(assignedRouteResultReauth&&assignedRouteReceipt===assignedRouteResultReauth.receipt&&assignedRouteReceiptCurrent()&&!assignedRouteResultRequest){
  clearAssignedRouteResult({preserveReauth:true});assignedRouteControls();
 }else if(assignedRouteRetry&&assignedRouteView===assignedRouteRetry.view&&!assignedRouteRead&&!assignedRouteSubmit){
  assignedRouteField('confirm').checked=false;clearAssignedRouteReceipt();assignedRouteControls();
 }else clearAssignedRoute();
});
window.addEventListener('pagehide',clearSupportReconnect);
window.addEventListener('pagehide',clearSupportArchive);
document.addEventListener('visibilitychange',()=>{
 if(document.hidden)clearSupportArchiveState();
 supportArchiveControls();
});
document.addEventListener('visibilitychange',expireDiagnosticWindow);
document.addEventListener('visibilitychange',expireDiagnosticResult);
window.addEventListener('pageshow',expireDiagnosticWindow);
window.addEventListener('pageshow',expireDiagnosticResult);
function validPublicationComment(text){
 return typeof text==='string'&&text.length>0&&new TextEncoder().encode(text).byteLength<=256&&text===text.trim()&&
  !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\uFFFD]/u.test(text);
}
function showHistoryPublications(list, versions){
 for(const {revision,publication} of versions){
  const author=publication?.authorRef, publishedAt=publication?.publishedAtMs;
  if(typeof author!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(author)||
     !Number.isSafeInteger(publishedAt)||publishedAt<=0||!Number.isFinite(new Date(publishedAt).getTime()))continue;
  const item=textItem(list,'Версия '+revision+' · Опубликована ');
  const time=document.createElement('time');
  time.dateTime=inventoryDate(publishedAt);
  time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'medium',timeStyle:'short'}).format(publishedAt);
  item.append(time,' · ID автора '+author);
  if(validPublicationComment(publication.comment)){
   const comment=document.createElement('p');comment.textContent='Комментарий · '+publication.comment;item.append(comment);
  }
 }
 list.hidden=list.children.length===0;
}
$('inventory-history-load').onclick=async()=>{
 const selected=layerInventory, epoch=inventoryEpoch;
 if(!authenticated||!selected||selected.revision<1||historyRequest)return;
 const controller=new AbortController();historyRequest=controller;
 const current=()=>authenticated&&historyRequest===controller&&inventoryEpoch===epoch&&layerInventory===selected;
 const output=$('inventory-history-status'), list=$('inventory-history-diff');
 const publications=$('inventory-history-publications');
 historyDecisionRollback=null;historyDeviceRestore=null;layerControls();
 publications.replaceChildren();publications.hidden=true;
 list.replaceChildren();output.textContent='Загружаем опубликованные версии…';$('inventory-history-load').disabled=true;
 try {
  const {device,owner,revision,hash}=selected;
  const read=payload=>action('configuration.history.get',{id:device,includePublication:true,includePublicationComment:true,...payload},controller.signal);
  const head=await read({revision,hash,includePrevious:true});
  if(!current())return;
  const after=historicalFields(head,{revision,hash},device,owner), prev=head.previous;
  if(head.currentRevision!==revision)throw Error('conflict');
  if(revision===1){
   if(prev!==undefined)throw Error('invalid');
   showHistoryPublications(publications,[head]);
   output.textContent='Опубликована версия 1.';
   return;
  }
  if(prev?.revision!==revision-1||typeof prev.hash!=='string'||!/^[0-9a-f]{64}$/.test(prev.hash))throw Error('invalid');
  const prior=await read({revision:prev.revision,hash:prev.hash});
  if(!current())return;
  const before=historicalFields(prior,prev,device,owner);
  if(prior.currentRevision!==revision)throw Error('conflict');
  for(const path of [...new Set([...before.keys(),...after.keys()])].sort()){
   if(equal(before.get(path),after.get(path)))continue;
   const change=!before.has(path)?'Добавлено':!after.has(path)?'Удалено':'Изменено';
   textItem(list,change+' · '+path);
  }
  const rollback={head,prior,selected,epoch}, now=Date.now();
  if(prepareDecisionRollback(head,prior,now))historyDecisionRollback=rollback;
  if(prepareDeviceRestore(head,prior,now))historyDeviceRestore=rollback;
  showHistoryPublications(publications,[prior,head]);
  output.textContent='Версии '+prev.revision+' → '+revision+'. '+(list.children.length?'Изменений: '+list.children.length+'.':'Настройки и их источники совпадают.');
 }catch(error){
  if(!current())return;
  list.replaceChildren();
  publications.replaceChildren();publications.hidden=true;
  output.textContent=error.message==='conflict'?'Опубликована новая версия. Откройте карточку заново.':
   error.message==='reauth'?'Для просмотра истории подтвердите вход.':
   ['not_found','denied'].includes(error.message)?'Нет доступа к истории этой конфигурации.':'Не удалось сравнить версии. Повторите попытку.';
 }finally{
  if(current()){historyRequest=null;$('inventory-history-load').disabled=false;controls();
   if(reauthenticationFocus){reauthenticationFocus=false;$('reauthentication-title').focus();}}
 }
};
async function stageHistoryDraft(deviceRestore){
 const choice=deviceRestore?historyDeviceRestore:historyDecisionRollback;
 const here=inventoryVisit();
 const selected=()=>here()&&choice===(deviceRestore?historyDeviceRestore:historyDecisionRollback)&&
  choice.selected===layerInventory&&choice.epoch===inventoryEpoch;
 if(!choice||!selected()||pending||layerJob||historyRequest||hasUnsavedLayerProposal())throw Error('invalid');
 const clearChoice=()=>{
  if(deviceRestore)historyDeviceRestore=null;
  else historyDecisionRollback=null;
 };
 const {head,prior}=choice;
 const controller=new AbortController();historyRequest=controller;
 try{
  const current=await action('configuration.inventory.get',{id:head.device},controller.signal);
  if(!selected())return;
  if(current?.historical||current?.device!==head.device||current.owner!==head.owner||current.revision!==head.revision||
     current.currentRevision!==head.revision||current.hash!==head.hash||current.mode!==head.mode||
     current.state!=='assigned'||current.approvalUntilMs!==head.approvalUntilMs||!equal(current.layers,head.layers)){
   clearChoice();throw Error('conflict');
  }
  let layers;
  if(deviceRestore){
   const freshPrior=await action('configuration.history.get',{id:head.device,revision:prior.revision,hash:prior.hash},controller.signal);
   if(!selected())return;
   historicalFields(freshPrior,{revision:prior.revision,hash:prior.hash},head.device,head.owner);
   const freshHead={...current,historical:true,previous:head.previous};
   layers=prepareDeviceRestore(freshHead,freshPrior,Date.now());
  }else{
   layers=prepareDecisionRollback(head,prior,Date.now());
  }
  if(!layers||hasUnsavedLayerProposal()){clearChoice();throw Error('invalid');}
  setNewLayerDraft(current,current.mode,layers,current.approvalUntilMs);
  // The editor is still disabled by work(). Its hashchange runs after the
  // current task releases the controls and must take precedence over the title.
  historyEditorFocus={session:sessionEpoch,id:$('layer-id').value};
  location.hash='#layer-title';
  const content=deviceRestore?'Настройки устройства':'Параметры алгоритма';
  status(content+' из версии '+prior.revision+' перенесены в черновик. Сохраните черновик, проверьте изменения и подтвердите публикацию.');
 }catch(error){
  const denied=error.message==='denied'||error.message==='login';
  if(deviceRestore&&selected()&&(denied||error.message==='not_found'||error.message==='stale_session'))clearChoice();
  // Ending the session cancels inventory reads. Keep the actual access error visible.
  if(denied||error.message==='reauth'||(!controller.signal.aborted&&here()))throw error;
 }finally{
  if(historyRequest===controller)historyRequest=null;
 }
}
$('inventory-history-decision-rollback').onclick=()=>work(()=>stageHistoryDraft(false));
$('inventory-history-device-restore').onclick=()=>work(()=>stageHistoryDraft(true));
// Pending and blocked also cover initial issuance. Only a confirmed peer
// retirement proves removal, even when the SYN443 registration is active.
const peerRegistrationLabels={
 untracked:'Нет сведений об операциях с пиром.',
 never_issued:'В учтённых операциях пир не был зарегистрирован.',
 managed:'Пир зарегистрирован.',
 pending:'Операция с пиром ещё не подтверждена.',
 blocked:'Операция с пиром заблокирована. Требуется проверка администратора.',
 confirmed:'Отзыв пира подтверждён.'
};
function revocationField(key){return $('device-revocation-'+key);}
function revocationControls(){
 const locked=busy||!authenticated||!!pending||!!revocationRead;
 revocationField('read').disabled=locked;
 const review=revocationReview,confirm=revocationField('confirm');
 revocationField('start').disabled=locked||!review||review.open;
 confirm.disabled=locked||!review?.open;
 revocationField('apply').disabled=confirm.disabled||!review?.matched||confirm.value!==review.id;
 revocationField('verify').disabled=locked;
}
function clearDeviceRevocation(){
 const prior=revocationRead;revocationRead=null;prior?.controller.abort();
 clearTimeout(revocationTimer);revocationReview=null;
 for(const key of ['view','clear','start','review','verify'])revocationField(key).hidden=true;
 for(const key of ['notice','id','time','access','peer','review-id','hint'])revocationField(key).replaceChildren();
 bindRevocationActions();
 revocationField('start').setAttribute('aria-expanded','false');
 revocationField('confirm').value='';
 revocationField('confirm').removeAttribute('aria-invalid');
 revocationField('time').removeAttribute('datetime');
 revocationControls();
}
function revocationContext(id){
 return {id,field:$('inventory-device').value,owner:deviceOwner,epoch:inventoryEpoch,here:inventoryVisit(),controller:new AbortController()};
}
function sameRevocationContext(record){
 return record.here()&&record.epoch===inventoryEpoch&&record.owner===deviceOwner&&
  $('inventory-device').value===record.field&&record.field.trim()===record.id;
}
async function requestRevocation(record,operation){
 // Pair the receipt with this response's HTTP Date. The workstation clock is
 // only a second elapsed-time bound, never proof of the server's current time.
 record.startMono=performance.now();
 record.startWall=Date.now();
 let rawDate;
 const result=await request('/control/action',operation,record.controller.signal,headers=>{
  rawDate=headers.get('Date');
 },200);
 const observed=operation.action==='configuration.revocation.get'?result?.observedAtMs:result?.recordedAtMs;
 if(!supportStatusTimestamp(observed))throw Error('invalid_reply');
 const lower=Date.parse(rawDate),transit=performance.now()-record.startMono;
 if(!supportStatusTimestamp(lower)||new Date(lower).toUTCString()!==rawDate||
  transit<0||observed<lower-30000||observed>lower+1000+transit)throw Error('revocation_time');
 // The committed read is dated in whole seconds before the observation.
 // Reserve its precision even when the observation is ahead of the HTTP date.
 const precision=operation.action==='configuration.revocation.get'?1000:0;
 record.initialAge=Math.max(precision,lower+1000-observed);
 if(revocationRemaining(record)<=0)throw Error('revocation_time');
 return result;
}
function revocationRemaining(review){
 // Count the initial lookup itself and include time spent asleep, even when timers were suspended.
 const mono=performance.now()-review.startMono,wall=Date.now()-review.startWall;
 return mono>=0&&wall>=0?180000-review.initialAge-Math.max(mono,wall):0;
}
function reviewStillValid(review){
 if(revocationReview!==review)return false;
 if(!sameRevocationContext(review)||review.owner&&!deviceIds.has(review.id)){
  clearDeviceRevocation();return false;
 }
 if(revocationRemaining(review)>0)return true;
 const focused=revocationField('review').contains(document.activeElement)||document.activeElement===revocationField('start');
 clearDeviceRevocation();
 revocationField('notice').textContent='Три минуты истекли. Нажмите «Статус доступа», чтобы проверить устройство заново.';
 if(focused)revocationField('notice').focus();
 return false;
}
// Bind the hidden buttons too. Each callback belongs to one review or
// follow-up. A callback captured before the next visit cannot act on it.
function bindRevocationActions(review=null,op=null){
 const start=revocationField('start'),confirm=revocationField('confirm'),verify=revocationField('verify');
 start.onclick=()=>{
  if(!review||busy||pending||!reviewStillValid(review)||review.open)return;
  review.open=true;
  start.setAttribute('aria-expanded','true');
  revocationField('review-id').textContent=review.id;
  revocationField('review').hidden=false;
  revocationField('hint').textContent='Сохраните регистр букв. Не добавляйте пробелы.';
  revocationControls();
  revocationField('heading').focus();
 };
 revocationField('apply').onclick=()=>{
  if(!review||busy||pending||!reviewStillValid(review)||!review.open||!review.matched||confirm.value!==review.id)return;
  const requestId=crypto.randomUUID();
  if(requestId===review.requestId){clearDeviceRevocation();return;}
  const payload={id:review.id,confirmDevice:confirm.value,reviewRequestId:review.requestId};
  // Consume the proof synchronously. Neither a missing response nor the MFA flow may replay it.
  discardRegistrationCard(review.id);
  void work(()=>{
   // Rendering the busy controls can cross the review deadline too.
   if(revocationRemaining(review)<=0){
    revocationField('notice').textContent='Три минуты истекли. Нажмите «Статус доступа», чтобы проверить устройство заново.';
    return;
   }
   return submitDeviceRevocation({version:1,action:'configuration.revocation.apply',requestId,payload});
  });
 };
 verify.onclick=function verifyResult(){
  if(!op||verify.onclick!==verifyResult||busy||pending||!sameRevocationContext(op))return;
  // A retired registration cannot be found in an active owner's inventory.
  // Leave that scope only on an explicit click. Do not fetch a broader list.
  if(op.owner){clearUserLookup(true);setDeviceOwner('');clearDevices();}
  void readDeviceRevocation();
 };
}
bindRevocationActions();
function offerRevocation(review){
 revocationReview=review;
 const start=revocationField('start');
 const expire=()=>{
  if(reviewStillValid(review))revocationTimer=setTimeout(expire,Math.max(1,Math.ceil(revocationRemaining(review))));
 };
 expire();
 if(revocationReview!==review)return;
 start.hidden=false;
 bindRevocationActions(review);
}
revocationField('confirm').oninput=()=>{
 const review=revocationReview,field=revocationField('confirm');
 if(!review?.open||!reviewStillValid(review))return;
 review.matched=field.value===review.id;
 field.setAttribute('aria-invalid',String(!!field.value&&!review.matched));
 revocationField('hint').textContent=review.matched?'ID совпадает.':
  field.value?'ID не совпадает. Проверьте регистр и пробелы.':'Повторите ID устройства для подтверждения.';
 revocationControls();
};
function cancelDeviceRevocation(){
 clearDeviceRevocation();revocationField('read').focus();
}
revocationField('cancel').onclick=cancelDeviceRevocation;
revocationField('review').onkeydown=event=>{
 if(event.key==='Escape'){event.preventDefault();cancelDeviceRevocation();}
};
function discardRegistrationCard(id){
 clearInventory();clearDraftInventory();
 $('inventory-status').replaceChildren();
 if(linkedDevice()===id)history.replaceState(null,'','/#inventory-title');
}
function retireRevokedDevice(id){
 deviceFavorites.delete(id);
 if(!deviceIds.delete(id))return;
 for(const row of [...$('device-rows').children]){
  if(row.dataset.id===id){reportExpiries.delete(row);row.remove();}
 }
 filterDevices();
}
function offerRevocationCheck(op,message){
 const notice=revocationField('notice'),verify=revocationField('verify');
 notice.textContent=message;
 revocationField('clear').hidden=false;
 revocationField('verify-label').textContent=op.owner?'Снять фильтр пользователя и проверить результат':'Проверить результат';
 verify.hidden=false;
 bindRevocationActions(null,op);
 notice.focus();
}
async function submitDeviceRevocation(body){
 const id=body.payload.id,op=revocationContext(id);
 const current=()=>revocationRead===op&&sameRevocationContext(op);
 revocationRead=op;
 revocationField('notice').textContent='Отправляем запрос на блокировку…';
 try{
  const result=await requestRevocation(op,body);
  if(!current())return;
  const keys=['device','requestId','controlAccess','recordedAtMs','proxyRevocation'];
  if(!closedObject(result,keys)||Object.keys(result).length!==keys.length||result.device!==id||
   result.requestId!==body.requestId||result.controlAccess!=='revoked'||result.proxyRevocation!=='unsupported'||
   !supportStatusTimestamp(result.recordedAtMs))throw Error('invalid_reply');
  retireRevokedDevice(id);
  const time=new Intl.DateTimeFormat('ru',{dateStyle:'medium',timeStyle:'medium'}).format(result.recordedAtMs);
  offerRevocationCheck(op,`Доступ устройства ${id} к SYN443 заблокирован. Сеансы SYN443 завершены. Записано ${time}. Проверьте пир NetBird отдельно. Внешние прокси и кеш могут сохраниться.`);
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message))
    status('Блокировка не подтверждена. Проверьте права, войдите и заново проверьте статус доступа.','danger');
   return;
  }
  if(error.message==='reauth'){
   revocationField('notice').textContent='Блокировка не подтверждена. Подтвердите вход и заново нажмите «Статус доступа».';
   status('Подтвердите вход в Keycloak, затем заново проверьте статус доступа. Блокировка не повторится автоматически.','danger');
  }else{
   offerRevocationCheck(op,error.message==='conflict'?
    'Статус изменился или проверка устарела. Блокировка не подтверждена. Заново проверьте статус доступа.':
    'Результат блокировки неизвестен. Проверьте статус доступа перед новой попыткой.');
  }
 }finally{
  if(revocationRead===op){if(current())revocationRead=null;else clearDeviceRevocation();}
 }
}
async function readDeviceRevocation(){
 // An inactive registration may have no current inventory card. Authorization
 // for this exact ID is checked by the server on every explicit read.
 const foreground=()=>authenticated&&!document.hidden&&!$('inventory-title').closest('.workspace-page').hidden;
 if(!foreground()||busy||pending||revocationRead)return;
 clearDeviceRevocation();
 const field=$('inventory-device'),id=field.value.trim(),notice=$('device-revocation-notice');
 if(deviceOwner&&!deviceIds.has(id)){
  notice.textContent='Выберите устройство из списка пользователя или сбросьте фильтр.';
  return;
 }
 if(!deviceID.test(id)){
  notice.textContent='Введите ID устройства. Допустимы латинские буквы, цифры, дефис и подчёркивание.';
  field.focus();return;
 }
 const owner={...revocationContext(id),requestId:crypto.randomUUID()};
 revocationRead=owner;revocationControls();
 const current=()=>revocationRead===owner&&sameRevocationContext(owner)&&(!owner.owner||deviceIds.has(id));
 notice.textContent='Проверяем статус доступа…';
 $('device-revocation-clear').hidden=false;
 try{
  const view=await requestRevocation(owner,{
   version:1,action:'configuration.revocation.get',requestId:owner.requestId,payload:{id}
  });
  if(!current())return;
  const keys=['device','controlAccess','netbirdPeer','proxyRevocation','observedAtMs'];
  if(!closedObject(view,keys)||Object.keys(view).length!==keys.length||view.device!==id||
   !['active','revoked'].includes(view.controlAccess)||typeof view.netbirdPeer!=='string'||
   !Object.hasOwn(peerRegistrationLabels,view.netbirdPeer)||view.proxyRevocation!=='unsupported'||
   (view.controlAccess==='revoked'&&view.netbirdPeer==='managed')||
   !supportStatusTimestamp(view.observedAtMs))throw Error('invalid_reply');
  if(view.controlAccess==='revoked'){
   // An explicit check may be the first confirmation after a lost write response.
   revocationRead=null;
   if(layerInventory?.device===id||linkedDevice()===id)discardRegistrationCard(id);
   retireRevokedDevice(id);
   revocationField('clear').hidden=false;
   controls();
  }
  const time=$('device-revocation-time'),observed=inventoryDate(view.observedAtMs);
  time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'medium',timeStyle:'medium'}).format(view.observedAtMs);
  time.dateTime=observed;
  $('device-revocation-id').textContent=id;
  $('device-revocation-access').textContent=view.controlAccess==='active'?'Активна':'Отозвана';
  // A queued registration can still be pending after device revocation.
  // This state alone cannot establish that a peer was ever issued.
  $('device-revocation-peer').textContent=peerRegistrationLabels[view.netbirdPeer];
  $('device-revocation-view').hidden=false;
  notice.textContent='Проверка завершена.';
  if(view.controlAccess==='active')offerRevocation(owner);
 }catch(error){
  if(!current()){
   if(!authenticated&&['login','denied'].includes(error.message)){
    status(error.message==='login'?'Сессия завершена. Войдите снова.':'Недостаточно прав для проверки статуса доступа.','danger');
    controls();
   }
   return;
  }
  notice.textContent=({
   revocation_time:'Не удалось подтвердить время ответа сервера. Проверьте статус доступа заново.',
   not_found:'Устройство не найдено или недоступно для проверки. Проверьте ID и права доступа.',
   invalid:'Проверьте ID устройства и доступность проверки на сервере.',
   invalid_reply:'Сервер вернул некорректный результат. Повторите проверку.',
   timeout:'Сервер не ответил вовремя. Повторите проверку.',
   reauth:'Подтвердите вход и повторите проверку.'
  })[error.message]||'Не удалось проверить статус доступа. Повторите попытку.';
  if(error.message==='reauth')controls();
 }finally{
  if(revocationRead===owner){
   if(!current())clearDeviceRevocation();
   else{revocationRead=null;revocationControls();}
  }
 }
}
$('device-revocation-read').onclick=()=>void readDeviceRevocation();
$('device-revocation-clear').onclick=cancelDeviceRevocation;
// Retire a pending lookup before waiting for a replacement session or MFA check.
for(const id of ['reauthentication-start','reauthentication-check'])$(id).addEventListener('click',clearDeviceRevocation);
$('inventory-form').addEventListener('reset',clearDeviceRevocation);
$('inventory-device').addEventListener('change',clearDeviceRevocation);
for(const name of ['hashchange','pagehide','syn443-console-session-ended'])window.addEventListener(name,clearDeviceRevocation);
document.addEventListener('visibilitychange',()=>{if(document.hidden)clearDeviceRevocation();});
async function loadInventory(fromList=false){
 const device=$('inventory-device').value.trim(),owner=deviceOwner;
 if(!deviceID.test(device))throw Error('invalid');
 const here=inventoryVisit();
 clearInventory();
 const epoch=inventoryEpoch,receipt=layerPublishedEditor?.receipt;
 const publication=receipt?.device===device?receipt:null;
 let openingCard=true;
 $('inventory-status').textContent='Загружаем конфигурацию…';
 try{
  const startMono=performance.now(),startWall=Date.now();
  let view;
  try{view=await action('configuration.inventory.get',{id:device,includeReportExpiry:true});}
  catch(error){
   if(error.message!=='invalid'||epoch!==inventoryEpoch||!authenticated||$('inventory-device').value.trim()!==device)throw error;
   view=await action('configuration.inventory.get',{id:device});
  }
  if(epoch!==inventoryEpoch||!authenticated||$('inventory-device').value.trim()!==device)return;
  openingCard=false;
  if(view?.device!==device||owner!==deviceOwner)throw Error('invalid');
  if(owner&&view.owner!==owner){
   // A device can change owners between listing and opening the card.
   // Retire that page before offering another read in the same scope.
   if(deviceIds.has(device)){
    clearDevices();
    $('devices-status').textContent='Не удалось подтвердить владельца устройства. Обновите список.';
   }
   throw Error('owner_mismatch');
  }
  if(publication){
   if(publication!==layerPublishedEditor?.receipt||publication.session!==sessionEpoch)throw Error('invalid');
   if(view.owner!==publication.owner){
    layerPublishedEditor.receipt=null;
    throw Error('invalid');
   }
  }
  showInventory(view,startMono,startWall,publication);
  $('devices-disclosure').open=false;
  if(!fromList||here()){
   $('inventory-view').focus({preventScroll:true});
   if(fromList)window.scrollTo(0,0);
  }
  layerInventory=structuredClone(view);
  $('inventory-history').hidden=view.revision<1;
  $('inventory-history-load').textContent=view.revision===1?'Сведения о публикации':'Сравнить опубликованные версии';
  await loadRuntime();
  if(epoch!==inventoryEpoch)return;
  $('inventory-status').textContent='Конфигурация загружена.';
 }catch(error){
  if(error.message==='stale_session'||epoch!==inventoryEpoch&&authenticated)return;
  clearInventory();
  // A denied card already ended this session. Never send its deep link
  // back through sign-in in a loop. A 401 or fresh MFA keeps the target.
  if(openingCard&&error.message==='denied'&&!authenticated&&linkedDevice()===device){
   history.replaceState(null,'','/#inventory-title');
   throw Error('linked_card_denied');
  }
  if(authenticated&&['timeout','not_found','owner_mismatch'].includes(error.message)){
   const feedback=$('inventory-status');
   feedback.textContent=error.message==='owner_mismatch'?'Карточка не соответствует выбранному пользователю. Обновите список или сбросьте фильтр.':
    error.message==='timeout'?'Сервер не ответил вовремя. Откройте карточку ещё раз.':
    'Карточка недоступна. Проверить статус доступа по ID можно отдельно.';
   if(fromList&&here()){
    feedback.focus({preventScroll:true});
    feedback.scrollIntoView({block:'center'});
   }
   return;
  }
  $('inventory-status').textContent=error.message==='invalid'?'Карточка не соответствует выбранному устройству.':
   error.message==='denied'?'Проверьте права доступа и повторите вход.':
   error.message==='login'?'Сессия завершена. Войдите снова.':'Не удалось загрузить карточку. Повторите попытку.';
  throw error;
 }
}
function clearRuntime(){
 runtimePolling=false;clearTimeout(runtimeRefreshTimer);runtimeRefreshTimer=null;
 const prior=runtimeRequest;runtimeRequest=null;prior?.controller.abort();
 runtimeEpoch++;runtimeReport=null;runtimeClock=null;clearTimeout(runtimeTimer);runtimeTimer=null;
 for(const id of ['inventory-runtime','inventory-runtime-detail','inventory-runtime-selector','inventory-runtime-time'])$(id).replaceChildren();
 $('inventory-runtime-selector').hidden=true;
 $('inventory-runtime-time').hidden=true;$('inventory-runtime-time').removeAttribute('datetime');delete $('inventory-runtime').dataset.tone;
 $('inventory-runtime-engines').hidden=true;
}
function checkedRuntime(view,device){
 const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join('|')===[...keys].sort().join('|');
 const integer=(n,min=0,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
 if(!view||!['none','recent','stale'].includes(view.state)||view.device!==device||!integer(view.observedAtMs,1))throw Error('invalid');
 const viewFields=['device','observedAtMs','state'];
 if(view.state!=='none')viewFields.push('report');
 if(view.report?.version===2)viewFields.push('selectedRouteValidUntilMs');
 if(!exact(view,viewFields))throw Error('invalid');
 if(view.state==='none')return null;
 const r=view.report;
 const fields=['version','sequence','build','phase','policyRevision','engineKnown','engineActive','network','sampledAtMs','receivedAtMs'];
 if(r?.version===2)fields.push('selectedRoute');
 if(!exact(r,fields)||![1,2].includes(r.version)||!integer(r.sequence,1)||!integer(r.build,1,2100000000)||!integer(r.policyRevision)||typeof r.engineKnown!=='boolean'||typeof r.engineActive!=='boolean'||!integer(r.sampledAtMs,1)||!integer(r.receivedAtMs,1)||r.receivedAtMs>view.observedAtMs||r.sampledAtMs<r.receivedAtMs-120000||r.sampledAtMs>r.receivedAtMs+30000)throw Error('invalid');
 if(!['off','starting','online','recovering','no_network','blocked','unknown'].includes(r.phase)||!['none','wifi','cellular','unknown'].includes(r.network)||!r.engineKnown&&r.engineActive||r.phase==='online'&&(!r.engineKnown||!r.engineActive||r.policyRevision===0)||r.phase==='off'&&(!r.engineKnown||r.engineActive))throw Error('invalid');
 const remaining=Math.min(r.sampledAtMs,r.receivedAtMs)+180000-view.observedAtMs;
 if((remaining>0)!==(view.state==='recent'))throw Error('invalid');
 inventoryDate(r.receivedAtMs);
 let routeRemaining=0;
 if(r.version===2){
  const route=r.selectedRoute;
  if(r.phase!=='online'||!exact(route,['selectorIndex','memberIndex','observedAtMs'])||
    !integer(route.selectorIndex,0,255)||!integer(route.memberIndex,0,255)||route.selectorIndex===route.memberIndex||
    !integer(route.observedAtMs,1)||route.observedAtMs>r.sampledAtMs||r.sampledAtMs-route.observedAtMs>60000)throw Error('invalid');
  const latest=Math.min(route.observedAtMs,r.receivedAtMs)+60000;
  if(!integer(view.selectedRouteValidUntilMs,1,latest))throw Error('invalid');
  routeRemaining=Math.max(0,view.selectedRouteValidUntilMs-view.observedAtMs);
 }
 return {report:r,remaining:Math.max(0,Math.min(180000,remaining)),routeRemaining};
}
function runtimeTimeLeft(lifetime){
 if(!runtimeClock)return 0;
 // A suspended browser can pause monotonic time. An observed expiry stays expired.
 runtimeClock.elapsed=Math.max(runtimeClock.elapsed,performance.now()-runtimeClock.mono,Date.now()-runtimeClock.wall);
 return Math.max(0,lifetime-runtimeClock.elapsed);
}
function renderSelectedRoute(report,issued,recent){
 const node=$('inventory-runtime-selector');
 node.hidden=true;node.replaceChildren();
 const route=report.selectedRoute;
 if(!recent||!route||!runtimeTimeLeft(runtimeClock.routeRemaining)||issued?.revision!==report.policyRevision)return;
 const rows=issued.outbounds;
 if(!Array.isArray(rows)||rows.length>256)return;
 const validTag=tag=>typeof tag==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(tag);
 const tags=new Set(rows.map(row=>row?.tag));
 if(tags.size!==rows.length||![...tags].every(validTag))return;
 const group=rows[route.selectorIndex],member=rows[route.memberIndex];
 if(group?.type!=='selector'||!member||!Array.isArray(group.outbounds)||
   group.outbounds.length>256||!group.outbounds.includes(member.tag))return;
 node.textContent='При проверке на устройстве селектор '+group.tag+' выбрал '+member.tag+'.';
 node.hidden=false;
}
function renderRuntime(){
 clearTimeout(runtimeTimer);runtimeTimer=null;
 const engines=$('inventory-runtime-engines');
 engines.hidden=true;
 if(!runtimeReport){
  $('inventory-runtime').textContent='Нет отчёта';delete $('inventory-runtime').dataset.tone;
  $('inventory-runtime-detail').textContent='Отчёт о VPN приходит отдельно.';
  const time=$('inventory-runtime-time');time.hidden=true;time.removeAttribute('datetime');time.replaceChildren();
  const selected=$('inventory-runtime-selector');selected.hidden=true;selected.replaceChildren();
  return;
 }
 const r=runtimeReport,remaining=runtimeTimeLeft(runtimeClock.remaining),recent=remaining>0;
 engines.hidden=!recent||String(r.build)!==$('android-engine-build').dataset.buildCode;
 const phase={off:'VPN выключен',starting:'Запуск VPN',online:'VPN включён',recovering:'Восстановление VPN',no_network:'Нет сети',blocked:'VPN заблокирован',unknown:'Состояние неизвестно'}[r.phase];
 const engine=!r.engineKnown?'состояние движка неизвестно':r.engineActive?'движок активен':'движок остановлен';
 $('inventory-runtime').textContent=recent?`Сообщено: ${phase}`:'Отчёт устарел';
 $('inventory-runtime').dataset.tone=recent?'info':'warning';
 $('inventory-runtime-detail').textContent=`${recent?'По данным клиента':'Последнее сообщение: '+phase} · ${ {none:'Без сети',wifi:'Wi-Fi',cellular:'Мобильная сеть',unknown:'Сеть неизвестна'}[r.network]} · сборка ${r.build} · политика ${r.policyRevision} · ${engine}`;
 const issued=layerInventory?.issuedSettings;
 renderSelectedRoute(r,issued,recent);
 if(recent&&r.engineKnown&&r.engineActive&&issued?.revision===r.policyRevision&&supportedPolicyAlgorithms.has(issued.algorithmRevision)){
  const program=r.phase==='online'?issuedProgramSuffix(issued):'';
  $('inventory-runtime-detail').append(' · алгоритм политики '+issued.algorithmRevision+program);
 }
 const time=$('inventory-runtime-time');time.dateTime=inventoryDate(r.receivedAtMs);time.textContent='Получен сервером: '+new Date(r.receivedAtMs).toLocaleString('ru-RU');time.hidden=false;
 if(recent&&!document.hidden&&$('inventory-view').getClientRects().length){
  const next=runtimeTimeLeft(runtimeClock.routeRemaining);
  runtimeTimer=setTimeout(renderRuntime,Math.max(1,next>0?Math.min(next,remaining):remaining));
 }
}
function runtimeVisible(){return authenticated&&!!layerInventory&&!document.hidden&&$('inventory-view').getClientRects().length>0;}
function scheduleRuntimeRefresh(){
 clearTimeout(runtimeRefreshTimer);runtimeRefreshTimer=null;
 if(!runtimePolling||!runtimeVisible()||runtimeRequest)return;
 runtimeRefreshTimer=setTimeout(()=>{
  runtimeRefreshTimer=null;
  if(!runtimePolling||!runtimeVisible())return;
  if(busy){runtimeRefreshTimer=setTimeout(scheduleRuntimeRefresh,1000);return;}
  void loadRuntime(true).catch(error=>{
   if(['login','denied'].includes(error.message))status(error.message==='login'?'Сессия завершена. Войдите снова.':'Доступ отозван или недостаточно прав.','danger');
  });
 },Math.max(1,runtimeLastStarted+runtimeRefreshMs-performance.now()));
}
function syncRuntimeVisibility(){
 if(runtimeReport)renderRuntime();
 if(runtimeVisible())scheduleRuntimeRefresh();
 else{
  clearTimeout(runtimeRefreshTimer);runtimeRefreshTimer=null;
  if(runtimeRequest?.background){const old=runtimeRequest;runtimeRequest=null;runtimeEpoch++;old.controller.abort();controls();}
 }
}
function loadRuntime(background=false){
 const device=layerInventory?.device;if(!deviceID.test(device||''))throw Error('invalid');
 if(runtimeRequest?.device===device)return runtimeRequest.promise;
 if(!background)clearRuntime();
 const epoch=runtimeEpoch,started=performance.now(),wall=Date.now();runtimeLastStarted=started;runtimePolling=true;
 const owner={device,background,controller:new AbortController(),timedOut:false,promise:null,timeout:null};runtimeRequest=owner;
 owner.timeout=setTimeout(()=>{owner.timedOut=true;owner.controller.abort();},15000);
 if(!background)$('inventory-runtime').textContent='Загружаем состояние…';
 controls();
 owner.promise=(async()=>{try{
   let value;
   const payload=legacyRuntimeRead?{id:device}:{id:device,includeSelectedRoute:true};
   try{value=await action('configuration.runtime.get',payload,owner.controller.signal);}
   catch(error){
    if(!payload.includeSelectedRoute||error.message!=='invalid'||epoch!==runtimeEpoch||!authenticated||layerInventory?.device!==device||owner.controller.signal.aborted)throw error;
    value=await action('configuration.runtime.get',{id:device},owner.controller.signal);
    if(epoch===runtimeEpoch&&layerInventory?.device===device)legacyRuntimeRead=true;
   }
   if(epoch!==runtimeEpoch||!authenticated||layerInventory?.device!==device)return;
   const checked=checkedRuntime(value,device);
   runtimeReport=checked?.report||null;
   runtimeClock={mono:started,wall,elapsed:0,remaining:checked?.remaining||0,routeRemaining:checked?.routeRemaining||0};
   renderRuntime();
  }catch(error){
   if(['login','denied'].includes(error.message))throw error;
   if(epoch!==runtimeEpoch||owner.controller.signal.aborted&&!owner.timedOut)return;
   clearRuntime();$('inventory-runtime').textContent='Состояние недоступно';
   $('inventory-runtime-detail').textContent=error.message==='invalid'?'Сервер вернул некорректный отчёт.':'Повторите обновление состояния. Карточка конфигурации сохранена.';
   runtimePolling=authenticated&&layerInventory?.device===device;scheduleRuntimeRefresh();
  }finally{
   clearTimeout(owner.timeout);
   if(runtimeRequest===owner){runtimeRequest=null;scheduleRuntimeRefresh();}
   controls();
  }})();
 return owner.promise;
}
function openLinkedDevice(){
 const device=linkedDevice();
 if(!device||!authenticated)return;
 $('inventory-device').value=device;
 return loadInventory();
}
function showDraft(draft){
 if(!Number.isSafeInteger(draft.revision)||draft.revision<1)throw Error('invalid');
 clearSourceReplacement();
 const text=JSON.stringify(draft.plan,null,2);
 // Reopening the same version must drop edits not applied to the JSON.
 networkDocument=undefined;
 referenceRecipient=null;opened={id:draft.id,kind:draft.targetKind,target:draft.targetId,baseRevision:draft.baseRevision,
  baseHash:draft.baseHash,text,cellularDetection:draft.plan?.adaptive?draft.plan.network?.cellularDetection:null};revision=draft.revision;
 selectProbeEntry(null,'',null);
 $('draft-id').value=draft.id;$('target-kind').value=draft.targetKind;$('target-id').value=draft.targetId;
 $('base-revision').value=String(draft.baseRevision);$('base-hash').value=draft.baseHash;$('plan').value=text;$('route-check-target').value='';$('route-check-ip').value='';$('route-check-digest').value='';$('route-check-country-class').value='';
 $('draft-version').textContent=`Версия черновика: ${draft.revision}`;
}
function clearSourceSnapshot(){
 sourceSnapshotEpoch++;
 $('source-details').hidden=true;
 for(const node of $('source-details').querySelectorAll('dd span[id], dd time[id]')){
  node.textContent='';node.removeAttribute('datetime');
 }
 $('profiles').replaceChildren();
}
function sourceDate(id,seconds,unknown){
 const field=$(id),date=new Date(seconds*1000);
 if(Number.isSafeInteger(seconds)&&seconds>0&&Number.isFinite(date.getTime())){
  field.dateTime=date.toISOString();
  field.textContent=date.toLocaleString('ru');
 }else{
  field.removeAttribute('datetime');field.textContent=unknown;
 }
}
function byteCount(exact,legacy){
 if(typeof exact==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(exact)){
  const value=BigInt(exact);
  return value<=18446744073709551615n?value:null;
 }
 return exact===undefined&&Number.isSafeInteger(legacy)&&legacy>=0?BigInt(legacy):null;
}
function showSourceSnapshot(source,view){
 const snapshot=view?.snapshot;
 if(!snapshot||!Array.isArray(view.profiles)||typeof snapshot.id!=='string'||
    (snapshot.sourceId!==undefined&&snapshot.sourceId!==source.id)||
    (source.activeSnapshot&&snapshot.id!==source.activeSnapshot))throw Error('conflict');
 $('source-snapshot-name').textContent=source.name+' · '+source.id+' · v'+source.revision+' · '+snapshot.id;
 $('source-snapshot-modes').textContent=source.networkModes.map(mode=>networkModeLabels[mode]||mode).join(', ');
 sourceDate('source-snapshot-time',snapshot.observedAt,'Неизвестно');
 sourceDate('source-snapshot-until',snapshot.validUntil,'Неизвестно');
 const quota=snapshot.quota,known=quota?.known===true;
 const used=known?byteCount(view.trafficBytes?.used,quota.used):null;
 const limit=known?byteCount(view.trafficBytes?.limit,quota.limit):null;
 const bytes=new Intl.NumberFormat('ru');
 const fmt=n=>n===null?'Неизвестно':bytes.format(n)+' Б';
 $('source-traffic-used').textContent=fmt(used);
 $('source-traffic-limit').textContent=limit===0n?'Без ограничения':fmt(limit);
 $('source-traffic-left').textContent=limit===0n?'Без ограничения':fmt(used===null||limit===null?null:(used<limit?limit-used:0n));
 sourceDate('source-traffic-time',known?quota.observedAt:null,'Сведений нет');
 sourceDate('source-traffic-expiry',known?quota.expiresAt:null,'Не указан');
 for(const profile of view.profiles)textItem($('profiles'),profile.name+' · '+profile.kind+' · '+profile.id);
 $('source-details').hidden=false;
}
async function sources(more=false){
 const owner=$('owner').value.trim();if(!owner)throw Error('invalid');
 if(more&&owner!==listedOwner)throw Error('invalid');
 if(!more)clearSourceSnapshot();
 const epoch=sourceSnapshotEpoch;
 const page=await action('source.list',{owner,after:more?next:''});
 if(epoch!==sourceSnapshotEpoch||owner!==$('owner').value.trim())return;
 if(!Array.isArray(page.sources)||typeof page.next!=='string'||page.sources.some(source=>!validSourceBinding(source)||source.owner!==owner))throw Error('invalid');
 if(!more)$('sources').replaceChildren();
 listedOwner=owner;next=page.next;
 for(const source of page.sources)$('sources').append(sourceListItem(owner,source));
 status(page.sources.length?'Источники загружены.':'Источников для этого пользователя нет.');
}
function sourceListItem(owner,source,unverified=false){
  const kind=sourceProviderLabels[sourceProviderTypes[source.mode]];
  const li=document.createElement('li');
  li.dataset.sourceId=source.id;
  const state=unverified?'Нужна повторная проверка':`${sourceStateLabel(source.state)} · v${source.revision}`;
  li.textContent=`${source.name} (${source.id}) · ${kind} · ${state}`;
  const button=actionButton();button.textContent='Показать профили';button.onclick=()=>work(async()=>{
   if(!li.isConnected||source.enabled===false||listedOwner!==owner||owner!==$('owner').value.trim())return;
   clearSourceSnapshot();const selection=sourceSnapshotEpoch;
   const view=await action('source.snapshot',{id:source.id,snapshot:source.activeSnapshot||''});
   if(!li.isConnected||!authenticated||selection!==sourceSnapshotEpoch||owner!==$('owner').value.trim())return;
   showSourceSnapshot(source,view);
   status('Метаданные профилей загружены. Учётные данные прокси не выводятся.');
   revealSource($('profiles').childElementCount?'profiles':'source-details-title');
  });const edit=actionButton();edit.textContent='Настроить источник';edit.onclick=()=>work(async()=>{
    if(!li.isConnected||listedOwner!==owner||owner!==$('owner').value.trim())return;
    const selection=sourceSnapshotEpoch,current=sourceReadVisit(owner);
    sourceDetailLoading=true;controls();
    try{
     const details=await action('source.get',{id:source.id});
     if(!li.isConnected||!authenticated||selection!==sourceSnapshotEpoch||owner!==$('owner').value.trim())return;
     if(unverified&&!current())return;
     if(unverified&&(!Number.isSafeInteger(details?.revision)||details.revision<source.minimumRevision)){
      status('Не удалось получить актуальную версию источника. Повторите проверку.','warning');return;
     }
     showSource(details,source);
     if(unverified)replaceListedSource(details);
     status('Параметры загружены. Прежний секрет не возвращается.');
     revealSource('source-editor-title');
    }finally{sourceDetailLoading=false;}
  });
  li.append(document.createElement('br'));
  if(!unverified&&source.enabled!==false)li.append(button);
  li.append(edit);
  return li;
}
function replaceListedSource(source,forget=false,unverified=false){
 if(!listedOwner||listedOwner!==source.owner||listedOwner!==$('owner').value.trim())return;
 for(const item of Array.from($('sources').children)){
  if(item.dataset.sourceId!==source.id)continue;
  if(forget)item.remove();
  else item.replaceWith(sourceListItem(listedOwner,source,unverified));
 }
}
function revealSource(id){
 const result=$(id);
 if(!result.getClientRects().length||result.closest('[inert]'))return;
 result.focus({preventScroll:true});
 result.scrollIntoView({block:'start'});
}
async function openDraft(){const id=$('draft-id').value.trim();if(!id)throw Error('invalid');showDraft(await action('configuration.draft.get',{id}));status('Личный черновик загружен. VPN не изменён.');}
async function save(){
 if(referenceRecipient&&($('target-kind').value!=='device'||$('target-id').value!==referenceRecipient))throw Error('invalid');
 if(pending)throw Error('invalid');
 const id=$('draft-id').value.trim(),kind=$('target-kind').value,target=$('target-id').value.trim(),base=Number($('base-revision').value);
 if(!id||!target||!Number.isSafeInteger(base)||base<0||opened&&(opened.id!==id||opened.kind!==kind||opened.target!==target))throw Error('invalid');
 let plan;try{plan=JSON.parse($('plan').value);}catch{throw Error('invalid');}
 const draft=JSON.stringify({id,revision,targetKind:kind,targetId:target,baseRevision:base,baseHash:$('base-hash').value.trim(),savedAt:0});
 const raw=JSON.stringify({version:1,action:'configuration.draft.put',requestId:crypto.randomUUID()}).slice(0,-1)+',"payload":{"draft":'+draft.slice(0,-1)+',"plan":'+$('plan').value+'}}}';
 if(new TextEncoder().encode(raw).length>278528)throw Error('size');
 pendingKind='draft';pending=raw;await retry();
}
async function retry(){
 if(!pending)throw Error('invalid');
 let result;
 try{
  if(pendingKind==='review'&&JSON.parse(pending).payload.approve&&!(await confirmSourceAccess(pending)))return;
  result=await request(pendingKind==='import'?sourceImportPath:'/control/action',pending);
 }
 catch(error){
  if(pendingKind==='sync'&&pending&&error.message==='conflict'){
   // A rejected request has no job receipt. Replaying it once an unrelated
   // job finishes could enqueue a new download instead of observing that job.
   pending=null;
   const message='Новое обновление не запущено. Задание уже есть или версия источника изменилась. Нажмите «Загрузить историю» или откройте «Настроить источник» заново.';
   $('job-status').textContent=message;
   status(message,'warning');return;
  }
  if(pendingKind==='sync'&&pending&&!['login','denied','reauth','stale_session','invalid','size'].includes(error.message)){
   return unconfirmedSourceSync();
  }
  if(pendingKind==='layer-copy'&&error.message==='conflict'){
   pending=null;resetPromotionReview('Черновик, слой или состав получателей изменились. Откройте актуальную версию и повторите проверку.');
   status('Перенос отклонён. Проверьте исходный черновик и получателей заново.','danger');return;
  }
  if(pendingKind==='review'&&error.message==='conflict'){
   pending=null;resetSourceReview(reviewAvailable);
   status('Версии подписки или её зависимости изменились. Сравните версии заново.','danger');return;
  }
  if(pendingKind==='source'&&error.message==='conflict'){
   const retirement=Object.hasOwn(JSON.parse(pending).payload,'impactHash');
   pending=null;
   if(retirement)invalidateSourceState();else showSourceDependencies(null,true);
   status(retirement?'Источник или его зависимости изменились. Обновите сведения и подтвердите отключение заново.':
    'Источник изменился. Откройте актуальную версию и проверьте настройки заново.','danger');return;
  }
  if(pendingKind==='resource'&&error.message==='conflict'){
   pending=null;clearProviderEditor();$('provider-details').replaceChildren();
   status('Ресурс или его источники изменились. Нажмите «Посмотреть ресурс» и проверьте актуальные настройки.','danger');return;
  }
  if(['invalid','size','importSize'].includes(error.message)){
   if(pendingKind==='sync')$('job-status').textContent='Запрос на обновление отклонён. Проверьте параметры источника.';
   pending=null;
  }
  throw error;
 }
 if(pendingKind==='review'){
  const sent=JSON.parse(pending).payload;
  if(!result||result.id!==sent.candidate||result.sourceId!==sent.sourceId||result.sourceRevision!==sent.sourceRevision||
     result.hash!==sent.hash||result.state!==(sent.approve?'active':'rejected'))throw Error('invalid');
  pending=null;
  if(sourceIdentity?.id===sent.sourceId&&sourceRevision===sent.sourceRevision){
   if(!sourceReview?.blocked)$('source-version').textContent='Версия источника: '+sourceRevision+' · '+(sent.approve?'обновление принято':'обновление отклонено');
   resetSourceReview(false);
  }
  status(sent.approve?'Версия подписки принята.':'Версия подписки отклонена.');return;
 }else if(pendingKind==='resource'){
  const wanted=JSON.parse(pending).payload.resource;
  if(!result||result.id!==wanted.id||result.revision!==wanted.revision+1||result.enabled!==wanted.enabled||
    result.name!==wanted.name||result.providerType!==wanted.providerType||result.apiVersion!==wanted.apiVersion)throw Error('invalid');
  pending=null;
  if(providerEdit?.epoch===providerEpoch&&$('source-resource').value.trim()===wanted.id)await inspectProvider();
  status('Настройки ресурса сохранены.');return;
 }else if(pendingKind==='source'){
  const wanted=JSON.parse(pending).payload.source;
  if(result?.revision!==wanted.revision+1||result.enabled!==wanted.enabled)throw Error('invalid');
  const stopped=sourceIdentity?.enabled===true&&wanted.enabled===false;
  // A replayed receipt proves a write, not the current snapshot of the list.
  const stoppedProvider=sourceIdentity?.resourceDisabled;
  showSource(result,wanted);
  clearSourceSnapshot();replaceListedSource(result);
  if(stoppedProvider)sourceIdentity.resourceDisabled=true;
  pending=null;
  if(stopped){
   // A read failure after an acknowledged write must not offer to send it again.
   try{
    if(!await refreshSourceDependencies(true)){
     if(sourceIdentity?.id===wanted.id&&sourceRevision===result.revision)invalidateSourceState();
     return;
    }
   }
   catch(error){
    if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
    if(error.message==='conflict'){
     replaceListedSource(result,true);clearSource();
     status('После отключения источник изменился. Откройте настройки заново, чтобы увидеть текущее состояние.','warning');
     return;
    }
    replaceListedSource(result,true);
    status('Источник отключён. Не удалось обновить зависимости. Перечитайте их перед дальнейшими изменениями.','warning');
    return;
   }
   status('Источник отключён. Активные политики меняются отдельной публикацией.');
  }else status('Источник сохранён. Активные политики меняются отдельной публикацией.');
 }else if(pendingKind==='shares'){
  const attempted=JSON.parse(pending).payload;
  const view=validateShares(result);
  if(attempted.id!==sourceIdentity?.id||attempted.revision!==sourceRevision
     ||view.revision!==attempted.shares.revision+1||recipientKey(view.recipients)!==recipientKey(attempted.shares.recipients))throw Error('invalid');
  showSourceShares(view);status('Получатели источника сохранены.');
 }else if(['sync','import'].includes(pendingKind)){
  try{showSourceJob(result);}
  catch(error){
   if(pendingKind==='sync')return unconfirmedSourceSync();
   throw error;
  }
  status(sourceJobWaiting(result)?'Задание принято. Нажмите «Проверить задание», чтобы узнать результат.':'Получен результат задания.');
 }else if(pendingKind.startsWith('layer-')){
  acceptLayerMutation(pendingKind,result);
 }else{
  showDraft(result);status('Черновик сохранён. Политики устройств не изменены.');
 }
 pending=null;
}
function sourceDependencySummary(value){
 if(!value||!Array.isArray(value.profileIds)||value.profileIds.length>5000||
    typeof value.incomplete!=='boolean'||new Set(value.profileIds).size!==value.profileIds.length||
    value.profileIds.some(id=>typeof id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(id)))return null;
 const result={profileIds:value.profileIds,incomplete:value.incomplete};
 // Older servers omit both counters. One missing or impossible value is not a zero.
 if(Object.hasOwn(value,'publishedReferences')||Object.hasOwn(value,'layerReferences')){
  for(const key of ['publishedReferences','layerReferences']){
   const count=value[key];
   if(!Number.isSafeInteger(count)||count<0)return null;
   result[key]=count;
  }
  if(result.publishedReferences+result.layerReferences<result.profileIds.length||
     !result.profileIds.length&&(result.publishedReferences!==0||result.layerReferences!==0))return null;
 }
 return result;
}
// Only disabling a source requires a canonical 32-byte impact hash. Keep the
// opaque value out of the displayed summary and the profile replacement flow.
function retirementImpact(value){
 const dependencies=sourceDependencySummary(value);
 if(!dependencies)return null;
 const hash=value.impactHash;
 const impactHash=typeof hash==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(hash)?hash:null;
 return {dependencies,impactHash};
}
let sourceImpactPreview=null,sourceRetirement=null;
function impactCounts(value){
 if(!value||value.publishedReferences===undefined)return '';
 const counts=new Intl.NumberFormat('ru');
 return 'Пары «устройство и профиль» - '+(value.incomplete?'не менее ':'')+counts.format(value.publishedReferences)+
  '. Учтённые ссылки в слоях - '+(value.incomplete?'не менее ':'')+counts.format(value.layerReferences)+'. Отдельные слои могут быть не учтены.';
}
function providerStopped(source){
 return source?.mode==='resource'&&(source.resourceDisabled===true||source.state==='resource_disabled');
}
function canRefreshSource(){
 return sourceIdentity?.enabled===true&&!sourceIdentity.minimumRevision&&!sourceIdentity.resourceDisabled&&
  Number.isSafeInteger(sourceIdentity.validUntil)&&sourceIdentity.validUntil>Math.floor(Date.now()/1000);
}
function canStartSourceSync(){
 return canRefreshSource()&&!sourceIdentity.waitingJob&&$('source-mode').value===sourceIdentity.mode&&['server','resource','device'].includes(sourceIdentity.mode)&&
  (sourceIdentity.mode!=='device'||!!sourceIdentity.fetchDeviceId);
}
function unconfirmedSourceSync(){
 const message='Не удалось подтвердить запуск. Задание могло попасть в очередь. Нажмите «Повторить операцию» для проверки того же запроса или отмените повтор и проверьте историю.';
 $('job-status').textContent=message;
 status(message,'warning');
}
function retiringSource(){
 return !!sourceIdentity&&sourceIdentity.enabled!==false&&!$('source-enabled').checked;
}
function resetRetirement(){
 sourceRetirement=null;
 $('source-retire-confirm').checked=false;
}
function retirementOwnerMatches(){
 const listed=$('owner').value.trim();
 return !!sourceIdentity&&(!listed||listed===sourceIdentity.owner);
}
function currentRetirement(review){
 return !!review&&sourceRetirement===review&&authenticated&&!reauthenticationNeeded&&!document.hidden&&
  sessionEpoch===review.session&&sourceIdentity===review.owner&&sourceRevision===review.revision&&
  sourceImpactPreview===review.impact&&!!review.impact?.impactHash&&retirementOwnerMatches()&&$('owner').value.trim()===review.listedOwner&&
  location.hash==='#sources-title'&&retiringSource()&&$('source-retire-confirm').checked;
}
function retirementControls(){
 const box=$('source-retire'),check=$('source-retire-confirm'),notice=$('source-retire-summary');
 const visible=retiringSource(),value=sourceImpactPreview?.dependencies;
 box.hidden=!visible;
 if(!currentRetirement(sourceRetirement))resetRetirement();
 check.disabled=!visible||!sourceImpactPreview?.impactHash||!retirementOwnerMatches()||busy||!authenticated||reauthenticationNeeded||!!pending||document.hidden;
 if(!visible){notice.textContent='';return;}
 const lines=!retirementOwnerMatches()?['Изменился владелец списка. Снова откройте нужный источник.']:
   value?['Используемые профили - '+value.profileIds.length+'.',impactCounts(value),
   value.incomplete?'Проверка части устройств ещё не завершена. Могут быть другие зависимости.':'',
   sourceImpactPreview.impactHash?'':'Сервер не подтвердил версию зависимостей. Обновите сведения перед отключением.',
   'Выдача новых настроек из этого источника прекратится. Действующие настройки на устройствах не изменятся сразу.']:
   ['Зависимости неизвестны. Обновите их перед отключением.'];
 const text=lines.filter(Boolean).join(' ');
 if(notice.textContent!==text)notice.textContent=text;
 $('source-retire-reload').disabled=!retirementOwnerMatches()||busy||!authenticated||reauthenticationNeeded||!!pending;
 if(!currentRetirement(sourceRetirement))$('save-source').disabled=true;
}
async function confirmRetirement(review){
 if(!currentRetirement(review))throw Error('invalid');
 let latest;
 try{latest=await action('source.get',{id:review.owner.id});}
 catch(error){
  if(currentRetirement(review))showSourceDependencies(null,true);
  throw error;
 }
 if(!currentRetirement(review))return false;
 const matches=validSourceBinding(latest)&&sameSourceBinding(latest,review.owner)&&latest.enabled===true&&
  latest.revision===review.revision;
 const dependencies=matches?latest.routeDependencies:null;
 if(matches&&(review.owner.state!==latest.state||review.owner.resourceDisabled!==providerStopped(latest))){
  updateSourceReviewAccess(latest);
  showSourceDependencies(dependencies,true);
  status('Состояние источника изменилось. Проверьте текущее состояние и подтвердите отключение заново.','warning');
  return false;
 }
 if(!matches||!equal(review.impact,retirementImpact(dependencies))){
  if(matches)showSourceDependencies(dependencies,true);else invalidateSourceState(latest);
  status(matches?'Зависимости изменились. Проверьте обновлённый список и подтвердите отключение заново.':
   'Источник изменился. Откройте настройки заново. Отключение не отправлено.','danger');
  return false;
 }
 return true;
}
let replacementDependencies=null,replacementReview=null,replacementNotice='';
const replacementFields=['source-replace-profile','source-replace-source','source-replace-target'];
function bindSourceReplacement(review){
 // A click belongs to the exact preview the operator saw, including after a later selection.
 $('source-replace-apply').onclick=()=>{
  if(!busy&&replacementCurrent(review))void work(()=>applySourceReplacement(review));
 };
}
function clearSourceReplacement(){
 replacementReview?.request?.abort();
 replacementReview=null;replacementNotice='';
 $('source-replace-review').hidden=true;
 $('source-replace-summary').textContent='';
 $('source-replace-tags').replaceChildren();
 $('source-replace-apply').disabled=true;
 bindSourceReplacement(null);
}
function resetSourceReplacement(dependencies){
 clearSourceReplacement();
 replacementDependencies=dependencies&&!dependencies.incomplete&&dependencies.profileIds.length?dependencies:null;
 $('source-replace').hidden=!replacementDependencies;
 $('source-replace-profile').replaceChildren();
 $('source-replace-status').textContent='';
 for(const id of replacementFields)$(id).value='';
}
// An assignment, a list of recipients or a layer is not a personal draft.
// Work only on the exact selected target and a fully understood static table.
function staticProfilePlan(plan){
 const record=v=>v&&typeof v==='object'&&!Array.isArray(v);
 if(!record(plan)||!record(plan.graph)||!record(plan.network))return false;
 const graph=plan.graph;
 if(plan.schemaVersion!==1||Object.keys(plan).sort().join(',')!=='activation,graph,network,schemaVersion'||
    !record(plan.activation)||plan.network.schemaVersion!==1||
    Object.keys(graph).some(key=>!['profiles','chains','balancers','final','netbird'].includes(key))||
    !record(graph.profiles)||Object.keys(graph.profiles).length>32||
    (graph.chains!=null&&!record(graph.chains))||(graph.balancers!=null&&!record(graph.balancers))||
    typeof graph.final!=='string'||!deviceID.test(graph.final))return false;
 for(const [tag,ref] of Object.entries(graph.profiles)){
  if(!deviceID.test(tag)||tag==='direct'||tag.startsWith('syn443_')||!record(ref)||
     Object.keys(ref).length!==2||typeof ref.sourceId!=='string'||!/^[A-Za-z0-9_-]{1,48}$/.test(ref.sourceId)||
     typeof ref.profileId!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(ref.profileId))return false;
 }
 return true;
}
function replacementDraft(){
 if(!replacementDependencies||!authenticated||!sourceIdentity||$('owner').value.trim()!==sourceIdentity.owner||
    !opened||referenceRecipient||revision<1||revision===Number.MAX_SAFE_INTEGER||$('plan').readOnly||
    !busy&&($('plan').disabled||$('save-draft').disabled)||$('draft-id').value!==opened.id||
    $('target-kind').value!==opened.kind||$('target-id').value!==opened.target||
    $('base-revision').value!==String(opened.baseRevision)||$('base-hash').value!==opened.baseHash)return null;
 const text=$('plan').value;
 if(text!==opened.text)return null;
 let plan;
 try{plan=routeDraft().value;}catch{return null;}
 if(!staticProfilePlan(plan))return null;
 const matches=new Map();
 for(const [tag,ref] of Object.entries(plan.graph.profiles)){
  if(ref.sourceId!==sourceIdentity.id||!replacementDependencies.profileIds.includes(ref.profileId))continue;
  if(!matches.has(ref.profileId))matches.set(ref.profileId,[]);
  matches.get(ref.profileId).push(tag);
 }
 return {plan,matches};
}
function replacementCurrent(review){
 return !!review&&replacementReview===review&&authenticated&&!reauthenticationNeeded&&!pending&&!document.hidden&&
  location.hash==='#sources-title'&&sessionEpoch===review.session&&sourceIdentity===review.source&&
  sourceRevision===review.sourceRevision&&replacementDependencies===review.dependencies&&
  opened===review.draft&&revision===review.revision&&$('plan').value===review.text&&
  $('source-replace-profile').value===review.oldProfile&&$('source-replace-source').value===review.newSource&&
  $('source-replace-target').value===review.newProfile&&!!replacementDraft();
}
function sourceReplacementControls(){
 if(replacementReview&&!replacementCurrent(replacementReview))clearSourceReplacement();
 if(!replacementDependencies)return;
 const draft=replacementDraft(),select=$('source-replace-profile');
 const ids=draft?[...draft.matches.keys()]:[];
 if(!equal(ids,Array.from(select.options,o=>o.value))){
  const previous=select.value;
  select.replaceChildren(...ids.map(id=>new Option(id,id)));
  if(ids.includes(previous))select.value=previous;
 }
 const message=$('source-replace-status');
 $('source-replace-fields').hidden=!ids.length;
 const hint=!draft?'Откройте сохранённый личный черновик со статическими маршрутами. Если есть правки, сначала сохраните их.':
  !ids.length?'В открытом черновике нет этих профилей источника.':
  'Выберите профиль и укажите замену. Совпадающие ID других источников сохранятся.';
 const notice=replacementNotice||hint;
 if(message.textContent!==notice)message.textContent=notice;
 const blocked=!ids.length||busy||!!pending||!authenticated||reauthenticationNeeded||document.hidden;
 for(const id of replacementFields)$(id).disabled=blocked;
 const next=$('source-replace-source').value,target=$('source-replace-target').value;
 $('source-replace-preview').disabled=blocked||!ids.includes(select.value)||!/^[A-Za-z0-9_-]{1,48}$/.test(next)||
  next===sourceIdentity?.id||!/^[A-Za-z0-9_-]{1,128}$/.test(target);
 $('source-replace-apply').disabled=blocked||!replacementReview;
}
function previewSourceReplacement(){
 sourceReplacementControls();
 if(!replacementDependencies||$('source-replace-preview').disabled||location.hash!=='#sources-title')return;
 clearSourceReplacement();
 const {plan,matches}=replacementDraft();
 const oldProfile=$('source-replace-profile').value,newSource=$('source-replace-source').value,newProfile=$('source-replace-target').value;
 const tags=matches.get(oldProfile);
 for(const tag of tags)plan.graph.profiles[tag]={sourceId:newSource,profileId:newProfile};
 const updated=JSON.stringify(plan,null,2);
 if(new TextEncoder().encode(updated).length>layerDraftBytes){
  $('source-replace-status').textContent='После замены черновик превысит допустимый размер.';
  return;
 }
 const review=replacementReview={session:sessionEpoch,source:sourceIdentity,sourceRevision,dependencies:replacementDependencies,
  draft:opened,revision,text:$('plan').value,oldProfile,newSource,newProfile,updated};
 const summary=$('source-replace-summary');
 summary.textContent='Черновик '+opened.id+' (версия '+revision+'). Заменить '+sourceIdentity.id+'/'+oldProfile+
  ' на '+newSource+'/'+newProfile+'. Изменяемые теги выходов - '+tags.length+'.';
 for(const tag of tags)textItem($('source-replace-tags'),tag);
 $('source-replace-review').hidden=false;
 bindSourceReplacement(review);
 sourceReplacementControls();
 summary.focus();
}
function activeReplacement(source,id){
 return validSourceBinding(source)&&source.id===id&&source.enabled===true&&!providerStopped(source)&&source.state==='active'&&
  Number.isSafeInteger(source.revision)&&source.revision>0&&Number.isSafeInteger(source.validUntil)&&
  source.validUntil>Math.floor(Date.now()/1000)&&typeof source.activeSnapshot==='string'&&
  /^[A-Za-z0-9_-]{1,128}$/.test(source.activeSnapshot);
}
function sameReplacementDraft(saved,draft,version){
 return saved?.id===draft.id&&saved.revision===version&&saved.targetKind===draft.kind&&saved.targetId===draft.target&&
  saved.baseRevision===draft.baseRevision&&saved.baseHash===draft.baseHash&&equal(saved.plan,JSON.parse(draft.text));
}
function sourceFitsDevice(s,device){
 return Array.isArray(s.networkModes)&&s.networkModes.includes(device.mode)&&
  (s.mode!=='device'||s.owner===device.owner&&s.fetchDeviceId===device.device);
}
async function readReplacementProfile(read,id,profileId,device=null){
 const source=await read('source.get',{id});
 if(!activeReplacement(source,id)||device&&!sourceFitsDevice(source,device))throw Error('unavailable');
 const view=await read('source.snapshot',{id,snapshot:source.activeSnapshot});
 // A snapshot read also accepts historical IDs. Confirm the active head
 // again after checking the exact ID, count and uniqueness of every row.
 if(!reviewProfiles(view,id,source.activeSnapshot).has(profileId)||
    view.snapshot.sourceRevision!==source.revision||view.snapshot.state!=='active')throw Error('unavailable');
 const head=await read('source.get',{id}),now=Math.floor(Date.now()/1000);
 const until=view.snapshot.validUntil,expiry=view.snapshot.quota?.expiresAt??0;
 if(!activeReplacement(head,id)||!sameSourceBinding(head,source)||head.revision!==source.revision||
    head.activeSnapshot!==source.activeSnapshot||!Number.isSafeInteger(until)||until<=now||
    !Number.isSafeInteger(expiry)||expiry!==0&&expiry<=now)throw Error('unavailable');
 return {source,view,head};
}
async function applySourceReplacement(review){
 if(!replacementCurrent(review)||review.request)return;
 review.request=new AbortController();
 replacementNotice='Проверяем зависимости, версию черновика и доступ к новому профилю…';
 sourceReplacementControls();
 const read=async(name,payload)=>{
  if(!replacementCurrent(review))throw Error('conflict');
  const value=await action(name,payload,review.request.signal);
  if(!replacementCurrent(review))throw Error('conflict');
  return value;
 };
 try{
  const owner=review.source,draft=review.draft;
  const previous=await read('source.get',{id:owner.id});
  if(!validSourceBinding(previous)||!sameSourceBinding(previous,owner)||previous.revision!==review.sourceRevision||
     !equal(sourceDependencySummary(previous.routeDependencies),review.dependencies))throw Error('conflict');
  const saved=await read('configuration.draft.get',{id:draft.id});
  if(!sameReplacementDraft(saved,draft,review.revision))throw Error('conflict');
  await readReplacementProfile(read,review.newSource,review.newProfile);
  if(!replacementCurrent(review))return;
  clearSourceReplacement();
  $('plan').value=review.updated;
  $('plan').dispatchEvent(new Event('input',{bubbles:true}));
  replacementNotice='Профиль заменён в личном черновике. Проверьте и сохраните изменения. Настройки устройств не изменились.';
 }catch(error){
  if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
  if(replacementReview!==review)return;
  clearSourceReplacement();
  replacementNotice=error.message==='conflict'?'Черновик или зависимости изменились. Обновите сведения и проверьте замену ещё раз.':
   'Не удалось подтвердить замену. Проверьте доступность нового источника и ID профиля. Черновик не изменён.';
 }finally{
  if(replacementReview===review)clearSourceReplacement();
 }
 sourceReplacementControls();
 $('source-replace-status').focus();
}
let sourceDependencyProfiles=[];
function appendSourceDependencies(){
 const list=$('source-dependencies-profiles'),start=list.childElementCount;
 for(const id of sourceDependencyProfiles.slice(start,start+32))textItem(list,id);
 $('source-dependencies-more').hidden=list.childElementCount>=sourceDependencyProfiles.length;
}
function showSourceDependencies(value,selected){
 const box=$('source-dependencies'),summary=$('source-dependencies-summary'),list=$('source-dependencies-profiles');
 sourceDependencyProfiles=[];list.replaceChildren();list.hidden=true;box.hidden=!selected;summary.textContent='';
 $('source-dependencies-more').hidden=true;
 sourceImpactPreview=selected?retirementImpact(value):null;
 value=sourceImpactPreview?.dependencies??null;
 resetRetirement();
 resetSourceReplacement(value);
 if(!selected)return;
 if(!value){
  summary.textContent='Зависимости пока неизвестны. Обновите сведения перед отключением источника.';return;
 }
 sourceDependencyProfiles=value.profileIds;appendSourceDependencies();
 list.hidden=!value.profileIds.length;
 const detail=value.profileIds.length?('Используемых профилей: '+value.profileIds.length+'. Перед отключением замените эти профили в маршрутах или отключите соответствующие маршруты.'):
  value.incomplete?'':'В опубликованных маршрутах профили этого источника не используются.';
 summary.textContent=[detail,impactCounts(value),value.incomplete?'Часть конфигураций ещё проверяется. Список зависимостей может измениться.':''].filter(Boolean).join(' ');
}
// A failed retirement may already have changed the provider-facing state.
// Keep the edit available for comparison, but do not offer the old snapshot.
function invalidateSourceState(observed){
 const selected=sourceIdentity;
 if(!selected)return;
 // A later read must not revive the revision we already saw superseded.
 const bound=validSourceBinding(observed)&&sameSourceBinding(observed,selected);
 selected.minimumRevision=Math.max(selected.minimumRevision||sourceRevision,
  bound&&Number.isSafeInteger(observed.revision)?observed.revision:0);
 clearSourceSnapshot();showSourceDependencies(null,true);
 resetSourceReview(false);clearSourceHistory();clearSourceShares();
 delete selected.waitingJob;sourceJob='';$('job-status').replaceChildren();
 $('source-version').textContent='Версия источника: '+sourceRevision+' · Требуется повторная проверка';
 replaceListedSource(selected,false,true);
}
function sourceReadVisit(owner){
 const session=sessionEpoch,visit=sourceReadEpoch,selected=sourceIdentity,revision=sourceRevision,listed=$('owner').value.trim();
 return ()=>authenticated&&!reauthenticationNeeded&&sessionEpoch===session&&visit===sourceReadEpoch&&
  !document.hidden&&location.hash==='#sources-title'&&selected===sourceIdentity&&sourceRevision===revision&&
  (!listed||listed===owner)&&$('owner').value.trim()===listed;
}
async function discardRetirement(expected){
 const here=sourceReadVisit(expected.owner);
 if(!sourceIdentity||!sameSourceBinding(sourceIdentity,expected)||sourceRevision!==expected.revision||!here()){
  status('Вернитесь к источнику и проверьте владельца перед отменой повтора.','warning');return;
 }
 pending=null;
 invalidateSourceState();clearSource();
 const current=sourceReadVisit(expected.owner);
 try{
  const latest=await action('source.get',{id:expected.id});
  if(!current())return;
  if(!Number.isSafeInteger(latest?.revision)||latest.revision<expected.revision||
     (latest.revision===expected.revision&&latest.enabled!==true))throw Error('invalid');
  showSource(latest,expected);
  replaceListedSource(latest);
  status('Повтор отменён. Показано текущее состояние источника.');
 }catch(error){
  if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
  if(current())status('Повтор отменён. Не удалось проверить версию. Откройте настройки источника заново.','warning');
 }
}
async function refreshSourceDependencies(afterWrite=false){
 const owner=sourceIdentity,revision=sourceRevision;
 if(!owner||!authenticated)return false;
 const current=sourceReadVisit(owner.owner);
 showSourceDependencies(null,true);
 let source;
 try{
  if(!current())return false;
  source=await action('source.get',{id:owner.id});
  if(!current())return false;
  if(!validSourceBinding(source)||!sameSourceBinding(source,owner)||source.revision!==revision||
     owner.minimumRevision>revision||source.enabled!==owner.enabled)throw Error('conflict');
 }catch(error){
  if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
  if(!current())return false;
  if(afterWrite||error.message!=='conflict')throw error;
  invalidateSourceState(source);
  status('Версия источника изменилась. Проверьте свои правки и нажмите «Настроить источник» в списке, чтобы открыть новую версию.','warning');
  return false;
 }
 if(owner.minimumRevision){delete owner.minimumRevision;resetSourceReview(hasReviewCandidate(source));}
 updateSourceReviewAccess(source);
 replaceListedSource(source);
 showSourceDependencies(source.routeDependencies,true);
 return true;
}
function clearSource(){showSourceDependencies(null,false);resetSourceReview(false);sourceRevision=0;sourceIdentity=null;sourceJob='';clearSourceHistory();clearSourceShares();for(const id of ['source-id','source-owner','source-name','source-device','source-resource','source-external','source-until','source-secret','source-import-file'])$(id).value='';$('source-mode').value='server';$('source-format').value='uri';$('source-refresh').value='3600';$('source-stale').value='86400';$('source-enabled').checked=true;$('source-secret-operation').value='keep';for(const option of $('source-modes').options)option.selected=option.value==='wifi';$('source-version').textContent='Источник не выбран';$('job-status').replaceChildren();}
function localDate(seconds){const d=new Date(seconds*1000);if(!Number.isFinite(d.getTime()))throw Error('invalid');return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);}
function resetSourceReview(available){
 reviewEpoch++;reviewAvailable=available;sourceReview=null;reviewChanges=[];reviewOffset=0;
 $('source-review').hidden=!available;$('source-review-comparison').hidden=true;
 $('source-review-more').hidden=true;
 $('source-review-confirm').checked=false;$('source-review-summary').textContent='';$('source-review-changes').replaceChildren();
}
function moreReviewChanges(){
 for(const change of reviewChanges.slice(reviewOffset,reviewOffset+40))textItem($('source-review-changes'),change);
 reviewOffset=Math.min(reviewOffset+40,reviewChanges.length);
 $('source-review-more').hidden=reviewOffset>=reviewChanges.length;
}
function reviewProfiles(view,sourceId,id){
 const snapshot=view?.snapshot;
 if(!snapshot||snapshot.id!==id||snapshot.sourceId!==sourceId||!Array.isArray(view.profiles)||
    view.profiles.length>5000||snapshot.count!==view.profiles.length)throw Error('invalid');
 const profiles=new Map();
 for(const item of view.profiles){
  if(!item||typeof item.id!=='string'||!/^[-_A-Za-z0-9]{1,128}$/.test(item.id)||profiles.has(item.id)||
     typeof item.name!=='string'||typeof item.kind!=='string')throw Error('invalid');
  profiles.set(item.id,{name:item.name,kind:item.kind});
 }
 return profiles;
}
function updateSourceReviewAccess(source){
 if(sourceIdentity&&sameSourceBinding(source,sourceIdentity)&&sourceRevision===source.revision){
  sourceIdentity.state=source.state;sourceIdentity.resourceDisabled=providerStopped(source);
 }
 $('source-version').textContent='Версия источника: '+source.revision+' · '+sourceStateDetail(source);
 if(!['revoked','expired','quota_exhausted','disabled','resource_disabled'].includes(source.state))return true;
 const reason=sourceStateLabel(source.state)+'. Принять версию нельзя.';
 if(!hasReviewCandidate(source))resetSourceReview(false);
 else if(sourceReview){
  sourceReview.blocked=true;
  $('source-review-confirm').checked=false;
  $('source-review-summary').textContent=sourceReview.summary+' '+reason;
 }
 status(reason,'danger');
 return false;
}
// A provider denial can arrive after comparison or during a lost reply.
// Re-read access on every approval, without changing the idempotency key.
async function confirmSourceAccess(operation){
 const selected=sourceIdentity,sent=JSON.parse(operation).payload;
 if(!selected||selected.id!==sent.sourceId||sourceRevision!==sent.sourceRevision)throw Error('conflict');
 const source=await action('source.get',{id:selected.id});
 if(pending!==operation||sourceIdentity!==selected||!authenticated)return false;
 if(!validSourceBinding(source)||!sameSourceBinding(source,selected)||source.revision!==sent.sourceRevision)throw Error('conflict');
 if(updateSourceReviewAccess(source))return true;
 pending=null;
 return false;
}
async function compareSourceReview(){
 const owner=sourceIdentity;
 if(!owner||pending)return;
 resetSourceReview(true);
 const epoch=reviewEpoch;
 const source=await action('source.get',{id:owner.id});
 if(epoch!==reviewEpoch||sourceIdentity!==owner)return;
 if(!validSourceBinding(source)||!sameSourceBinding(source,owner)||source.revision!==sourceRevision)throw Error('conflict');
 if(!hasReviewCandidate(source)){resetSourceReview(false);if(updateSourceReviewAccess(source))status(source.state==='quarantined'?sourceStateDetail(source):'У источника нет версии в карантине.');return;}
 const candidate=source.candidateSnapshot,active=source.activeSnapshot||'';
 const [newView,oldView]=await Promise.all([action('source.snapshot',{id:source.id,snapshot:candidate}),
  active?action('source.snapshot',{id:source.id,snapshot:active}):Promise.resolve(null)]);
 if(epoch!==reviewEpoch||sourceIdentity!==owner)return;
 const next=reviewProfiles(newView,source.id,candidate),previous=oldView?reviewProfiles(oldView,source.id,active):new Map();
 const snapshot=newView.snapshot;
 if(snapshot.state!=='quarantined'||snapshot.sourceRevision!==source.revision||!/^[-_A-Za-z0-9]{43}$/.test(snapshot.hash)||
    !Number.isSafeInteger(snapshot.observedAt)||snapshot.observedAt<=0||active&&oldView.snapshot.state!=='active')throw Error('conflict');
 const changes=[];
 for(const [id,profile] of previous)if(!next.has(id))changes.push('Удалён · '+profile.name+' ('+profile.kind+')');
 for(const [id,profile] of next){
  const prior=previous.get(id);
  if(!prior)changes.push('Добавлен · '+profile.name+' ('+profile.kind+')');
  else if(prior.name!==profile.name||prior.kind!==profile.kind)changes.push('Изменён · '+prior.name+' → '+profile.name);
 }
 const reason={excessive_removal:'исчезла значительная часть профилей',referenced_profile_removed:'удалён профиль, используемый в конфигурации'}[snapshot.reason];
 const summary='Источник '+source.id+'. Профилей было '+previous.size+', стало '+next.size+'. Изменений '+changes.length+
  '. Получено '+new Date(snapshot.observedAt*1000).toLocaleString('ru')+'.'+(reason?' Причина карантина: '+reason+'.':'');
 $('source-review-summary').textContent=summary;
 reviewChanges=changes;moreReviewChanges();
 sourceReview={summary,blocked:false,decision:{sourceId:source.id,sourceRevision:source.revision,candidate,hash:snapshot.hash,active}};
 updateSourceReviewAccess(source);
 $('source-review-comparison').hidden=false;
}
async function decideSourceReview(approve){
 if(pending||!sourceReview||approve&&sourceReview.blocked||sourceReview.decision.sourceId!==sourceIdentity?.id||sourceReview.decision.sourceRevision!==sourceRevision||
    !$('source-review-confirm').checked)throw Error('invalid');
 pendingKind='review';pending=envelope('source.review',{...sourceReview.decision,approve});await retry();
}
function validSourceBinding(s){
 if(!s||typeof s.id!=='string'||!/^[A-Za-z0-9_-]{1,48}$/.test(s.id)||
    typeof s.owner!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(s.owner))return false;
 // Older servers omit this read-only field. A supplied type must match the immutable mode.
 if(typeof s.mode!=='string'||!Object.hasOwn(sourceProviderTypes,s.mode)||
    Object.hasOwn(s,'providerType')&&s.providerType!==sourceProviderTypes[s.mode])return false;
 if(Object.hasOwn(s,'resourceDisabled')&&(typeof s.resourceDisabled!=='boolean'||s.resourceDisabled&&s.mode!=='resource'))return false;
 if(s.mode==='resource')return typeof s.resourceId==='string'&&/^[A-Za-z0-9_-]{1,48}$/.test(s.resourceId)&&
    typeof s.externalUserId==='string'&&/^[1-9][0-9]{0,14}$/.test(s.externalUserId);
 return (s.resourceId??'')===''&&(s.externalUserId??'')==='';
}
function sameSourceBinding(source,expected){
 return source.id===expected.id&&source.owner===expected.owner&&source.mode===expected.mode&&
    (source.resourceId??'')===(expected.resourceId??'')&&(source.externalUserId??'')===(expected.externalUserId??'')&&
    (!expected.fetchDeviceId||expected.fetchDeviceId===source.fetchDeviceId);
}
function showSource(s,expected){
 if(!validSourceBinding(s)||!sameSourceBinding(s,expected)||typeof s.enabled!=='boolean'||!Number.isSafeInteger(s.revision)||s.revision<1||!Array.isArray(s.networkModes))throw Error('invalid');
 resetSourceReview(hasReviewCandidate(s));
 sourceIdentity={id:s.id,owner:s.owner,name:s.name,mode:s.mode,enabled:s.enabled,state:s.state,validUntil:s.validUntil,
  resourceDisabled:providerStopped(s),format:s.format,refreshSeconds:s.refreshSeconds,maxStaleSeconds:s.maxStaleSeconds,networkModes:s.networkModes,providerType:s.providerType,resourceId:s.resourceId||'',externalUserId:s.externalUserId||'',fetchDeviceId:s.fetchDeviceId||''};
 sourceRevision=s.revision;showSourceDependencies(s.routeDependencies,true);sourceJob='';clearSourceHistory();clearSourceShares();$('source-import-file').value='';$('source-id').value=s.id;$('source-owner').value=s.owner;$('source-name').value=s.name;$('source-mode').value=s.mode;$('source-device').value=sourceIdentity.fetchDeviceId;$('source-format').value=s.format;$('source-resource').value=s.resourceId||'';$('source-external').value=s.externalUserId||'';$('source-until').value=localDate(s.validUntil);$('source-refresh').value=String(s.refreshSeconds);$('source-stale').value=String(s.maxStaleSeconds);$('source-enabled').checked=s.enabled;for(const option of $('source-modes').options)option.selected=s.networkModes.includes(option.value);$('source-secret-operation').value='keep';$('source-secret').value='';$('source-version').textContent=`Версия источника: ${s.revision} · ${sourceStateDetail(s)}`;$('job-status').replaceChildren();
}
async function importSource(){
 const field=$('source-import-file'),file=field.files[0];
 const target=sourceIdentity;
 if(pending||!canRefreshSource()||target.mode!=='manual'||!file||file.size<1)throw Error('invalid');
 if(file.size>sourceImportBytes)throw Error('importSize');
 const bytes=new Uint8Array(await file.arrayBuffer());
 try{
  if(bytes.length!==file.size||bytes.length>sourceImportBytes||target!==sourceIdentity||!canRefreshSource())throw Error('invalid');
  const chunks=[],chunkSize=3*8192;
  for(let offset=0;offset<bytes.length;offset+=chunkSize)chunks.push(btoa(String.fromCharCode(...bytes.subarray(offset,offset+chunkSize))));
  pendingKind='import';
  pending=envelope('source.import',{id:sourceIdentity.id,revision:sourceRevision,data:chunks.join('')});
  field.value='';
 }finally{bytes.fill(0);}
 await retry();
}
function clearSourceHistory(){
 sourceHistoryNext='';$('source-history-status').textContent='';$('source-history-list').replaceChildren();
}
function clearSourceShares(){
 sourceShares=null;$('source-shares-kind').value='user';$('source-shares-id').value='';$('source-shares-confirm').checked=false;
 $('source-shares-revision').textContent='';$('source-shares-list').replaceChildren();
}
function recipientKey(recipients){return recipients.map(r=>r.kind+':'+r.id).sort().join('\n');}
function sharesChanged(){return !!sourceShares&&sourceShares.initial!==recipientKey(sourceShares.recipients);}
function validRecipient(item){
 return item&&typeof item.kind==='string'&&Object.hasOwn(recipientKinds,item.kind)
     &&typeof item.id==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(item.id);
}
function validateShares(view){
 if(!view||!Number.isSafeInteger(view.revision)||view.revision<0||!Array.isArray(view.recipients)||view.recipients.length>256
    ||!view.recipients.every(validRecipient))throw Error('invalid');
 const recipients=view.recipients.map(({kind,id})=>({kind,id}));
 if(new Set(recipients.map(r=>r.kind+':'+r.id)).size!==recipients.length)throw Error('invalid');
 return {revision:view.revision,recipients};
}
function renderSourceShares(){
 const list=$('source-shares-list');list.replaceChildren();
 $('source-shares-revision').textContent=`Версия списка: ${sourceShares.revision}`+(sharesChanged()?' · есть правки':'');
 for(const [index,r] of sourceShares.recipients.entries()){
  const item=textItem(list,`${recipientKinds[r.kind]} · ${r.id} `);
  const remove=actionButton();remove.textContent='Удалить';
  remove.onclick=()=>{if(busy||pending||!sourceShares)return;sourceShares.recipients.splice(index,1);$('source-shares-confirm').checked=false;renderSourceShares();controls();};
  item.append(remove);
 }
}
function showSourceShares(view){
 sourceShares={...view,initial:recipientKey(view.recipients)};
 $('source-shares-id').value='';$('source-shares-confirm').checked=false;renderSourceShares();
}
async function loadSourceShares(){
 if(!sourceIdentity)throw Error('invalid');
 showSourceShares(validateShares(await action('source.shares.get',{id:sourceIdentity.id})));
 status('Список получателей загружен.');
}
function addSourceRecipient(){
 const r={kind:$('source-shares-kind').value,id:$('source-shares-id').value.trim()};
 if(!sourceShares||sourceShares.recipients.length>=256||!validRecipient(r)
    ||sourceShares.recipients.some(old=>old.kind===r.kind&&old.id===r.id))throw Error('invalid');
 if(sourceIdentity.mode==='device'&&(r.kind!=='user'||r.id!==sourceIdentity.owner))throw Error('invalid');
 sourceShares.recipients.push(r);$('source-shares-id').value='';$('source-shares-confirm').checked=false;renderSourceShares();
}
async function saveSourceShares(){
 if(!sourceIdentity||!sourceShares||!sharesChanged()||!$('source-shares-confirm').checked||pending)throw Error('invalid');
 const shares={revision:sourceShares.revision,recipients:sourceShares.recipients};
 pendingKind='shares';pending=envelope('source.shares.put',{id:sourceIdentity.id,revision:sourceRevision,shares});
 await retry();
}
const unreadableReasons={
 subscription_access_denied:'Не удалось получить доступ к источнику',
 subscription_empty_response:'Источник вернул пустой ответ',
 subscription_invalid:'Не удалось прочитать подписку',
 subscription_unsupported:'Не поддерживается формат подписки, протокол или поле профиля',
 subscription_unsupported_protocol:'Протокол профиля не поддерживается. Запросите профиль с поддерживаемым протоколом',
 subscription_unsupported_field:'Параметр профиля не поддерживается. Сверьте параметры со списком поддерживаемых полей',
 subscription_xray_user_metadata:'В профиле Xray не поддерживаются поля level и email. Запросите экспорт без этих полей',
 subscription_ambiguous:'В подписке есть одинаковые профили или противоречивые параметры подключения',
 subscription_size_limit:'Ответ превысил допустимый размер'
};
function sourceJobWaiting(job){return job.phase==='queued'||job.phase==='running';}
function sourceJobKind(source){return source.mode==='server'?'fetch':source.mode;}
function showSourceJob(job,expected){
 if(!sourceIdentity||!job||job.sourceId!==sourceIdentity.id||job.sourceRevision!==sourceRevision
     ||job.kind!==sourceJobKind(sourceIdentity)
     ||typeof job.id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(job.id)||expected!==undefined&&job.id!==expected
     ||typeof job.phase!=='string'||!Object.hasOwn(jobStates,job.phase)
     ||!Number.isInteger(job.attempts)||job.attempts<0||job.attempts>8
     ||typeof job.reason!=='string'||!/^[a-z_]{0,64}$/.test(job.reason))throw Error('invalid');
 const rejected=job.phase==='failed'&&Object.hasOwn(unreadableReasons,job.reason);
 const summary=rejected?'Карантин · '+unreadableReasons[job.reason]+'. Утвердить этот ответ нельзя.':jobStates[job.phase];
 sourceJob=job.id;
 sourceIdentity.waitingJob=sourceJobWaiting(job)?job.id:'';
 const hint=sourceIdentity.waitingJob?' · Нажмите «Проверить задание».'+(sourceIdentity.mode==='manual'?'':' Следующее обновление доступно после завершения этого задания.'):'';
 $('job-status').textContent=summary+' · Задание '+job.id+' · Версия '+job.sourceRevision+' · Попыток '+job.attempts+hint;
}
async function refreshSourceJob(){
 const id=sourceJob,selected=sourceIdentity,revision=sourceRevision;
 if(!id||!selected)throw Error('invalid');
 $('job-status').replaceChildren();
 try{
  const view=await action('job.get',{id});
  if(sourceJob!==id||sourceIdentity!==selected||sourceRevision!==revision)return;
  showSourceJob(view?.job,id);
  status('Состояние задания обновлено.');
 }catch(error){
  if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
  if(sourceJob===id&&sourceIdentity===selected&&sourceRevision===revision){
   status('Состояние задания не подтверждено. Нажмите «Проверить задание» ещё раз или загрузите историю.','warning');
  }
 }
}
async function sourceHistory(more=false){
 const selected=sourceIdentity,sourceId=selected?.id,revision=sourceRevision;
 if(!sourceId||more&&!sourceHistoryNext)throw Error('invalid');
 const after=more?sourceHistoryNext:'';
 if(!more)clearSourceHistory();
 const page=await action('job.list',{sourceId,after});
 if(selected!==sourceIdentity||revision!==sourceRevision||sourceHistoryNext!==after)return;
 if(page.sourceId!==sourceId||!Array.isArray(page.jobs)||page.jobs.length>20||typeof page.next!=='string'||!/^[A-Za-z0-9_-]{0,128}$/.test(page.next))throw Error('invalid');
 if(page.next&&(page.jobs.length!==20||page.next!==page.jobs[19]?.job?.id||page.next===after))throw Error('invalid');
 const summaries=page.jobs.map(item=>{
  const {job,updatedAt,nextAttemptAt}=item||{};
  if(!job||job.sourceId!==sourceId||typeof job.id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(job.id)
      ||typeof job.phase!=='string'||!Object.hasOwn(jobStates,job.phase)||!['fetch','resource','manual','device'].includes(job.kind)
      ||!Number.isSafeInteger(job.sourceRevision)||job.sourceRevision<1||!Number.isInteger(job.attempts)||job.attempts<0||job.attempts>8
      ||typeof job.reason!=='string'||!/^[a-z_]{0,64}$/.test(job.reason)||!Number.isSafeInteger(updatedAt)||updatedAt<1
      ||!Number.isSafeInteger(nextAttemptAt)||nextAttemptAt<0)throw Error('invalid');
  let progress=`${job.kind} · v${job.sourceRevision} · попыток ${job.attempts}`;
  if(item.deviceAttempts!==undefined){
   if(job.kind!=='device'||!Number.isInteger(item.deviceAttempts)||item.deviceAttempts<0||item.deviceAttempts>8)throw Error('invalid');
   if(item.waitingForDevice!==undefined&&(item.waitingForDevice!==true||job.phase!=='queued'))throw Error('invalid');
   const stage=item.waitingForDevice?'Ожидает загрузки с устройства':
    ['queued','running'].includes(job.phase)?'Обработка на сервере':'Загрузка с устройства';
   progress=`${stage} · v${job.sourceRevision} · попыток на устройстве ${item.deviceAttempts}/8 · на сервере ${job.attempts}/8`;
  }
  const retry=nextAttemptAt? ` · не ранее ${inventoryDate(nextAttemptAt*1000)}`:'';
  if(job.phase==='failed'&&Object.hasOwn(unreadableReasons,job.reason)){
   if(nextAttemptAt!==0)throw Error('invalid');
   return `Карантин · ${unreadableReasons[job.reason]}. Утвердить этот ответ нельзя. Задание ${job.id} · ${progress} · ${inventoryDate(updatedAt*1000)}`;
  }
  const reason=job.reason? ` · ${job.reason}`:'';
  return `${jobStates[job.phase]} · ${progress} · ${inventoryDate(updatedAt*1000)}${retry}${reason}`;
 });
 // Only a matching receipt can complete a watched job. Older pages and
 // unrelated terminal rows cannot re-enable a second manual download.
 if(!more&&selected.mode!=='manual'){
  const jobs=page.jobs.map(item=>item.job).filter(job=>job.sourceRevision===revision&&job.kind===sourceJobKind(selected));
  const active=jobs.filter(sourceJobWaiting);
  if(active.length>1||new Set(jobs.map(job=>job.id)).size!==jobs.length)throw Error('invalid');
  const watched=jobs.find(job=>job.id===sourceJob);
  if(active.length&&(!selected.waitingJob||watched))showSourceJob(active[0]);
  else if(watched)showSourceJob(watched,sourceJob);
 }
 sourceHistoryNext=page.next;
 for(const summary of summaries)textItem($('source-history-list'),summary);
 $('source-history-status').textContent=summaries.length?'История обновлена.':'Других заданий нет.';
}
function hasReviewCandidate(source){
 return Boolean(source.candidateSnapshot) && source.candidateSnapshot!==source.activeSnapshot;
}
function sourceStateDetail(source){
 if(source.state==='revoked')return sourceStateLabel(source.state)+'. SYN443 не выдаёт профили из этого источника. '+
  'Ранее выданные профили могут по-прежнему работать у провайдера. Их отзыв не подтверждён.';
 if(source.state!=='quarantined')return sourceStateLabel(source.state);
 if(hasReviewCandidate(source))return 'Можно сравнить сохранённую версию профилей. Неудачные загрузки показаны отдельно в истории обновлений.';
 return source.activeSnapshot
  ? 'Последнее обновление в карантине. Предыдущая версия профилей сохранена. Причина указана в истории обновлений.'
  : 'Первая загрузка в карантине. Опубликованных профилей пока нет. Причина указана в истории обновлений.';
}
function sourceStateLabel(state){
 const labels={active:'Активен',disabled:'Источник отключён',expired:'Срок подписки истёк',
  pending:'Ожидает загрузки',refresh_pending:'Ожидает обновления',refresh_error:'Ошибка обновления',
  resource_disabled:'Ресурс отключён',revoked:'Доступ отозван',quota_exhausted:'Квота исчерпана',
  quarantined:'Требует проверки',rejected:'Обновление отклонено',stale:'Данные устарели'};
 return Object.hasOwn(labels,state)?labels[state]:'Состояние неизвестно';
}
async function saveSource(){
 if(pending||sourceIdentity?.minimumRevision)throw Error('invalid');const mode=$('source-mode').value,id=$('source-id').value.trim(),owner=$('source-owner').value.trim();
 if(sourceIdentity&&(id!==sourceIdentity.id||owner!==sourceIdentity.owner||mode!==sourceIdentity.mode))throw Error('invalid');
 const source={id,owner,name:$('source-name').value.trim(),mode,format:$('source-format').value,resourceId:mode==='resource'?$('source-resource').value.trim():'',externalUserId:mode==='resource'?$('source-external').value.trim():'',enabled:$('source-enabled').checked,revision:sourceRevision,validUntil:Math.floor(new Date($('source-until').value).getTime()/1000),refreshSeconds:Number($('source-refresh').value),maxStaleSeconds:Number($('source-stale').value),networkModes:[...$('source-modes').selectedOptions].map(o=>o.value)};
 if(sourceIdentity&&$('source-name').value===sourceIdentity.name)source.name=sourceIdentity.name;
 // Preserve the exact server expiry when the minute-precision field is untouched.
 if(Number.isSafeInteger(sourceIdentity?.validUntil)&&$('source-until').value===localDate(sourceIdentity.validUntil)){
  source.validUntil=sourceIdentity.validUntil;
 }
 if(!id||!owner||!source.name||!['server','device','manual','resource'].includes(mode)||!Number.isSafeInteger(source.validUntil)||!source.networkModes.length)throw Error('invalid');
 if(mode==='device'){
  const bound=$('source-device').value.trim();
  if(!bound||sourceIdentity?.fetchDeviceId&&sourceIdentity.fetchDeviceId!==bound||!source.networkModes.includes('wifi'))throw Error('invalid');
  source.fetchDeviceId=bound;
 }
 if(!validSourceBinding(source)||sourceIdentity&&!sameSourceBinding(source,sourceIdentity))throw Error('invalid');
 const operation=$('source-secret-operation').value;
 if(operation==='delete'&&source.enabled&&['server','device'].includes(mode))throw Error('invalid');
 if(sourceIdentity?.resourceDisabled){
  if(!sourceIdentity.enabled||source.enabled||operation!=='keep')throw Error('invalid');
  // Do not turn unsaved form edits into a different operation on a stopped provider.
  if(source.name!==sourceIdentity.name||source.format!==sourceIdentity.format||
     source.refreshSeconds!==sourceIdentity.refreshSeconds||source.maxStaleSeconds>sourceIdentity.maxStaleSeconds||
     source.validUntil>sourceIdentity.validUntil||!equal([...source.networkModes].sort(),[...sourceIdentity.networkModes].sort())){
   status('Ресурс отключён. Откройте настройки заново и отключите источник без изменения его параметров.','warning');
   return;
  }
 }
 const disable=retiringSource(),review=sourceRetirement;
 if(disable&&(!await confirmRetirement(review)||!currentRetirement(review)))return;
 const impact=disable?',"impactHash":'+JSON.stringify(review.impact.impactHash):'';
 let secret=JSON.stringify({operation});
 if(operation==='replace'){try{JSON.parse($('source-secret').value);}catch{throw Error('invalid');}secret='{"operation":"replace","value":'+$('source-secret').value+'}';}
 pendingKind='source';pending=JSON.stringify({version:1,action:'source.put',requestId:crypto.randomUUID()}).slice(0,-1)+',"payload":{"source":'+JSON.stringify(source)+',"secret":'+secret+impact+'}}';await retry();
}
$('login').onclick=()=>work(async()=>{const device=linkedDevice();const result=await request('/login',device?{device}:{});const target=new URL(result.url);if(target.protocol!=='https:'&&!(location.hostname==='127.0.0.1'&&target.protocol==='http:'&&target.hostname==='127.0.0.1'))throw Error('invalid');location.assign(target.href);});
$('logout').onclick=()=>work(async()=>{clearUserLookup(true);clearDeviceRevocation();try{await request('/logout',{});}finally{authenticated=false;erase();if(linkedDevice())history.replaceState(null,'','/#inventory-title');}status('Вы вышли. Локальная копия черновика очищена.');});
$('user-search').oninput=()=>{
 clearUserLookup();
 const query=$('user-search').value;
 if(query&&!userPrefix.test(query))$('users-status').textContent='Введите до 43 знаков. Допустимы латинские буквы, цифры, дефис и подчёркивание.';
};
$('user-search').onkeydown=event=>{
 if(event.key==='Enter'&&!event.isComposing){event.preventDefault();void loadUsers();}
};
$('search-users').onclick=()=>void loadUsers();
$('more-users').onclick=()=>void loadUsers(true);
$('cancel-users').onclick=()=>{clearUserLookup();$('user-search').focus();};
$('clear-device-owner').onclick=()=>{if(deviceOwner)void work(()=>selectDeviceOwner(''));};
for(const id of ['user-picker','devices-disclosure']){
 $(id).addEventListener('toggle',()=>{if(!$(id).open)clearUserLookup(true);});
}
for(const name of ['pagehide','hashchange'])window.addEventListener(name,()=>clearUserLookup(true));
document.addEventListener('visibilitychange',()=>{if(document.hidden&&userRead)clearUserLookup();});
$('device-search').oninput=filterDevices;
$('search-all-devices').onclick=()=>work(()=>loadDevices(false,$('device-search').value.trim()));
$('device-search').onkeydown=event=>{
 if(event.key==='Enter'&&!$('search-all-devices').disabled){event.preventDefault();$('search-all-devices').click();}
};
$('clear-device-prefix').onclick=()=>work(async()=>{
 $('device-search').value='';await loadDevices(false,'');if(authenticated)$('device-search').focus();
});
$('device-filter').onchange=filterDevices;
$('device-favorites-only').onchange=filterDevices;
$('build-incidents-load').onclick=()=>work(compareBuilds);
for(const id of ['devices-disclosure','build-incidents']){
 $(id).addEventListener('toggle',()=>{if(!$(id).open)clearBuildComparison();});
}
window.addEventListener('pagehide',clearBuildComparison);
document.addEventListener('visibilitychange',()=>{
 if(document.hidden&&!buildComparison?.complete)clearBuildComparison();
 else renderBuildComparison();
});
$('policy-incidents').ontoggle=()=>{if(authenticated&&deviceIds.size)filterDevices();};
$('refresh-devices').onclick=()=>work(()=>loadDevices());
$('return-devices').onclick=()=>{
 const list=$('devices-disclosure');
 list.open=true;
 list.querySelector('summary').focus({preventScroll:true});
 window.scrollTo(0,0);
};
$('invite-reauth').onclick=()=>{
 if(!authenticated||!reauthenticationAvailable||busy)return;
 reauthenticationNeeded=true;controls();$('reauthentication-title').focus();
};
$('reauthentication-start').onclick=()=>work(beginReauthentication);
$('reauthentication-check').onclick=()=>work(checkReauthentication);
$('refresh-runtime').onclick=()=>work(loadRuntime);
$('inventory-runtime-engines').onclick=()=>{
 if(!runtimeVisible()||!runtimeTimeLeft(runtimeClock?.remaining||0))return;
 const catalogue=$('android-engine-build');
 catalogue.open=true;
 catalogue.querySelector('summary').focus();
};
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){sectionVisit++;historyEditorFocus=null;}
 syncRuntimeVisibility();
});
window.addEventListener('pageshow',syncRuntimeVisibility);
document.addEventListener('visibilitychange',expireDeviceReports);
window.addEventListener('pageshow',expireDeviceReports);
document.addEventListener('visibilitychange',expireCardReceipt);
window.addEventListener('pageshow',expireCardReceipt);
$('more-devices').onclick=()=>work(()=>loadDevices(true));
$('load-sources').onclick=()=>work(()=>sources());$('more-sources').onclick=()=>work(()=>sources(true));$('inventory-form').onsubmit=event=>{event.preventDefault();if(authenticated&&!pending)void work(loadInventory);};
$('inventory-device').oninput=()=>{
 clearInventory();clearDraftInventory();$('inventory-status').textContent='';
 if(linkedDevice())history.replaceState(null,'','/#inventory-title');
 layerControls();
};
const desktopNavToggle=$('desktop-nav-toggle');
desktopNavToggle.onclick=()=>setDesktopNavExpanded(desktopNavToggle.getAttribute('aria-expanded')!=='true');
const navToggle=$('console-nav-toggle');
const mobileLayout=matchMedia('(max-width: 48rem)');
navToggle.onclick=()=>{
 const open=mobileLayout.matches&&navToggle.getAttribute('aria-expanded')!=='true';
 setNavExpanded(open);
 if(open)$('console-nav').querySelector('a[aria-current="page"]')?.focus();
};
mobileLayout.addEventListener('change',()=>{
 const focused=document.activeElement;
 const inMenu=$('console-navigation').contains(focused);
 setNavExpanded(false);
 if(!authenticated)return;
 if(mobileLayout.matches&&(inMenu||focused===desktopNavToggle))navToggle.focus();
 if(!mobileLayout.matches&&(focused===navToggle||inMenu&&desktopNavToggle.getAttribute('aria-expanded')==='false'))desktopNavToggle.focus();
});
$('console-nav-backdrop').onclick=()=>{
 setNavExpanded(false);
 navToggle.focus();
};
document.addEventListener('keydown',event=>{
 if(event.key==='Escape'&&navToggle.getAttribute('aria-expanded')==='true'){
  setNavExpanded(false);
  navToggle.focus();
 }
});
document.addEventListener('focusin',event=>{
 if(navToggle.getAttribute('aria-expanded')==='true'&&!event.target.closest('#console-navigation, #console-nav-toggle')){
  setNavExpanded(false);
 }
});
$('console-nav').addEventListener('click',event=>{
 const link=event.target.closest('a');
 if(link&&link.hash===location.hash&&event.button===0&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey&&!event.altKey){
  event.preventDefault();
  setNavExpanded(false);
  $(link.hash.slice(1)).focus({preventScroll:true});
  window.scrollTo(0,0);
 }
});
addEventListener('hashchange',()=>{
 sectionVisit++;
 if(location.hash!=='#sources-title')clearSourceSnapshot();
 if(location.hash!=='#sources-title')resetSourceReview(reviewAvailable);
 resetExplanation(true);
 resetReplay();
 setNavExpanded(false);
 updateSectionNav(true);
 if(authenticated&&!pending&&linkedDevice())void work(openLinkedDevice);
});$('open-draft').onclick=()=>work(openDraft);
$('new-draft').onclick=()=>work(async()=>{referenceRecipient=null;revision=0;opened=null;$('draft-id').value=crypto.randomUUID();$('target-kind').value='device';$('target-id').value='';$('base-revision').value='0';$('base-hash').value='';$('plan').value='';$('route-check-target').value='';$('route-check-ip').value='';$('route-check-digest').value='';$('route-check-country-class').value='';$('draft-version').textContent='Новый черновик';status('Новый личный черновик. Выберите адресата и заполните план.');});
$('draft-form').onsubmit=event=>{event.preventDefault();work(save);};$('retry-save').onclick=()=>work(retry);
$('plan').oninput=()=>{selectProbeEntry(null,'',null);drawRouteChecks();layerControls();};
for(const id of ['draft-id','target-id','target-kind','base-revision','base-hash'])$(id).addEventListener('input',()=>{drawRouteChecks();layerControls();});
const connectionFields=['domain','address','application','network','port','dnsType'];
function resetExplanation(clearInputs){
 explanationEpoch++;
 $('explain-result').replaceChildren();
 if(clearInputs) $('route-explanation-form').reset();
}
function plannedSteps(plan,tag,parents=[]){
 if(!/^[A-Za-z0-9_-]{1,64}$/.test(tag)||parents.length>=8||parents.includes(tag))throw Error('invalid');
 const graph=plan.graph;
 if(tag==='direct')return ['Прямое соединение'];
 if(Object.hasOwn(graph.profiles||{},tag))return [tag];
 if(Object.hasOwn(graph.balancers||{},tag)||Object.values(plan.adaptive?.groups||{}).includes(tag))return [tag+' (вариант выберет устройство)'];
 const path=[...parents,tag];
 if(graph.netbird?.tag===tag){
  if(graph.netbird.mode==='direct')return [tag+' (NetBird)'];
  if(graph.netbird.mode==='vless')return [...plannedSteps(plan,graph.netbird.detour,path),tag+' (NetBird)'];
  throw Error('invalid');
 }
 const chain=Object.hasOwn(graph.chains||{},tag)?graph.chains[tag]?.dialOrder:null;
 if(!Array.isArray(chain)||!chain.length||chain.length>4||new Set(chain).size!==chain.length)throw Error('invalid');
 const hops=[];
 for(const member of chain){
  hops.push(...plannedSteps(plan,member,path));
  if(hops.length>4)throw Error('invalid');
 }
 return hops;
}
function showExplanation(report,plan){
 const list=document.createElement('dl');
 for(const [key,title] of [['route','Маршрут'],['dns','DNS']]){
  const item=report?.[key];
  if(!item||!['matched','default','incomplete','not_applicable'].includes(item.status))throw Error('invalid');
  if(item.rule!==undefined&&(typeof item.rule!=='string'||!/^[A-Za-z0-9_.-]{1,64}$/.test(item.rule)))throw Error('invalid');
  if(item.target!==undefined&&(typeof item.target!=='string'||!/^[A-Za-z0-9_.-]{1,64}$/.test(item.target)))throw Error('invalid');
  if(item.status==='not_applicable'){inventoryPair(list,title,'Не требуется');continue;}
  if(item.status==='incomplete'){inventoryPair(list,title,'Недостаточно данных'+(item.rule?' для правила '+item.rule:'')+'.');continue;}
  if(item.status==='matched'&&!item.rule||!item.target&&(key==='dns'||item.status!=='matched'))throw Error('invalid');
  const policy=item.status==='default'?'По умолчанию':'Правило '+item.rule;
  const choice=key==='route'?(item.target?plannedSteps(plan,item.target).join(' → '):'Блокировка'):item.target;
  inventoryPair(list,title,policy+' · '+choice);
 }
 if(report.privateResolution!==undefined&&typeof report.privateResolution!=='boolean')throw Error('invalid');
 const resolved=report.dns.status==='matched'||report.dns.status==='default';
 const routed=report.route.status==='matched'||report.route.status==='default';
 if(report.privateResolution&&resolved&&routed&&report.route.target&&report.route.target!=='direct'){
  const tag=report.dns.target,servers=plan.network.dnsServers||{};
  const resolver=Object.hasOwn(servers,tag)?servers[tag]:null;
  if(tag==='system'||resolver?.transport==='local'){
   inventoryPair(list,'Путь DNS','Системный резолвер текущей сети');
  }else if(['https','tls','tcp','udp','quic','h3','netbird'].includes(resolver?.transport)){
   inventoryPair(list,'Путь DNS',plannedSteps(plan,resolver.outbound||'direct').join(' → '));
  }
  inventoryPair(list,'Проверьте доступ к частному адресу','Убедитесь, что выбранный маршрут ведёт в сеть, где доступен этот IP. Если ответы DNS в разных сетях отличаются, проверьте каждый адрес отдельно.');
 }
 $('explain-result').replaceChildren(list);
}
$('route-explanation-form').addEventListener('input',()=>{resetExplanation(false);drawRouteChecks();});
$('route-explanation-form').onsubmit=event=>{
 event.preventDefault();
 if($('explain-run').disabled)return;
 void work(async()=>{
  resetExplanation(false);
  const epoch=explanationEpoch,{value,network}=routeDraft(),query={};
  for(const field of connectionFields){
   const text=$('explain-'+field).value.trim();
   if(text)query[field]=field==='port'?Number(text):text;
  }
  if($('explain-address-context').value==='unknown'&&query.address&&!query.domain)query.domainUnavailable=true;
  try{
   const result=await request('/control/route-explanation',{
    query,routeFinal:value.graph.final,dnsFinal:network.dnsFinal,rules:network.rules||[],dnsRules:network.dnsRules||[]
   });
   if(authenticated&&explanationEpoch===epoch)showExplanation(result,value);
  }catch(error){
   if(error.message!=='dns_rule_conflict')throw error;
   if(authenticated&&explanationEpoch===epoch)$('explain-result').textContent='Правила DNS с одинаковыми условиями выбирают разные серверы. Измените условия или оставьте один сервер.';
  }
 });
};
function resetReplay(clearInputs=true){
 replayEpoch++;
 $('route-replay-result').replaceChildren();
 if(clearInputs){$('route-replay-file').value='';$('route-replay-ttl').value='60000';}
}
$('route-replay-file').onchange=()=>resetReplay(false);
$('route-replay-ttl').oninput=()=>resetReplay(false);
$('route-replay-run').onclick=()=>work(async()=>{
 resetReplay(false);
 const epoch=replayEpoch,ttl=Number($('route-replay-ttl').value);
 const file=$('route-replay-file').files[0];
 if(!Number.isSafeInteger(ttl)||ttl<1||ttl>600000)throw Error('invalid');
 let body={source:'reference',trialTtlMs:ttl,includeClasses:true};
 if(file){
  if(file.size>255*1024)throw Error('size');
  const raw=await file.text();
  if(replayEpoch!==epoch||!authenticated)return;
  let frames;try{frames=JSON.parse(raw);}catch{throw Error('invalid');}
  if(!Array.isArray(frames)||!frames.length||frames.length>64)throw Error('invalid');
  // Preserve the original JSON bytes as text so server-side duplicate-key
  // validation still sees the submitted fields after local structural checks.
  body='{"source":"trace","trialTtlMs":'+ttl+',"includeClasses":true,"frames":'+raw+'}';
 }
 const report=await request('/control/route-replay',body);
 if(!authenticated||replayEpoch!==epoch)return;
 const labels={samePath:'Тот же маршрут',changedPath:'Выбран другой маршрут',lostPath:'Потерян доступный маршрут',gainedPath:'Появился доступный маршрут',neither:'В обоих случаях пути нет'};
 const keys=Object.keys(labels);
 const classNames={RU:'Российский интернет',NON_RU:'Зарубежный интернет',INTERNAL:'Внутренняя сеть'};
 const reasons={context_mismatch:'Изменилась конфигурация или сеть',disallowed:'Запрещён политикой',wrong_exit:'Другой класс выхода',
  required_check_failed:'Обязательная проверка не прошла',hard_failure:'Подтверждённый отказ',stale_evidence:'Измерение устарело'};
 const validTotals=row=>row&&Number.isSafeInteger(row.frames)&&row.frames>=1&&row.frames<=64&&
  keys.every(k=>Number.isSafeInteger(row[k])&&row[k]>=0)&&keys.reduce((sum,k)=>sum+row[k],0)===row.frames;
 if(!validTotals(report)||!report.byIntent||typeof report.byIntent!=='object'||Array.isArray(report.byIntent)||
  Object.keys(report.byIntent).some(k=>!Object.hasOwn(classNames,k)))throw Error('invalid');
 const countsList=(values,names,nonzero)=>{
  const list=document.createElement('ul');
  for(const [key,name] of Object.entries(names)){
   if(nonzero&&!values[key])continue;
   const li=document.createElement('li');li.textContent=name+' - '+values[key];list.append(li);
  }
  return list;
 };
 const sections=[],sum=Object.fromEntries(keys.map(k=>[k,0]));
 for(const [intent,title] of Object.entries(classNames)){
  if(!Object.hasOwn(report.byIntent,intent))continue;
  const row=report.byIntent[intent],rejected=row?.trialRejected;
  if(!validTotals(row)||!rejected||typeof rejected!=='object'||Array.isArray(rejected)||
   Object.entries(rejected).some(([key,n])=>!Object.hasOwn(reasons,key)||!Number.isSafeInteger(n)||n<1)||
   Object.values(rejected).reduce((a,b)=>a+b,0)>row.frames*64)throw Error('invalid');
  for(const key of keys)sum[key]+=row[key];
  const group=document.createElement('details'),summary=document.createElement('summary');
  summary.textContent=title+' - кадров '+row.frames;
  group.append(summary,countsList(row,labels,true));
  const caption=document.createElement('p');
  caption.textContent=Object.keys(rejected).length?'Причины отклонения кандидатов в пробном варианте':'Отклонено кандидатов - 0';
  group.append(caption);
  if(Object.keys(rejected).length)group.append(countsList(rejected,reasons,true));
  sections.push(group);
 }
 if(keys.some(k=>sum[k]!==report[k]))throw Error('invalid');
 $('route-replay-result').replaceChildren('Проверено кадров - '+report.frames,countsList(report,labels,false),...sections);
});
$('route-bounds-preview').onclick=()=>work(async()=>{
 const epoch=boundsEpoch,plan=routeDraft().value.adaptive;
 if(!plan||!authenticated)throw Error('invalid');
 const target=$('route-bounds-result');target.replaceChildren();
 const report=await request('/control/route-bounds',plan);
 if(!authenticated||boundsEpoch!==epoch||boundsDraft!==$('plan').value)return;
 if(report.limit!==4096)throw Error('invalid');
 if(report.status==='over_limit'){
  target.textContent='Превышен предел 4096 цепочек на одно назначение. Сузьте список узлов в переходе или уберите часть шаблонов.';
  return;
 }
 const names={RU:'Российский интернет',NON_RU:'Зарубежный интернет',INTERNAL:'Внутренняя сеть'};
 const count=n=>Number.isInteger(n)&&n>0&&n<=report.limit;
 if(report.status!=='ready'||!report.intents||!Array.isArray(report.groups)||!report.groups.length||report.groups.length>16)throw Error('invalid');
 const intents=Object.entries(report.intents);
 if(!intents.length||intents.length>3||intents.some(([id,n])=>!Object.hasOwn(names,id)||!count(n)))throw Error('invalid');
 const groups=report.groups;
 if(groups.some(g=>!g||!Object.hasOwn(report.intents,g.intent)||typeof g.group!=='string'||!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(g.group)||
   !count(g.upperBound)||g.upperBound>report.intents[g.intent]||!Number.isInteger(g.maxHops)||g.maxHops<1||g.maxHops>4))throw Error('invalid');
 const limit=document.createElement('p');
 limit.textContent='Верхняя граница до проверки доступности. Лимит на назначение - 4096.';
 const list=document.createElement('ul');
 for(const [intent,n] of intents){
  const row=document.createElement('li');row.textContent=names[intent]+' - до '+n;
  const children=document.createElement('ul');
  for(const group of groups.filter(g=>g.intent===intent)){
   const child=document.createElement('li');child.textContent=group.group+' - до '+group.upperBound+' цепочек, переходов до '+group.maxHops;children.append(child);
  }
  if(!children.childElementCount)throw Error('invalid');
  row.append(children);list.append(row);
 }
 target.replaceChildren(limit,list);
});
$('route-reserve-cooldown').onchange=()=>{
 const enabled=$('route-reserve-cooldown').checked;
 work(async()=>{
  const state=routeDraft(),failover=internalFailoverPlan(state);
  if(!failover)throw Error('invalid');
  if(enabled)failover.probeCooldown=true;else{delete failover.probeCooldown;delete failover.probeCooldownRollout;}
  applyRouteChecks(state);
 });
};
for(const id of ['cohort-device',...cohortFeatures.flatMap(({prefix})=>['id','share','control','pause'].map(field=>prefix+'-'+field))]){
 $(id).addEventListener('input',()=>{clearCohortPreview();updateCohortButton();});
}
$('cohort-run').onclick=async()=>{
 clearCohortPreview();
 const job=new AbortController();
 cohortRequest=job;updateCohortButton();
 const target=$('cohort-result');
 try{
  const device=$('cohort-device').value.trim(),features=enteredCohorts(),body={device};
  if(!/^[A-Za-z0-9_-]{8,128}$/.test(device)||!features.length)throw Error('invalid');
  for(const {key,prefix} of features)body[key]=readDeviceRollout(rolloutFields(prefix));
  target.textContent='Проверяем группу…';
  const assignments=await request('/control/rollout-preview',body,job.signal);
  if(cohortRequest!==job)return;
  const names={control:'постоянная контрольная группа',baseline:'базовая версия вне контрольной группы',treatment:'тестовая версия'};
  if(!assignments||Object.keys(assignments).length!==features.length||
    features.some(({key})=>!Object.hasOwn(assignments,key)||!Object.hasOwn(names,assignments[key])))throw Error('invalidResult');
  const list=document.createElement('ul');
  for(const {key,label} of features){
   const row=document.createElement('li');row.textContent=label+' - '+names[assignments[key]];list.append(row);
  }
  target.replaceChildren(list);
 }catch(error){
  if(cohortRequest===job)target.textContent=error.message==='invalid'?'Проверьте ID устройства, идентификаторы и доли групп.':'Не удалось проверить группу. Повторите запрос.';
 }finally{
  if(cohortRequest===job){cohortRequest=null;updateCohortButton();}
  if(!authenticated)controls();
 }
};
$('route-rollout-save').onclick=()=>{
 const fields=rolloutFields('route-rollout');
 work(async()=>{
  const state=routeDraft(),failover=internalFailoverPlan(state);
  if(failover?.probeCooldown!==true)throw Error('invalid');
  const value=readDeviceRollout(fields),other=failover.decisionRollout;
  if(value&&other?.id===value.id&&(other.controlBasisPoints??0)!==(value.controlBasisPoints??0))throw Error('controlShare');
  if(value)failover.probeCooldownRollout=value;else delete failover.probeCooldownRollout;
  applyRouteChecks(state);
 });
};
$('route-decision').onchange=()=>{
 const selected=$('route-decision').value;
 work(async()=>{
  const state=routeDraft(),failover=internalFailoverPlan(state);
  if(!failover)throw Error('invalid');
  if(selected===confirmedDecision)failover.decisionRevision=selected;
  else{delete failover.decisionRevision;delete failover.decisionRollout;delete failover.decisionProgram;}
  applyRouteChecks(state);
 });
};
$('program-save').onclick=()=>{
 const revision=$('program-revision').value, confirmations=Number($('program-confirmations').value);
 const minSwitchIntervalMs=Number($('program-interval').value);
 work(async()=>{
  const state=routeDraft(),failover=internalFailoverPlan(state);
  if(failover?.decisionRevision!==confirmedDecision)throw Error('invalid');
  if(revision==='')delete failover.decisionProgram;
  else{
   const value=Number(revision);
   if(!Number.isSafeInteger(value)||value<1||!Number.isInteger(confirmations)||confirmations<3||confirmations>6||
     !Number.isInteger(minSwitchIntervalMs)||minSwitchIntervalMs<60000||minSwitchIntervalMs>300000)throw Error('invalid');
   failover.decisionProgram={revision:value,confirmations,minSwitchIntervalMs};
  }
  applyRouteChecks(state);
 });
};
$('route-decision-save').onclick=()=>{
 const fields=rolloutFields('route-decision');
 work(async()=>{
  const state=routeDraft(),failover=internalFailoverPlan(state);
  if(failover?.decisionRevision!==confirmedDecision)throw Error('invalid');
  const value=readDeviceRollout(fields),other=failover.probeCooldownRollout;
  if(value&&other?.id===value.id&&(other.controlBasisPoints??0)!==(value.controlBasisPoints??0))throw Error('controlShare');
  if(value)failover.decisionRollout=value;else delete failover.decisionRollout;
  applyRouteChecks(state);
 });
};
$('route-check-path').onchange=drawRouteChecks;
$('route-check-required').onchange=()=>{
 const selected=$('route-check-path').value,value=$('route-check-required').checked;
 try{if(!routeDraft().checks.some(row=>row.outbound===selected))return;}catch{return;}
 work(async()=>{
  const current=routeDraft(),row=current.checks.find(r=>r.outbound===selected);
  if(!row)throw Error('invalid');
  row.required=value;applyRouteChecks(current);
 });
};
$('route-check-method').onchange=()=>{$('route-check-ip').value='';$('route-check-digest').value='';$('route-check-country-class').value='';drawRouteChecks();};
$('route-check-add').onclick=()=>{
 const path=$('route-check-path').value,method=$('route-check-method').value,target=$('route-check-target').value;
 const expectedIP=$('route-check-ip').value.trim();
 const required=$('route-check-required').checked;
 work(async()=>{
  const current=routeDraft();
  if(!current.tags.has(path)||!Object.hasOwn(routeCheckMethods,method)||!validRouteCheckTarget(method,target))throw Error('invalid');
  const check={method,target};
  if(method==='https_exit_country'){
   const country=$('route-check-country-class').value;
   if(!Object.hasOwn(exitCountryLabels,country))throw Error('invalid');
   check.expected_exit_class=country;
  }
  if(method==='https_exit_ip'){
   if(!/^[0-9a-fA-F:.]{2,45}$/.test(expectedIP))throw Error('invalid');
   check.expected_ip=expectedIP;
  }
  if(method==='https_body'){
   const digest=$('route-check-digest').value;
   if(!/^[0-9a-fA-F]{64}$/.test(digest))throw Error('invalid');
   check.expected_body_sha256=digest.toLowerCase();
  }
  if(method==='https_status'){
   const verb=$('route-check-verb').value,code=$('route-check-status').value;
   if(!['HEAD','GET'].includes(verb)||!/^[2-5][0-9]{2}$/.test(code))throw Error('invalid');
   check.http_method=verb;check.expected_status=Number(code);
  }
  let group=current.checks.find(row=>row.outbound===path);
  if(!group){if(current.checks.length>=16)throw Error('invalid');group={outbound:path,required,checks:[]};current.checks.push(group);}
  if(group.profile||group.checks.length>=4||group.checks.some(row=>sameRouteCheck(row,check)))throw Error('invalid');
  group.required=required;group.checks.push(check);applyRouteChecks(current);$('route-check-target').value='';$('route-check-ip').value='';$('route-check-digest').value='';
 });
};
$('discard-save').onclick=()=>work(async()=>{
 const kind=pendingKind,payload=kind==='source'?JSON.parse(pending).payload:null;
 if(payload&&Object.hasOwn(payload,'impactHash'))return discardRetirement(payload.source);
 const expected=payload?payload.source:sourceIdentity;
 pending=null;
 if(kind==='resource')await inspectProvider();
 else if(kind.startsWith('layer-')){layerPreview=null;layerJob=null;await loadLayerDraft();}
 else if(kind==='draft')await openDraft();
 else if(expected){
  if(kind==='sync')$('job-status').textContent='Повтор отменён. Проверьте историю перед новым запуском.';
  showSource(await action('source.get',{id:expected.id}),expected);
  if(kind==='sync'){
   const message='Повтор отменён. Исходный запрос мог выполниться. Перед новым запуском нажмите «Загрузить историю».';
   $('job-status').textContent=message;status(message,'warning');
  }
 }
});
function dismissSourceReplacement(){
 clearSourceReplacement();
 sourceReplacementControls();
}
for(const id of ['owner',...formFields,...sourceFields,...replacementFields]){
 for(const name of ['input','change'])$(id).addEventListener(name,dismissSourceReplacement);
}
for(const name of ['pagehide','hashchange','syn443-console-session-ended'])window.addEventListener(name,dismissSourceReplacement);
document.addEventListener('visibilitychange',dismissSourceReplacement);
$('new-draft').addEventListener('click',clearSourceReplacement);
bindSourceReplacement(null);
$('source-replace-preview').onclick=previewSourceReplacement;
$('source-dependencies-more').onclick=appendSourceDependencies;
$('source-dependencies-refresh').onclick=()=>work(refreshSourceDependencies);
$('new-source').onclick=()=>work(async()=>{const owner=$('owner').value.trim();clearSource();$('source-id').value=crypto.randomUUID();$('source-owner').value=owner;$('source-until').value=localDate(Math.floor(Date.now()/1000)+30*86400);$('source-version').textContent='Новый источник';status('Заполните параметры. Для нового HTTPS источника укажите новые учётные данные.');});
$('source-form').onsubmit=event=>{event.preventDefault();work(saveSource);};
$('source-secret-operation').onchange=()=>{
 if($('source-secret-operation').value!=='replace')$('source-secret').value='';
 controls();
};
function invalidateRetirement(){
 sourceReadEpoch++;
 resetRetirement();
 retirementControls();
}
for(const id of ['owner',...sourceFields]){
 for(const name of ['input','change'])$(id).addEventListener(name,invalidateRetirement);
}
for(const name of ['pagehide','hashchange','syn443-console-session-ended'])window.addEventListener(name,invalidateRetirement);
document.addEventListener('visibilitychange',invalidateRetirement);
$('source-retire-confirm').onchange=()=>{
 sourceRetirement=$('source-retire-confirm').checked&&sourceImpactPreview?.impactHash&&retiringSource()?
  {owner:sourceIdentity,revision:sourceRevision,session:sessionEpoch,listedOwner:$('owner').value.trim(),impact:sourceImpactPreview}:null;
 controls();
};
$('source-retire-reload').onclick=()=>work(refreshSourceDependencies);
$('source-enabled').onchange=()=>{
 controls();
 if(retiringSource()&&!sourceImpactPreview&&!pending&&!busy&&authenticated)void work(refreshSourceDependencies);
};
$('source-mode').onchange=controls;
$('inspect-provider').onclick=()=>work(inspectProvider);
$('provider-edit-name').oninput=updateProviderControls;
$('provider-edit-name').onkeydown=event=>{
 if(event.key==='Enter'&&!event.isComposing){event.preventDefault();if(!$('provider-edit-save').disabled)$('provider-edit-save').click();}
};
$('provider-edit-enabled').onchange=()=>{$('provider-impact-confirm').checked=false;updateProviderControls();};
$('provider-impact-confirm').onchange=updateProviderControls;
$('provider-edit-save').onclick=()=>work(saveProvider);
for(const id of ['source-id','source-owner','source-resource'])$(id).addEventListener('input',updateProviderControls);
$('sync-source').onclick=()=>work(async()=>{
 if(pending||!authenticated||!canStartSourceSync())throw Error('invalid');
 sourceJob='';$('job-status').replaceChildren();
 pendingKind='sync';pending=envelope('source.sync',{id:sourceIdentity.id,revision:sourceRevision});await retry();
});
$('source-job').onclick=()=>work(refreshSourceJob);
$('source-history').onclick=()=>work(()=>sourceHistory());
$('source-history-more').onclick=()=>work(()=>sourceHistory(true));
$('source-import-file').onchange=controls;
$('source-import').onclick=()=>work(importSource);
$('source-shares-load').onclick=()=>work(loadSourceShares);
$('source-shares-add').onclick=()=>work(addSourceRecipient);
$('source-shares-confirm').onchange=controls;
$('owner').addEventListener('input',()=>{
 if(listedOwner&&$('owner').value.trim()!==listedOwner){
  clearSourceSnapshot();$('sources').replaceChildren();next='';listedOwner='';controls();
 }
});
// Opening by ID is read-only. Enter must never submit a save or a publication.
for(const [field,actionId] of [['owner','load-sources'],['draft-id','open-draft'],['layer-id','layer-load']]){
 $(field).addEventListener('keydown',event=>{
  if(event.key!=='Enter'||event.isComposing||event.altKey||event.metaKey||event.ctrlKey||event.shiftKey)return;
  event.preventDefault();
  if(!event.repeat&&!$(actionId).disabled&&event.target.value.trim())$(actionId).click();
 });
}
$('source-review-load').onclick=()=>work(compareSourceReview);
$('source-review-more').onclick=moreReviewChanges;
$('source-review-confirm').onchange=controls;
$('source-review-approve').onclick=()=>work(()=>decideSourceReview(true));
$('source-review-reject').onclick=()=>work(()=>decideSourceReview(false));
$('source-shares-save').onclick=()=>work(saveSourceShares);
{
 const label=document.createElement('label'),field=document.createElement('input'),control=document.createElement('span');
 const group=document.createElement('div');
 group.className='pf-v6-c-form__group';
 label.className='pf-v6-c-form__label';
 label.htmlFor=field.id='layer-publish-comment';label.textContent='Комментарий к публикации (необязательно)';
 control.className='pf-v6-c-form-control';
 field.type='text';field.maxLength=256;field.autocomplete='off';field.disabled=true;
 field.oninput=()=>field.setCustomValidity('');
 control.append(field);group.append(label,control);
 $('layer-publish').before(group);
}
updateSectionNav();
controls();
void work(async()=>{
 sessionCapabilities(await request('/session',{}));authenticated=true;status('');
 await loadDevices();
 await openLinkedDevice();
});

function clearLayerReview(){
 resetPromotionReview();
 clearTimeout(layerReviewTimer);layerReviewTimer=null;layerPreview=null;
 const confirmation=$('layer-confirm');
 confirmation.checked=false;
 confirmation.removeAttribute('aria-describedby');
 $('layer-publish-comment').value='';
 $('layer-publish-comment').setCustomValidity('');
 $('layer-review').hidden=true;
 $('layer-impact').textContent='';
}
function clearLayerComparison(){layerComparison=null;$('layer-comparison').hidden=true;$('layer-diff').textContent='';$('layer-conflicts').replaceChildren();}
function clearDraftInventory(){layerDraftInventory=null;$('layer-saved').replaceChildren();$('layer-list-status').textContent='';}
function clearLayers(){$('layer-discard-confirm').checked=false;layerInventory=null;layerRevision=0;layerOpened=null;layerSaved=null;layerPublishedEditor=null;layerJob=null;clearPublicationContext();clearDraftInventory();clearLayerReview();clearLayerComparison();for(const id of ['layer-id','layer-proposal'])$(id).value='';promotionControls(true);$('layer-job').textContent='';$('layer-version').textContent='Черновик слоёв не открыт';$('layer-result').textContent='Результат публикации не является подтверждением активации Android.';}
function currentRolloutBuild(){
 const value=$('layer-rollout-build').value;
 if(!/^[1-9][0-9]{0,9}$/.test(value))return null;
 const build=Number(value);
 return build<=2100000000?build:null;
}
function rolloutReadControls(){
 $('layer-rollout-coverage').hidden=!groupPublication;
 $('layer-rollout-build').disabled=!authenticated||!groupPublication;
 $('layer-rollout-load').disabled=!authenticated||!groupPublication||!currentRolloutBuild()||!!rolloutRead||busy;
}
function clearRolloutRead(){
 rolloutRead?.abort();rolloutRead=null;
 $('layer-rollout-status').textContent='';
 $('layer-rollout-report').replaceChildren();
 rolloutReadControls();
}
function clearPublicationContext(){
 if(layerPublishedEditor)layerPublishedEditor.receipt=null;
 groupPublication=null;pendingPublication=null;
 if(layerJob?.kind==='layer-publish')layerJob.publication=null;
 $('layer-rollout-build').value='';
 clearRolloutRead();
}
// Capture the exact reviewed target before sending the publish envelope. A
// restore also creates a new head, never a replay of its predecessor's hash.
function devicePublicationContext(preview){
 const {targetId,recipients,draftHash}=preview,recipient=recipients[0];
 if(recipients.length!==1||typeof targetId!=='string'||!deviceID.test(targetId)||recipient.device!==targetId||
    !safeRevision(recipient.baseRevision)||!Number.isSafeInteger(recipient.baseRevision+1)||
    typeof draftHash!=='string'||!/^[0-9a-f]{64}$/.test(draftHash))throw Error('invalid');
 return {session:sessionEpoch,owner:recipient.owner,heads:[{device:targetId,revision:recipient.baseRevision+1,hash:draftHash}]};
}
function groupPublicationContext(approved){
 const p=approved.preview,proposal=layerSaved.proposal,hash=p.draftHash;
 if(p.targetKind!=='group'||p.mode!=='wifi'||typeof hash!=='string'||!/^[0-9a-f]{64}$/.test(hash)||!p.recipients.length||
    p.recipients.length>64||proposal.approvalUntilMs<=Date.now())return null;
 if(proposal.bundles.some(bundle=>!bundle.layers.some(layer=>layer.kind==='group'&&layer.id===p.targetId)))return null;
 const heads=p.recipients.map(({device,baseRevision})=>({device,revision:baseRevision+1,hash}));
 if(heads.some(head=>!deviceID.test(head.device)||!Number.isSafeInteger(head.revision)||head.revision<1))return null;
 return {heads,until:proposal.approvalUntilMs};
}
function publishedHeadsMatch(context,result){
 if(!context||!closedObject(result,['heads'])||!Array.isArray(result.heads)||result.heads.length!==context.heads.length)return false;
 const expected=new Map(context.heads.map(head=>[head.device,head]));
 for(const head of result.heads){
  if(!closedObject(head,['device','revision','hash']))return false;
  const wanted=expected.get(head.device);
  if(!wanted||head.revision!==wanted.revision||head.hash!==wanted.hash)return false;
  expected.delete(head.device);
 }
 return expected.size===0;
}
function acceptRolloutPublication(context,result){
 if(!context||context.until<=Date.now()||!publishedHeadsMatch(context,result))return;
 groupPublication={anchor:context.heads[0],size:context.heads.length,until:context.until};
 rolloutReadControls();
}
const rolloutHealthColumns={
 online:'VPN работает',recovering:'Восстановление VPN',other:'Другие состояния VPN',
 recentActivation:'Наблюдение вскоре после применения'
};
function rolloutCounts(arm){
 const names=Object.keys(rolloutColumns);
 const health=Object.keys(rolloutHealthColumns);
 return closedObject(arm,[...names,'health'])&&closedObject(arm.health,health)&&
  health.every(k=>Number.isSafeInteger(arm.health[k])&&arm.health[k]>=0&&arm.health[k]<=arm.comparable)&&
  arm.health.online+arm.health.recovering+arm.health.other===arm.comparable&&names.every(name=>Number.isSafeInteger(arm[name])&&arm[name]>=0&&arm[name]<=64)&&
  arm.issued<=arm.eligible&&arm.issued===arm.committed+arm.degraded+arm.rolledBack+arm.missingActivation&&
  arm.committed===arm.comparable+arm.differentBuild+arm.differentNetwork+arm.unknownRuntime;
}
function renderRolloutReport(report,build,size){
 const fields=['state','control','treatment','ineligible','unselected','superseded','build','observedAtMs','minSamplesPerArm','minApprovalAgeMs'];
 const states={snapshot_ready:'Есть сопоставимые наблюдения',insufficient_coverage:'Недостаточно сопоставимых наблюдений',activation_failure:'Есть ошибки применения политики'};
 if(!closedObject(report,fields)||!Object.hasOwn(states,report.state)||report.build!==build||
    !rolloutCounts(report.control)||!rolloutCounts(report.treatment)||
    ![report.ineligible,report.unselected,report.superseded].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=size)||
    report.control.eligible+report.treatment.eligible+report.ineligible+report.unselected!==size||
    report.superseded>report.control.eligible+report.treatment.eligible-report.control.issued-report.treatment.issued||
    !Number.isSafeInteger(report.observedAtMs)||report.observedAtMs<=0||
    !Number.isSafeInteger(report.minSamplesPerArm)||report.minSamplesPerArm<1||report.minSamplesPerArm>64||
    !Number.isSafeInteger(report.minApprovalAgeMs)||report.minApprovalAgeMs<1)throw Error('invalid');
 const arms=[report.control,report.treatment],failed=arms.some(arm=>arm.degraded+arm.rolledBack>0);
 if(failed!==(report.state==='activation_failure')||
    report.state==='snapshot_ready'&&(report.superseded||arms.some(arm=>arm.comparable<report.minSamplesPerArm||arm.eligible!==arm.comparable)))throw Error('invalid');
 const time=document.createElement('time');
 time.dateTime=inventoryDate(report.observedAtMs);
 time.textContent=new Intl.DateTimeFormat('ru',{dateStyle:'medium',timeStyle:'medium'}).format(report.observedAtMs);
 const caption=document.createElement('p');
 caption.append('Снимок на ',time,' · сборка Android '+build);
 const table=document.createElement('table');
 table.className='pf-v6-c-table pf-m-compact';
 const heading=table.createTHead().insertRow();
 for(const label of ['Устройства','Контрольная группа','Тестовая группа']){
  const cell=document.createElement('th');cell.scope='col';cell.textContent=label;heading.append(cell);
 }
 const rows=table.createTBody();
 for(const [key,label] of Object.entries(rolloutColumns)){
  const row=rows.insertRow();
  const name=document.createElement('th');name.scope='row';name.textContent=label;row.append(name);
  for(const arm of arms)row.insertCell().textContent=String(arm[key]);
 }
 for(const [key,label] of Object.entries(rolloutHealthColumns)){
  const row=rows.insertRow();
  const name=document.createElement('th');name.scope='row';name.textContent=label;row.append(name);
  for(const arm of arms)row.insertCell().textContent=String(arm.health[key]);
 }
 const scroll=document.createElement('div');
 scroll.className='table-scroll';scroll.tabIndex=0;
 scroll.setAttribute('role','region');scroll.setAttribute('aria-label','Сравнение контрольной и тестовой групп');
 scroll.append(table);
 const scope=document.createElement('p');
 scope.textContent='Вне сравнения: '+report.ineligible+' несовместимых, '+report.unselected+
  ' вне двух групп. Более новая версия назначена: '+report.superseded+'.';
 const unsettled=arms.some(arm=>arm.health.recovering+arm.health.other>0);
 const recent=arms.some(arm=>arm.health.recentActivation>0);
 const summary=document.createElement('p');
 summary.textContent='Для каждого сопоставимого устройства показано последнее наблюдение. '+
  'Оно не подтверждает непрерывную работу VPN.'+
  (recent?' Последняя строка учитывает наблюдения, полученные раньше чем через '+
   Math.ceil(report.minApprovalAgeMs/60000)+' мин после подтверждения применения. Эти устройства уже учтены в строках выше.':'');
 $('layer-rollout-status').textContent=states[report.state]+
  (unsettled?'. Есть устройства без подтверждённого подключения VPN.':'');
 $('layer-rollout-report').replaceChildren(caption,scroll,summary,scope);
 if(report.state==='insufficient_coverage'&&!report.superseded&&
    arms.every(arm=>arm.comparable>=report.minSamplesPerArm&&arm.eligible===arm.comparable)){
  const age=document.createElement('p');
  age.textContent='Сопоставимых устройств достаточно по числу. Также после утверждения должно пройти не менее '+
   Math.ceil(report.minApprovalAgeMs/1000)+' с. Это условие может ещё не выполняться.';
  $('layer-rollout-report').append(age);
 }
}
$('layer-rollout-build').oninput=clearRolloutRead;
window.addEventListener('pagehide',clearRolloutRead);
$('layer-rollout-load').onclick=async()=>{
 const selected=groupPublication,build=currentRolloutBuild();
 if(!authenticated||busy||location.hash!=='#layer-title'||!selected||!build||rolloutRead)return;
 clearRolloutRead();
 const statusLine=$('layer-rollout-status');
 if(Date.now()>=selected.until){statusLine.textContent='Срок утверждённой версии истёк.';return;}
 const controller=new AbortController();rolloutRead=controller;rolloutReadControls();
 const current=()=>authenticated&&rolloutRead===controller&&groupPublication===selected&&
  location.hash==='#layer-title'&&currentRolloutBuild()===build;
 statusLine.textContent='Загружаем наблюдения…';
 try{
  const report=await action('configuration.rollout.preflight',{...selected.anchor,build,detail:'health'},controller.signal);
  if(!current())return;
  if(Date.now()>=selected.until){statusLine.textContent='Срок утверждённой версии истёк.';return;}
  renderRolloutReport(report,build,selected.size);
 }catch(error){
  if(['login','denied'].includes(error.message)&&!authenticated){status('Проверьте права доступа и войдите снова.');return;}
  if(!current())return;
  statusLine.textContent=error.message==='conflict'?'Утверждённые конфигурации несопоставимы.':
   'Наблюдения для этой конфигурации недоступны.';
 }finally{
  if(current()){rolloutRead=null;rolloutReadControls();}
  controls();
 }
};
function layerEditorMatches(baseline){return !!baseline&&$('layer-id').value.trim()===baseline.id&&$('layer-proposal').value===baseline.text;}
function layerUnchanged(){return layerEditorMatches(layerSaved);}
function hasUnsavedLayerProposal(){return !!$('layer-proposal').value.trim()&&!layerUnchanged()&&!layerEditorMatches(layerPublishedEditor);}
function planMatchesFirstDevice(device){
 return device?.state==='unassigned' && (!referenceRecipient||referenceRecipient===device.device) && $('target-kind').value==='device' &&
  $('target-id').value.trim()===device.device && (!opened || opened.kind==='device' && opened.target===device.device);
}
function ownDeviceLayer(view){
 return Array.isArray(view.layers)?view.layers.find(layer=>layer.kind==='device'&&layer.id===view.device):null;
}
function cellularLayerSource(){
 const device=layerInventory;
 if(!device||device.state!=='assigned'||!opened?.cellularDetection||opened.kind!=='device'||
   opened.target!==device.device||opened.baseRevision!==device.revision||opened.baseHash!==device.hash||
   $('draft-id').value.trim()!==opened.id||$('target-kind').value!==opened.kind||$('target-id').value.trim()!==opened.target||
   $('base-revision').value!==String(opened.baseRevision)||$('base-hash').value.trim()!==opened.baseHash||
   $('plan').value!==opened.text)return null;
 const layer=ownDeviceLayer(device);
 if(!layer||layer.revision>=Number.MAX_SAFE_INTEGER)return null;
 const changes=layer.changes??[];
 if(!Array.isArray(changes))return null;
 const network=changes.find(change=>change.path==='/network');
 if(network&&(network.operation!=='set'||!network.value||typeof network.value!=='object'||Array.isArray(network.value)))return null;
 return opened.cellularDetection;
}
const meshRouteKeys=['mode','detour','directIceTimeoutSeconds','restrictedDetour','directReturnIPv4'];
function sameLayerValue(a,b,depth=0){
 // Response key order is irrelevant. List order, scalar types and all
 // unrecognized fields are part of the comparison.
 if(depth>48)return false;
 if(typeof a==='number'&&!Number.isSafeInteger(a))return false;
 if(a===b)return true;
 if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
 const keys=Object.keys(a);
 return keys.length===Object.keys(b).length&&keys.every(k=>Object.hasOwn(b,k)&&sameLayerValue(a[k],b[k],depth+1));
}
function meshRoute(node,graph){
 if(!node||typeof node!=='object'||Array.isArray(node)||!['direct','vless'].includes(node.mode))return null;
 const fixed=node.mode==='vless',reserve=Object.hasOwn(node,'restrictedDetour');
 if(fixed!==Object.hasOwn(node,'detour')||reserve!==Object.hasOwn(node,'directReturnIPv4')||fixed&&reserve)return null;
 if(Object.hasOwn(node,'directIceTimeoutSeconds')&&(fixed||!Number.isInteger(node.directIceTimeoutSeconds)||!validIceTimeout(String(node.directIceTimeoutSeconds))))return null;
 if(reserve&&(!meshReturnOrigin(node.managementUrl)||!publicMeshAddress(node.directReturnIPv4)))return null;
 if((fixed||reserve)&&!meshExits(graph).includes(fixed?node.detour:node.restrictedDetour))return null;
 return Object.fromEntries(meshRouteKeys.filter(k=>Object.hasOwn(node,k)).map(k=>[k,node[k]]));
}
function meshLayerSource(){
 try{
  // Reuse the saved plan's recipient, base hash, revision and exact text
  // fence. Never infer a peer or its graph from the public status summary.
  const device=layerInventory;
  if(!cellularLayerSource()||device.historical||$('inventory-device').value.trim()!==device.device||
     device.layers.filter(l=>l.kind==='template').length!==1||device.layers.filter(l=>l.kind==='device').length!==1||device.layers.some(l=>l.kind==='local'))return null;
  const plan=routeDraft();
  if(!meshHasDetection(plan))return null;
  const layer=ownDeviceLayer(device);
  function whole(path){
   const selected=layer.changes.filter(c=>c.path===path||c.path.startsWith(path+'/'));
   if(selected.length!==1||selected[0].path!==path||selected[0].operation!=='set')return null;
   return selected[0].value;
  }
  const graph=whole('/graph'),target=plan.value.graph;
  if(!Number.isSafeInteger(layer.revision)||layer.revision<1||!graph?.netbird||!target.netbird||!sameLayerValue(whole('/network'),plan.network)||
     !sameLayerValue(whole('/adaptive'),plan.value.adaptive))return null;
  const next=meshRoute(target.netbird,target);
  if(!next)return null;
  const proposed={...graph.netbird};
  for(const k of meshRouteKeys)delete proposed[k];
  Object.assign(proposed,next);
  if(sameLayerValue(proposed,graph.netbird)||!sameLayerValue({...graph,netbird:proposed},target))return null;
  return proposed;
 }catch{return null;}
}
function transferMeshRoute(){
 if(!authenticated||pending||layerJob||hasUnsavedLayerProposal())throw Error('invalid');
 const node=meshLayerSource();
 if(!node)throw Error('invalid');
 const device=structuredClone(layerInventory),own=ownDeviceLayer(device);
 own.changes.find(c=>c.path==='/graph').value.netbird=node;
 own.revision++;
 setNewLayerDraft(device,device.mode,device.layers,device.approvalUntilMs);
 status('Путь NetBird перенесён в черновик слоя устройства. Сохраните и проверьте изменения перед публикацией.');
}
// Derive a single change from the saved plan. A matching display label or
// a matching profile ID from another source is not an identity.
function deviceProfileChange(){
 try{
  const device=layerInventory;
  if(!authenticated||reauthenticationNeeded||pending||referenceRecipient||!opened||opened.kind!=='device'||
     !Number.isSafeInteger(revision)||revision<1||!device||opened.target!==device.device||
     !deviceID.test(device.device)||typeof device.owner!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(device.owner)||
     device.currentRevision!==device.revision||opened.baseRevision!==device.revision||opened.baseHash!==device.hash||
     $('inventory-device').value.trim()!==device.device||$('draft-id').value!==opened.id||
     $('target-kind').value!=='device'||$('target-id').value!==device.device||$('base-revision').value!==String(device.revision)||
     $('base-hash').value!==device.hash||$('plan').readOnly||$('plan').value!==opened.text)return null;
  assignmentTemplate(device,device.device,Date.now());
  const own=ownDeviceLayer(device),effective=device.effective,original=effective?.document;
  if(device.layers.filter(l=>l.kind==='device').length!==1||device.layers.some(l=>l.kind==='local')||
     !Number.isSafeInteger(own?.revision)||own.revision<1||own.revision>=Number.MAX_SAFE_INTEGER||
     !Array.isArray(own.changes)||!effective.fields||!staticProfilePlan(original))return null;
  const edits=own.changes.filter(c=>c.path==='/graph'||c.path.startsWith('/graph/'));
  if(edits.length!==1||edits[0].path!=='/graph'||edits[0].operation!=='set'||
     !sameLayerValue(edits[0].value,original.graph))return null;
  const candidate=routeDraft().value;
  if(!staticProfilePlan(candidate))return null;
  const previous=original.graph.profiles,next=candidate.graph.profiles,tags=Object.keys(previous);
  const first=tags.find(tag=>!sameLayerValue(previous[tag],next[tag]));
  if(!first||!Object.hasOwn(next,first))return null;
  const from=previous[first],to=next[first],matching=tags.filter(tag=>sameLayerValue(previous[tag],from));
  const expected=structuredClone(original);
  for(const tag of matching){
   // A split origin would replace a value controlled by another layer.
   for(const leaf of ['sourceId','profileId']){
    const origin=effective.fields['/graph/profiles/'+tag+'/'+leaf];
    if(origin?.kind!=='device'||origin.layerId!==own.id||origin.revision!==own.revision)return null;
   }
   expected.graph.profiles[tag]=to;
  }
  if(!sameLayerValue(expected,candidate))return null;
  return {from,to,tags:matching};
 }catch{return null;}
}

function validProfileForLayer(selection,device){
 const {head,source,view}=selection,snapshot=view.snapshot,quota=snapshot.quota,now=Math.floor(Date.now()/1000);
 // Device-scoped fetches have an immutable recipient. Sharing for other
 // modes and the final policy dependencies are checked by the publisher.
 if(!activeReplacement(head,source.id)||!sourceFitsDevice(head,device)||
    !Number.isSafeInteger(head.maxStaleSeconds)||head.maxStaleSeconds<300||head.maxStaleSeconds>604800||
    !Number.isSafeInteger(snapshot.observedAt)||snapshot.observedAt<=0||snapshot.observedAt>now+30||
    snapshot.observedAt+head.maxStaleSeconds<=now||snapshot.validUntil<=now)return false;
 if(!quota||typeof quota.known!=='boolean'||!Number.isSafeInteger(quota.expiresAt)||
    quota.expiresAt!==0&&quota.expiresAt<=now)return false;
 if(!quota.known)return true;
 const used=byteCount(view.trafficBytes?.used,quota.used),limit=byteCount(view.trafficBytes?.limit,quota.limit);
 return used!==null&&limit!==null&&(limit===0n||used<limit);
}

function matchingProfileHead(current,original){
 return !!current&&!current.historical&&current.state==='assigned'&&current.device===original.device&&
  current.owner===original.owner&&current.revision===original.revision&&current.currentRevision===original.revision&&
  current.hash===original.hash&&current.mode===original.mode&&current.approvalUntilMs===original.approvalUntilMs&&
  current.approvalUntilMs>Date.now()&&sameLayerValue(current.layers,original.layers)&&
  sameLayerValue(current.effective,original.effective);
}

function retireProfileTransfer(){
 const owner=profileTransfer;profileTransfer=null;owner?.controller.abort();
 $('layer-profile-status').textContent='';
}
function profileLayerControls(blocked){
 const button=$('layer-from-profile-plan'),summary=$('layer-profile-review');
 const visible=authenticated&&location.hash==='#layer-title'&&!document.hidden&&layerInventory?.state==='assigned'&&
  !!opened&&opened.kind==='device'&&opened.target===layerInventory.device;
 $('layer-profile-plan').hidden=!visible;
 const change=visible?deviceProfileChange():null;
 button.disabled=blocked||!change||!!profileTransfer;
 summary.hidden=!change;
 if(!change){
  summary.textContent='';button.onclick=()=>{};
  return;
 }
 const source=layerInventory,draft=opened,version=revision;
 const visit=sectionVisit,session=sessionEpoch,epoch=inventoryEpoch;
 const id=$('layer-id').value,proposal=$('layer-proposal').value;
 const {from,to,tags}=change;
 const label=source.device+' · версия '+source.revision+'. Заменить '+from.sourceId+'/'+from.profileId+
  ' на '+to.sourceId+'/'+to.profileId+'. Затронутые выходы - '+tags.join(', ')+'.';
 if(summary.textContent!==label)summary.textContent=label;
 const same=()=>authenticated&&sessionEpoch===session&&sectionVisit===visit&&inventoryEpoch===epoch&&
  location.hash==='#layer-title'&&!document.hidden&&!pending&&!layerJob&&!reauthenticationNeeded&&
  source===layerInventory&&opened===draft&&revision===version&&$('layer-id').value===id&&
  $('layer-proposal').value===proposal&&!hasUnsavedLayerProposal()&&sameLayerValue(deviceProfileChange(),change);
 button.onclick=()=>{
  if(button.disabled||busy||profileTransfer)return;
  if(!same()){
   if(source===layerInventory&&opened===draft&&session===sessionEpoch&&visit===sectionVisit){
    layerControls();
    $('layer-profile-status').textContent='Выбор устарел. Обновите карточку устройства и откройте план заново.';
   }
   return;
  }
  void work(()=>transferDeviceProfile({source,draft,version,change,same,controller:new AbortController()}));
 };
}
async function transferDeviceProfile(owner){
 if(!owner.same()||profileTransfer)return;
 profileTransfer=owner;
 const {source,draft,version,change:{from,to,tags}}=owner;
 const active=()=>profileTransfer===owner&&owner.same();
 const read=async(name,payload)=>{
  if(!active())throw Error('cancelled');
  const value=await action(name,payload,owner.controller.signal);
  if(!active())throw Error('cancelled');
  return value;
 };
 try{
  $('layer-profile-status').textContent='Проверяем сохранённый план, профили и текущий слой устройства…';
  const saved=await read('configuration.draft.get',{id:draft.id});
  if(!sameReplacementDraft(saved,draft,version))throw Error('conflict');
  const previous=await read('source.get',{id:from.sourceId});
  const dependencies=sourceDependencySummary(previous?.routeDependencies);
  if(!validSourceBinding(previous)||previous.id!==from.sourceId||!Number.isSafeInteger(previous.revision)||previous.revision<1||
     !dependencies||dependencies.incomplete||!dependencies.profileIds.includes(from.profileId))throw Error('conflict');
  const selection=await readReplacementProfile(read,to.sourceId,to.profileId,source);
  if(from.sourceId===to.sourceId&&(!sameSourceBinding(selection.head,previous)||
     previous.revision!==selection.head.revision))throw Error('conflict');
  if(!validProfileForLayer(selection,source))throw Error('unavailable');
  const current=await read('configuration.inventory.get',{id:source.device});
  if(!matchingProfileHead(current,source)||!validProfileForLayer(selection,source))throw Error('conflict');
  const layers=structuredClone(current.layers),own=ownDeviceLayer({device:source.device,layers});
  const graph=own.changes.find(change=>change.path==='/graph').value;
  for(const tag of tags)graph.profiles[tag]={...to};
  own.revision++;
  if(!active())return;
  setNewLayerDraft(current,current.mode,layers,current.approvalUntilMs,true);
  $('layer-profile-status').textContent='';
  status('Замена перенесена в новый черновик слоя. Сохраните его и проверьте перед публикацией. На устройстве пока ничего не изменилось.');
 }catch(error){
  if(['login','denied','reauth','stale_session'].includes(error.message))throw error;
  if(profileTransfer!==owner)return;
  $('layer-profile-status').textContent='';
  if(error.message==='cancelled'){
   $('layer-profile-status').textContent='Выбор изменился. Откройте план и проверьте замену ещё раз.';
   return;
  }
  if(error.message==='size')throw error;
  $('layer-profile-status').textContent=error.message==='conflict'?'Версия, владелец или зависимости изменились. Обновите карточку устройства и откройте план заново.':
   'Не удалось подтвердить профиль для этой сети. Проверьте источник и срок подписки. Черновик слоя не изменён.';
 }finally{if(profileTransfer===owner)profileTransfer=null;}
}

function assignmentTemplate(view,device,now){
 if(!view||view.historical||view.device!==device||view.state!=='assigned'||
   !Number.isSafeInteger(view.revision)||view.revision<1||typeof view.hash!=='string'||!/^[0-9a-f]{64}$/.test(view.hash)||
   !['home_wifi','wifi','cellular_restricted','cellular'].includes(view.mode)||
   !Number.isSafeInteger(view.approvalUntilMs)||view.approvalUntilMs<=now||
   !Array.isArray(view.layers)||!view.layers.length||view.layers.length>64)throw Error('invalid');
 const templates=view.layers.filter(layer=>layer?.kind==='template');
 if(templates.length!==1)throw Error('invalid');
 const template=templates[0];
 if(!closedObject(template,['id','kind','priority','revision','changes','permissions'])||
   typeof template.id!=='string'||!deviceID.test(template.id)||!Number.isSafeInteger(template.priority)||
   !Number.isSafeInteger(template.revision)||template.revision<1||
   template.changes!==null&&!Array.isArray(template.changes)||
   template.permissions!==null&&!Array.isArray(template.permissions)||
   new TextEncoder().encode(JSON.stringify(template)).length>262144)throw Error('invalid');
 return template;
}
function assignmentTarget(){
 const target=layerInventory;
 if(!target||$('inventory-device').value.trim()!==target.device)return null;
 try{assignmentTemplate(target,target.device,Date.now());return target;}catch{return null;}
}
function assignmentOwnerCurrent(owner){
 return authenticated&&owner.session===sessionEpoch&&owner.epoch===inventoryEpoch&&
  layerInventory===owner.target&&assignmentTarget()===owner.target&&
  location.hash==='#layer-title'&&!document.hidden&&!pending&&!layerJob&&
  $('assignment-source-device').value.trim()===owner.source&&
  $('layer-id').value===owner.editorId&&$('layer-proposal').value===owner.editorText;
}
function assignmentRemaining(choice){
 return choice.duration-Math.max(0,performance.now()-choice.mono,Date.now()-choice.wall);
}
function clearTemplateAssignment(message='',resetSource=false){
 const request=assignmentRequest;assignmentRequest=null;request?.controller.abort();
 assignmentChoice=null;clearTimeout(assignmentTimer);assignmentTimer=null;
 $('assignment-source-review').hidden=true;
 $('assignment-source-name').textContent='';$('assignment-source-template').textContent='';
 $('assignment-source-status').textContent=message;
 if(resetSource){$('assignment-source-device').value='';$('assignment-source-choice').value='';}
}
function templateAssignmentControls(){
 const target=assignmentTarget();
 if(!authenticated||!target){clearTemplateAssignment('',true);}
 else if(assignmentRequest&&(busy||!assignmentOwnerCurrent(assignmentRequest))||
   assignmentChoice&&(!assignmentOwnerCurrent(assignmentChoice)||busy||assignmentRemaining(assignmentChoice)<=0)){
  clearTemplateAssignment();
 }
 $('layer-assignment').hidden=!target||!authenticated;
 $('assignment-target').textContent=target?`Адресат · устройство ${target.device} · исходная версия ${target.revision}`:'';
 const ids=[];
 for(const device of deviceIds){if(device!==target?.device){ids.push(device);if(ids.length===65)break;}}
 const bounded=ids.length>64;if(bounded)ids.pop();
 const key=[sessionEpoch,target?.device??'',...ids].join('|');
 if(assignmentSourceChoices!==key){
  assignmentSourceChoices=key;
  const select=$('assignment-source-choice'),previous=select.value;
  select.replaceChildren(new Option('Выберите устройство',''));
  for(const device of ids)select.add(new Option(device,device));
  select.value=ids.includes(previous)?previous:'';
 }
 $('assignment-source-list-note').textContent=bounded?'Показаны первые 64 загруженных устройства. Для другого источника укажите точный ID.':
  ids.length?'Можно выбрать загруженное устройство или указать точный ID.':'Для загрузки шаблона укажите точный ID доступного устройства.';
 const disabled=!authenticated||!target||busy||!!pending||!!layerJob||hasUnsavedLayerProposal();
 $('assignment-source-choice').disabled=disabled||!ids.length;
 $('assignment-source-device').disabled=disabled;
 const source=$('assignment-source-device').value.trim();
 $('assignment-source-load').disabled=disabled||!!assignmentRequest||!deviceID.test(source)||source===target?.device;
 $('assignment-source-cancel').disabled=!authenticated||(!assignmentRequest&&!assignmentChoice);
 $('assignment-stage').disabled=disabled||!assignmentChoice||!assignmentOwnerCurrent(assignmentChoice)||assignmentRemaining(assignmentChoice)<=0;
 const published=layerPublishedEditor?.receipt?.device;
 $('layer-open-target').hidden=!authenticated||!published;
 $('layer-open-target').disabled=!authenticated||!published||busy||!!pending||!!layerJob;
 $('layer-open-target').textContent=published?`Проверить применение · ${published}`:'Проверить применение на устройстве';
}
async function loadTemplateAssignment(){
 const target=assignmentTarget(),source=$('assignment-source-device').value.trim();
 if(!authenticated||busy||pending||layerJob||!target||hasUnsavedLayerProposal()||!deviceID.test(source)||source===target.device||
   location.hash!=='#layer-title'||document.hidden)return;
 clearTemplateAssignment();
 const owner={controller:new AbortController(),target,source,session:sessionEpoch,epoch:inventoryEpoch,
  editorId:$('layer-id').value,editorText:$('layer-proposal').value,mono:performance.now(),wall:Date.now()};
 assignmentRequest=owner;$('assignment-source-status').textContent='Загружаем утверждённый шаблон…';
 templateAssignmentControls();
 try{
  const view=await action('configuration.inventory.get',{id:source},owner.controller.signal);
  if(assignmentRequest!==owner||!assignmentOwnerCurrent(owner))return;
  const template=assignmentTemplate(view,source,Date.now());
  if(equal(template,assignmentTemplate(target,target.device,Date.now()))){
   $('assignment-source-status').textContent='Этот шаблон уже назначен выбранному устройству.';return;
  }
  const duration=Math.min(120000,target.approvalUntilMs-owner.wall,view.approvalUntilMs-owner.wall);
  const choice={...owner,duration,template:structuredClone(template)};
  if(assignmentRemaining(choice)<=0)throw Error('invalid');
  assignmentChoice=choice;
  $('assignment-source-name').textContent=`Устройство ${source}`;
  $('assignment-source-template').textContent=`${template.id} · версия ${template.revision}`;
  $('assignment-source-status').textContent='Шаблон загружен. Проверьте источник и адресата перед созданием черновика.';
  $('assignment-source-review').hidden=false;
  $('assignment-source-review').focus();
  assignmentTimer=setTimeout(()=>{
   if(assignmentChoice!==choice)return;
   clearTemplateAssignment('Срок выбора истёк. Загрузите шаблон ещё раз.');controls();
  },Math.max(0,assignmentRemaining(choice)));
 }catch(error){
  if(owner.controller.signal.aborted||assignmentRequest!==owner||!assignmentOwnerCurrent(owner))return;
  clearTemplateAssignment(error.message==='invalid'?'Источник не содержит единственного действующего шаблона.':'Шаблон не загружен. Повторите загрузку после устранения ошибки.');
  await work(async()=>{throw error;});
 }finally{if(assignmentRequest===owner)assignmentRequest=null;controls();}
}
function stageTemplateAssignment(){
 const choice=assignmentChoice,target=assignmentTarget();
 if(busy||pending||layerJob||!choice||!assignmentOwnerCurrent(choice)||assignmentRemaining(choice)<=0||hasUnsavedLayerProposal())throw Error('invalid');
 const layers=structuredClone(target.layers),index=layers.findIndex(layer=>layer.kind==='template');
 layers[index]=structuredClone(choice.template);
 const bounded={draftId:'00000000-0000-0000-0000-000000000000',draftRevision:1,targetKind:'device',targetId:target.device,
  mode:target.mode,approvalUntilMs:target.approvalUntilMs,bundles:[{device:target.device,baseRevision:target.revision,baseHash:target.hash,layers}]};
 if(new TextEncoder().encode(JSON.stringify(bounded,null,2)).length>$('layer-proposal').maxLength)throw Error('size');
 setNewLayerDraft(target,target.mode,layers,target.approvalUntilMs);
 clearTemplateAssignment('Черновик назначения создан. Сохраните его и запросите проверку сервера.',true);
 status('Шаблон заменён только в черновике выбранного устройства. Сохраните черновик и проверьте изменения.');
 controls();
 $('layer-save').focus();
}
// A saved device draft can supply one scalar. Only the server computes the
// authorized cohort, inheritance and resulting values. No pasted targets.
function promotionCandidate(saved){
 const p=saved?.proposal,b=p?.bundles?.[0];
 if(!p||p.targetKind!=='device'||p.bundles.length!==1||!b||b.device!==p.targetId||
    !deviceID.test(b.device)||!deviceID.test(saved.id)||!Number.isSafeInteger(b.baseRevision)||b.baseRevision<1||
    !/^[0-9a-f]{64}$/.test(b.baseHash)||!Array.isArray(b.layers)||b.layers.length>20)return null;
 const changes=[],targets=new Map();
 for(const layer of b.layers){
  if(!layer||typeof layer.id!=='string'||!deviceID.test(layer.id)||!Number.isSafeInteger(layer.revision)||layer.revision<1||
     layer.changes!==null&&!Array.isArray(layer.changes))return null;
  const entries=layer.changes||[];
  if(['device','local'].includes(layer.kind)&&layer.id===b.device){
   for(const change of entries)if(change?.path===promotionField)changes.push(change);
  }
  if(!['template','group'].includes(layer.kind)||entries.some(c=>!c||c.path==='/'||c.path==='/network'))continue;
  const key=layer.kind+':'+layer.id;
  if(targets.has(key))return null;
  targets.set(key,layer);
 }
 if(!targets.size||changes.length!==1||changes[0].operation!=='set'||!promotionValues.includes(changes[0].value))return null;
 return {saved,targets,selection:{sourceDevice:b.device,sourceBaseRevision:b.baseRevision,sourceBaseHash:b.baseHash,
  sourceDraftId:saved.id,sourceDraftRevision:p.draftRevision,field:promotionField,expectedValue:changes[0].value}};
}
function resetPromotionReview(message=''){
 promotionEpoch++;
 clearTimeout(promotionTimer);promotionTimer=null;promotionReview=null;
 $('promotion-review').hidden=true;$('promotion-confirm').checked=false;$('promotion-confirm').disabled=true;
 $('promotion-effects').replaceChildren();$('promotion-status').textContent=message;
 $('promotion-copy').disabled=true;
}
function promotionSelected(){return !!promotionSource?.targets.has($('promotion-target').value);}
function promotionOpen(){
 return promotionReview&&authenticated&&!document.hidden&&location.hash==='#layer-title'&&promotionReview.expires>Date.now()&&promotionReview.deadline>performance.now()&&
  promotionReview.target===$('promotion-target').value&&promotionReview.saved===layerSaved&&layerUnchanged();
}
function promotionControls(disabled){
 const saved=authenticated&&layerUnchanged()?layerSaved:null,select=$('promotion-target');
 if(saved!==promotionEditor){
  resetPromotionReview();promotionEditor=saved;promotionSource=promotionCandidate(saved);
  select.replaceChildren();$('promotion-source').textContent='';
  $('layer-promotion').hidden=!promotionSource;
  if(promotionSource){
   const {selection,targets}=promotionSource;
   $('promotion-source').textContent='Устройство '+selection.sourceDevice+' · черновик '+saved.id+' · версия '+selection.sourceDraftRevision+' · '+publicationValueLabels[selection.expectedValue];
   select.add(new Option('Без переноса (исходный черновик)',''));
   for(const [key,layer] of targets)select.add(new Option(layerKindLabels[layer.kind]+' '+layer.id,key));
  }
 }
 if(promotionReview&&!promotionOpen())resetPromotionReview('Проверьте получателей заново.');
 select.disabled=disabled||!promotionSource;
 $('promotion-prepare').disabled=disabled||!promotionSelected();
 $('promotion-confirm').disabled=disabled||!promotionReview;
 $('promotion-copy').disabled=disabled||!promotionReview||!$('promotion-confirm').checked;
}
function checkedPromotion(result,input,layer){
 const fail=()=>{throw Error('invalid');};
 const digest=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
 const source={device:input.sourceDevice,baseRevision:input.sourceBaseRevision,baseHash:input.sourceBaseHash,
  draftId:input.sourceDraftId,draftRevision:input.sourceDraftRevision};
 if(!closedObject(result,['version','observedAtMs','expiresAtMs','field','value','source','target','recipients','proposal'])||
    result.version!==1||result.field!==input.field||result.value!==input.expectedValue||!equal(result.source,source)||
    !Number.isSafeInteger(result.observedAtMs)||result.observedAtMs<=0||!Number.isSafeInteger(result.expiresAtMs)||
    result.expiresAtMs<=Math.max(Date.now(),result.observedAtMs)||!digest(result.target?.hash)||
    !equal(result.target,{kind:layer.kind,id:layer.id,revision:layer.revision,hash:result.target.hash}))fail();
 const {proposal:p,recipients}=result;
 if(!closedObject(p,['draftId','draftRevision','targetKind','targetId','mode','approvalUntilMs','bundles'])||
    p.draftId!==input.targetDraftId||p.draftRevision!==1||p.targetKind!==layer.kind||p.targetId!==layer.id||
    p.mode!==layerSaved.proposal.mode||!Object.hasOwn(networkModeLabels,p.mode)||!Number.isSafeInteger(p.approvalUntilMs)||
    p.approvalUntilMs<result.expiresAtMs||!Array.isArray(recipients)||!recipients.length||recipients.length>64||
    !Array.isArray(p.bundles)||p.bundles.length!==recipients.length)fail();
 // Check that every destination contains the same inherited layer with
 // exactly one projected scalar. The server rechecks the entire draft at save.
 const projected=structuredClone(layer);
 projected.revision++;projected.changes??=[];
 const original=projected.changes.find(c=>c.path===input.field);
 if(original){
  if(original.operation!=='set'||original.value===input.expectedValue)fail();
  original.value=input.expectedValue;
 }else projected.changes.push({path:input.field,operation:'set',value:input.expectedValue});
 const seen=new Set();
 for(const [index,row] of recipients.entries()){
  const b=p.bundles[index];
  if(!closedObject(row,['device','before','after','effectiveChanged'])||typeof row.device!=='string'||!deviceID.test(row.device)||
     seen.has(row.device)||!promotionValues.includes(row.before)||!promotionValues.includes(row.after)||
     row.effectiveChanged!==(row.before!==row.after)||row.effectiveChanged&&row.after!==input.expectedValue||
     !closedObject(b,['device','baseRevision','baseHash','layers'])||b.device!==row.device||!digest(b.baseHash)||
     !Number.isSafeInteger(b.baseRevision)||b.baseRevision<1||!Array.isArray(b.layers)||b.layers.length>20||
     !equal(b.layers.filter(l=>l?.kind===layer.kind&&l.id===layer.id),[projected]))fail();
  if(b.device===source.device&&(b.baseHash!==source.baseHash||b.baseRevision!==source.baseRevision))fail();
  seen.add(row.device);
 }
 if(!seen.has(source.device))fail();
 return {draft:{id:p.draftId,revision:0,proposal:p,savedAtMs:0},
  promotion:{version:1,source,target:result.target,field:result.field,value:result.value,recipients}};
}
// Match verifyConfigurationReceipt's byte limit for the whole signed body.
// Retain exactly the reviewed bytes, including the request ID, across retries.
function layerDraftEnvelope(payload){
 const raw=envelope('configuration.layers.draft.put',payload);
 return new TextEncoder().encode(raw).length<=layerDraftBytes?raw:null;
}
async function preparePromotion(){
 const target=$('promotion-target').value,layer=promotionSource?.targets.get(target),saved=layerSaved;
 if(!layer||pending||layerJob||!layerUnchanged()||promotionSource.saved!==saved||document.hidden||location.hash!=='#layer-title')throw Error('invalid');
 clearLayerReview();
 const epoch=promotionEpoch,current=()=>promotionEpoch===epoch&&authenticated&&!document.hidden&&location.hash==='#layer-title'&&layerSaved===saved&&
  layerUnchanged()&&target===$('promotion-target').value;
 const input={...promotionSource.selection,targetKind:layer.kind,targetId:layer.id,targetDraftId:crypto.randomUUID()};
 const protocol=await action('configuration.protocol.get',{includePromotionPrepare:true,includePromotionDraftCreate:true});
 if(!current())return;
 const supported={version:1,fields:[promotionField],targetKinds:['group','template']};
 if(protocol?.version!==1||!equal(protocol.promotionPrepare,supported)||!equal(protocol.promotionDraftCreate,supported)){
  resetPromotionReview('Сервер не поддерживает проверенный перенос. Изменений нет.');return;
 }
 const started=performance.now(),result=await action('configuration.promotion.prepare',input);
 if(!current())return;
 const body=layerDraftEnvelope(checkedPromotion(result,input,layer));
 if(!body){resetPromotionReview('Запрос на создание копии превышает 256 КиБ. Черновик не отправлен.');return;}
 const deadline=started+Math.min(180000,result.expiresAtMs-result.observedAtMs);
 const remaining=Math.min(deadline-performance.now(),result.expiresAtMs-Date.now());
 if(remaining<=0){resetPromotionReview('Срок проверки истёк. Проверьте получателей заново.');return;}
 promotionReview={body,target,saved,expires:result.expiresAtMs,deadline};
 const changes=result.recipients.filter(r=>r.effectiveChanged).length;
 $('promotion-status').textContent=layerKindLabels[layer.kind]+' '+layer.id+' · получателей '+result.recipients.length+' · изменится у '+changes;
 for(const row of result.recipients){
  const effect=row.effectiveChanged?publicationValueLabels[row.before]+' → '+publicationValueLabels[row.after]:'без изменений ('+publicationValueLabels[row.after]+')';
  textItem($('promotion-effects'),row.device+' · '+effect);
 }
 $('promotion-review').hidden=false;
 promotionTimer=setTimeout(()=>{if(current()){resetPromotionReview('Срок проверки истёк. Проверьте получателей заново.');layerControls();}},remaining);
}
async function copyPromotion(){
 if(pending||layerJob||!$('promotion-confirm').checked||!promotionOpen())throw Error('invalid');
 // Keep the exact body for an uncertain response. Never retry as a plain save.
 pendingKind='layer-copy';pending=promotionReview.body;
 resetPromotionReview();
 await retry();
}

function layerControls(){
 templateAssignmentControls();
 const disabled=busy||!authenticated||!!pending;
 promotionControls(disabled||!!layerJob);
 const unsaved=hasUnsavedLayerProposal();
 for(const [id,choice] of [['inventory-history-decision-rollback',historyDecisionRollback],['inventory-history-device-restore',historyDeviceRestore]]){
  const button=$(id);
  button.hidden=!choice;
  button.disabled=disabled||!!layerJob||!!historyRequest||unsaved||!choice||choice.selected!==layerInventory;
 }
 for(const id of ['layer-id','layer-proposal','layer-load','layer-save','layer-confirm','layer-publish-comment'])$(id).disabled=disabled||!!layerJob;
 $('layer-from-device').disabled=disabled||!!layerJob||!layerInventory||layerInventory.state==='unassigned'||unsaved;
 $('layer-cellular-plan').hidden=!layerInventory||layerInventory.state==='unassigned';
 $('layer-from-cellular-plan').disabled=disabled||!!layerJob||unsaved||!cellularLayerSource();
 $('layer-from-mesh-plan').disabled=disabled||!!layerJob||unsaved||!meshLayerSource();
 profileLayerControls(disabled||!!layerJob||unsaved);
 $('layer-unsaved-hint').hidden=!layerInventory||!unsaved;
 const first=layerInventory?.state==='unassigned';
 $('layer-first-device').hidden=!first;
 const matches=planMatchesFirstDevice(layerInventory);
 $('layer-first-recipient').textContent=first?(matches
  ? `Первый черновик будет создан для устройства ${layerInventory.device}.`
  : `Подготовьте план для устройства ${layerInventory.device}. Для другого получателя создайте отдельный черновик.`):'';
 $('layer-first-mode').disabled=disabled||!!layerJob;
 $('layer-first-from-plan').disabled=disabled||!!layerJob||!matches||!$('plan').value.trim()||unsaved;
 $('layer-preview').disabled=disabled||!layerUnchanged()||!!layerJob||promotionSelected();
 $('layer-poll').disabled=disabled||!layerJob;
 $('layer-publish').disabled=disabled||!!layerJob||!layerUnchanged()||promotionSelected()||!layerPreview||!$('layer-confirm').checked||layerPreview.preview.expiresAtMs<=Date.now();
 $('layer-compare').disabled=disabled||!!layerJob;
 $('layer-merge').disabled=disabled||!!layerJob||!layerComparison?.result?.ready;
 $('layer-list').disabled=disabled||!!layerJob;$('layer-saved').disabled=disabled||!!layerJob||!layerDraftInventory?.drafts.length;
 $('layer-open-saved').disabled=disabled||!!layerJob||!layerDraftInventory?.drafts.length;
 $('layer-discard-confirm').disabled=disabled||!!layerJob||!layerSaved;
 $('layer-discard').disabled=disabled||!!layerJob||!layerSaved||!$('layer-discard-confirm').checked;
 for(const button of $('layer-conflicts').querySelectorAll('button'))button.disabled=disabled||!!layerJob;
}
function layerProposal(){
 let proposal;try{proposal=JSON.parse($('layer-proposal').value);}catch{throw Error('invalid');}
 const id=$('layer-id').value.trim();
 if(!/^[A-Za-z0-9_-]{1,64}$/.test(id)||!proposal||Array.isArray(proposal)||proposal.draftId!==id||proposal.draftRevision!==layerRevision+1||!Array.isArray(proposal.bundles)||!proposal.bundles.length||proposal.bundles.length>64||layerOpened&&(id!==layerOpened.id||proposal.targetKind!==layerOpened.kind||proposal.targetId!==layerOpened.target))throw Error('invalid');
 return proposal;
}
function showLayerDraft(draft){
 clearPublicationContext();
 const p=draft&&draft.proposal;
 if(!draft||typeof draft.id!=='string'||!Number.isSafeInteger(draft.revision)||draft.revision<1||!Number.isSafeInteger(draft.savedAtMs)||draft.savedAtMs<1||!p||p.draftId!==draft.id||p.draftRevision!==draft.revision||!Array.isArray(p.bundles))throw Error('invalid');
 $('layer-discard-confirm').checked=false;layerRevision=draft.revision;layerOpened={id:draft.id,kind:p.targetKind,target:p.targetId};
 $('layer-id').value=draft.id;$('layer-proposal').value=JSON.stringify(p,null,2);
 layerSaved={id:draft.id,proposal:structuredClone(p),text:$('layer-proposal').value};
 layerPublishedEditor=null;
 layerJob=null;clearLayerReview();clearLayerComparison();$('layer-job').textContent='';$('layer-version').textContent=`Сохранённая версия слоёв: ${draft.revision}`;
}
async function loadLayerDraft(){
 const id=$('layer-id').value.trim();if(!/^[A-Za-z0-9_-]{1,64}$/.test(id))throw Error('invalid');
 const saved=await action('configuration.layers.draft.get',{id});if(saved.id!==id)throw Error('invalid');showLayerDraft(saved);
 status('Черновик слоёв загружен. Для новой правки версия предложения увеличивается при сохранении.');
}
function draftInventoryTarget(){
 let targetKind='device',targetId=$('inventory-device').value.trim();
 if($('layer-proposal').value.trim()){
  let proposal;try{proposal=JSON.parse($('layer-proposal').value);}catch{throw Error('invalid');}
  targetKind=proposal?.targetKind;targetId=proposal?.targetId;
 }
 if(!['template','group','user','device'].includes(targetKind)||typeof targetId!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(targetId))throw Error('invalid');
 return {targetKind,targetId};
}
async function listLayerDrafts(){
 const scope=draftInventoryTarget();clearDraftInventory();
 const result=await action('configuration.layers.drafts.list',scope);
 if(!result||Object.keys(result).sort().join(',')!=='drafts,targetId,targetKind'||result.targetKind!==scope.targetKind||result.targetId!==scope.targetId||!Array.isArray(result.drafts)||result.drafts.length>64)throw Error('invalid');
 const ids=new Set();
 for(const row of result.drafts){
  if(!row||Object.keys(row).sort().join(',')!=='id,revision,savedAtMs'||typeof row.id!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(row.id)||ids.has(row.id)||!Number.isSafeInteger(row.revision)||row.revision<1||!Number.isSafeInteger(row.savedAtMs)||row.savedAtMs<1)throw Error('invalid');
  ids.add(row.id);
 }
 layerDraftInventory=structuredClone(result);
 for(const row of result.drafts){const option=document.createElement('option');option.value=row.id;option.textContent=`${row.id} - версия ${row.revision}`;$('layer-saved').append(option);}
 $('layer-list-status').textContent=result.drafts.length?`Сохранённых копий: ${result.drafts.length}`:'Для этого адресата нет сохранённых черновиков.';
 status('Список загружен. Открытие копии выполняется отдельной кнопкой.');
}
$('layer-list').onclick=()=>work(listLayerDrafts);
$('layer-open-saved').onclick=()=>work(async()=>{
 const inventory=layerDraftInventory,id=$('layer-saved').value,row=inventory?.drafts.find(x=>x.id===id);if(!row)throw Error('invalid');
 const saved=await action('configuration.layers.draft.get',{id});
 if(!saved||saved.id!==id||saved.revision<row.revision||saved.proposal?.targetKind!==inventory.targetKind||saved.proposal?.targetId!==inventory.targetId)throw Error('invalid');
 showLayerDraft(saved);status('Сохранённая копия открыта. Проверьте правку перед сохранением и публикацией.');
});
function editDeviceLayer(){
 if(!layerInventory||layerInventory.state==='unassigned'||hasUnsavedLayerProposal())throw Error('invalid');
 const v=structuredClone(layerInventory),layers=v.layers;
 let own=ownDeviceLayer(v);
 if(own){if(own.revision>=Number.MAX_SAFE_INTEGER)throw Error('invalid');own.revision++;}
 else{own={id:v.device,kind:'device',priority:0,revision:1,changes:[],permissions:[]};layers.push(own);}
 // Only a server-confirmed expired assignment gets a proposed renewal.
 // A live source draft must never outlast its current approval, even by 1 ms.
 const until=v.state==='expired'?Math.max(v.approvalUntilMs,Date.now()+3600000):v.approvalUntilMs;
 setNewLayerDraft(v,v.mode,layers,until);
 status('Наследованные слои сохранены. Внесите изменения в changes слоя device и сохраните черновик.');
}
function transferCellularDetection(){
 const source=cellularLayerSource();
 if(!authenticated||pending||layerJob||!source||hasUnsavedLayerProposal())throw Error('invalid');
 const device=structuredClone(layerInventory),own=ownDeviceLayer(device),grant=structuredClone(source);
 const changes=own.changes??[];
 const path='/network/cellularDetection';
 const network=changes.find(change=>change.path==='/network');
 own.revision++;
 if(network)network.value.cellularDetection=grant;
 else{
  own.changes=changes.filter(change=>change.path!==path&&!change.path.startsWith(path+'/'));
  own.changes.push({path,operation:'set',value:grant});
 }
 setNewLayerDraft(device,device.mode,device.layers,device.approvalUntilMs);
 status('Проверки перенесены в черновик слоя устройства. Сохраните черновик и запросите проверку.');
}
function firstDeviceLayer(){
 const v=layerInventory,mode=$('layer-first-mode').value;
 if(!planMatchesFirstDevice(v)||!['home_wifi','wifi','cellular_restricted','cellular'].includes(mode)||
   hasUnsavedLayerProposal())throw Error('invalid');
 let plan;
 try{plan=routeDraft().value;}catch{throw Error('invalid');}
 if(plan.schemaVersion!==1||!['activation,graph,network,schemaVersion','activation,adaptive,graph,network,schemaVersion'].includes(Object.keys(plan).sort().join(','))||
    !plan.activation||typeof plan.activation!=='object'||Array.isArray(plan.activation))throw Error('invalid');
 const changes=Object.entries(plan).map(([key,value])=>({path:'/'+key,operation:'set',value}));
 const template={id:crypto.randomUUID(),kind:'template',priority:0,revision:1,changes,permissions:[]};
 setNewLayerDraft(v,mode,[template],Date.now()+3600000);
 status('Первый черновик создан в редакторе. Сохраните его и запросите предварительную проверку.');
}
function setNewLayerDraft(device,mode,layers,approvalUntilMs,checkSize=false){
 const id=crypto.randomUUID();
 const proposal={draftId:id,draftRevision:1,targetKind:'device',targetId:device.device,mode,approvalUntilMs,
  bundles:[{device:device.device,baseRevision:device.revision,baseHash:device.hash,layers}]};
 if(checkSize&&!layerDraftEnvelope({draft:{id,revision:0,proposal,savedAtMs:0}}))throw Error('size');
 clearPublicationContext();
 layerRevision=0;layerOpened=null;layerSaved=null;layerPublishedEditor=null;layerJob=null;clearLayerReview();clearLayerComparison();
 $('layer-id').value=id;
 $('layer-proposal').value=JSON.stringify(proposal,null,2);
 $('layer-version').textContent='Новый черновик слоёв';$('layer-job').textContent='';
}
function acceptLayerMutation(kind,result){
 if(kind==='layer-copy'){
  const submitted=JSON.parse(pending).payload.draft;
  if(!closedObject(result,['id','revision','proposal','savedAtMs'])||result.id!==submitted.id||result.revision!==1||
     !equal(result.proposal,submitted.proposal))throw Error('invalid');
  showLayerDraft(result);clearDraftInventory();
  $('layer-result').textContent='Отдельный черновик открыт. Проверьте его на сервере перед публикацией.';
  status('Копия создана. Исходный черновик и настройки устройств сохранены без изменений.');return;
 }
 if(kind==='layer-discard'){
  const submitted=JSON.parse(pending).payload;
  if(!result||Object.keys(result).sort().join(',')!=='discarded,id,revision'||result.discarded!==true||result.id!==submitted.id||result.revision!==submitted.revision)throw Error('invalid');
  layerSaved=null;layerOpened=null;layerRevision=0;clearLayerReview();clearLayerComparison();clearDraftInventory();$('layer-discard-confirm').checked=false;
  // Retain unsaved text. A future save requires the user to start/open a new
  // draft; the discarded ID is never silently reused or rewritten.
  $('layer-version').textContent='Сохранённый черновик удалён';
  status('Сохранённая копия удалена. Текст остался в редакторе; для сохранения создайте новый черновик. Желаемая конфигурация не изменена.');return;
 }

 if(kind==='layer-save'){
  const submitted=JSON.parse(pending).payload.draft;
  if(result.id!==submitted.id||result.revision!==submitted.revision+1||result.proposal?.targetKind!==submitted.proposal.targetKind||result.proposal?.targetId!==submitted.proposal.targetId)throw Error('invalid');
  showLayerDraft(result);status('Личный черновик слоёв сохранён. Желаемые конфигурации не изменены.');return;
 }
 if(!result||typeof result.id!=='string'||!['queued','running','ready','published','rejected','expired','cancelled'].includes(result.state))throw Error('invalid');
 const publication=kind==='layer-publish'&&pendingPublication?.request===pending?pendingPublication.context:null;
 pendingPublication=null;
 layerJob={id:result.id,kind,publication};clearLayerReview();$('layer-job').textContent=JSON.stringify(result,null,2);
 status(kind==='layer-preview'?'Предварительная проверка поставлена в очередь.':'Публикация поставлена в очередь. Проверьте результат задания.');
}
async function saveLayerDraft(){
 if(pending||layerJob)throw Error('invalid');
 let proposal;try{proposal=JSON.parse($('layer-proposal').value);}catch{throw Error('invalid');}
 // The displayed saved proposal retains its saved revision. A new edit always
 // advances it explicitly in the transmitted draft, never in inherited layers.
 if(proposal?.draftRevision===layerRevision&&layerRevision>0)proposal.draftRevision++;
 const prior=$('layer-proposal').value;$('layer-proposal').value=JSON.stringify(proposal,null,2);
 try{proposal=layerProposal();}catch(error){$('layer-proposal').value=prior;throw error;}
 const body=layerDraftEnvelope({draft:{id:$('layer-id').value.trim(),revision:layerRevision,proposal,savedAtMs:0}});
 if(!body){$('layer-proposal').value=prior;throw Error('size');}
 clearLayerReview();pendingKind='layer-save';pending=body;await retry();
}
function checkedLayerPreview(result){
 const p=result&&result.preview,saved=layerSaved?.proposal;
 if(!saved||!result||!p||!Object.hasOwn(layerKindLabels,p.targetKind)||!Object.hasOwn(networkModeLabels,p.mode)||typeof result.previewId!=='string'||typeof result.ticket!=='string'||result.ticket.length<24||p.schemaVersion!==1||p.draftId!==saved.draftId||p.draftRevision!==saved.draftRevision||p.targetKind!==saved.targetKind||p.targetId!==saved.targetId||p.mode!==saved.mode||!Number.isSafeInteger(p.expiresAtMs)||p.expiresAtMs<=Date.now()||p.expiresAtMs>Date.now()+180000||!Array.isArray(p.recipients)||p.recipients.length!==saved.bundles.length||!/^([0-9a-f]{64})$/.test(p.effectiveHash)||!/^([0-9a-f]{64})$/.test(p.dependencyHash))throw Error('invalid');
 const seen=new Set();for(const r of p.recipients){const bundle=saved.bundles.find(b=>b.device===r.device);if(!bundle||seen.has(r.device)||typeof r.owner!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(r.owner)||r.baseRevision!==bundle.baseRevision||r.baseHash!==bundle.baseHash)throw Error('invalid');seen.add(r.device);}
 if(p.targetKind==='user'&&p.recipients.some(recipient=>recipient.owner!==p.targetId))throw Error('invalid');
 if(p.targetKind==='device')devicePublicationContext(p);
 if(result.review!==undefined)checkPublicationReview(result.review,saved);
 return result;
}
const layerKindLabels={template:'Шаблон',group:'Группа',user:'Пользователь',device:'Устройство'};
const layerSectionLabels={
 graph:{profiles:'Профили подписок',netbird:'NetBird',chains:'Цепочки прокси',balancers:'Балансировщики'},
 network:{dnsServers:'DNS-серверы',dnsRules:'Правила DNS',dnsFinal:'DNS по умолчанию',dnsStrategy:'Стратегия DNS',homeProof:'Признаки домашней сети',rules:'Правила маршрутизации',routeChecks:'Проверки маршрутов',routeFailover:'Резервные маршруты',modeSelection:'Выбор сети'},
};
const layerRootLabels={graph:'Маршруты и профили',network:'Сетевые настройки',adaptive:'Адаптивный выбор маршрута',activation:'Условия применения'};
const publicationLayerLabels={...layerKindLabels,local:'Локальный слой'};
const publicationValueLabels={
 absent:'Не задано в этом слое',delete:'Удаляет значение',redacted:'Значение скрыто',
 free:'Разрешено менять',locked:'Запрещено менять',
 prefer_ipv4:'Предпочитать IPv4',prefer_ipv6:'Предпочитать IPv6',ipv4_only:'Только IPv4',ipv6_only:'Только IPv6',
};
function publicationSectionLabel(section){
 if(typeof section!=='string')return null;
 if(section==='other')return 'Другие настройки';
 const [root,field,...extra]=section.split('/');
 if(extra.length)return null;
 if(field===undefined)return Object.hasOwn(layerRootLabels,root)?layerRootLabels[root]:null;
 const fields=Object.hasOwn(layerSectionLabels,root)?layerSectionLabels[root]:null;
 return fields&&Object.hasOwn(fields,field)?fields[field]:null;
}
function checkPublicationReview(review,proposal){
 const count=(value,limit)=>Number.isSafeInteger(value)&&value>=0&&value<=limit;
 if(!review||!Array.isArray(review.layers)||review.layers.length>16||!count(review.omittedLayers,1280)||
    !Array.isArray(review.assignments)||review.assignments.length!==proposal.bundles.length)throw Error('invalid');
 for(const [index,assignment] of review.assignments.entries()){
  const bundle=proposal.bundles[index];
  if(!assignment||assignment.device!==bundle.device||assignment.after!==bundle.layers.length||
     !count(assignment.before,20)||!count(assignment.added,assignment.after)||
     !count(assignment.removed,assignment.before)||!count(assignment.changed,assignment.after-assignment.added)||
     assignment.before+assignment.added-assignment.removed!==assignment.after)throw Error('invalid');
 }
 const proposed=new Map(proposal.bundles.flatMap(bundle=>bundle.layers.map(layer=>[layer.kind+'/'+layer.id,layer])));
 const seen=new Set();
 for(const layer of review.layers){
  if(!layer||!Object.hasOwn(publicationLayerLabels,layer.kind)||typeof layer.id!=='string')throw Error('invalid');
  const key=layer.kind+'/'+layer.id;
  if(seen.has(key)||proposed.get(key)?.revision!==layer.afterRevision||
     !count(layer.beforeRevision,Number.MAX_SAFE_INTEGER)||layer.afterRevision!==layer.beforeRevision+1||
     !Array.isArray(layer.fields)||layer.fields.length>24||!count(layer.omittedFields,1024))throw Error('invalid');
  seen.add(key);
  if(layer.priority!==undefined){
   const priority=value=>Number.isInteger(value)&&Math.abs(value)<=10000;
   const change=layer.priority;
   if(layer.kind!=='group'||!change||!priority(change.before)||!priority(change.after)||
      change.before===change.after||proposed.get(key).priority!==change.after||!layer.beforeRevision)throw Error('invalid');
  }
  for(const field of layer.fields){
   if(!field||!publicationSectionLabel(field.section)||typeof field.permission!=='boolean'||
      !Object.hasOwn(publicationValueLabels,field.before)||!Object.hasOwn(publicationValueLabels,field.after)||
      field.before==='absent'&&field.after==='absent')throw Error('invalid');
  }
 }
}
function showPublicationReview(container,review,element){
 const group=element(container,'section','');
 const title=element(group,'h4','До и после публикации');
 title.id='layer-publication-diff-title';
 group.setAttribute('aria-labelledby',title.id);
 if(!review){
  element(group,'p','Для этого предварительного просмотра сравнение недоступно.');
  return;
 }
 if(!review.layers.length){
  element(group,'p','Новых версий слоёв в предложении нет.');
  return;
 }
 for(const layer of review.layers){
  const kind=publicationLayerLabels[layer.kind];
  const before=layer.beforeRevision?'версия '+layer.beforeRevision:'слой отсутствовал';
  element(group,'h5',kind+' '+layer.id+' · '+before+' → версия '+layer.afterRevision);
  if(layer.priority)element(group,'p','Приоритет группы: '+layer.priority.before+' → '+layer.priority.after);
  if(!layer.fields.length&&!layer.priority)element(group,'p','Значения и ограничения не изменились.');
  if(layer.fields.length){
   const rows=element(group,'ul','');
   for(const field of layer.fields){
    const item=textItem(rows,publicationSectionLabel(field.section)+(field.permission?' · ограничение':''));
    if(field.before==='redacted'&&field.after==='redacted')element(item,'p','Значение изменилось и скрыто.');
    else element(item,'p','До: '+publicationValueLabels[field.before]+' · После: '+publicationValueLabels[field.after]);
   }
  }
  if(layer.omittedFields)element(group,'p','Не показано изменений полей: '+layer.omittedFields);
 }
 if(review.omittedLayers)element(group,'p','Не показано версий слоёв: '+review.omittedLayers);
}
function reviewLayerSections(layer){
 const labels=new Set();
 for(const entry of [...(layer.changes||[]),...(layer.permissions||[])]){
  const [,root,field]=entry.path.split('/');
  const fields=Object.hasOwn(layerSectionLabels,root)?layerSectionLabels[root]:null;
  const fallback=Object.hasOwn(layerRootLabels,root)?layerRootLabels[root]:'Другие настройки';
  if(!fields||field){labels.add(fields&&Object.hasOwn(fields,field)?fields[field]:fallback);continue;}
  labels.add(fallback);
  if(entry.value&&typeof entry.value==='object')for(const [key,label] of Object.entries(fields)){
   if(Object.hasOwn(entry.value,key))labels.add(label);
  }
 }
 return Array.from(labels);
}
async function groupNetworkImpact(preview,proposal){
 const result=await request('/control/group-network-impact',{bundles:proposal.bundles,effectiveHash:preview.effectiveHash,includeLiteralNetworks:true,includeInternalRoutes:true,includePrivateProbeTargets:true});
 if(!result||result.effectiveHash!==preview.effectiveHash||!Array.isArray(result.recipients)||
    result.recipients.length!==preview.recipients.length)throw Error('groupImpact');
 const impacts=new Map();
 for(const entry of result.recipients){
  if(!entry||Object.keys(entry).sort().join(',')!=='device,homeProof,internalRoutes,literalNetworks,netbird,overlayDns,privateProbeTargets'||
     !['homeProof','internalRoutes','netbird','overlayDns','privateProbeTargets'].every(key=>typeof entry[key]==='boolean')||
     impacts.has(entry.device)||!entry.literalNetworks||
     Object.keys(entry.literalNetworks).sort().join(',')!=='dnsAddress,routePrefix'||
     !['dnsAddress','routePrefix'].every(key=>typeof entry.literalNetworks[key]==='boolean'))throw Error('groupImpact');
  impacts.set(entry.device,entry);
 }
 if(preview.recipients.some(recipient=>!impacts.has(recipient.device)))throw Error('groupImpact');
 return impacts;
}
function showLayerImpact(result,proposal,impacts){
 const p=result.preview,container=$('layer-impact');
 container.replaceChildren();
 function element(parent,tag,text){const child=document.createElement(tag);child.textContent=text;parent.append(child);return child;}
 const recipientScope=layerKindLabels[p.targetKind]+' · '+p.targetId;
 element(container,'p',recipientScope+' · '+networkModeLabels[p.mode]);
 element(container,'h4','Затронутые устройства ('+p.recipients.length+')');
 const list=element(container,'ul','');
 const byDevice=new Map(proposal.bundles.map(bundle=>[bundle.device,bundle]));
 const assignmentByDevice=new Map((result.review?.assignments||[]).map(assignment=>[assignment.device,assignment]));
 for(const recipient of p.recipients){
  const item=textItem(list,recipient.device+' · владелец '+recipient.owner+' · '+(recipient.baseRevision?'исходная версия '+recipient.baseRevision:'первая конфигурация'));
  const assignment=assignmentByDevice.get(recipient.device);
  if(assignment){
   element(item,'p','Назначенные слои: '+assignment.before+' → '+assignment.after+
    ' · добавлено '+assignment.added+' · снято '+assignment.removed+' · изменена версия или порядок '+assignment.changed);
  }
  if(impacts){
   const impact=impacts.get(recipient.device);
   const names=[];
   if(impact.netbird)names.push('NetBird');
   if(impact.overlayDns)names.push('DNS может использовать NetBird');
   if(impact.homeProof)names.push('проверка домашней сети');
   if(impact.literalNetworks.dnsAddress)names.push('DNS по частному адресу');
   if(impact.literalNetworks.routePrefix)names.push('маршруты к частным подсетям');
   if(impact.internalRoutes)names.push('путь к внутренней сети');
   if(impact.privateProbeTargets)names.push('проверки по частным адресам');
   element(item,'p',names.length?'В итоговой конфигурации: '+names.join(', '):
     'В этих категориях частные зависимости не заданы.');
  }
  const layers=byDevice.get(recipient.device).layers.map(layer=>({layer,labels:reviewLayerSections(layer)}));
  const labels=new Set(layers.flatMap(item=>item.labels));
  if(labels.size)element(item,'p','Разделы предложения · '+[...labels].join(', '));
  const details=element(item,'details','');
  element(details,'summary','Слои и разделы конфигурации ('+layers.length+')');
  const sections=element(details,'ul','');
  for(const {layer,labels} of layers){
   textItem(sections,layerKindLabels[layer.kind]+' '+layer.id+' · версия '+layer.revision+(labels.length?' · '+labels.join(', '):''));
  }
 }
 showPublicationReview(container,result.review,element);
 const until=new Date(p.expiresAtMs);
 const time=element(container,'time','Проверка действует до '+until.toLocaleTimeString('ru-RU'));
 time.dateTime=until.toISOString();
 const fingerprint=element(container,'details','');
 element(fingerprint,'summary','Контрольные суммы проверки');
 element(fingerprint,'p','Конфигурация · '+p.effectiveHash);
 element(fingerprint,'p','Зависимости · '+p.dependencyHash);
 const confirmationScope=element(container,'p','Публикация · '+recipientScope+' · Устройств '+p.recipients.length);
 confirmationScope.id='layer-confirm-scope';
 $('layer-confirm').setAttribute('aria-describedby',confirmationScope.id);
 clearTimeout(layerReviewTimer);
 layerReviewTimer=setTimeout(()=>{
  if(layerPreview!==result)return;
  const visible=$('layer-review').getClientRects().length>0;
  clearLayerReview();layerControls();
  if(visible)status('Срок проверки истёк. Запросите новую проверку перед публикацией.');
 },Math.max(0,p.expiresAtMs-Date.now()));
}
async function pollLayerJob(){
 if(!layerJob)throw Error('invalid');const job=layerJob,view=await action('configuration.request.get',{id:job.id});
 if(!authenticated||layerJob!==job)return;
 if(view.id!==job.id||!['queued','running','ready','published','rejected','expired','cancelled'].includes(view.state))throw Error('invalid');
 $('layer-job').textContent=JSON.stringify({id:view.id,state:view.state,error:view.error||''},null,2);
 if(['queued','running'].includes(view.state)){status('Задание ещё выполняется.');return;}
 clearLayerReview();
 if(view.state==='ready'&&job.kind==='layer-preview'){
  if(!layerUnchanged()){layerJob=null;throw Error('invalid');}
  const saved=layerSaved;
  let result;
  try{result=checkedLayerPreview(view.result);}catch(error){layerJob=null;throw error;}
  let impacts;
  try{impacts=await groupNetworkImpact(result.preview,saved.proposal);}
  catch(error){
   if(!authenticated||['login','denied','stale_session'].includes(error.message))throw error;
   throw Error('groupImpact');
  }
  if(layerJob!==job||layerSaved!==saved||!layerUnchanged()||result.preview.expiresAtMs<=Date.now()){
   if(layerJob===job)layerJob=null;
   throw Error('invalid');
  }
  layerJob=null;layerPreview=result;
  showLayerImpact(result,saved.proposal,impacts);
  $('layer-review').hidden=false;status('Проверка сервера завершена. Просмотрите предложение и адресатов, затем подтвердите публикацию.');return;
 }
 layerJob=null;
 if(view.state==='published'&&job.kind==='layer-publish'){
  const single=layerSaved?.proposal.targetKind==='device',context=job.publication;
  if(!single&&location.hash==='#layer-title')acceptRolloutPublication(context,view.result);
  const receipt=single&&layerUnchanged()&&context?.session===sessionEpoch&&
   (view.error===undefined||view.error==='')&&publishedHeadsMatch(context,view.result)
   ?{...context.heads[0],owner:context.owner,session:context.session}:null;
  // Keep the editor baseline even with a malformed receipt. Never replay a
  // completed publication or attribute its result to the old device card.
  layerPublishedEditor=layerSaved&&{id:layerSaved.id,text:layerSaved.text,receipt};
  if(single&&layerInventory?.device===layerSaved.proposal.targetId){
   clearInventory();$('inventory-status').textContent='';
  }
  layerInventory=null;layerSaved=null;
  if(single&&!receipt){
   const message='Не удалось сверить результат публикации. Откройте карточку устройства вручную и проверьте конфигурацию.';
   $('layer-result').textContent=message;status(message,'warning');return;
  }
  $('layer-result').textContent='Желаемая конфигурация опубликована. Активация Android ещё не подтверждена. Перед следующей правкой загрузите актуальную конфигурацию устройства.';status('Желаемые версии опубликованы атомарно. Подтверждение активации устройства проверяется отдельно.');return;
 }
 if(view.state==='rejected'&&view.error==='unsupported'&&view.result===undefined){
  status('Цепочка прокси не поддерживается. Проверьте порядок переходов и совместимость транспортов. Конфигурация не опубликована.','warning');return;
 }
 status(view.error==='configuration_conflict'?'Конфликт исходной версии. Сохранённый черновик сохранён; загрузите актуальную конфигурацию и сравните изменения.':'Задание отклонено или истекло. Изменения не подтверждены; проверьте права, источники и исходные версии.');
}
$('assignment-source-choice').onchange=()=>{
 $('assignment-source-device').value=$('assignment-source-choice').value;
 clearTemplateAssignment();controls();
};
$('assignment-source-device').oninput=()=>{clearTemplateAssignment();controls();};
$('assignment-source-load').onclick=()=>{void loadTemplateAssignment();};
$('assignment-source-cancel').onclick=()=>{clearTemplateAssignment('Выбор отменён.');controls();};
$('assignment-stage').onclick=()=>{
 try{stageTemplateAssignment();}
 catch(error){
  clearTemplateAssignment(error.message==='size'?'Полный черновик превышает допустимый размер.':'Выбор устарел. Загрузите шаблон заново.');
  controls();
 }
};
$('layer-open-target').onclick=()=>work(async()=>{
 const receipt=layerPublishedEditor?.receipt,device=receipt?.device;
 if(!authenticated||pending||layerJob||!device||!deviceID.test(device)||receipt.session!==sessionEpoch)throw Error('invalid');
 $('inventory-device').value=device;location.hash='#inventory-title';updateSectionNav();
 await loadInventory();
});
window.addEventListener('hashchange',()=>{
 if(location.hash!=='#layer-title'){clearTemplateAssignment('',true);templateAssignmentControls();resetPromotionReview();}
});
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){clearTemplateAssignment('',true);templateAssignmentControls();resetPromotionReview();}
});
$('promotion-target').onchange=()=>{clearLayerReview();layerControls();};
$('promotion-prepare').onclick=()=>work(preparePromotion);
$('promotion-confirm').onchange=layerControls;
$('promotion-copy').onclick=()=>work(copyPromotion);
function updateProfileVisit(){
 retireProfileTransfer();
 profileLayerControls(busy||!!pending||!!layerJob||hasUnsavedLayerProposal());
}
window.addEventListener('hashchange',updateProfileVisit);
window.addEventListener('pagehide',retireProfileTransfer);
window.addEventListener('syn443-console-session-ended',retireProfileTransfer);
document.addEventListener('visibilitychange',updateProfileVisit);
$('layer-from-device').onclick=()=>work(async()=>editDeviceLayer());
$('layer-from-cellular-plan').onclick=()=>work(async()=>transferCellularDetection());
$('layer-from-mesh-plan').onclick=()=>work(async()=>transferMeshRoute());
$('layer-first-plan').addEventListener('click',()=>{
 if(layerInventory?.state==='unassigned' && !opened && !$('plan').value.trim() &&
    $('target-kind').value==='device' && !$('target-id').value.trim()){
  $('target-id').value=layerInventory.device;
  drawRouteChecks();layerControls();
 }
});
$('layer-first-from-plan').onclick=()=>work(async()=>firstDeviceLayer());
$('layer-load').onclick=()=>work(loadLayerDraft);$('layer-save').onclick=()=>work(saveLayerDraft);
$('layer-id').oninput=$('layer-proposal').oninput=()=>{clearPublicationContext();clearLayerReview();clearLayerComparison();layerControls();};
$('layer-confirm').onchange=$('layer-discard-confirm').onchange=layerControls;
$('layer-discard').onclick=()=>work(async()=>{
 if(pending||layerJob||!layerSaved||!$('layer-discard-confirm').checked)throw Error('invalid');
 const p=layerSaved.proposal;clearLayerReview();pendingKind='layer-discard';
 pending=envelope('configuration.layers.draft.discard',{id:layerSaved.id,revision:layerRevision,targetKind:p.targetKind,targetId:p.targetId});await retry();
});
$('layer-preview').onclick=()=>work(async()=>{if(pending||layerJob||!layerUnchanged()||promotionSelected())throw Error('invalid');clearLayerReview();pendingKind='layer-preview';pending=envelope('configuration.preview.request',{proposal:layerSaved.proposal});await retry();});
$('layer-poll').onclick=()=>work(pollLayerJob);
$('layer-publish').onclick=()=>{
 const field=$('layer-publish-comment'),comment=field.value.trim();
 if(comment&&!validPublicationComment(comment)){
  field.setCustomValidity('Введите до 256 байт текста в одной строке.');field.reportValidity();return;
 }
 return work(async()=>{
  if(pending||layerJob||!layerUnchanged()||!$('layer-confirm').checked)throw Error('invalid');
  const result=checkedLayerPreview(layerPreview);
  const context=result.preview.targetKind==='device'?devicePublicationContext(result.preview):groupPublicationContext(result);
  clearPublicationContext();
  const payload={previewId:result.previewId,ticket:result.ticket};
  if(comment)payload.comment=comment;
  pendingKind='layer-publish';pending=envelope('configuration.publish',payload);
  if(context)pendingPublication={request:pending,context};
  await retry();
 });
};

function renderLayerComparison(){
 const s=layerComparison;s.result=mergeDeviceProposal(s.base,s.current,s['local'],s.choices);
 $('layer-diff').textContent=JSON.stringify({base:s.base,local:s['local'],current:s.current,merged:s.result.proposal},null,2);
 const list=$('layer-conflicts');list.replaceChildren();
 for(const conflict of s.result.conflicts){
  const item=textItem(list,`${conflict.path} · исходное: ${JSON.stringify(conflict.base)??'отсутствует'} · локальное: ${JSON.stringify(conflict['local'])??'отсутствует'} · серверное: ${JSON.stringify(conflict.remote)??'отсутствует'} · выбор: ${conflict.choice||'не выбран'}`);
  for(const [choice,label] of [['local','Оставить локальное'],['remote','Оставить серверное']]){const button=actionButton();button.textContent=label;button.onclick=()=>{s.choices[conflict.path]=choice;renderLayerComparison();layerControls();};item.append(document.createElement('br'),button);}
 }
 if(!s.result.conflicts.length)textItem(list,'Конфликтов значений нет. Проверьте обновлённые родительские слои и результат.');
 $('layer-comparison').hidden=false;
}
$('layer-compare').onclick=()=>work(async()=>{
 if(layerJob||pending)throw Error('invalid');clearLayerReview();clearLayerComparison();
 let local;try{local=JSON.parse($('layer-proposal').value);}catch{throw Error('invalid');}
 if(local?.targetKind!=='device'||local.bundles?.length!==1)throw Error('invalid');const bundle=local.bundles[0];
 const current=await action('configuration.inventory.get',{id:local.targetId});
 const base=bundle.baseRevision===0?{device:local.targetId,owner:current.owner,revision:0,hash:'',layers:[],mode:local.mode,approvalUntilMs:local.approvalUntilMs}:await action('configuration.history.get',{id:local.targetId,revision:bundle.baseRevision,hash:bundle.baseHash});
 layerComparison={base,current,local,choices:Object.create(null),result:null};renderLayerComparison();status('Сравните исходную, локальную и текущую версии. Разрешите каждый конфликт перед переносом в черновик.');
});
$('layer-merge').onclick=()=>work(async()=>{
 const s=layerComparison;if(!s?.result.ready||pending||layerJob)throw Error('invalid');
 const result=mergeDeviceProposal(s.base,s.current,s['local'],s.choices);if(!result.ready)throw Error('invalid');result.proposal.draftRevision=layerRevision+1;
 $('layer-proposal').value=JSON.stringify(result.proposal,null,2);clearLayerReview();clearLayerComparison();status('Результат сравнения перенесён только в редактор. Сохраните, повторно проверьте и явно опубликуйте.');
});
