// Synthetic UI fixture. Actual SQL/CAS, OAuth/DPoP and scope are Go-tested.
import http from 'node:http';import fs from 'node:fs';import crypto from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
let auth=true,denied=false,failSave=false,drafts=new Map(),operations=new Map(),calls=[];
const originalSource=()=>({id:'source-a',owner:'synthetic-user',name:'<img src=x onerror="window.injected=true">',mode:'server',format:'uri',enabled:true,state:'active',revision:1,networkModes:['wifi'],activeSnapshot:'snapshot-a',validUntil:1800003600,refreshSeconds:3600,maxStaleSeconds:86400});
let sources=new Map([['source-a',originalSource()]]),jobs=new Map();
let shares=new Map();
const resourceEdits=new Map();
const resourceImpact=crypto.createHash('sha256').update('synthetic source impact').digest('base64url');
let layerDrafts=new Map(),discardedDrafts=new Set(),configurationJobs=new Map(),options={};
let freshAssurance=false,assuranceRequests=[],authenticationStarts=0;
let chatCalls=[];
let runtimeSamples=new Map(),runtimeClockOffset=0;
const runtimeNow=()=>Date.now()+runtimeClockOffset;
let chatContext=crypto.randomBytes(32).toString('base64url');
const server=http.createServer(async(req,res)=>{
 const send=(status,data)=>{const headers={'Content-Type':'application/json','Cache-Control':'no-store'};if(req.url.startsWith('/fixture/'))headers.Connection='close';res.writeHead(status,headers);res.end(JSON.stringify(data));};
 const asset=/^\/ui\/(?:console\.(?:js|css)|asset-[A-Z0-9]{8}\.(?:woff2|svg))$/.test(req.url);
 if(req.method==='GET'&&req.url.startsWith('/fixture/id/protocol/openid-connect/auth?')){
  res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'});res.end('<h1>Synthetic identity provider</h1>');return;
 }
 if(req.method==='GET'&&(asset||['/','/app.js','/style.css','/layer-merge.js'].includes(req.url))){
  const name=req.url==='/'?'index.html':req.url.slice(1);
  const type={html:'text/html',js:'text/javascript',css:'text/css',woff2:'font/woff2',svg:'image/svg+xml'}[name.split('.').at(-1)];
  res.writeHead(200,{'Content-Type':type,'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});
  res.end(fs.readFileSync(new URL('../internal/chatweb/assets/control/'+name,import.meta.url)));
  return;
 }
 const importing=req.url==='/control/source/import';
 const limit=req.url==='/chat/uploads/part'?352*1024:importing?14*1024*1024+65536:278528;
 let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>limit){send(413,{});return;}}
 let body;try{body=JSON.parse(raw||'{}');}catch{send(400,{});return;}
 if(req.url==='/fixture/rotate-chat-context'){chatContext=crypto.randomBytes(32).toString('base64url');send(200,{});return;}
 if(req.url==='/fixture/reset'){chatContext=crypto.randomBytes(32).toString('base64url');auth=true;denied=false;failSave=!!body.failSave;drafts=new Map();operations=new Map();calls=[];chatCalls=[];freshAssurance=false;assuranceRequests=[];authenticationStarts=0;runtimeSamples=new Map();runtimeClockOffset=0;const source=originalSource();if(body.manualSource)source.mode='manual';sources=new Map([['source-a',source]]);
  if(body.refreshScenario){
   source.validUntil=Math.floor(Date.now()/1000)+86400;
   sources.set('source-b',{...source,id:'source-b',name:'Second provider',activeSnapshot:'snapshot-b'});
  }
  jobs=new Map();shares=new Map();resourceEdits.clear();layerDrafts=new Map();discardedDrafts=new Set();configurationJobs=new Map();options={...body};send(200,{});return;}
 if(req.url==='/fixture/runtime-clock'){
  if(!Number.isSafeInteger(body.advanceMs)||body.advanceMs<0||body.advanceMs>3600000){send(400,{});return;}
  runtimeClockOffset+=body.advanceMs;send(200,{});return;
 }
 if(req.url==='/fixture/runtime-update'){
  if(!/^[a-z0-9-]{1,64}$/.test(body.device||'')||!['online','recovering'].includes(body.phase||'online')){send(400,{});return;}
  const previous=runtimeSamples.get(body.device);
  runtimeSamples.set(body.device,{at:runtimeNow(),sequence:(previous?.sequence||0)+1,phase:body.phase||'online'});
  options.runtime='recent';send(200,{});return;
 }
 if(req.url==='/fixture/state'){send(200,{drafts:[...drafts.values()],layerDrafts:[...layerDrafts.values()],sources:[...sources.values()],operations:operations.size,calls,chatCalls,assuranceRequests,authenticationStarts});return;}
 if(req.url==='/fixture/reauth-complete'){freshAssurance=true;send(200,{});return;}
 if(req.url==='/fixture/chat-revoke'){options.chatDenied=true;send(200,{});return;}
 if(req.url==='/fixture/chat-available'){options.chatUnavailable=false;send(200,{});return;}
 if(req.url==='/fixture/revoke'){denied=true;send(200,{});return;}
 if(req.url==='/fixture/expire'){auth=false;send(200,{});return;}
 if(req.url==='/fixture/advance'){options.remoteChanged=true;send(200,{});return;}
 if(req.headers['x-syn443-csrf']!=='1'||req.headers.origin!=='http://127.0.0.1:17851'){send(403,{});return;}
 if(!auth){send(401,{});return;}
 if(req.url.startsWith('/chat/')&&req.headers['x-syn443-chat-context']!==chatContext){send(401,{});return;}
 if(req.url==='/session'){
  send(200,{chatContext,authenticated:true,
   ...(options.reauthentication?{reauthenticationAvailable:true,reauthenticationFresh:freshAssurance,reauthenticationIssuer:'http://127.0.0.1:17851/fixture/id'}:{}),
   ...(options.supportStatusActions===true?{supportStatusActions:true}:{}),
   ...(options.supportReconnectActions===true?{supportReconnectActions:true}:{}),
   ...(options.supportArchiveActions===true?{supportArchiveActions:true}:{}),
   ...(options.supportRouteDiagnosticActions===true?{supportRouteDiagnosticActions:true}:{}),
   ...(options.supportRouteDiagnosticResults===true?{supportRouteDiagnosticResults:true}:{}),
   ...(options.supportArchiveDownloads===true?{supportArchiveDownloads:true}:{}),
  });
  return;
 }
 if(req.url==='/reauth'){
  if(!options.reauthentication){send(404,{});return;}
  authenticationStarts++;
  const query=new URLSearchParams({prompt:'login',max_age:'0',acr_values:'fixture-2',redirect_uri:'http://127.0.0.1:17851/callback',state:'synthetic-state',code_challenge:'synthetic-challenge',code_challenge_method:'S256'});
  send(200,{url:(options.substitutedAssurance?'https://substituted.example.invalid':'http://127.0.0.1:17851')+'/fixture/id/protocol/openid-connect/auth?'+query});return;
 }
 if(req.url==='/logout'){auth=false;send(200,{ok:true});return;}
 if(denied){send(403,{});return;}
 if(req.url.startsWith('/chat/')){
  chatCalls.push(req.url);
  if(options.chatDenied){send(403,{});return;}
  if(options.chatUnavailable){send(503,{});return;}
  if(options.chatEmpty&&req.url==='/chat/inbox'){send(200,[]);return;}
  // The synthetic backing service has a separate session from the console.
  const headers={'Content-Type':'application/json','X-Syn443-CSRF':'1',Origin:'http://127.0.0.1:17850'};
  const backend=await fetch('http://127.0.0.1:17850/session',{method:'POST',headers,body:'{}',signal:AbortSignal.timeout(20000)});
  if(!backend.ok){send(backend.status,await backend.json());return;}
  headers['X-Syn443-Chat-Context']=(await backend.json()).chatContext;
  const response=await fetch('http://127.0.0.1:17850'+req.url,{method:'POST',headers,body:raw,signal:AbortSignal.timeout(20000)});
  send(response.status,await response.json());return;
 }
 if(req.url==='/control/group-network-impact'){
  if(req.method!=='POST'||!body||Object.keys(body).sort().join(',')!=='bundles,effectiveHash,includeInternalRoutes,includeLiteralNetworks,includePrivateProbeTargets'||
     body.includeLiteralNetworks!==true||body.includeInternalRoutes!==true||body.includePrivateProbeTargets!==true||!Array.isArray(body.bundles)||
     body.bundles.length<1||body.bundles.length>64){send(400,{});return;}
  // Use the immutable preview request, never a later draft or a client-supplied recipient list.
  const ready=[...configurationJobs.values()].reverse().find(job=>job.state==='ready'&&job.result.preview.effectiveHash===body.effectiveHash);
  const preview=ready?.result.preview;
  const proposal=ready&&JSON.parse(operations.get(ready.id).raw).payload.proposal;
  if(!preview||preview.expiresAtMs<=Date.now()||preview.draftId!==proposal.draftId||
     !isDeepStrictEqual(proposal.bundles,body.bundles)){send(400,{});return;}
  const {targetKind,targetId,recipients}=preview;
  const scoped=targetKind==='device'&&recipients.length===1&&recipients[0].device===targetId||
   targetKind==='user'&&recipients.every(r=>r.owner===targetId);
  if(!scoped||new Set(recipients.map(r=>r.device)).size!==recipients.length){send(400,{});return;}
  send(200,{effectiveHash:preview.effectiveHash,recipients:recipients.map(({device})=>({
   device,netbird:false,overlayDns:false,homeProof:false,internalRoutes:options.internalRoutes===true,
   privateProbeTargets:options.privateProbeTargets===true,literalNetworks:{dnsAddress:false,routePrefix:false},
  }))});return;
 }
 if((!importing&&req.url!=='/control/action')||body.version!==1){send(404,{});return;}
 if(importing!==(body.action==='source.import')){send(400,{});return;}
 calls.push(body.action);
 if(options.reauthentication&&body.action==='configuration.layers.draft.put'){
  assuranceRequests.push({action:body.action,requestId:body.requestId,bodyHash:crypto.createHash('sha256').update(raw).digest('hex')});
  if(!freshAssurance){send(403,{code:'catalog_reauthentication_required',...(options.malformedAssurance?{extra:'untrusted'}:{})});return;}
 }
 const p=body.payload;
 switch(body.action){
 case 'configuration.runtime.get':{
  if(options.runtimeDenied){send(403,{});break;}
  if(options.runtimeUnavailable){send(503,{});break;}
  const now=runtimeNow(),kind=options.runtime||'none';
  if(kind==='none'){send(200,{device:p.id,observedAtMs:now,state:'none'});break;}
  if(!runtimeSamples.has(p.id))runtimeSamples.set(p.id,{at:now-(kind==='stale'?181000:kind==='expires'?178000:0),sequence:1,phase:'online'});
  const sample=runtimeSamples.get(p.id);
  const report={version:1,sequence:sample.sequence,build:74,phase:sample.phase,policyRevision:23,engineKnown:true,engineActive:true,network:'wifi',sampledAtMs:sample.at,receivedAtMs:sample.at};
  let device=p.id,state=now-sample.at>=180000?'stale':'recent';
  if(kind==='foreign')device='another-device';
  if(kind==='extra')report.secret='synthetic-untrusted';
  if(kind==='future')report.receivedAtMs=report.sampledAtMs=now+1;
  if(kind==='old-sample')report.sampledAtMs=sample.at-120001;
  if(kind==='false-online')report.engineActive=false;
  if(options.runtimeEngine){
   const states={blocked_unknown:['blocked',false,false],starting_stopped:['starting',true,false],recovering_active:['recovering',true,true]};
   [report.phase,report.engineKnown,report.engineActive]=states[options.runtimeEngine];
  }
  if(kind==='false-fresh')state='stale';
  send(200,{device,observedAtMs:now,state,report});break;
 }
 case 'configuration.devices.list':{
  if(Object.keys(p).some(k=>!['after','prefix','includeReportExpiry'].includes(k))||typeof(p.after??'')!=='string'||('prefix' in p&&!/^[A-Za-z0-9_-]{1,64}$/.test(p.prefix))){send(400,{});break;}
  const row=id=>({device:id,policyRevision:23,desiredRevision:7,report:{state:'historical',policyRevision:22,outcome:'rolled_back',activePolicyRevision:21,receivedAtMs:1800000000000}});
  let devices=options.emptyDevices?[]:[row('device-a')],next='';
  if(options.devicePages)devices=[...Array.from({length:32},(_,i)=>row('device-'+String(i).padStart(2,'0'))),row('device-a')];
  devices=devices.filter(v=>v.device>(p.after||'')&&(!p.prefix||v.device.toLowerCase().startsWith(p.prefix.toLowerCase())));
  if(devices.length>32){devices=devices.slice(0,32);next=devices.at(-1).device;}
  if(options.invalidDeviceList==='duplicate')devices.push(row('device-a'));
  if(options.invalidDeviceList==='extra')devices[0].secret='<img src=x onerror="window.injected=true">';
  if(options.invalidDeviceList==='cursor')next='different-device';
  if(options.invalidDeviceList==='oversize')devices=Array.from({length:33},(_,i)=>row('device-'+i));
  if(options.invalidDeviceList==='revision')devices[0].policyRevision=Number.MAX_SAFE_INTEGER+1;
  if(options.invalidDeviceList==='report')devices[0].report.state='Online';
  if(options.invalidDeviceList==='missing-expiry')devices[0].report={...devices[0].report,state:'reported',policyRevision:23};
  if(options.invalidDeviceList==='archive-expiry')devices[0].reportValidUntilMs=1800000000001;
  if(options.invalidDeviceList==='order')devices=[row('device-b'),row('device-a')];
  send(200,{devices,next,observedAtMs:1800000000000,...(p.includeReportExpiry===true?{reportExpiry:true}:{})});break;
 }
  case 'telemetry.summary.get':{
   if(Object.keys(p).length!==1||!/^\d{4}-\d{2}-\d{2}T\d{2}:00Z$/.test(p.hour)){send(400,{});break;}
   if(options.telemetryDenied){send(404,{});break;}
   const empty=p.hour.endsWith('T02:00Z'),adaptive=options.adaptiveTelemetry;
   let row;
   if(options.decisionTelemetry)row={kind:'route',code:'reselected',mode:'wifi',events:4,timed:0,duration:0,
    baselineReselections:1,conservativeReselections:p.hour.endsWith('T04:00Z')?4:2};
   else if(adaptive==='only')row={kind:'route',code:'reselected',mode:'wifi',events:3,timed:0,duration:0,adaptiveReselections:2};
   else if(adaptive==='absent')row={kind:'route',code:'reselected',mode:'wifi',events:4,timed:0,duration:0,
    baselineReselections:1,conservativeReselections:2};
   else if(adaptive)row={kind:adaptive==='non-route'?'probe':'route',code:adaptive==='non-route'?'ok':'reselected',
    mode:'wifi',events:4,timed:0,duration:0,baselineReselections:adaptive==='non-route'?0:1,
    conservativeReselections:adaptive==='non-route'?0:1,
    adaptiveReselections:adaptive==='null'?null:adaptive==='invalid'?'2':adaptive==='negative'?-1:adaptive==='total'?3:2};
   else row={kind:'probe',code:'ok',mode:'wifi',events:3,timed:2,duration:51,ignored:'synthetic-untrusted-data'};
   const rows=adaptive==='partial'?[
    {kind:'probe',code:'ok',mode:'wifi',events:3,timed:2,duration:51},
    {kind:'route',code:'reselected',mode:'wifi',events:4,timed:0,duration:0,adaptiveReselections:-1}]:[row];
   send(200,{schemaVersion:1,hourStartMs:Date.parse(p.hour)+(p.hour.endsWith('T03:00Z')?3600000:0),available:!empty,
    rows:empty?[]:rows});break;
  }
 case 'configuration.history.get':{
  if(p.id!=='device-a'||p.revision!==7||p.hash!=='a'.repeat(64)){send(403,{});break;}
  send(200,{device:p.id,owner:'synthetic-user',state:'assigned',revision:7,hash:'a'.repeat(64),currentRevision:options.remoteChanged?8:7,historical:true,mode:'wifi',approvalUntilMs:1800003600000,layers:[{id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null}]});break;
 }
 case 'configuration.layers.drafts.list':{
  let rows=[...layerDrafts.values()].filter(d=>d.proposal.targetKind===p.targetKind&&d.proposal.targetId===p.targetId).map(d=>({id:d.id,revision:d.revision,savedAtMs:d.savedAtMs})).sort((a,b)=>b.savedAtMs-a.savedAtMs||a.id.localeCompare(b.id));
  if(options.draftListDuplicate&&rows.length)rows.push({...rows[0]});
  if(options.draftListExcess&&rows.length)rows=Array.from({length:65},(_,i)=>({...rows[0],id:'overflow-'+i}));
  if(options.draftListExtra&&rows.length)rows[0].body='<img src=x onerror="window.injected=true">';
  send(200,{targetKind:p.targetKind,targetId:options.draftListMismatch?'another-device':p.targetId,drafts:rows});break;
 }
 case 'configuration.layers.draft.discard':{
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const draft=layerDrafts.get(p.id);if(!draft||draft.revision!==p.revision||draft.proposal.targetKind!==p.targetKind||draft.proposal.targetId!==p.targetId){send(409,{});break;}
  if(options.discardConflict){send(409,{});break;}
  const value={id:p.id,revision:p.revision,discarded:true};layerDrafts.delete(p.id);discardedDrafts.add(p.id);operations.set(body.requestId,{raw,value});
  if(options.discardFailOnce){options.discardFailOnce=false;send(503,{});}else send(200,options.discardMismatch?{...value,id:'wrong-draft'}:value);break;
 }
 case 'configuration.layers.draft.get':{const draft=layerDrafts.get(p.id);send(draft?200:403,draft||{});break;}
 case 'configuration.layers.draft.put':{
  if(discardedDrafts.has(p.draft.id)){send(409,{});break;}
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const d=p.draft,current=layerDrafts.get(d.id);
  if((current?.revision||0)!==d.revision){send(409,{});break;}
  if(d.savedAtMs!==0||d.proposal?.draftId!==d.id||d.proposal.draftRevision!==d.revision+1||!d.proposal.bundles?.length){send(400,{});break;}
  const value={...d,revision:d.revision+1,savedAtMs:Date.now()};layerDrafts.set(d.id,value);operations.set(body.requestId,{raw,value});
  if(failSave){failSave=false;send(503,{});}else send(200,value);break;
 }
 case 'configuration.preview.request':{
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const id=body.requestId,value={id,state:'queued'},proposal=p.proposal;
  const result={previewId:'synthetic-preview-'+id,ticket:'synthetic-ticket-for-browser-fixture',preview:{schemaVersion:1,draftId:options.previewMismatch?'different-draft':proposal.draftId,draftRevision:proposal.draftRevision,targetKind:proposal.targetKind,targetId:proposal.targetId,mode:proposal.mode,expiresAtMs:Date.now()+(options.previewExpired?-1000:120000),recipients:proposal.bundles.map(b=>({device:b.device,owner:options.opaqueOwners?(b.device==='device-b'?'v':'u').repeat(43):b.device==='device-b'?'synthetic-second':'synthetic-user',baseRevision:b.baseRevision,baseHash:b.baseHash})),draftHash:'d'.repeat(64),effectiveHash:'b'.repeat(64),dependencyHash:'c'.repeat(64)}};
  // Disambiguate simultaneous synthetic reviews without exposing the saved request in the job.
  if(['device','user'].includes(proposal.targetKind))result.preview.effectiveHash=crypto.createHash('sha256').update(raw).digest('hex');
  if(options.publicationReview){
   const layer=proposal.bundles[0].layers.find(l=>l.kind===proposal.targetKind);
   result.review={omittedLayers:0,assignments:proposal.bundles.map(b=>({device:b.device,before:b.layers.length,after:b.layers.length,added:0,removed:0,changed:1})),layers:[{
    kind:layer.kind,id:options.invalidPublicationReview?'another-device':layer.id,beforeRevision:layer.revision-1,afterRevision:layer.revision,omittedFields:2,
    ...(layer.kind==='group'?{priority:{before:0,after:layer.priority}}:{}),
    fields:[
     {section:'network/dnsStrategy',permission:false,before:'prefer_ipv4',after:'ipv4_only'},
     {section:'graph/profiles',permission:false,before:'redacted',after:'redacted'},
    ],
   }]};
  }
  configurationJobs.set(id,options.previewUnsupported?{id,state:'rejected',error:'unsupported'}:{id,state:options.previewConflict?'rejected':'ready',error:options.previewConflict?'configuration_conflict':'',result});operations.set(id,{raw,value});send(200,value);break;
 }
 case 'configuration.publish':{
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const ready=[...configurationJobs.values()].find(j=>j.result?.previewId===p.previewId&&j.result.ticket===p.ticket);
  if(!ready||ready.state!=='ready'||ready.result.preview.expiresAtMs<=Date.now()){send(403,{});break;}
  const id=body.requestId,value={id,state:options.failPublish?'published':'queued'};
  const {draftHash,recipients}=ready.result.preview;
  const heads=recipients.map(({device,baseRevision})=>({device,revision:baseRevision+1,hash:draftHash}));
  if(options.badRolloutReceipt)heads[heads.length-1].hash='0'.repeat(64);
  configurationJobs.set(id,{id,state:'published',result:{heads}});operations.set(id,{raw,value});
  if(options.failPublish){options.failPublish=false;send(503,{});}else send(200,value);break;
 }
 case 'configuration.request.get':{const job=configurationJobs.get(p.id);send(job?200:403,job||{});break;}
 case 'configuration.inventory.get':{
  if(['device-unassigned','device-no-policy','device-summary-only'].includes(p.id)){
   const policyRevision=p.id==='device-no-policy'?0:3;
   send(200,{device:p.id,owner:'synthetic-user',state:'unassigned',revision:0,hash:'',policyRevision,
    ...(p.id==='device-unassigned'?{issuedSettings:{revision:3,algorithmRevision:'m1-local-v1',outbounds:[{type:'direct',tag:'direct'}],routeFinal:'direct'}}:{}),
    publicationSource:policyRevision?'unlinked':'not_issued',mode:'',approvalUntilMs:0,layers:[],activation:{state:policyRevision?'awaiting_report':'not_issued',activePolicyRevision:0}});break;
  }
  if(!['device-a','device-expired','device-mismatch',...(options.runtimeSecondDevice?['device-b']:[])].includes(p.id)){send(403,{});break;}
  const origin={kind:'template',layerId:'template-a',revision:2};
  send(200,{device:p.id==='device-mismatch'?'other-device':p.id,owner:'synthetic-user',state:p.id==='device-expired'?'expired':'assigned',revision:7,hash:'a'.repeat(64),policyRevision:23,publicationSource:p.id==='device-expired'||options.remoteChanged?'different_revision':'matches_desired',mode:'wifi',approvalUntilMs:1800003600000,
   ...(p.id==='device-a'?{issuedSettings:{revision:23,algorithmRevision:'m4-confirmed-v1',outbounds:[{type:'selector',tag:'selected'}]}}:{}),
   ...(p.id!=='device-expired'&&p.includeReportExpiry===true?{reportTiming:{observedAtMs:1800000000000,validUntilMs:1800003600000}}:{}),
   activation:{state:p.id==='device-expired'?'historical':'reported',policyRevision:p.id==='device-expired'?22:23,outcome:'rolled_back',activePolicyRevision:21,receivedAtMs:1800000000000},
   ...(options.supportRouteDiagnosticActions===true&&p.id!=='device-expired'?{activation:{state:'reported',policyRevision:23,outcome:'committed',activePolicyRevision:23,receivedAtMs:Date.now()-1000}}:{}),
   ...(options.remoteChanged?{revision:8,hash:'d'.repeat(64)}:{}),
   layers:[{id:'template-a',kind:'template',priority:0,revision:2,changes:[],permissions:null},...(options.remoteChanged?[{id:p.id,kind:'device',priority:0,revision:1,changes:[{path:'/network/dnsStrategy',operation:'set',value:'ipv6_only'}],permissions:[]}]:[])],
   effective:{document:{note:'<img src=x onerror="window.injected=true">'},fields:{'/network/dnsStrategy':origin},restrictions:[{permission:{path:'/network/dnsStrategy',mode:'choice',choices:['prefer_ipv4','ipv4_only']},origin}]}});break;
 }
 case 'source.list':send(200,{sources:[...sources.values()],next:p.after?'':'source-a'});break;
 case 'resource.get':{
  const providers={
   'panel-a':['panel.remnawave','3.4',true,'unknown'],
   'panel-b':['panel.remnawave','3.4',false,'disabled'],
   'future-a':['panel.3x-ui','',false,'not_implemented'],
  };
  if(!Object.hasOwn(providers,p.id)){send(403,{});break;}
  const [providerType,apiVersion,enabled,state]=providers[p.id];
  send(200,{resource:resourceEdits.get(p.id)||{id:p.id,name:'Synthetic '+p.id,providerType,apiVersion,enabled,state,revision:3,lastSync:0},
   impact:{sources:2,hash:resourceImpact}});break;
 }
 case 'resource.put':{
  const prior=operations.get(body.requestId);
  if(prior){send(prior.raw===raw?200:409,prior.value);break;}
  const edit=p.resource;
  if(!edit||edit.id!=='panel-a'||edit.providerType!=='panel.remnawave'||p.secret.operation!=='keep'||Object.keys(p.secret).length!==1){send(403,{});break;}
  if(p.impactHash!==resourceImpact||edit.revision!==(resourceEdits.get(edit.id)?.revision||3)){send(409,{});break;}
  if(options.providerReauth&&!freshAssurance){send(403,{code:'catalog_reauthentication_required'});break;}
  const value={...edit,revision:edit.revision+1,state:edit.enabled?'unknown':'disabled',lastSync:0};
  resourceEdits.set(edit.id,value);operations.set(body.requestId,{raw,value});
  if(options.providerLostReply){options.providerLostReply=false;send(503,{});}else send(200,value);
  break;
 }
 case 'source.get':{const source=sources.get(p.id);send(source?200:403,source?{...source,routeDependencies:{profileIds:[],incomplete:false,publishedReferences:0,layerReferences:0,impactHash:Buffer.alloc(32,0).toString('base64url')}}:{});break;}
 case 'source.shares.get':{
  if(!sources.has(p.id)){send(403,{});break;}
  send(200,shares.get(p.id)||{revision:0,recipients:[]});break;
 }
 case 'source.shares.put':{
  const prior=operations.get(body.requestId);
  if(prior){send(prior.raw===raw?200:409,prior.value);break;}
  const source=sources.get(p.id),current=shares.get(p.id)||{revision:0};
  if(source?.revision!==p.revision||p.shares.revision!==current.revision){send(409,{});break;}
  const value={revision:current.revision+1,recipients:p.shares.recipients};shares.set(p.id,value);operations.set(body.requestId,{raw,value});
  if(options.sharesFailOnce){options.sharesFailOnce=false;send(503,{});}else send(200,value);
  break;
 }
 case 'source.put':{
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const source=p.source,current=sources.get(source.id);
  if((current?.revision||0)!==source.revision){send(409,{});break;}
  if(!source.name||!source.owner||!source.networkModes.length||!['keep','replace','delete'].includes(p.secret.operation)||p.secret.operation==='replace'&&!p.secret.value?.url){send(400,{});break;}
  const value={...source,revision:source.revision+1,state:source.enabled?'pending':'disabled'};sources.set(value.id,value);operations.set(body.requestId,{raw,value});
  for(const job of jobs.values())if(job.sourceId===value.id&&['queued','running'].includes(job.phase))job.phase='cancelled';
  if(failSave){failSave=false;send(503,{});}else send(200,value);break;
 }
 case 'source.sync':{
  const old=operations.get(body.requestId);
  if(old){send(old.raw===raw?200:409,old.value);break;}
  const source=sources.get(p.id);
  if(!source||source.revision!==p.revision){send(409,{});break;}
  const value={id:'refresh-'+(jobs.size+1),phase:'queued',sourceId:p.id,sourceRevision:p.revision,
   kind:source.mode==='server'?'fetch':source.mode,attempts:0,reason:''};
  if(options.syncConflictOnce){
   options.syncConflictOnce=false;
   jobs.set('scheduled-job',{...value,id:'scheduled-job',phase:'running',attempts:1});
  }
  if([...jobs.values()].some(job=>job.sourceId===p.id&&['queued','running'].includes(job.phase))){send(409,{});break;}
  jobs.set(value.id,value);operations.set(body.requestId,{raw,value});
  if(options.syncFailOnce){options.syncFailOnce=false;send(503,{});}
  else if(options.syncWrongReceiptOnce){options.syncWrongReceiptOnce=false;send(200,{...value,sourceId:'source-b'});}
  else send(200,value);
  break;
 }
 case 'source.import':{
  const old=operations.get(body.requestId);if(old){send(old.raw===raw?200:409,old.value);break;}
  const source=sources.get(p.id);
  if(source?.mode!=='manual'||source.revision!==p.revision||Buffer.from(p.data,'base64').toString()!=='http://proxy.example.invalid:443'){send(400,{});break;}
  const value={id:'synthetic-import-job',phase:'queued',sourceId:p.id,sourceRevision:p.revision,kind:'manual',attempts:0,reason:''};
  jobs.set(value.id,value);operations.set(body.requestId,{raw,value});
  if(options.importFailOnce){options.importFailOnce=false;send(503,{});}else send(200,value);
  break;
 }
 case 'job.get':{
  const job=jobs.get(p.id);
  if(!job){send(403,{});break;}
  if(job.phase==='queued'&&options.syncRunningOnce){
   options.syncRunningOnce=false;Object.assign(job,{phase:'running',attempts:1});
  }else if(['queued','running'].includes(job.phase))Object.assign(job,{phase:'succeeded',attempts:1});
  send(200,{job,leaseExpiresAt:job.phase==='running'?1800000060:0,observedAt:1800000020});break;
 }
 case 'job.list':{
  if(!sources.has(p.sourceId)||!['','job-19'].includes(p.after)){send(403,{});break;}
  if(options.refreshScenario){
   const rows=[...jobs.values()].filter(job=>job.sourceId===p.sourceId).reverse()
    .map(job=>({job,createdAt:1800000000,updatedAt:1800000020,nextAttemptAt:0}));
   send(200,{sourceId:p.sourceId,jobs:rows,next:'',observedAt:1800000020});break;
  }
  const rows=Array.from({length:p.after?1:20},(_,i)=>({job:{
   id:p.after?'job-20':`job-${i}`,sourceId:p.sourceId,sourceRevision:1,kind:'fetch',phase:p.after?'dead_letter':i===0?'queued':'succeeded',
   attempts:1,reason:p.after?'deadline_or_retry_limit':i===0?'subscription_fetch_unavailable':'',
   ignored:'synthetic-untrusted-data'
  },createdAt:1800000000,updatedAt:1800000020,nextAttemptAt:!p.after&&i===0?1800000060:0}));
  send(200,{sourceId:p.sourceId,jobs:rows,next:p.after?'':'job-19',observedAt:1800000020});break;
 }
 case 'source.snapshot':send(200,{snapshot:{id:'snapshot-a',observedAt:1800000000,validUntil:1800003600},profiles:[{id:'profile-a',name:'Synthetic proxy',kind:'http'}]});break;
 case 'configuration.draft.get':{const d=drafts.get(p.id);send(d?200:403,d||{});break;}
 case 'configuration.draft.put':{
  const old=operations.get(body.requestId);
  if(old){send(old.raw===raw?200:409,old.value);break;}
  const current=drafts.get(p.draft.id),draft=p.draft;
  if((current?.revision||0)!==draft.revision){send(409,{});break;}
  if(draft.savedAt!==0||draft.plan?.schemaVersion!==1||!draft.plan?.graph||!draft.plan?.network||!draft.plan?.activation){send(400,{});break;}
  const value={...draft,revision:draft.revision+1,savedAt:1800000000};drafts.set(value.id,value);operations.set(body.requestId,{raw,value});
  if(failSave){failSave=false;send(503,{});}else send(200,value);break;
 }
 default:send(400,{});
 }
});server.listen(17851,'127.0.0.1');
