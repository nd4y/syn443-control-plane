// A review aid only. Server preview/publication repeats live ACL, inheritance,
// source and revision checks; this function grants no publication authority.
function canonical(value){
 if(value===undefined)return 'absent';
 if(value===null||typeof value!=='object')return 'json:'+JSON.stringify(value);
 if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
 return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
}
export const equal=(a,b)=>canonical(a)===canonical(b);
const clone=value=>value===undefined?undefined:structuredClone(value);
const own=(layer,device)=>layer.id===device&&['device','local'].includes(layer.kind);
function indexed(items){
 const map=new Map();if(items!=null&&!Array.isArray(items))throw Error('invalid');
 for(const item of items||[]){if(!item||typeof item.path!=='string'||map.has(item.path))throw Error('invalid');map.set(item.path,item);}
 return map;
}
function portable(layer){
 if(!layer)return undefined;
 if(Object.keys(layer).some(k=>!['id','kind','priority','revision','changes','permissions'].includes(k))||layer.priority!==0||!Number.isSafeInteger(layer.revision)||layer.revision<1)throw Error('invalid');
 return {id:layer.id,kind:layer.kind,priority:layer.priority,changes:layer.changes||[],permissions:layer.permissions||[]};
}
function parentLayers(layers,device){return layers.filter(l=>!own(l,device)).sort((a,b)=>(a.kind+'/'+a.id).localeCompare(b.kind+'/'+b.id));}

export function mergeDeviceProposal(base,current,proposal,choices={}){
 const bundle=proposal?.bundles?.[0],device=proposal?.targetId;
 if(proposal?.targetKind!=='device'||proposal.bundles.length!==1||!bundle||bundle.device!==device||base?.device!==device||current?.device!==device||base.owner!==current.owner||current.historical||base.revision!==bundle.baseRevision||base.hash!==bundle.baseHash||current.revision<base.revision||!Array.isArray(base.layers)||!Array.isArray(current.layers)||!Array.isArray(bundle.layers)||!equal(parentLayers(base.layers,device),parentLayers(bundle.layers,device)))throw Error('invalid');
 const conflicts=[];
 function pick(path,b,l,r){
  if(equal(l,b))return clone(r);
  if(equal(r,b)||equal(l,r))return clone(l);
  const choice=Object.hasOwn(choices,path)?choices[path]:'';
  if(choice&&!['local','remote'].includes(choice))throw Error('invalid');
  conflicts.push({path,base:clone(b),local:clone(l),remote:clone(r),choice});
  return clone(choice==='local'?l:r);
 }
 function records(path,b,l,r){
  const bm=indexed(b),lm=indexed(l),rm=indexed(r),out=[];
  for(const key of [...new Set([...bm.keys(),...lm.keys(),...rm.keys()])].sort()){
   const value=pick(path+key,bm.get(key),lm.get(key),rm.get(key));if(value!==undefined)out.push(value);
  }
  return out;
 }
 const targetLayers=[];
 for(const kind of ['device','local']){
  const get=layers=>{const found=layers.filter(l=>l.kind===kind&&l.id===device);if(found.length>1)throw Error('invalid');return found[0];};
  const b=get(base.layers),l=get(bundle.layers),r=get(current.layers),bp=portable(b),lp=portable(l),rp=portable(r);
  let value;
  if(l&&r){
   value={id:device,kind,priority:0,changes:records(kind+'/changes',bp?.changes,lp.changes,rp.changes),permissions:records(kind+'/permissions',bp?.permissions,lp.permissions,rp.permissions)};
  }else value=pick(kind,bp,lp,rp);
  if(value===undefined)continue;
  const paths=value.changes.map(c=>c.path);
  if(paths.some((p,i)=>paths.some((q,j)=>i!==j&&(p===q||p.startsWith(q+'/')))))throw Error('overlap');
  const unchanged=equal(value,rp),revision=unchanged?r.revision:(r?.revision||0)+1;
  if(!Number.isSafeInteger(revision)||revision>Number.MAX_SAFE_INTEGER)throw Error('invalid');
  // Preserve exact immutable null/empty representation when reusing a head.
  targetLayers.push(unchanged?clone(r):{...value,revision});
 }
 const next=structuredClone(proposal);
 next.mode=pick('mode',base.mode,proposal.mode,current.mode);
 next.approvalUntilMs=pick('approvalUntilMs',base.approvalUntilMs,proposal.approvalUntilMs,current.approvalUntilMs);
 next.bundles=[{device,baseRevision:current.revision,baseHash:current.hash,layers:[...clone(parentLayers(current.layers,device)),...targetLayers]}];
 return {proposal:next,conflicts,ready:conflicts.every(c=>!!c.choice)};
}

const bodyHash=/^[a-f0-9]{64}$/;
const deviceModes=['home_wifi','wifi','cellular_restricted','cellular'];

function originalDeviceLayer(layers,device){
 const matches=layers.filter(layer=>layer.kind==='device');
 if(matches.length>1||matches.some(layer=>layer.id!==device))throw Error('invalid');
 const layer=matches[0];
 if(layer){
  const fields=portable(layer);
  if(!Array.isArray(fields.changes)||!Array.isArray(fields.permissions))throw Error('invalid');
 }
 return layer;
}

// Build a draft from scoped history on the current assignment. Do not copy
// the previous deadline, change device restrictions, or rewrite a shared head.
export function prepareDeviceRestore(head,previous,now){
 if(head?.historical!==true||previous?.historical!==true||typeof head.device!=='string'||!head.device||
    typeof head.owner!=='string'||!head.owner||head.device!==previous.device||head.owner!==previous.owner||
    !Number.isSafeInteger(head.revision)||head.revision<2||head.currentRevision!==head.revision||
    previous.currentRevision!==head.revision||previous.revision!==head.revision-1||
    head.previous?.revision!==previous.revision||head.previous.hash!==previous.hash||
    !bodyHash.test(head.hash)||!bodyHash.test(previous.hash)||head.state!=='assigned'||
    !['assigned','expired'].includes(previous.state)||head.mode!==previous.mode||!deviceModes.includes(head.mode)||
    !Number.isSafeInteger(now)||!Number.isSafeInteger(head.approvalUntilMs)||head.approvalUntilMs<=now||
    !Array.isArray(head.layers)||!Array.isArray(previous.layers)||head.layers.length>20||previous.layers.length>20)return null;

 const layers=clone(head.layers);
 const other=items=>items.filter(layer=>!['device','template'].includes(layer.kind));
 const templates=items=>items.filter(layer=>layer.kind==='template');
 try{
  if(!equal(other(layers),other(previous.layers)))return null;
  const currentTemplates=templates(layers),priorTemplates=templates(previous.layers);
  const templateChanged=!equal(currentTemplates,priorTemplates);
  if(templateChanged){
   if(currentTemplates.length!==1||priorTemplates.length!==1||
      currentTemplates[0].id===priorTemplates[0].id)return null;
   layers[layers.indexOf(currentTemplates[0])]=clone(priorTemplates[0]);
  }

  const active=originalDeviceLayer(layers,head.device);
  const prior=originalDeviceLayer(previous.layers,head.device);
  if((prior&&!active)||!equal(active?.permissions??[],prior?.permissions??[]))return null;
  const activeChanges=active?.changes??[],priorChanges=prior?.changes??[];
  const deviceChanged=!equal(activeChanges,priorChanges);
  if(!templateChanged&&!deviceChanged)return null;
  const program=view=>view.effective?.document?.network?.routeFailover?.decisionProgram;
  if(deviceChanged&&!equal(program(head),program(previous)))return null;
  if(deviceChanged){
   if(active.revision>=Number.MAX_SAFE_INTEGER)return null;
   active.revision++;
   active.changes=clone(priorChanges);
  }
  return layers;
 }catch{
  return null;
 }
}

const programPath='/network/routeFailover/decisionProgram';
const isObject=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
function decisionProgram(failover){
 const value=failover?.decisionProgram;
 if(failover?.networkMode!=='wifi'||failover.intent!=='INTERNAL'||failover.decisionRevision!=='m4-confirmed-v1'||
    typeof failover.selector!=='string'||!failover.selector||!isObject(value)||
    Object.keys(value).sort().join(',')!=='confirmations,minSwitchIntervalMs,revision'||
    !Number.isSafeInteger(value.revision)||value.revision<1||
    !Number.isInteger(value.confirmations)||value.confirmations<3||value.confirmations>6||
    !Number.isInteger(value.minSwitchIntervalMs)||value.minSwitchIntervalMs<60000||value.minSwitchIntervalMs>300000)return null;
 return value;
}

export function prepareDecisionRollback(head,previous,now){
 if(head?.historical!==true||previous?.historical!==true||head.device!==previous.device||head.owner!==previous.owner||
    !Number.isSafeInteger(head.revision)||head.revision<2||head.currentRevision!==head.revision||previous.currentRevision!==head.revision||
    previous.revision!==head.revision-1||head.previous?.revision!==previous.revision||head.previous.hash!==previous.hash||
    !/^[0-9a-f]{64}$/.test(head.hash)||!/^[0-9a-f]{64}$/.test(previous.hash)||
    head.state!=='assigned'||head.mode!==previous.mode||!['home_wifi','wifi'].includes(head.mode)||
    !Number.isSafeInteger(head.approvalUntilMs)||head.approvalUntilMs<=now||
    !Array.isArray(head.layers)||head.layers.some(layer=>layer?.kind==='local'))return null;
 const currentRoute=head.effective?.document?.network?.routeFailover;
 const priorRoute=previous.effective?.document?.network?.routeFailover;
 const current=decisionProgram(currentRoute),prior=decisionProgram(priorRoute);
 if(!current||!prior||currentRoute.selector!==priorRoute.selector||current.revision>=Number.MAX_SAFE_INTEGER||
    (current.confirmations===prior.confirmations&&current.minSwitchIntervalMs===prior.minSwitchIntervalMs))return null;

 const layers=clone(head.layers);
 const matching=layers.filter(layer=>layer?.kind==='device');
 if(matching.length>1||matching.some(layer=>layer.id!==head.device))return null;
 let device=matching[0];
 if(device){
  if(!Number.isSafeInteger(device.revision)||device.revision<1||device.revision>=Number.MAX_SAFE_INTEGER||
     device.changes!=null&&!Array.isArray(device.changes))return null;
  device.changes??=[];
  device.revision++;
 }else{
  if(layers.length>=20)return null;
  device={kind:'device',id:head.device,priority:0,revision:1,changes:[],permissions:[]};
  layers.push(device);
 }
 const program={revision:current.revision+1,confirmations:prior.confirmations,minSwitchIntervalMs:prior.minSwitchIntervalMs};
 const ancestor=device.changes.find(change=>programPath.startsWith(change.path+'/'));
 if(ancestor){
  if(ancestor.operation!=='set')return null;
  const fields=programPath.slice(ancestor.path.length+1).split('/');
  const last=fields.pop();
  let holder=ancestor.value;
  for(const field of fields){
   if(!isObject(holder)||!Object.hasOwn(holder,field))return null;
   holder=holder[field];
  }
  if(!isObject(holder)||!Object.hasOwn(holder,last))return null;
  holder[last]=program;
 }else{
  device.changes=device.changes.filter(change=>change.path!==programPath&&!change.path.startsWith(programPath+'/'));
  if(device.changes.length>=256)return null;
  device.changes.push({path:programPath,operation:'set',value:program});
 }
 return layers.reduce((total,layer)=>total+(layer.changes?.length??0),0)<=512?layers:null;
}
