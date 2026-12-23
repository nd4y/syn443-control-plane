import {decodeVideoPoster,readVideoPoster} from './support-video.js';

const PREVIEW_BYTES=1024*1024,PREVIEW_CANVAS_EDGE=1024,PREVIEW_SEGMENTS=128,JPEG_SOURCE_EDGE=1600;

function staticPngPreview(bytes){
 const error=()=>Error('preview');
 if(bytes.length<45||bytes.length>PREVIEW_BYTES)throw error();
 const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 if(view.getUint32(0)!==0x89504e47||view.getUint32(4)!==0x0d0a1a0a||
    view.getUint32(8)!==13||view.getUint32(12)!==0x49484452)throw error();
 const width=view.getUint32(16),height=view.getUint32(20);
 if(!width||!height||width>PREVIEW_CANVAS_EDGE||height>PREVIEW_CANVAS_EDGE)throw error();
 const chunks=[bytes.subarray(0,8)];
 let dataFound=false,count=0;
 for(let offset=8;offset<bytes.length;){
  if(bytes.length-offset<12||++count>PREVIEW_SEGMENTS)throw error();
  const length=view.getUint32(offset),type=view.getUint32(offset+4),next=offset+12+length;
  if(next>bytes.length)throw error();
  switch(type){
   case 0x49484452: // IHDR
    if(offset!==8||length!==13)throw error();
    break;
   case 0x504c5445: // PLTE
   case 0x74524e53: // tRNS
    break;
   case 0x49444154: // IDAT
    dataFound=true;
    break;
   case 0x49454e44: // IEND
    if(length!==0||next!==bytes.length||!dataFound)throw error();
    chunks.push(bytes.subarray(offset,next));
    return {blob:new Blob(chunks,{type:'image/png'}),width,height};
   case 0x6163544c: // acTL
   case 0x6663544c: // fcTL
   case 0x66644154: // fdAT
    throw error();
   default:
    if((bytes[offset+4]&0x20)===0)throw error();
    // Ancillary metadata is unnecessary for rendering this temporary raster.
    offset=next;
    continue;
  }
  chunks.push(bytes.subarray(offset,next));
  offset=next;
 }
 throw error();
}

function baselineJpegPreview(bytes){
 const error=()=>Error('preview');
 if(bytes.length<45||bytes.length>PREVIEW_BYTES||bytes[0]!==0xff||bytes[1]!==0xd8)throw error();
 const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 const segments=[bytes.subarray(0,2)];
 let frame,count=0;
 for(let offset=2;offset<bytes.length;){
  if(bytes[offset]!==0xff||++count>PREVIEW_SEGMENTS)throw error();
  const start=offset;
  while(bytes[offset]===0xff)offset++;
  const marker=bytes[offset++];
  if(offset+2>bytes.length)throw error();
  const length=view.getUint16(offset),end=offset+length;
  if(length<2||end>bytes.length)throw error();
  if(marker>=0xe0&&marker<=0xef||marker===0xfe){
   // Omit application metadata (including EXIF and color profiles) and comments.
   offset=end;
   continue;
  }
  if(marker===0xc0){ // Baseline sequential frame.
   if(frame||length<8||bytes[offset+2]!==8)throw error();
   const height=view.getUint16(offset+3),width=view.getUint16(offset+5),components=bytes[offset+7];
   if(components!==1&&components!==3||length!==8+3*components||
      !width||!height||width>JPEG_SOURCE_EDGE||height>JPEG_SOURCE_EDGE)throw error();
   frame={width,height,components};
  }else if(marker===0xda){ // One complete interleaved scan.
   if(!frame||length!==6+2*frame.components||bytes[offset+2]!==frame.components||
      bytes[end-3]!==0||bytes[end-2]!==63||bytes[end-1]!==0)throw error();
   for(let position=end;position<bytes.length;position++){
    if(bytes[position]!==0xff)continue;
    while(bytes[position+1]===0xff)position++;
    const scanMarker=bytes[++position];
    if(scanMarker===0||scanMarker>=0xd0&&scanMarker<=0xd7)continue;
    if(scanMarker!==0xd9||position!==bytes.length-1)throw error();
    segments.push(bytes.subarray(start));
    return {blob:new Blob(segments,{type:'image/jpeg'}),width:frame.width,height:frame.height};
   }
   throw error();
  }else if(marker!==0xdb&&marker!==0xc4&&marker!==0xdd){
   throw error();
  }
  segments.push(bytes.subarray(start,end));
  offset=end;
 }
 throw error();
}

// One controller for standalone and PatternFly support surfaces. Server checks
// remain authoritative; visibility and retry state grant no permissions.
export function mountSupportChat({prefix='',embedded=false,visible=()=>!document.hidden}={}) {
const $=id=>document.getElementById(prefix+id);
const MAX=25*1024*1024,CHUNK=256*1024;
const actions=new Set(['self','inbox','incident/lookup','messages','send','read','uploads/begin','uploads/part','uploads/status','uploads/complete','uploads/cancel','download']);
const wireId=/^[0-9a-f]{32}$/;
const fileTypes=new Set(['application/pdf','application/zip','text/plain','image/jpeg','image/png','image/webp','video/mp4']);
function confirmsMessage(receipt, draft, uploaded) {
 if(!receipt || typeof receipt.id!=='string' || !wireId.test(receipt.id) ||
    receipt.conversation!==draft.conversation || receipt.clientId!==draft.clientId || receipt.text!==draft.text ||
    !Number.isSafeInteger(receipt.sequence) || receipt.sequence<1 ||
    !Array.isArray(receipt.attachments) || receipt.attachments.length!==uploaded.size) return false;
 const remaining=new Map(uploaded);
 for(const file of receipt.attachments) {
  const expected=remaining.get(file?.id);
  if(!expected || ['name','mime','kind','size','sha256'].some(field=>file[field]!==expected[field])) return false;
  remaining.delete(file.id);
 }
 return remaining.size===0;
}
let preparedURL='',preparedTimer=null;
function releasePrepared(){if(preparedTimer)clearTimeout(preparedTimer);preparedTimer=null;if(preparedURL)URL.revokeObjectURL(preparedURL);preparedURL='';$('download-ready').replaceChildren();}
const previewRegion=document.createElement('div');
previewRegion.id=prefix+'attachment-preview';
previewRegion.className='chat-attachment-preview';
previewRegion.setAttribute('role','region');
previewRegion.setAttribute('aria-label','Предпросмотр вложения');
previewRegion.hidden=true;
$('download-ready').after(previewRegion);
let previewGeneration=0,previewAbort=null;
function releasePreview(){
 previewGeneration++;
 previewAbort?.abort();previewAbort=null;
 const canvas=previewRegion.querySelector('canvas');
 if(canvas){canvas.width=0;canvas.height=0;}
 previewRegion.replaceChildren();previewRegion.hidden=true;
}
let viewer='',confirmedRead=0;
let authenticated=false,chatContext='',thread='',messages=[],inbox=[],pending=null,busy=false,epoch=0,nextPoll=0;
let composing=false,uploadOwner=null;
let historyPage=null,olderEnd=false,newerEnd=false,inboxPage=null,moreInbox=false,inboxEnd=null;
let workEpoch=null,authorityRequired=false,failures=0,manualAt=0,destroyed=false;
// A manual refresh can advance a failed poll, but cannot shorten a server
// limit. Keep this deadline across navigation, offline events and suspension.
let rateUntil=0;
const rateLimited=()=>performance.now()<rateUntil;
const failureDelay=()=>Math.min(60000*2**failures,300000);
function limitRequests(response){
 const raw=response.headers.get('Retry-After');
 const delay=/^\d+$/.test(raw)?Number(raw)*1000:0;
 rateUntil=performance.now()+Math.max(failureDelay(),Number.isSafeInteger(delay)?delay:0);
}
function reportRate(){
 status((pending?'Отправка не подтверждена. ':'')+'Слишком много запросов. Повторите позже.');
}
const requests=new Set();
const networkAvailable=()=>navigator.onLine!==false;
const id=()=>crypto.randomUUID().replaceAll('-','');
const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
const hash=async bytes=>hex(await crypto.subtle.digest('SHA-256',bytes));
function base64(bytes){let value='';for(let i=0;i<bytes.length;i+=8192)value+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(value);}
function unbase64(value){if(typeof value!=='string'||value.length>349528)throw Error('invalid');return Uint8Array.from(atob(value),c=>c.charCodeAt(0));}
function status(text){$('status').textContent=text;}
function reportOffline(){
 if(authorityRequired||!visible())return;
 const message=pending?'Нет сети. Отправка не подтверждена.':
  thread?'Нет сети. Черновик можно редактировать.':'Нет сети. Чат проверит связь после подключения.';
 if($('status').textContent!==message)status(message);
}
function resetHistory(){confirmedRead=0;messages=[];historyPage=null;olderEnd=false;newerEnd=false;}
const refPattern=/^SYN-[0-9a-f]{12}$/;
let lookupChange=0;
function clearLookup(clearField=false){
 lookupChange++;
 if(clearField)$('incident-ref').value='';
 $('incident-result').textContent='';
 $('incident-result').hidden=true;
}
function forget(){clearLookup(true);if(embedded)$('empty').hidden=true;releasePrepared();releasePreview();epoch++;viewer='';authenticated=false;chatContext='';thread='';resetHistory();inbox=[];inboxPage=null;inboxEnd=null;moreInbox=false;pending=null;composing=false;$('text').value='';$('file').value='';$('attachment').textContent='';$('messages').replaceChildren();$('inbox').replaceChildren();$('thread-title').textContent='Выберите диалог';}
function canRemoveFiles(){
 return !!(authenticated&&thread&&$('file').files.length&&!pending?.dispatched&&
  (!busy||pending&&uploadOwner===pending&&workEpoch===epoch));
}
function controls(){
 const offline=!networkAvailable(),blocked=offline||rateLimited();
 $('incident-find').disabled=blocked||!authenticated||busy||!refPattern.test($('incident-ref').value);

 if(embedded)$('retry').disabled=blocked||busy||Date.now()<manualAt;
 for(const name of ['text','file','send'])$(name).disabled=!authenticated||!thread||busy||!!pending&&name!=='send';
 $('send').disabled||=blocked||composing||!pending&&!$('text').value.trim()&&!$('file').files.length;
 const cancel=$('cancel-files');
 cancel.hidden=!$('file').files.length||!!pending?.dispatched;
 cancel.disabled=!canRemoveFiles();
 cancel.textContent=pending?'Отменить загрузку':'Убрать файлы';
 $('discard').disabled=busy||!pending;$('login').disabled=offline||authenticated||busy;$('logout').disabled=offline||!authenticated||busy;
 $('older').disabled=blocked||busy||!messages.length||olderEnd;
 $('newer').hidden=$('latest').hidden=!historyPage;
 $('newer').disabled=blocked||busy||!messages.length||newerEnd;$('latest').disabled=blocked||busy;
 $('more').disabled=blocked||!authenticated||busy||!moreInbox;
 $('inbox-first').hidden=!inboxPage;$('inbox-first').disabled=blocked||busy;
}
async function request(path,body={},timeout=25000){
 if(destroyed||workEpoch!==epoch||!visible())throw Error('stale');
 if(!networkAvailable())throw Error('offline');
 if(rateLimited()&&path.startsWith('/chat/'))throw Error('rate');
 const current=epoch,controller=new AbortController();requests.add(controller);
 const timer=setTimeout(()=>controller.abort(),timeout);
 try{
 const headers={'Content-Type':'application/json','X-Syn443-CSRF':'1'};
 if(path.startsWith('/chat/')){
  if(!chatContext){forget();throw Error('auth');}
  headers['X-Syn443-Chat-Context']=chatContext;
 }
 const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers,body:JSON.stringify(body),signal:controller.signal});
 if(current!==epoch)throw Error('stale');
 if(response.status===401){forget();controls();throw Error('auth');}
 if(response.status===403){forget();controls();throw Error('denied');}
 if(response.status===429){limitRequests(response);throw Error('rate');}
 if(!response.ok)throw Error(response.status===403?'denied':'unavailable');
 const reader=response.body.getReader(),chunks=[];let count=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;count+=value.byteLength;if(count>524288)throw Error('invalid');chunks.push(value);}}
 finally{await reader.cancel();}
 const bytes=new Uint8Array(count);let at=0;for(const chunk of chunks){bytes.set(chunk,at);at+=chunk.length;}
 if(current!==epoch||workEpoch!==epoch)throw Error('stale');
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 }finally{clearTimeout(timer);requests.delete(controller);}
}
const api=(action,body,timeout)=>{if(!actions.has(action))throw Error('invalid');return request('/chat/'+action,body,timeout);};
async function work(fn,{account=false}={}){
 if(busy||destroyed||!visible())return;
 if(!networkAvailable()){reportOffline();controls();return;}
 if(!account&&rateLimited()){reportRate();controls();return;}
 const started=epoch;busy=true;workEpoch=started;controls();
 try{await fn();if(started===epoch){failures=0;nextPoll=Date.now()+10000;}}
 catch(e){if(started!==epoch&&e.message!=='auth'&&e.message!=='denied')return;
  if(e.message==='auth'||e.message==='denied'){authorityRequired=true;nextPoll=Infinity;}
  else if(e.message==='offline'||!networkAvailable()){reportOffline();return;}
  else{nextPoll=Math.max(nextPoll,Date.now()+failureDelay());failures=Math.min(failures+1,4);}
  if(e.message==='rate'){reportRate();return;}
  status(e.message==='auth'?'Войдите снова.':e.message==='denied'?'Доступ к чату не разрешён.':'Не удалось завершить операцию. Можно повторить.');
 }finally{busy=false;workEpoch=null;$('progress').hidden=true;if(started!==epoch&&!authenticated)forget();controls();}
}
async function openConversation(row){
 if(pending||$('text').value.trim()||$('file').files.length){status('Сначала отправьте или удалите текущий черновик.');return;}
 if(thread!==row.id){
  releasePrepared();
  releasePreview();
  resetHistory();
  $('messages').replaceChildren();
  $('text').value='';
  $('file').value='';
  $('attachment').textContent='';
  composing=false;
  thread=row.id;
 }
 $('thread-title').textContent='Диалог '+row.owner.slice(0,10);
 status('Загрузка переписки…');
 await refresh();
 status('На связи.');
}
function renderInbox(){if(embedded)$('empty').hidden=inbox.length>0;const list=$('inbox');list.replaceChildren();for(const row of inbox){const li=document.createElement('li'),button=document.createElement('button');if(embedded)button.className='pf-v6-c-button pf-m-link';button.textContent='Пользователь '+row.owner.slice(0,10)+(row.lastSeq>row.readSeq?' - новые':'');button.onclick=()=>work(()=>openConversation(row));li.append(button);list.append(li);}}
function attachmentButton(label){
 const button=document.createElement('button');
 button.type='button';
 if(embedded)button.className='pf-v6-c-button pf-m-link';
 button.textContent=label;
 return button;
}
function canPreview(file){
 if(!Number.isSafeInteger(file.size)||file.size<45||file.size>PREVIEW_BYTES)return false;
 if(file.mime==='video/mp4')return typeof VideoDecoder==='function'&&typeof EncodedVideoChunk==='function';
 return typeof createImageBitmap==='function'&&(file.mime==='image/png'||file.mime==='image/jpeg');
}
function attachmentName(name){
 if(typeof name!=='string'||!name.trim()||name==='.'||name==='..'||/[\\/\p{Cc}\p{Cf}]/u.test(name)||
    Array.from(name).length>160||new TextEncoder().encode(name).length>255)return 'attachment.bin';
 return name;
}
function renderMessages(peerRead,latest){
 const list=$('messages'),previousTop=list.scrollTop;
 const atEnd=latest||list.scrollHeight-previousTop-list.clientHeight<=1;
 list.replaceChildren();
 for(const msg of messages){
  const li=document.createElement('li');
  li.className='message'+(msg.senderRole==='admin'?' admin':'');
  const role=document.createElement('div');role.className='meta';role.textContent=msg.senderRole==='admin'?'Администратор':'Пользователь';
  const text=document.createElement('div');text.textContent=msg.text;
  li.append(role,text);
  for(const received of msg.attachments){
   const file={...received,name:attachmentName(received.name)};
   const downloadButton=attachmentButton('Скачать: '+file.name+' ('+Math.ceil(file.size/1024)+' КБ)');
   downloadButton.onclick=()=>work(()=>download(file));
   li.append(downloadButton);
   if(canPreview(file)){
    const label=file.mime==='video/mp4'?'Показать первый кадр: ':'Предпросмотр: ';
    const previewButton=attachmentButton(label+file.name);
    previewButton.onclick=()=>work(()=>preview(file,previewButton));
    li.append(previewButton);
   }
  }
  const date=document.createElement('div');date.className='meta';
  const delivered=viewer&&msg.sender===viewer;
  const read=Number.isSafeInteger(peerRead)&&peerRead>=msg.sequence;
  date.textContent=new Date(msg.createdAt*1000).toLocaleString()+(delivered?(read?' - прочитано':' - отправлено'):'');
  li.append(date);list.append(li);
 }
 list.scrollTop=atEnd?list.scrollHeight:previousTop;
}
// A response, an open tab or a scroll position alone does not prove that
// the tail was visible. Hit-test the last row's footer through all scroll
// containers, including the outer PatternFly shell and modal overlays.
function tailDisplayed(){
 if(!visible()||document.hidden||!authenticated||destroyed||workEpoch!==epoch)return false;
 const footer=$('messages').lastElementChild?.lastElementChild;
 if(!footer)return false;
 const rect=footer.getBoundingClientRect();
 if(rect.width<=0||rect.height<=0)return false;
 return footer.contains(document.elementFromPoint(rect.left+rect.width/2,rect.top+rect.height/2));
}
async function refresh(action='poll'){
 if(!thread)return;
 let page=historyPage;
 if(action==='older')page={before:messages[0].sequence,after:0};
 if(action==='newer')page={before:0,after:messages.at(-1).sequence};
 if(action==='latest')page=null;
 const tail=action==='poll'&&!page?messages.at(-1)?.sequence:0;
 const response=await api('messages',{conversation:thread,before:page?.before||0,after:page?.after||tail||0});
 if(!response.messages.length&&(action==='older'||action==='newer')){
  if(action==='older')olderEnd=true;else newerEnd=true;
  return;
 }
 if(action!=='poll'){olderEnd=false;newerEnd=false;}
 historyPage=page;
 const items=new Map(tail?messages.map(m=>[m.id,m]):[]);
 for(const item of response.messages)items.set(item.id,item);
 if(tail&&items.size>200)olderEnd=false;
 messages=[...items.values()].sort((a,b)=>a.sequence-b.sequence).slice(-200);
 if(page?.before&&response.messages.length<20)olderEnd=true;
 if(page?.after)newerEnd=response.messages.length<20;
 renderMessages(response.peerRead,action==='latest');
 const end=messages.at(-1)?.sequence;
 if(!page&&Number.isSafeInteger(end)&&end>confirmedRead&&tailDisplayed()){
  await api('read',{conversation:thread,sequence:end});
  confirmedRead=end;
 }
}
async function loadInbox(action='poll'){
 const page=action==='more'?inbox.at(-1):action==='first'?null:inboxPage;
 const rows=await api('inbox',{before:page?.updatedAt||0,beforeId:page?.id||''});
 if(action==='first')inboxEnd=null;
 if(action==='more'&&!rows.length){inboxEnd=page;moreInbox=false;return;}
 const last=rows.at(-1);
 moreInbox=rows.length===50&&!(last.id===inboxEnd?.id&&last.updatedAt===inboxEnd.updatedAt);
 inboxPage=page?{updatedAt:page.updatedAt,id:page.id}:null;
 inbox=rows;
 renderInbox();
}
async function boot(){
 const session=await request('/session');
 if(session?.authenticated!==true||typeof session.chatContext!=='string'||!/^[a-zA-Z0-9_-]{43}$/.test(session.chatContext)){
  forget();throw Error('denied');
 }
 chatContext=session.chatContext;
 const own=await api('self');if(!own.admin){forget();throw Error('denied');}viewer=typeof own.conversation?.owner==='string'?own.conversation.owner:'';
 authenticated=true;
 await loadInbox();status('Выберите диалог.');}
$('login').onclick=()=>work(async()=>{const result=await request('/login');const url=new URL(result.url);if(url.protocol!=='https:'&&url.hostname!=='127.0.0.1')throw Error('invalid');location.assign(url.href);},{account:true});
$('logout').onclick=()=>work(async()=>{await request('/logout');forget();status('Сессия завершена.');},{account:true});
for(const action of ['older','newer','latest'])$(action).onclick=()=>work(()=>refresh(action));
$('more').onclick=()=>work(()=>loadInbox('more'));
$('inbox-first').onclick=()=>work(()=>loadInbox('first'));
$('incident-ref').oninput=()=>{clearLookup();controls();};
$('incident-form').onsubmit=event=>{
 event.preventDefault();
 const reference=$('incident-ref').value;
 if(!authenticated||busy||!refPattern.test(reference))return;
 clearLookup();
 const generation=lookupChange;
 work(async()=>{
  const result=await api('incident/lookup',{reference});
  if(generation!==lookupChange||reference!==$('incident-ref').value)return;
  if(result?.reference!==reference)throw Error('invalid');
  let text;
  if(result.state==='missing'&&!('report' in result))text='Обращение не найдено.';
  else if(result.state==='ambiguous'&&!('report' in result))text='Номер совпал у нескольких обращений. Уточните диалог у пользователя.';
  else if(result.state==='found'&&typeof result.report?.text==='string'&&
    result.report.text.split('\n',1)[0]==='Обращение '+reference&&[...result.report.text].length<=4096&&
    Number.isSafeInteger(result.report.createdAt)&&result.report.createdAt>0){
   const date=new Date(result.report.createdAt*1000);
   if(!Number.isFinite(date.getTime()))throw Error('invalid');
   text=result.report.text+'\nПолучено '+date.toLocaleString();
  }else throw Error('invalid');
  $('incident-result').textContent=text;
  $('incident-result').hidden=false;
 });
};
$('text').oninput=controls;
const composer=$('text');
function composition(event){composing=event.type==='compositionstart';controls();}
composer.addEventListener('compositionstart',composition);
composer.addEventListener('compositionend',composition);
$('file').onchange=()=>{$('attachment').textContent=Array.from($('file').files).map(f=>f.name+' ('+Math.ceil(f.size/1024)+' КБ)').join(', ');controls();};
const localCancellation='Загрузка остановлена. Удаление файлов на сервере не подтверждено.';
async function releaseUploads(attempt){
 // Cancel only reservations from this unsent attempt. The server independently
 // verifies the current grant and rejects deletion of linked files.
 const deadline=performance.now()+5000;
 let confirmed=!attempt.awaitingBegin;
 for(const item of attempt.files){
  if(!item.upload)continue;
  const remaining=Math.ceil(deadline-performance.now());
  if(remaining<=0){confirmed=false;break;}
  try{
   const reply=await api('uploads/cancel',{upload:item.upload},remaining);
   if(reply?.ok!==true)confirmed=false;
  }catch(error){
   if(['auth','denied','stale','rate','offline'].includes(error.message)||workEpoch!==epoch)throw error;
   confirmed=false;
  }
 }
 if(workEpoch===epoch&&visible())status(confirmed?'Загрузка отменена. Сообщение не отправлено.':localCancellation);
}
$('cancel-files').onclick=()=>{
 if(!canRemoveFiles()||!visible())return;
 const attempt=pending;
 $('file').value='';$('attachment').textContent='';$('progress').hidden=true;
 if(!attempt){status('Вложения убраны.');controls();return;}
 attempt.cancelled=true;pending=null;
 status(localCancellation);
 if(uploadOwner===attempt){
  // work() owns exactly one active transfer. Its catch block finishes cleanup
  // under the original session, even if the aborted fetch returns late.
  for(const controller of requests)controller.abort();
 }else if(networkAvailable()){
  void work(()=>releaseUploads(attempt));
 }
 controls();
};
$('discard').onclick=()=>{pending=null;status('Локальная попытка удалена. Уже доставленное сообщение остаётся у собеседника.');controls();};
$('compose').onsubmit=event=>event.preventDefault();
function draftProblem(text,files){
 if(!text.isWellFormed()||text.includes('\0'))return 'Исправьте недопустимый символ в сообщении.';
 if([...text].length>4096||new TextEncoder().encode(text).length>16384)return 'Сократите сообщение до 4096 символов.';
 if(!text.trim()&&!files.length)return 'Напишите сообщение или добавьте файл.';
 if(files.length>4)return 'Выберите не больше 4 файлов.';
 for(const file of files){
  if(!file.size)return 'Уберите пустой файл или выберите другой.';
  if(file.size>MAX)return 'Размер каждого файла не должен превышать 25 МБ.';
 }
 return '';
}
$('send').onclick=()=>{
 if(composing||$('send').disabled)return;
 const text=$('text').value,files=$('file').files;
 // A local correction must not postpone polling or replace an unconfirmed attempt.
 if(!pending){
  const problem=draftProblem(text,files);
  if(problem){status(problem);return;}
 }
 work(async()=>{
 if(!pending)pending={clientId:id(),conversation:thread,text,files:Array.from(files,file=>({file,clientId:id(),sha256:null}))};
 const attempt=pending,uploaded=new Map();
 const check=()=>{
  if(attempt.cancelled||attempt!==pending||workEpoch!==epoch||!visible()||!authenticated||
     attempt.conversation!==thread)throw Error('stale');
 };
 uploadOwner=attempt;controls();
 try{
  for(const item of attempt.files) {
   const file=item.file;
   if(!item.sha256)item.sha256=await hash(await file.arrayBuffer());
   check();
   const metadata={name:file.name,mime:fileTypes.has(file.type)?file.type:'application/octet-stream',kind:'file',size:file.size,sha256:item.sha256};
   attempt.awaitingBegin=true;
   const result=await api('uploads/begin',{conversation:attempt.conversation,clientId:item.clientId,...metadata});
   const upload=result?.attachment?.id;
   if(typeof upload!=='string'||!wireId.test(upload)||uploaded.has(upload)||
      ['name','mime','kind','size','sha256'].some(field=>result.attachment[field]!==metadata[field]))throw Error('invalid');
   item.upload=upload;attempt.awaitingBegin=false;
   check();
   if(!result.complete) {
    const parts=new Set(result.parts),count=Math.ceil(file.size/CHUNK);
    $('progress').value=0;$('progress').hidden=false;
    for(let part=0;part<count;part++) {
     if(!parts.has(part)) {
      const data=new Uint8Array(await file.slice(part*CHUNK,(part+1)*CHUNK).arrayBuffer());
      const sha256=await hash(data);
      check();
      await api('uploads/part',{upload,part,data:base64(data),sha256});
      check();
     }
     $('progress').value=(part+1)*100/count;
    }
    await api('uploads/complete',{upload});
    check();
   }
   uploaded.set(upload,metadata);
  }
  check();
  // A missing receipt is ambiguous. Never cancel or replace its attachment IDs.
  attempt.dispatched=true;controls();
  const reply=await api('send',{conversation:attempt.conversation,clientId:attempt.clientId,text:attempt.text,attachments:[...uploaded.keys()]});
  check();
  if(!confirmsMessage(reply,attempt,uploaded))throw Error('invalid');
  pending=null;$('text').value='';$('file').value='';$('attachment').textContent='';status('Отправлено.');await refresh(historyPage?'latest':'poll');
 }catch(error){
  if(!attempt.cancelled||workEpoch!==epoch||!authenticated||!visible())throw error;
  await releaseUploads(attempt);
 }finally{
  if(uploadOwner===attempt)uploadOwner=null;
 }
 });};
function requireAttachmentContext(started,conversation){
 if(destroyed||!authenticated||!visible()||started!==epoch||thread!==conversation)throw Error('stale');
}
async function readVerifiedAttachment(file,limit,current){
 if(!Number.isSafeInteger(file.size)||file.size<1||file.size>limit)throw Error('invalid');
 const all=new Uint8Array(file.size);
 $('progress').hidden=false;
 for(let part=0;part<Math.ceil(file.size/CHUNK);part++){
  current();
  const result=await api('download',{attachment:file.id,part}),data=unbase64(result.data);
  if(data.length!==Math.min(CHUNK,file.size-part*CHUNK)||await hash(data)!==result.sha256)throw Error('invalid');
  all.set(data,part*CHUNK);$('progress').value=Math.min(100,(part+1)*CHUNK*100/file.size);
 }
 if(await hash(all)!==file.sha256)throw Error('invalid');
 current();
 return all;
}
async function download(file){
 const conversation=thread,started=epoch;
 const all=await readVerifiedAttachment(file,MAX,()=>requireAttachmentContext(started,conversation));
 requireAttachmentContext(started,conversation);
 releasePrepared();preparedURL=URL.createObjectURL(new Blob([all],{type:'application/octet-stream'}));const a=document.createElement('a');a.href=preparedURL;a.download=file.name;a.rel='noopener';a.textContent='Сохранить файл: '+file.name;$('download-ready').append(a);preparedTimer=setTimeout(releasePrepared,120000);status('Файл проверен. Нажмите ссылку для сохранения.');}
async function preview(file,trigger){
 const jpeg=file.mime==='image/jpeg',video=file.mime==='video/mp4';
 const unavailable=()=>status('Предпросмотр '+(video?'MP4':jpeg?'JPEG':'PNG')+' недоступен. Файл можно скачать.');
 if(!canPreview(file)){unavailable();return;}
 releasePreview();
 const started=epoch,conversation=thread,generation=previewGeneration;
 const current=()=>{
  requireAttachmentContext(started,conversation);
  if(generation!==previewGeneration)throw Error('stale');
 };
 const bytes=await readVerifiedAttachment(file,PREVIEW_BYTES,current);
 current();
 let previewSource,image;
 const abort=video?new AbortController():null;
 previewAbort=abort;
 try{
  if(video){
   previewSource=readVideoPoster(bytes);
   image=await decodeVideoPoster(previewSource,abort.signal);
  }else{
   previewSource=jpeg?baselineJpegPreview(bytes):staticPngPreview(bytes);
   image=await createImageBitmap(previewSource.blob);
  }
 }catch{
  current();unavailable();return;
 }finally{
  if(previewAbort===abort)previewAbort=null;
 }
 try{
  current();
  const width=video?image.displayWidth:image.width,height=video?image.displayHeight:image.height;
  if(width!==previewSource.width||height!==previewSource.height){unavailable();return;}
  const scale=Math.min(1,PREVIEW_CANVAS_EDGE/Math.max(previewSource.width,previewSource.height));
  const canvas=document.createElement('canvas');
  canvas.width=Math.max(1,Math.floor(previewSource.width*scale));
  canvas.height=Math.max(1,Math.floor(previewSource.height*scale));
  canvas.setAttribute('role','img');
  canvas.setAttribute('aria-label',(video?'Первый кадр: ':'Предпросмотр: ')+file.name);
  const context=canvas.getContext('2d');
  if(!context){unavailable();return;}
  try{context.drawImage(image,0,0,canvas.width,canvas.height);}
  catch{unavailable();return;}
  const close=attachmentButton('Закрыть предпросмотр');
  close.onclick=()=>{releasePreview();if(trigger.isConnected)trigger.focus();};
  previewRegion.append(canvas,close);previewRegion.hidden=false;close.focus();
 }finally{image.close();}
}
function resume(){
 if(destroyed||!visible())return;
 controls();
 if(busy||authorityRequired||rateLimited()||Date.now()<nextPoll)return;
 if(!networkAvailable()){reportOffline();return;}
 void work(async()=>{if(!authenticated)await boot();else await loadInbox();await refresh();status(pending?'Связь восстановлена. Повторите отправку.':thread?'На связи.':'Выберите диалог.');});
}
function cancelRequests(){epoch++;for(const request of requests)request.abort();}
function suspend(){clearLookup(true);cancelRequests();releasePrepared();releasePreview();}
function clear(){suspend();forget();authorityRequired=false;failures=0;nextPoll=0;manualAt=0;controls();}
function visibility(){if(document.hidden)suspend();else resume();}
function goOffline(){cancelRequests();releasePreview();reportOffline();controls();}
function goOnline(){
 controls();
 if(authorityRequired||!visible())return;
 if(rateLimited()){reportRate();return;}
 status(pending?'Сеть доступна. Отправка не подтверждена.':'Сеть доступна. Чат проверяет связь.');
 resume();
}
if(embedded){$('retry').onclick=()=>{if(destroyed||!visible()||!networkAvailable()||rateLimited()||Date.now()<manualAt||busy)return;manualAt=Date.now()+30000;authorityRequired=false;nextPoll=0;resume();};}
const timer=setInterval(resume,10000);
document.addEventListener('visibilitychange',visibility);
window.addEventListener('offline',goOffline);
window.addEventListener('online',goOnline);
controls();if(!embedded)resume();
return {resume,suspend,clear,dispose(){
 destroyed=true;suspend();forget();previewRegion.remove();clearInterval(timer);
 document.removeEventListener('visibilitychange',visibility);
 window.removeEventListener('offline',goOffline);
 window.removeEventListener('online',goOnline);
 composer.removeEventListener('compositionstart',composition);
 composer.removeEventListener('compositionend',composition);
}};
}
