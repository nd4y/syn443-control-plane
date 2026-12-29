import {Button, PageSection, TextInput, Title} from '@patternfly/react-core';
import qrcode from 'qrcode-generator';

export function Invitations() {
  return <PageSection hasBodyWrapper={false} className="workspace-page" aria-labelledby="invites-title" hidden>
    <Title headingLevel="h1" size="2xl" id="invites-title" tabIndex={-1}>Приглашения</Title>
    <Button id="invite-reauth" type="button" variant="link" hidden>Обновить подтверждение входа</Button>
    <form id="invite-issue-form" autoComplete="off">
      <fieldset id="invite-issue-fields"><legend>Привязать новое устройство</legend>
        <label htmlFor="invite-owner">ID получателя</label>
        <TextInput id="invite-owner" maxLength={43} isRequired />
        <label htmlFor="invite-grant">Отпечаток назначения получателя</label>
        <TextInput id="invite-grant" maxLength={43} isRequired />
        <label htmlFor="invite-service">Сервис привязки</label>
        <TextInput id="invite-service" maxLength={64} isRequired />
        <label htmlFor="invite-revision">Версия описания сервиса</label>
        <input id="invite-revision" type="number" min="1" step="1" required />
        <label htmlFor="invite-ttl">Срок ссылки, минут</label>
        <input id="invite-ttl" type="number" min="1" max="10" step="1" defaultValue="10" required />
        <Button id="invite-issue" type="submit" variant="primary">Выпустить приглашение</Button>
      </fieldset>
    </form>
    <div id="invite-delivery" hidden>
      <p id="invite-expiry" />
      <canvas id="invite-qr" role="img" aria-label="QR для привязки устройства" />
      <p id="invite-qr-notice" hidden>Ссылка слишком длинная для одного QR. Передайте её получателю целиком.</p>
      <label htmlFor="invite-link">Одноразовая ссылка</label>
      <textarea id="invite-link" rows={3} readOnly autoComplete="off" spellCheck={false} />
      <Button id="invite-copy" type="button" variant="secondary">Скопировать ссылку</Button>
      <p id="invite-copy-status" role="status" aria-live="polite" />
      <Button id="invite-conceal" type="button" variant="link">Скрыть ссылку и QR</Button>
    </div>
    <form id="invite-read-form" autoComplete="off">
      <label htmlFor="invite-id">ID приглашения</label>
      <TextInput id="invite-id" maxLength={43} isRequired />
      <Button id="invite-inspect" type="submit" variant="secondary">Проверить состояние</Button>
    </form>
    <div id="invite-view" hidden>
      <p id="invite-detail" />
      <div id="invite-pair" hidden>
        <label htmlFor="invite-pair-code">Код с экрана нового устройства</label>
        <TextInput id="invite-pair-code" aria-describedby="invite-pair-limit" autoComplete="off" inputMode="numeric" maxLength={6} />
        <p id="invite-pair-limit">После пяти неверных попыток потребуется новое приглашение.</p>
        <Button id="invite-approve" type="button" variant="primary">Подтвердить привязку</Button>
      </div>
      <Button id="invite-revoke" type="button" variant="secondary">Отозвать приглашение</Button>
    </div>
    <div id="invite-confirm" hidden>
      <p id="invite-confirm-text" />
      <Button id="invite-confirm-yes" type="button" variant="primary">Подтвердить действие</Button>
      <Button id="invite-confirm-no" type="button" variant="link">Отмена</Button>
    </div>
    <div id="invite-pending" hidden>
      <p id="invite-retry-summary" />
      <Button id="invite-retry" type="button" variant="secondary">Повторить запрос</Button>
    </div>
    <p id="invite-status" role="status" aria-live="polite" />
  </PageSection>;
}

const opaque = /^[A-Za-z0-9_-]{43}$/;
const states = {issued:'Ожидает открытия на телефоне',pending_approval:'Ожидает подтверждения кода',
  provisioning:'Конфигурация готовится',ready:'Конфигурация готова',completed:'Привязка завершена',
  expired:'Истёк срок',revoked:'Приглашение отозвано'};

const failures = {
  authorization_changed:'Не удалось подтвердить назначение. Проверьте права получателя.',
  unsupported_capabilities:'Клиент не поддерживает настройки. Обновите приложение или измените назначение.',
  temporarily_unavailable:'Сервис временно недоступен. Проверьте состояние позже.',
};
const openStates=['issued','pending_approval','provisioning','ready'];
const matchesID=value=>typeof value==='string'&&opaque.test(value);

function drawQR(canvas,link) {
  // Four modules of quiet zone on all sides. No request or data URL carries the link.
  for(const level of ['M','L']){
    const qr=qrcode(0,level);
    try{qr.addData(link,'Byte');qr.make();}catch{continue;}
    const modules=qr.getModuleCount(),scale=4;
    canvas.width=canvas.height=(modules+8)*scale;
    const ctx=canvas.getContext('2d');
    if(!ctx)return false;
    ctx.fillStyle='white';ctx.fillRect(0,0,canvas.width,canvas.height);
    ctx.fillStyle='black';
    for(let row=0;row<modules;row++)for(let col=0;col<modules;col++)
      if(qr.isDark(row,col))ctx.fillRect((col+4)*scale,(row+4)*scale,scale,scale);
    return true;
  }
  return false;
}

function validLink(value,service) {
  if(typeof value!=='string'||value.length>8192||!/^[!-~]+$/.test(value)||!value.startsWith('syn443://enroll/v1?'))return false;
  try{
    const u=new URL(value),p=u.searchParams;
    if(u.hash||[...p.keys()].sort().join(',')!=='bootstrap,code,origin,service'||p.get('service')!==service||
      !opaque.test(p.get('code'))||!p.get('bootstrap'))return false;
    const origin=new URL(p.get('origin'));
    return origin.protocol==='https:'&&!origin.username&&!origin.password&&origin.origin===p.get('origin');
  }catch{return false;}
}

export function connectInvitations(send) {
  const $=name=>document.getElementById('invite-'+name);
  const section=$('status').closest('.workspace-page'),workspace=document.getElementById('workspace');
  const visible=()=>!document.hidden&&!section.hidden&&!workspace.hidden;
  const now=()=>Math.floor(Date.now()/1000);
  let epoch=0,active=null,pending=null,confirm=null,view=null,expiry=null,delivery=null,wasVisible=visible();
  let viewExpiry=null,issueExpiry=null;
  function message(text){$('status').textContent=text;}
  function conceal(){
    clearTimeout(expiry);expiry=null;delivery=null;$('copy-status').textContent='';$('link').value='';$('expiry').textContent='';
    $('qr').width=$('qr').height=0;$('delivery').hidden=true;
  }
  function watchExpiry(){
    if(!view||!openStates.includes(view.state))return;
    const wait=view.expires*1000-Date.now();
    if(wait<=0){expireReview();return;}
    viewExpiry=setTimeout(watchExpiry,Math.min(600000,wait));
  }
  function controls(){
    clearTimeout(issueExpiry);issueExpiry=null;
    const issue=confirm||pending;
    if(!active&&issue?.action==='invite.issue'){
      const wait=issue.payload.expires*1000-Date.now();
      if(wait>0)issueExpiry=setTimeout(controls,Math.min(600000,wait));
      else{
        pending=null;confirm=null;$('confirm-text').textContent='';
        message('Срок запроса истёк. Выпустите новое приглашение.');
      }
    }
    const locked=!!(active||pending||confirm);
    $('issue-fields').disabled=locked;$('id').disabled=locked;$('inspect').disabled=locked;
    $('pair-code').disabled=locked;$('revoke').disabled=locked;
    $('approve').disabled=locked||!view||!/^\d{6}$/.test($('pair-code').value);
    $('pending').hidden=!pending||!!active;$('confirm').hidden=!confirm;
    const retained=pending?.payload;
    $('retry-summary').textContent=retained&&!active&&visible()?
      'Повторить выдачу для получателя '+retained.owner+' через сервис '+retained.serviceId+
      ' до '+new Date(retained.expires*1000).toLocaleTimeString('ru-RU')+'? Будет отправлен тот же запрос.':'';
  }
  function clearView(){
    clearTimeout(viewExpiry);viewExpiry=null;view=null;
    $('detail').textContent='';$('pair-code').value='';$('view').hidden=true;
    $('revoke').hidden=true;$('pair').hidden=true;
  }
  function expireReview(){
    if(!view||!openStates.includes(view.state)||view.expires>now()||active)return;
    const issuing=confirm?.action==='invite.issue'||pending?.action==='invite.issue';
    if(!issuing){confirm=null;$('confirm-text').textContent='';}
    clearView();conceal();
    if(!issuing)message('Срок приглашения истёк. Проверьте его состояние.');
    controls();
  }
  function reset(keepIssue=false){
    const retry=keepIssue&&pending?.action==='invite.issue'&&pending.payload.expires>now()?pending:null;
    const rememberedId=keepIssue&&opaque.test($('id').value)?$('id').value:'';
    epoch++;active?.abort();active=null;pending=retry;confirm=null;clearView();conceal();
    $('confirm-text').textContent='';$('issue-form').reset();$('read-form').reset();message('');controls();
    $('id').value=rememberedId;
  }
  function sync(){
    const next=visible();if(wasVisible&&!next)reset(!workspace.hidden);
    if(next&&pending?.action==='invite.issue')controls();
    wasVisible=next;
  }
  const observer=new MutationObserver(sync);
  for(const element of [workspace,section])observer.observe(element,{attributes:true,attributeFilter:['hidden']});
  document.addEventListener('visibilitychange',sync);
  window.addEventListener('syn443-console-session-ended',()=>reset());
  window.addEventListener('pagehide',event=>reset(event.persisted&&!workspace.hidden));
  window.addEventListener('pageshow',sync);
  function showView(result,id){
    if(result?.id!==id||!matchesID(result.owner)||!Number.isSafeInteger(result.version)||result.version<1||
      !Number.isSafeInteger(result.expires)||result.expires<1||typeof result.state!=='string'||
      !Object.hasOwn(states,result.state))throw Error('invalid_reply');
    const canPair=result.state==='pending_approval'&&result.expires>now();
    if(canPair&&!matchesID(result.thumbprint))throw Error('invalid_reply');
    const completed=result.state==='completed';
    if(completed&&(typeof result.device!=='string'||!opaque.test(result.device)))throw Error('invalid_reply');
    const open=openStates.includes(result.state),expired=open&&result.expires<=now();
    if(result.expires>253402300799)throw Error('invalid_reply');
    let text=expired?states.expired:states[result.state];
    if(!expired&&result.state==='provisioning'&&result.error){
      text=typeof result.error==='string'&&Object.hasOwn(failures,result.error)?failures[result.error]:
        'Не удалось подготовить конфигурацию. Проверьте назначение и повторите проверку.';
    }
    clearView();
    view={id,version:result.version,state:result.state,expires:result.expires,owner:result.owner,
      thumbprint:canPair?result.thumbprint:''};
    $('view').hidden=false;$('pair').hidden=!canPair;$('pair-code').value='';
    $('detail').textContent=text+' · Получатель '+result.owner+(canPair?' · Отпечаток устройства '+result.thumbprint:'')+
      (completed?' · ID устройства '+result.device:'');
    $('revoke').hidden=!open||expired;
    if(result.state!=='issued'||expired)conceal();
    if(open&&!expired)watchExpiry();
  }
  function showIssued(result,body){
    const input=body.payload;
    if(!matchesID(result?.id)||result.version!==1||result.expires!==input.expires||result.expires<=now()||
      !validLink(result.link,input.serviceId))throw Error('invalid_reply');
    clearView();conceal();$('id').value=result.id;
    delivery={link:result.link,expires:result.expires};
    $('link').value=result.link;$('qr').hidden=!drawQR($('qr'),result.link);$('qr-notice').hidden=!$('qr').hidden;
    $('expiry').textContent='Одно устройство. Ссылка действует до '+new Date(result.expires*1000).toLocaleTimeString('ru-RU')+'.';
    $('delivery').hidden=false;expiry=setTimeout(conceal,Math.max(0,result.expires*1000-Date.now()));
  }
  function body(action,payload){return {version:1,action:'invite.'+action,requestId:crypto.randomUUID(),payload};}
  async function perform(operation){
    if(!visible()||active)return;
    if(operation.action==='invite.issue'&&operation.payload.expires<=now()){
      pending=null;confirm=null;message('Срок запроса истёк. Выпустите новое приглашение.');controls();return;
    }
    const issue=operation.action==='invite.issue',read=operation.action==='invite.get';
    if(!issue&&!read&&(!view||view.id!==operation.payload.id||view.version!==operation.payload.version||
      !openStates.includes(view.state)||view.expires<=now())){
      confirm=null;$('confirm-text').textContent='';clearView();conceal();
      message('Срок подтверждения истёк. Проверьте состояние приглашения.');controls();return;
    }
    const own=new AbortController(),start=epoch;
    active=own;confirm=null;$('confirm-text').textContent='';$('pair-code').value='';
    if(issue)pending=operation;controls();
    try{
      const result=await send(JSON.stringify(operation),own.signal);
      if(start!==epoch||!visible()||own.signal.aborted)return;
      if(operation.action==='invite.issue')showIssued(result,operation);
      else showView(result,operation.payload.id);
      pending=null;message(operation.action==='invite.issue'?'Приглашение выпущено.':'Состояние обновлено.');
    }catch(error){
      if(start!==epoch||!visible()||own.signal.aborted)return;
      const uncertain=['network','timeout','invalid_reply','reauth'].includes(error.message)||error instanceof TypeError||error instanceof SyntaxError;
      // A lost issue reply is recoverable by its original request ID.
      // An approval code or a revocation never survives an uncertain write.
      if(!issue||!uncertain)pending=null;
      clearView();conceal();
      message(({reauth:issue?'Подтвердите вход и повторите запрос.':'Подтвердите вход и заново проверьте состояние приглашения.',
        denied:'Недостаточно прав.',scope:'Недостаточно прав.',
        conflict:operation.action==='invite.approve'?'Обновите состояние приглашения и сверьте код на телефоне.':'Состояние изменилось. Запросите его ещё раз.',invalid:'Проверьте поля приглашения.'})[error.message]||
        'Операция не подтверждена. Проверьте состояние приглашения.');
    }finally{if(start===epoch){active=null;controls();}}
  }
  function ask(operation,text){
    if(!visible()||active||pending||confirm)return;
    confirm=operation;$('confirm-text').textContent=text;controls();$('confirm-yes').focus();
  }
  $('issue-form').onsubmit=event=>{
    event.preventDefault();
    const owner=$('owner').value,grantHash=$('grant').value,serviceId=$('service').value,
      ttl=$('ttl').valueAsNumber,bootstrapRevision=$('revision').valueAsNumber;
    if(!opaque.test(owner)||!opaque.test(grantHash)||!/^[A-Za-z0-9_-]{1,64}$/.test(serviceId)||
      !Number.isSafeInteger(bootstrapRevision)||bootstrapRevision<1||!Number.isInteger(ttl)||ttl<1||ttl>10){
      message('Проверьте получателя, назначение, сервис и срок.');return;
    }
    ask(body('issue',{owner,grantHash,serviceId,bootstrapRevision,expires:now()+ttl*60}),
      'Выпустить ссылку на '+ttl+' мин. для получателя '+owner+'?');
  };
  $('issue-form').oninput=()=>{clearView();conceal();message('');controls();};
  $('read-form').onsubmit=event=>{
    event.preventDefault();if(active||pending||confirm)return;
    const id=$('id').value;if(!opaque.test(id)){message('Введите ID приглашения.');return;}
    clearView();void perform(body('get',{id,version:1}));
  };
  $('id').oninput=()=>{clearView();conceal();controls();};
  $('pair-code').oninput=controls;
  $('approve').onclick=()=>{
    if(!view||view.state!=='pending_approval'||view.expires<=now()||!/^\d{6}$/.test($('pair-code').value)){
      message('Сверьте код на новом устройстве и обновите состояние.');return;
    }
    ask(body('approve',{id:view.id,version:view.version,thumbprint:view.thumbprint,pairCode:$('pair-code').value}),
      'Привязать новое устройство к получателю '+view.owner+'?');
  };
  $('revoke').onclick=()=>{
    expireReview();
    if(view&&!$('revoke').hidden)ask(body('revoke',{id:view.id,version:view.version}),'Отозвать приглашение '+view.id+'?');
  };
  $('confirm-yes').onclick=()=>{if(confirm)void perform(confirm);};
  $('confirm-no').onclick=()=>{confirm=null;$('confirm-text').textContent='';$('pair-code').value='';controls();};
  $('retry').onclick=()=>{if(pending)void perform(pending);};
  $('copy').onclick=async()=>{
    const current=delivery;
    if(!current||!visible()||$('delivery').hidden)return;
    if(current.expires<=now()){conceal();return;}
    try{
      await navigator.clipboard.writeText(current.link);
      if(current===delivery&&visible()&&current.expires>now())$('copy-status').textContent='Ссылка скопирована.';
    }catch{
      if(current!==delivery||!visible()||current.expires<=now())return;
      $('link').focus();$('link').select();
      $('copy-status').textContent='Ссылка выделена. Выберите «Копировать» в меню устройства.';
    }
  };
  $('conceal').onclick=conceal;controls();
}
