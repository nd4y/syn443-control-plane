import {expect,test} from '@playwright/test';
import {createHash} from 'node:crypto';

const origin='http://127.0.0.1:17851',path='/control/route-check-profile/conditions';
const plan={schemaVersion:1,graph:{profiles:{proxy:{sourceId:'source-a',profileId:'profile-a'}},chains:{},balancers:{},final:'proxy'},network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4'},activation:{timeoutSeconds:30,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
function profile(){return {schemaVersion:2,id:'definition-sentinel',revision:4,deadlineMs:7000,leaves:[
 {id:'secure',check:{method:'tls',target:'https://secret-sentinel.example.invalid/'}},
 {id:'c',check:{method:'tcp',target:'c.example.invalid:443'}},
 {id:'b',check:{method:'tcp',target:'b.example.invalid:443'}},
 {id:'a',check:{method:'tcp',target:'a.example.invalid:443'}}],gates:['secure'],stages:[{any:[{leaf:'a'},{all:[{leaf:'b'},{leaf:'c'}]}]}]};}
function summary(raw){return {schemaVersion:1,requestHash:createHash('sha256').update(raw).digest('hex'),leafCount:4,gates:[4],
 stages:[{required:1,of:[{leaf:1},{required:2,of:[{leaf:2},{leaf:3}]}]}]};}
async function open(page,request,{reserve=false}={}){
 await request.post(origin+'/fixture/reset',{data:{}});
 await page.setViewportSize({width:393,height:852});await page.goto(origin+'/#draft-title');
 await expect(page.locator('#save-draft')).toBeEnabled();
 await page.locator('#draft-id').fill('draft-a');await page.locator('#target-id').fill('device-a');
 const graph=reserve?{...plan.graph,profiles:{...plan.graph.profiles,reserve:{sourceId:'source-a',profileId:'profile-b'}}}:plan.graph;
 await page.locator('#plan').fill(JSON.stringify({...plan,graph,network:{...plan.network,routeChecks:[{outbound:'proxy',required:true,profile:profile()}]}}));
 await page.getByRole('button',{name:'Настроить условия проверок'}).click();
 await expect(page.locator('#route-profile-mode')).toHaveValue('custom');
 return page.locator('#plan').inputValue();
}
async function respond(route,value,status=200){return route.fulfill({status,headers:{'Content-Type':'application/json'},body:JSON.stringify(value)});}

// Synthetic fixture only. Counterfactual styles are always restored before
// the original strict assertion; logs contain only these fixed boolean codes.
async function overflowEvidence(page){
 return page.locator('#route-profile-editor').evaluate(editor=>{
  const apply=editor.querySelector('#route-profile-apply'),select=editor.querySelector('#route-profile-mode');
  const parent=editor.parentElement.closest('fieldset'),elements=[apply,select,parent];
  const original=elements.map(element=>element.getAttribute('style'));
  const restore=()=>elements.forEach((element,index)=>original[index]===null?element.removeAttribute('style'):element.setAttribute('style',original[index]));
  const fits=()=>editor.scrollWidth<=editor.clientWidth;
  const outside=element=>{
   const box=element.getBoundingClientRect(),bounds=editor.getBoundingClientRect();
   return box.left<bounds.left||box.right>bounds.right;
  };
  const wrap=()=>{apply.style.whiteSpace='normal';};
  const margin=()=>{apply.style.marginInlineEnd='0';};
  const shrink=()=>{select.style.minInlineSize='0';};
  const probe=change=>{restore();change();return fits();};
  try{
   const min=getComputedStyle(parent).minInlineSize;
   const parentCandidate=parent.scrollWidth>parent.clientWidth&&(min==='min-content'||Number.parseFloat(min)>0);
   const result={
    baseline_fit:fits(),apply_text_overflow:apply.scrollWidth>apply.clientWidth,
    apply_outside_editor:outside(apply),select_outside_editor:outside(select),
    parent_min_candidate:parentCandidate,
    apply_wrap_only_fit:probe(wrap),apply_margin_only_fit:probe(margin),
    apply_both_fit:probe(()=>{wrap();margin();}),select_min_only_fit:probe(shrink),
    apply_and_select_fit:probe(()=>{wrap();margin();shrink();})
   };
   if(parentCandidate)result.parent_min_only_fit=probe(()=>{parent.style.minInlineSize='0';});
   return result;
  }finally{restore();}
 });
}

test('route conditions preview explains a nested definition without applying or publishing',async({page,request})=>{
 let previews=0,validation=0;
 await page.route('**/control/route-check-profile',route=>{validation++;return respond(route,{valid:true});});
 await page.route('**'+path,route=>{previews++;return respond(route,summary(route.request().postData()));});
 const original=await open(page,request,{reserve:true}),raw=await page.locator('#route-profile-json').inputValue();
 const button=page.getByRole('button',{name:'Предпросмотр условий',exact:true});
 await button.click();await expect(page.locator('#route-profile-preview-view')).toBeVisible();
 await expect(page.locator('#route-profile-preview-conditions li')).toHaveText([
  'Сначала обязательны проверки: 4',
  'Этап 1: хотя бы одно из (проверка 1; все из (проверка 2; проверка 3))']);
 await expect(page.locator('#route-profile-preview-leaves li')).toHaveText(['Проверка 1: TCP','Проверка 2: TCP','Проверка 3: TCP','Проверка 4: TLS']);
 await expect(button).toBeFocused();await expect(button).toBeEnabled();
 await expect(page.locator('#plan')).toHaveValue(original);await expect(page.locator('#route-profile-json')).toHaveValue(raw);
 for(const value of ['example.invalid','secret-sentinel','definition-sentinel','requestHash'])await expect(page.locator('#route-profile-preview-view')).not.toContainText(value);
 await page.locator('#route-profile-json').fill(raw+'\n');
 await expect(page.locator('#route-profile-preview-view')).toBeHidden();
 await button.click();await expect(page.locator('#route-profile-preview-view')).toBeVisible();
 await page.locator('#route-check-path').selectOption('reserve');
 await expect(page.locator('#route-profile-preview-view')).toBeHidden();
 await expect(page.locator('#route-profile-editor')).toBeHidden();
 await expect(page.locator('#plan')).toHaveValue(original);
 expect(previews).toBe(2);expect(validation).toBe(0);
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});

test('route conditions preview discards late candidate target and session replies',async({page,request})=>{
 let release,reads=0;
 await page.route('**'+path,async route=>{
  reads++;await new Promise(resolve=>{release=resolve;});
  return respond(route,summary(route.request().postData())).catch(()=>{});
 });
 const original=await open(page,request),button=page.locator('#route-profile-preview'),editor=page.locator('#route-profile-json');
 await button.click();await expect.poll(()=>reads).toBe(1);
 const changed=JSON.stringify({...JSON.parse(await editor.inputValue()),deadlineMs:6500},null,2);
 await editor.fill(changed);release();await expect(page.locator('#route-profile-preview-view')).toBeHidden();
 await expect(editor).toHaveValue(changed);await expect(page.locator('#plan')).toHaveValue(original);
 await button.click();await expect.poll(()=>reads).toBe(2);
 await page.locator('#target-id').fill('device-b');release();await expect(page.locator('#route-profile-preview-view')).toBeHidden();
 await expect(editor).toHaveValue(changed);await expect(button).toBeDisabled();
 await page.locator('#target-id').fill('device-a');await button.click();await expect.poll(()=>reads).toBe(3);
 await page.locator('#logout').click();
 await expect(page.locator('#workspace')).toBeHidden();release();
 await expect(page.locator('#route-profile-preview-view')).toBeHidden();expect(reads).toBe(3);
});

test('route conditions preview keeps mobile focus and rejects mismatched or oversized summaries',async({page,request})=>{
 let release,reads=0,mode='held';
 await page.route('**'+path,async route=>{
  reads++;if(mode==='held')await new Promise(resolve=>{release=resolve;});
  const value=summary(route.request().postData());
  if(mode==='hash')value.requestHash='0'.repeat(64);
  if(mode==='extra')value.target='secret-sentinel.example.invalid';
  if(mode==='duplicate')value.stages[0].of[0].leaf=2;
  if(mode==='oversize')return route.fulfill({headers:{'Content-Type':'application/json'},body:JSON.stringify(value)+' '.repeat(1025)});
  return respond(route,value).catch(()=>{});
 });
 const original=await open(page,request);await page.setViewportSize({width:320,height:740});
 const button=page.locator('#route-profile-preview'),cancel=page.locator('#route-profile-preview-cancel');
 await button.focus();await button.press('Enter');await expect.poll(()=>reads).toBe(1);
 await expect(button).toBeFocused();await expect(button).toHaveAttribute('aria-disabled','true');
 await page.keyboard.press('Tab');await expect(cancel).toBeFocused();await page.keyboard.press('Space');
 await expect(button).toBeFocused();release();await expect(page.locator('#route-profile-preview-view')).toBeHidden();
 for(mode of ['hash','extra','duplicate','oversize']){
  await button.press('Enter');await expect(page.locator('#route-profile-preview-notice')).toHaveText('Предпросмотр недоступен. Проверьте профиль и повторите действие.');
  await expect(page.locator('#route-profile-preview-view')).toBeHidden();await expect(button).toBeFocused();await expect(button).toBeEnabled();
  await expect(page.locator('#plan')).toHaveValue(original);
 }
 mode='valid';await button.press('Enter');await expect(page.locator('#route-profile-preview-view')).toBeVisible();
 await expect(button).toBeFocused();await expect(button).toBeEnabled();
 if(await page.locator('#route-profile-editor').evaluate(node=>node.scrollWidth>node.clientWidth))
  console.info('SYN443_PREVIEW_GEOMETRY_V1 '+JSON.stringify(await overflowEvidence(page)));
 expect(await page.locator('#route-profile-editor').evaluate(node=>node.scrollWidth<=node.clientWidth)).toBe(true);
 const box=await button.boundingBox();expect(box).not.toBeNull();expect(box.x).toBeGreaterThanOrEqual(0);expect(box.x+box.width).toBeLessThanOrEqual(320);
 expect(reads).toBe(6);expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
 await page.locator('#logout').click();await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#route-profile-preview-view')).toBeHidden();expect(reads).toBe(6);
});
