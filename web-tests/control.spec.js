import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
const origin='http://127.0.0.1:17851';
const plan={schemaVersion:1,graph:{profiles:{proxy:{sourceId:'source-a',profileId:'profile-a'}},chains:{},balancers:{},final:'proxy'},network:{schemaVersion:1,requiredNetworks:['tcp'],dnsFinal:'system',dnsStrategy:'prefer_ipv4'},activation:{timeoutSeconds:30,checks:[{id:'internet',type:'https_204',target:'https://health.example.invalid/generate_204',required:true}]}};
async function reset(request,body={}){await request.post(origin+'/fixture/reset',{data:body});}

async function openIssuedPaths(page,request,issued){
 await reset(request);
 await page.setViewportSize({width:393,height:852});
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='configuration.inventory.get'||op.payload.id!=='device-a')return route.fallback();
  const upstream=await route.fetch(),reply=await upstream.json();
  reply.issuedSettings={...reply.issuedSettings,...issued};
  await route.fulfill({response:upstream,json:reply});
 });
 await page.goto(origin+'/#device=device-a');
 await page.getByText('Настройки выданной политики',{exact:true}).click();
}
test('an opened phone card ages its report at the policy deadline without another read',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:360,height:800});
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 let reads=0;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(op.action!=='configuration.inventory.get')return route.continue();
  reads++;expect(op.payload.includeReportExpiry).toBe(true);
  const upstream=await route.fetch(),body=await upstream.json();
  body.reportTiming={observedAtMs:1800000000000,validUntilMs:1800000010000};
  if(reads===1)await page.clock.fastForward(4000);
  await route.fulfill({response:upstream,json:body});
 });
 await page.goto(origin+'/#device=device-a');const badge=page.locator('#inventory-report');
 await expect(badge).toHaveText('Откат · политика 23');
 await page.clock.fastForward(5999);await expect(badge).toHaveAttribute('data-tone','danger');
 await page.clock.fastForward(1);await expect(badge).toHaveText('Архивный отчёт · Откат политики 23');
 await expect(badge).toHaveAttribute('data-tone','warning');await expect(page.locator('#inventory-meta')).toContainText('Архивный отчёт · Откат политики 23');
 expect(reads).toBe(1);
 await page.locator('#load-inventory').click();await expect(badge).toHaveText('Откат · политика 23');
 await page.clock.setSystemTime(new Date('2027-01-02T12:00:00Z'));await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
 await expect(badge).toHaveText('Архивный отчёт · Откат политики 23');expect(reads).toBe(2);
});

test('phone distinguishes issued policy from historical receipts in the list and card',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:320,height:720});
 const now=1800000000000;
 const historical=(revision,outcome)=>({state:'historical',policyRevision:revision,activePolicyRevision:revision,outcome,receivedAtMs:now-1000});
 const reports={
  'device-a':historical(22,'committed'),
  'device-b':historical(23,'degraded'),
  'device-c':{state:'awaiting_report',activePolicyRevision:0},
 };
 let denied=false;
 await page.route('**/control/action',async route=>{
  const {action,payload}=route.request().postDataJSON();
  if(action==='configuration.devices.list'){
   const devices=Object.entries(reports).map(([device,report])=>({device,desiredRevision:0,policyRevision:23,report}));
   return route.fulfill({json:{devices,next:'',observedAtMs:now,reportExpiry:true}});
  }
  if(action!=='configuration.inventory.get')return route.continue();
  if(denied)return route.fulfill({status:403,json:{}});
  return route.fulfill({json:{device:payload.id,owner:'synthetic-user',state:'unassigned',revision:0,hash:'',layers:[],
   policyRevision:23,publicationSource:'unlinked',activation:reports[payload.id]}});
 });
 await page.goto(origin);
 const stale='Применение политики 23 не подтверждено. Архивный отчёт · Политика 22 применена';
 const same='Архивный отчёт · Политика 23 применена с ограничениями';
 const rows=page.locator('#device-rows tr');
 await expect(rows.locator('td:nth-child(3)')).toHaveText(['23','23','23']);
 await expect(rows.locator('td:nth-child(4)')).toHaveText([stale,same,'Ожидается отчёт']);
 await page.getByRole('button',{name:'Открыть устройство device-a',exact:true}).click();
 const badge=page.locator('#inventory-report'),meta=page.locator('#inventory-meta'),input=page.locator('#inventory-device');
 await expect(page.locator('#inventory-issued')).toHaveText('Версия 23');
 await expect(badge).toHaveText(stale);await expect(badge).toHaveAttribute('data-tone','warning');
 await expect(meta).toContainText(stale);await expect(meta).toContainText('Активная политика на момент отчёта22');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await input.fill('device-b');await input.press('Enter');
 await expect(badge).toHaveText(same);await expect(badge).toHaveAttribute('data-tone','warning');
 await expect(meta).not.toContainText(stale);
 await input.fill('device-c');await input.press('Enter');
 await expect(badge).toHaveText('Ожидаем результат применения');
 await expect(meta).not.toContainText('Активная политика на момент отчёта');
 await expect(page.locator('#inventory-report-time')).toBeHidden();
 denied=true;await page.locator('#load-inventory').click();
 await expect(badge).toBeEmpty();await expect(meta).toBeEmpty();await expect(rows).toHaveCount(0);
});

test('legacy device card attributes a snapshot and clears it after denial without retry',async({page,request})=>{
 await reset(request);let denied=false;const payloads=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();if(op.action!=='configuration.inventory.get')return route.continue();
  payloads.push(op.payload);
  if(denied||op.payload.includeReportExpiry)return route.fulfill({status:denied?403:400,json:{}});
  return route.continue();
 });
 await page.goto(origin+'/#device=device-a');const badge=page.locator('#inventory-report');
 await expect(badge).toHaveText('Откат · политика 23 · при загрузке карточки');
 expect(payloads).toEqual([{id:'device-a',includeReportExpiry:true},{id:'device-a'}]);
 denied=true;await page.locator('#load-inventory').click();await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(badge).toBeEmpty();expect(payloads).toHaveLength(3);expect(payloads.at(-1)).toEqual({id:'device-a',includeReportExpiry:true});
});

test('phone displays configured entry and exit in network order and leaves balancer choice to device',async({page,request})=>{
 await openIssuedPaths(page,request,{routeFinal:'last',outbounds:[
  {tag:'last',type:'vless',detour:'middle'},{tag:'start',type:'http'},{tag:'middle',type:'ssh',detour:'start'},
  {tag:'automatic',type:'urltest',outbounds:['last','start'],default:'last'}]});
 const choice=page.getByLabel('Выход для просмотра'),steps=page.getByRole('list',{name:'Порядок соединения'}).getByRole('listitem');
 await expect(choice).toHaveValue('last');
 await expect(steps).toHaveText(['start · HTTP','middle · SSH','last · VLESS']);
 await choice.selectOption('automatic');
 await expect(page.locator('#issued-path-note')).toContainText('выбирает устройство');
 await expect(steps).toHaveText(['automatic · Балансер · варианты: last, start']);
 await page.locator('#inventory-device').fill('device-expired');await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await expect(page.locator('#issued-path')).toBeHidden();await expect(choice.locator('option')).toHaveCount(0);
});
test('phone preserves all four hops for long routes with the same prefix',async({page,request})=>{
 const prefix='a'.repeat(63),first=prefix+'x',second=prefix+'y';
 const boundary='syn443_hop_'+'b'.repeat(51)+'_1';
 await openIssuedPaths(page,request,{routeFinal:first,outbounds:[
  {tag:first,type:'vless',detour:'syn443_mid_2'},{tag:'syn443_mid_1',type:'ssh',detour:'start'},
  {tag:'start',type:'http'},{tag:'syn443_mid_2',type:'socks',detour:'syn443_mid_1'},
  {tag:second,type:'ssh',detour:'syn443_mid_4'},{tag:'syn443_mid_4',type:'http',detour:'syn443_mid_3'},
  {tag:'syn443_mid_3',type:'socks',detour:'start'},{tag:boundary,type:'ssh',detour:'start'},
  {tag:'choice',type:'selector',outbounds:[first,second],default:first}]});
 const choice=page.getByLabel('Выход для просмотра'),steps=page.locator('#issued-path-steps li');
 await expect(choice).toHaveValue(first);
 await expect(steps).toHaveText(['start · HTTP','syn443_mid_1 · SSH','syn443_mid_2 · SOCKS',first+' · VLESS']);
 await choice.selectOption(second);
 await expect(steps).toHaveText(['start · HTTP','syn443_mid_3 · SOCKS','syn443_mid_4 · HTTP',second+' · SSH']);
 await choice.selectOption(boundary);
 await expect(steps).toHaveText(['start · HTTP',boundary+' · SSH']);
 await choice.selectOption('choice');
 await expect(page.locator('#issued-path-note')).toContainText('выбирает устройство');
 await expect(steps).toHaveText(['choice · Селектор · варианты: '+first+', '+second]);
 await expect.poll(()=>page.locator('#issued-path').evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
});
test('missing or circular detours never display a guessed route and switching to direct recovers',async({page,request})=>{
 await openIssuedPaths(page,request,{routeFinal:'cycle',outbounds:[
  {tag:'cycle',type:'vless',detour:'cycle'},{tag:'incomplete',type:'ssh',detour:'absent'},{tag:'direct',type:'direct'}]});
 const choice=page.getByLabel('Выход для просмотра'),steps=page.locator('#issued-path-steps li');
 await expect(page.locator('#issued-path-note')).toContainText('неизвестен');await expect(steps).toHaveCount(0);
 await choice.selectOption('incomplete');await expect(steps).toHaveCount(0);
 await choice.selectOption('direct');await expect(steps).toHaveText(['direct · Прямое соединение']);
 await page.locator('#logout').click();await expect(page.locator('#issued-path-steps')).toHaveText('');
});

const pairBase='2026-01-02T00:00Z',pairCurrent='2026-01-02T01:00Z';
const pairObservation={kind:'probe',code:'ok',mode:'wifi',events:3,timed:2,duration:51,durationP95Ms:48};
const pairReport=(hour,rows=[pairObservation])=>({schemaVersion:1,hourStartMs:Date.parse(hour),available:rows.length>0,rows});
async function openTelemetryComparison(page,request){
 await reset(request);
 if(page.url()===origin+'/#telemetry-title')await page.reload();
 else await page.goto(origin+'/#telemetry-title');
 const load=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),compare=page.locator('#telemetry-compare');
 const base=page.locator('#telemetry-baseline'),status=page.locator('#telemetry-status'),rows=page.locator('#telemetry-pair-rows');
 await expect(load).toBeEnabled();await expect(base).toBeHidden();
 await hour.fill(pairCurrent.slice(0,-1));await compare.check();
 await expect(base).toHaveValue(pairBase.slice(0,-1));await expect(load).toHaveText('Сравнить часы');
 return {load,hour,compare,base,status,rows};
}

test('mobile telemetry comparison pairs two UTC hours without inventing missing measurements',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});
 const {load,compare,status,rows}=await openTelemetryComparison(page,request);
 const calls=[];
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='telemetry.summary.get')return route.fallback();
  calls.push(op);
  const old={kind:'vpn',code:'online',mode:'wifi',events:1,timed:1,duration:4};
  const before=[old,pairObservation,{...pairObservation,mode:'home_wifi'}];
  const after=[{...pairObservation,events:5,timed:3,duration:0,durationP95Ms:0},{...old,durationP95Ms:4},
               {...pairObservation,code:'tls_failure',events:4}];
  await route.fulfill({json:pairReport(op.payload.hour,op.payload.hour===pairBase?before:after)});
 });
 await load.click();
 const tables=rows.locator('table');
 await expect(tables).toHaveCount(4);await expect(status).toContainText(pairBase);await expect(status).toContainText(pairCurrent);
 expect(calls.map(c=>c.payload)).toEqual([{hour:pairBase},{hour:pairCurrent}]);
 expect(calls[0].requestId).not.toBe(calls[1].requestId);
 await expect(tables.nth(0).locator('caption')).toHaveText('Домашний Wi-Fi · probe / ok');
 await expect(tables.nth(0).locator('td')).toHaveText(['3','—','—','2','—','—','48','—','—']);
 await expect(tables.nth(1).locator('td')).toHaveText(['3','5','+2','2','3','+1','48','0','-48']);
 await expect(tables.nth(2).locator('td')).toHaveText(['—','4','—','—','2','—','—','48','—']);
 await expect(tables.nth(3).locator('td')).toHaveText(['1','1','0','1','1','0','—','4','—']);
 await expect(page.locator('#telemetry-view')).toBeHidden();
 expect(await rows.evaluate(el=>el.scrollWidth<=el.clientWidth+1&&document.documentElement.scrollWidth<=document.documentElement.clientWidth+1)).toBe(true);
 await compare.uncheck();await expect(rows).toBeEmpty();await expect(status).toBeEmpty();
 await load.click();await expect(page.locator('#telemetry-rows tr')).toHaveCount(3);
 expect(calls).toHaveLength(3);
 await compare.check();await load.click();await expect(tables).toHaveCount(4);
 await page.setViewportSize({width:1280,height:900});await page.locator('#logout').click();
 await expect(rows).toBeEmpty();await expect(page.locator('#telemetry-rows')).toBeEmpty();
 await expect(compare).not.toBeChecked();await expect(page.locator('#telemetry-baseline')).toHaveValue('');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('telemetry comparison rejects unordered hours and clears both reports on every invalid or empty reply',async({page,request})=>{
 const {load,base,rows,status}=await openTelemetryComparison(page,request);
 const one=pairReport(pairBase),two=pairReport(pairCurrent);
 let first=one,second=two,reads=0;
 await page.route('**/control/action',async route=>{
  const op=route.request().postDataJSON();
  if(op.action!=='telemetry.summary.get')return route.fallback();
  reads++;
  await route.fulfill({json:op.payload.hour===pairBase?first:second});
 });
 for(const invalid of [pairCurrent,'2026-01-02T02:00Z']){
  await base.fill(invalid.slice(0,-1));await load.click();await expect(status).toContainText('раньше');
 }
 expect(reads).toBe(0);await base.fill(pairBase.slice(0,-1));
 await load.click();await expect(rows.locator('table')).toHaveCount(1);
 for(const [left,right,expected] of [
  [one,pairReport(pairCurrent,[]),'выбранный час'],
  [pairReport(pairBase,[]),two,'базовый час'],
  [pairReport(pairBase,[]),pairReport(pairCurrent,[]),'оба часа'],
  [one,one,'Не удалось загрузить'],
  [two,two,'Не удалось загрузить'],
  [one,pairReport(pairCurrent,[pairObservation,pairObservation]),'Не удалось загрузить'],
  [one,pairReport(pairCurrent,[pairObservation,{...pairObservation,mode:'home_wifi',durationP95Ms:null}]),'Не удалось загрузить'],
  [pairReport(pairBase,[{...pairObservation,code:'unknown_group'}]),two,'Не удалось загрузить'],
  [one,pairReport(pairCurrent,[{...pairObservation,mode:'foreign_network'}]),'Не удалось загрузить'],
  [one,pairReport(pairCurrent,[{...pairObservation,events:100001}]),'Не удалось загрузить']
 ]){
  first=left;second=right;await load.click();await expect(load).toBeEnabled();
  await expect(status).toContainText(expected);await expect(rows).toBeEmpty();await expect(page.locator('#telemetry-rows')).toBeEmpty();
 }
});

test('telemetry comparison discards delayed first and second replies after editing either UTC hour',async({page,request})=>{
 const {load,base,hour,rows,status}=await openTelemetryComparison(page,request);
 for(const [held,field,code] of [[pairBase,hour,200],[pairCurrent,base,200],[pairCurrent,hour,500]]){
  let entered,finish;
  const started=new Promise(resolve=>entered=resolve),hold=new Promise(resolve=>finish=resolve),calls=[];
  const handler=async route=>{
   const op=route.request().postDataJSON();
   if(op.action!=='telemetry.summary.get')return route.fallback();
   const selected=op.payload.hour;calls.push(selected);
   if(selected===held){entered();await hold;}
   await route.fulfill({status:selected===held?code:200,json:pairReport(selected)});
  };
  await page.route('**/control/action',handler);await load.click();await started;
  try{
   await expect(rows).toBeEmpty();const initial=await field.inputValue();
   await field.fill('2026-01-01T20:00');await field.fill(initial);
  }finally{finish();}
  await expect(load).toBeEnabled();await expect(status).toBeEmpty();await expect(rows).toBeEmpty();
  expect(calls).toEqual(held===pairBase?[pairBase]:[pairBase,pairCurrent]);
  await page.unroute('**/control/action',handler);
 }
});

test('telemetry comparison never discloses the first hour when the second read loses authorization',async({page,request})=>{
 for(const code of [404,401,403]){
  const {load,rows,status}=await openTelemetryComparison(page,request);
  let deny=false;
  const handler=async route=>{
   const op=route.request().postDataJSON();
   if(op.action!=='telemetry.summary.get')return route.fallback();
   if(deny&&op.payload.hour===pairCurrent)return route.fulfill({status:code,json:{}});
   await route.fulfill({json:pairReport(op.payload.hour)});
  };
  await page.route('**/control/action',handler);
  await load.click();await expect(rows.locator('table')).toHaveCount(1);
  deny=true;await load.click();await expect(rows).toBeEmpty();
  if(code===404){await expect(status).toContainText('Нет доступа');await expect(load).toBeEnabled();}
  else{
   await expect(page.locator('#signin')).toBeVisible();
   await expect(load).toBeDisabled();
   await expect(status).toBeEmpty();
   const banner=page.locator('#status');
   await expect(banner).toBeVisible();
   await expect(banner).toHaveText(code===401?'Сессия завершена. Войдите снова.':'Доступ отозван или недостаточно прав.');
  }
  await expect(page.locator('#telemetry-rows')).toBeEmpty();
  await page.unroute('**/control/action',handler);
 }
});

test('hourly telemetry distinguishes data empty and mismatched reports and clears on expiry',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#telemetry-title');
 const button=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),rows=page.locator('#telemetry-rows'),status=page.locator('#telemetry-status');
 await expect(button).toBeEnabled();
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(status).toHaveText('Сводка за 2026-01-02T01:00Z');
 await expect(rows.locator('td')).toHaveText(['probe','ok','wifi','3','2','26 мс','—','—']);
 await hour.fill('2026-01-02T02:00');await button.click();
 await expect(status).toContainText('нет готовой сводки');await expect(rows).toHaveText('');
 await hour.fill('2026-01-02T03:00');await button.click();
 await expect(status).toContainText('Не удалось загрузить');await expect(rows).toHaveText('');
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(rows.locator('tr')).toHaveCount(1);
 await request.post(origin+'/fixture/expire',{data:{}});
 await button.click();await expect(button).toBeDisabled();await expect(rows).toHaveText('');
 await expect(status).toBeEmpty();
 await expect(page.locator('#status')).toHaveText('Сессия завершена. Войдите снова.');
 await expect(page.locator('#login')).toBeEnabled();
 await expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('mobile telemetry discards delayed data and errors after selecting an hour again',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});await reset(request);await page.goto(origin+'/#telemetry-title');
 const hour=page.locator('#telemetry-hour'),load=page.locator('#load-telemetry'),status=page.locator('#telemetry-status'),rows=page.locator('#telemetry-rows');
 await expect(load).toBeEnabled();
 for(const code of [200,500]){
  let entered,finish;const started=new Promise(r=>entered=r),hold=new Promise(r=>finish=r);
  const handler=async route=>{
   if(route.request().postDataJSON().action!=='telemetry.summary.get')return route.fallback();
   entered();await hold;
   await route.fulfill({status:code,json:{schemaVersion:1,hourStartMs:Date.parse('2026-01-02T01:00Z'),available:true,
     rows:[{kind:'probe',code:'ok',mode:'wifi',events:4,timed:1,duration:22}]}});
  };
  await page.route('**/control/action',handler);
  await hour.fill('2026-01-02T01:00');await load.click();await started;
  await expect(hour).toBeEnabled();await hour.fill('2026-01-02T02:00');await hour.fill('2026-01-02T01:00');finish();
  await expect(load).toBeEnabled();await expect(status).toBeEmpty();await expect(rows).toBeEmpty();
  await page.unroute('**/control/action',handler);
 }
 await load.click();await expect(rows.locator('td')).toHaveText(['probe','ok','wifi','3','2','26 мс','—','—']);
});
test('hourly telemetry displays measured p95 and keeps omitted distinct from zero',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#telemetry-title');
 const load=page.locator('#load-telemetry'),rows=page.locator('#telemetry-rows');
 await expect(load).toBeEnabled();await page.locator('#telemetry-hour').fill('2026-01-02T01:00');
 let evidence;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='telemetry.summary.get')return route.fallback();
  await route.fulfill({json:{schemaVersion:1,hourStartMs:Date.parse('2026-01-02T01:00Z'),available:true,rows:evidence}});
 });
 const measured={kind:'probe',code:'ok',mode:'wifi',events:3,timed:2,duration:51,durationP95Ms:48};
 const zero={kind:'probe',code:'dns_timeout',mode:'wifi',events:1,timed:1,duration:0,durationP95Ms:0};
 const legacy={kind:'vpn',code:'online',mode:'wifi',events:3,timed:2,duration:51};
 evidence=[measured,zero,legacy];
 await load.click();
 await expect(page.getByRole('columnheader',{name:'95-й процентиль'})).toBeVisible();
 await expect(rows.locator('tr').nth(0).locator('td').nth(6)).toHaveText('48 мс');
 await expect(rows.locator('tr').nth(1).locator('td').nth(6)).toHaveText('0 мс');
 await expect(rows.locator('tr').nth(2).locator('td').nth(6)).toHaveText('—');
 for(const invalid of [{durationP95Ms:null},{durationP95Ms:'48'},{durationP95Ms:-1},{durationP95Ms:52},
                       {timed:0,duration:0,durationP95Ms:0},{timed:1,duration:51,durationP95Ms:48}]){
  evidence=[zero,{...measured,...invalid}];await load.click();
  await expect(page.locator('#telemetry-status')).toContainText('Не удалось загрузить');
  await expect(rows).toBeEmpty();
 }
});

test('hourly telemetry rejects duplicate buckets and totals above the server limit as a whole',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#telemetry-title');
 const hour=page.locator('#telemetry-hour'),load=page.locator('#load-telemetry'),status=page.locator('#telemetry-status'),rows=page.locator('#telemetry-rows');
 await expect(load).toBeEnabled();await hour.fill('2026-01-02T01:00');
 let payload;
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='telemetry.summary.get')return route.fallback();
  await route.fulfill({json:{schemaVersion:1,hourStartMs:Date.parse('2026-01-02T01:00Z'),available:true,rows:payload}});
 });
 const bucket={kind:'probe',code:'ok',mode:'wifi',events:60000,timed:0,duration:0};
 for(const extra of [{...bucket,events:1},{...bucket,mode:'unknown',events:40001}]){
  payload=[bucket,extra];await load.click();await expect(status).toContainText('Не удалось загрузить');await expect(rows).toBeEmpty();
 }
 payload=[bucket,{...bucket,mode:'unknown',events:40000}];await load.click();await expect(rows.locator('tr')).toHaveCount(2);
});
test('hourly route summary shows only valid counts for the two decision algorithms',async({page,request})=>{
 await reset(request,{decisionTelemetry:true});await page.goto(origin+'/#telemetry-title');
 const button=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),rows=page.locator('#telemetry-rows');
 await expect(button).toBeEnabled();
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(rows.locator('td')).toHaveText(['route','reselected','wifi','4','0','—','—','Базовый: 1, консервативный: 2']);
 await hour.fill('2026-01-02T04:00');await button.click();
 await expect(page.locator('#telemetry-status')).toContainText('Не удалось загрузить');
 await expect(rows).toHaveText('');
});

test('hourly route summary preserves legacy counts when the adaptive count is absent',async({page,request})=>{
 await reset(request,{adaptiveTelemetry:'absent'});await page.goto(origin+'/#telemetry-title');
 const button=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),rows=page.locator('#telemetry-rows');
 await expect(button).toBeEnabled();
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(page.locator('#telemetry-status')).toHaveText('Сводка за 2026-01-02T01:00Z');
 await expect(rows.locator('td')).toHaveText(['route','reselected','wifi','4','0','—','—','Базовый: 1, консервативный: 2']);
});

test('hourly route summary adds a positive adaptive count to the existing counts',async({page,request})=>{
 await reset(request,{adaptiveTelemetry:'positive'});await page.goto(origin+'/#telemetry-title');
 const button=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),rows=page.locator('#telemetry-rows');
 await expect(button).toBeEnabled();
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(rows.locator('td')).toHaveText(['route','reselected','wifi','4','0','—','—','Базовый: 1, консервативный: 1, адаптивный: 2']);
 await reset(request,{adaptiveTelemetry:'only'});await page.reload();
 await expect(button).toBeEnabled();
 await hour.fill('2026-01-02T01:00');await button.click();
 await expect(rows.locator('td')).toHaveText(['route','reselected','wifi','3','0','—','—','адаптивный: 2']);
});

test('hourly route summary rejects invalid adaptive aggregates without partial stats',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#telemetry-title');
 const button=page.locator('#load-telemetry'),hour=page.locator('#telemetry-hour'),rows=page.locator('#telemetry-rows');
 for(const adaptiveTelemetry of ['invalid','null','negative','total','non-route','partial']){
  await reset(request,{adaptiveTelemetry});await page.reload();
  await expect(button).toBeEnabled();
  await hour.fill('2026-01-02T01:00');await button.click();
  await expect(page.locator('#telemetry-status')).toContainText('Не удалось загрузить');
  await expect(rows).toHaveText('');
 }
});

test('scoped telemetry denial preserves an unrelated unsaved draft',async({page,request})=>{
 await reset(request,{telemetryDenied:true});await page.goto(origin+'/#draft-title');
 await draft(page);
 await page.getByRole('link',{name:'Телеметрия'}).click();
 await expect(page.locator('#load-telemetry')).toBeEnabled();
 await page.locator('#load-telemetry').click();
 await expect(page.locator('#telemetry-status')).toContainText('Нет доступа');
 await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 await expect(page.locator('#logout')).toBeEnabled();
 await request.post(origin+'/fixture/revoke',{data:{}});
 await page.locator('#load-telemetry').click();
 await expect(page.locator('#plan')).toHaveValue('');
 await expect(page.locator('#logout')).toBeDisabled();
});

test('source job history shows bounded retries and clears scoped results on logout',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');await expect(page.locator('#load-sources')).toBeEnabled();
 await expect(page.locator('#source-history')).toBeDisabled();
 await page.locator('#owner').fill('synthetic-user');await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 await page.locator('#source-history').click();
 const history=page.locator('#source-history-list');
 await expect(history.locator('li')).toHaveCount(20);
 await expect(history).toContainText('В очереди');
 await expect(history).toContainText('не ранее');
 await expect(history).toContainText('subscription_fetch_unavailable');
 await expect(history).not.toContainText('synthetic-untrusted-data');
 await page.locator('#source-history-more').click();
 await expect(history.locator('li')).toHaveCount(21);
 await expect(history).toContainText('Истёк срок или лимит повторов');
 await expect(page.locator('#source-history-more')).toBeDisabled();
 await page.locator('#logout').click();
 await expect(history).toHaveText('');
 await expect(page.locator('#source-history')).toBeDisabled();
});

test('manual subscription file retries exactly once without exposing or storing its contents',async({page,request})=>{
 await reset(request,{manualSource:true,importFailOnce:true});await page.goto(origin+'/#sources-title');await expect(page.locator('#load-sources')).toBeEnabled();
 await page.locator('#owner').fill('synthetic-user');await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 const file=page.locator('#source-import-file');
 await expect(file).toBeEnabled();
 await file.setInputFiles({name:'synthetic.txt',mimeType:'text/plain',buffer:Buffer.from('http://proxy.example.invalid:443')});
 await expect(page.locator('#source-import')).toBeEnabled();
 await page.locator('#source-import').click({timeout:5000});
 await expect(page.locator('#pending')).toBeVisible();await expect(file).toHaveValue('');
 await page.locator('#retry-save').click();
 await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#job-status')).toContainText('synthetic-import-job');
 await expect(page.locator('main')).not.toContainText('proxy.example.invalid');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls.filter(call=>call==='source.import')).toHaveLength(2);expect(state.operations).toBe(1);
 expect(state.calls).not.toContain('configuration.publish');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('source recipient edits require confirmation and retry the same scoped mutation',async({page,request})=>{
 await reset(request,{sharesFailOnce:true});await page.goto(origin+'/#sources-title');await expect(page.locator('#load-sources')).toBeEnabled();
 await page.locator('#owner').fill('synthetic-user');await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 await page.locator('#source-shares-load').click();
 const recipient=page.locator('#source-shares-id'),list=page.locator('#source-shares-list');
 await expect(recipient).toBeEnabled();await page.locator('#source-shares-kind').selectOption('device');
 await recipient.fill('device-a');await page.locator('#source-shares-add').click();await expect(list).toContainText('Устройство · device-a');
 await expect(page.locator('#source-shares-save')).toBeDisabled();
 await page.locator('#source-shares-confirm').check();await page.locator('#source-shares-save').click();
 await expect(page.locator('#pending')).toBeVisible();await expect(recipient).toBeDisabled();
 await page.locator('#retry-save').click();
 await expect(page.locator('#source-shares-revision')).toContainText('Версия списка: 1');
 await expect(page.locator('#pending')).toBeHidden();await expect(list).toContainText('device-a');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls.filter(call=>call==='source.shares.put')).toHaveLength(2);
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
 await request.post(origin+'/fixture/revoke',{data:{}});
 await page.locator('#source-shares-load').click();
 await expect(list).toHaveText('');await expect(page.locator('#source-shares-save')).toBeDisabled();
});
async function draft(page){await page.locator('#draft-id').fill('draft-a');await page.locator('#target-id').fill('device-a');await page.locator('#plan').fill(JSON.stringify(plan,null,2));}
test('manual route preview sends only on request and shows DNS and proxy dial order on a phone',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const value=structuredClone(plan);
 value.graph.profiles.first={sourceId:'first-source',profileId:'first-profile'};
 value.graph.chains.work={dialOrder:['first','proxy']};
 value.network.rules=[{id:'work-rule',match:{domainSuffixes:['example.invalid']},action:'route',outbound:'work',matchAll:false}];
 await page.locator('#plan').fill(JSON.stringify(value));
 await page.getByText('Как сработают правила черновика',{exact:true}).click();
 let calls=0;
 await page.route('**/control/route-explanation',async route=>{
  const body=route.request().postDataJSON();expect(route.request().method()).toBe('POST');
  expect(body).toEqual({routeFinal:'proxy',dnsFinal:'system',rules:value.network.rules,dnsRules:[],
   query:{domain:'test.example.invalid',network:'tcp',port:443,dnsType:'A'}});
  calls++;await route.fulfill({json:{route:{status:'matched',rule:'work-rule',target:'work'},dns:{status:'default',target:'system'}}});
 });
 const run=page.locator('#explain-run'),result=page.locator('#explain-result');
 await expect(run).toBeDisabled();
 await page.getByLabel('Домен',{exact:true}).fill('test.example.invalid');
 await page.locator('#explain-network').selectOption('tcp');await page.locator('#explain-port').fill('443');
 await page.locator('#explain-dnsType').selectOption('A');expect(calls).toBe(0);
 await run.click();await expect(result).toContainText('Правило work-rule · first → proxy');
 await expect(result).toContainText('По умолчанию · system');expect(calls).toBe(1);
 await page.locator('#target-id').fill('other-device');
 await expect(result).toBeEmpty();await expect(page.locator('#explain-domain')).toHaveValue('');await expect(run).toBeDisabled();
});
test('manual route preview warns only for a private resolution sent through a proxy on a phone',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const editor=page.locator('#plan'),original=await editor.inputValue();
 await page.getByText('Как сработают правила черновика',{exact:true}).click();
 const domain='service.example.invalid',address=page.getByLabel('IP-адрес назначения');
 const run=page.locator('#explain-run'),result=page.locator('#explain-result'),queries=[];
 const warning='Проверьте доступ к частному адресу';
 const cases=[
  ['fd00:1::10',{privateResolution:true,route:{status:'default',target:'proxy'}},'По умолчанию · proxy'],
  ['192.0.2.11',{route:{status:'default',target:'proxy'}},'По умолчанию · proxy'],
  ['fd00:1::12',{privateResolution:true,route:{status:'matched',rule:'local-rule',target:'direct'}},'Прямое соединение'],
  ['fd00:1::13',{privateResolution:true,route:{status:'matched',rule:'deny-rule'}},'Блокировка'],
 ];
 await page.route('**/control/route-explanation',async route=>{
  const response=cases[queries.length][1];
  queries.push(route.request().postDataJSON().query);
  await route.fulfill({json:{...response,dns:{status:'default',target:'system'}}});
 });
 await page.getByLabel('Домен',{exact:true}).fill(domain);
 for(const [index,[ip,,choice]] of cases.entries()){
  await address.fill(ip);await expect(result).toBeEmpty();expect(queries).toHaveLength(index);
  await run.click();await expect(result).toContainText(choice);await expect(result).toContainText('По умолчанию · system');
  expect(queries[index]).toEqual({domain,address:ip});
  if(index===0){
   await expect(result.getByText(warning)).toBeVisible();
   await expect(result).toContainText('Системный резолвер текущей сети');
  }
  else await expect(result).not.toContainText(warning);
  await expect(result).not.toContainText(domain);await expect(result).not.toContainText(ip);
  await expect(editor).toHaveValue(original);
 }
 expect(queries).toHaveLength(cases.length);
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
test('manual route preview explains identical DNS conflicts and keeps the draft editable',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const value=structuredClone(plan);
 value.network.dnsServers={secure:{transport:'tls',address:'192.0.2.53',port:853,serverName:'dns.example.invalid',path:'',outbound:''}};
 value.network.dnsRules=[
  {id:'primary',match:{domainSuffixes:['example.invalid']},queryTypes:['A','AAAA'],server:'system'},
  {id:'other',match:{domainSuffixes:['example.invalid']},queryTypes:['AAAA','A'],server:'secure'},
 ];
 const text=JSON.stringify(value,null,2);
 await page.locator('#plan').fill(text);
 await page.getByText('Как сработают правила черновика',{exact:true}).click();
 const domain=page.getByLabel('Домен',{exact:true}),run=page.locator('#explain-run'),result=page.locator('#explain-result');
 let arrived,release,calls=0;
 const started=new Promise(resolve=>{arrived=resolve;}),hold=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/route-explanation',async route=>{
  const input=route.request().postDataJSON().dnsRules;
  if(++calls===2){arrived();await hold;}
  if(input[1].queryTypes.includes('A')){
   await route.fulfill({status:400,json:{code:'dns_rule_conflict'}});
  }else{
   await route.fulfill({json:{route:{status:'default',target:'proxy'},dns:{status:'matched',rule:'other',target:'secure'}}});
  }
 });
 await domain.fill('dns.example.invalid');await run.click();
 await expect(result).toContainText('Правила DNS с одинаковыми условиями выбирают разные серверы.');
 await expect(page.locator('#plan')).toHaveValue(text);
 await domain.fill('later.example.invalid');await expect(result).toBeEmpty();
 await run.click();await started;await domain.fill('edited.example.invalid');release();
 await expect(run).toBeEnabled();await expect(result).toBeEmpty();
 value.network.dnsRules[1].queryTypes=['AAAA','TXT'];
 await page.locator('#plan').fill(JSON.stringify(value,null,2));
 await domain.fill('dns.example.invalid');await run.click();
 await expect(result).toContainText('Правило other · secure');
 await expect(result).not.toContainText('Правила DNS с одинаковыми условиями');
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
test('phone route preview distinguishes an unavailable hostname on a shared IP from an IP literal',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});await reset(request);await page.goto(origin+'/#draft-title');
 await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 await page.getByText('Как сработают правила черновика',{exact:true}).click();
 const context=page.getByLabel('Что известно об адресе'),address=page.getByLabel('IP-адрес назначения');
 const run=page.locator('#explain-run'),out=page.locator('#explain-result'),queries=[];
 await page.route('**/control/route-explanation',async route=>{
  const q=route.request().postDataJSON().query;queries.push(q);
  await route.fulfill({json:q.domainUnavailable?{route:{status:'incomplete',rule:'named'},dns:{status:'incomplete'}}:
      {route:{status:'default',target:'direct'},dns:{status:'not_applicable'}}});
 });
 await expect(context).toBeDisabled();await address.fill('2001:db8::10');await expect(context).toBeEnabled();
 await context.selectOption('unknown');await run.click();await expect(out).toContainText('Недостаточно данных для правила named.');
 expect(queries[0]).toEqual({address:'2001:db8::10',domainUnavailable:true});
 await context.selectOption('');await expect(out).toBeEmpty();await run.click();await expect(out).toContainText('Прямое соединение');
 expect(queries[1]).toEqual({address:'2001:db8::10'});
 await context.selectOption('unknown');await page.locator('#explain-domain').fill('known.example.invalid');
 await expect(context).toBeDisabled();await expect(context).toHaveValue('');await expect(out).toBeEmpty();
 await run.click();await expect(out).toContainText('Прямое соединение');
 expect(queries[2]).toEqual({domain:'known.example.invalid',address:'2001:db8::10'});
});
test('manual route preview discards late results and distinguishes missing facts from default',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 await page.getByText('Как сработают правила черновика',{exact:true}).click();
 const app=page.locator('#explain-application'),out=page.locator('#explain-result'),run=page.locator('#explain-run');
 let arrived,release,calls=0;const started=new Promise(resolve=>{arrived=resolve;}),hold=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/route-explanation',async route=>{
  calls++;if(calls===1){arrived();await hold;}
  await route.fulfill({json:{route:{status:'incomplete',rule:'ordered'},dns:{status:'incomplete'}}});
 });
 await app.fill('org.example.one');await run.click();await started;await app.fill('org.example.two');release();
 await expect(run).toBeEnabled();await expect(out).toBeEmpty();
 await run.click();await expect(out).toContainText('Недостаточно данных для правила ordered.');
 await expect(out).not.toContainText('По умолчанию');await expect(out).not.toContainText('org.example');
 await page.locator('#plan').fill(JSON.stringify({...plan,graph:{...plan.graph,final:'direct'}}));
 await expect(app).toHaveValue('');await expect(out).toBeEmpty();
});
test('phone-sized editor previews bounded adaptive routes and keeps an excessive draft editable',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});await reset(request);await page.goto(origin+'/#draft-title');
 await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const button=page.getByRole('button',{name:'Оценить число цепочек'}),output=page.locator('#route-bounds-result'),input=page.locator('#plan');
 await expect(button).toBeHidden();
 const adaptive={metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work',video:'adaptive-video'}};
 const value=JSON.stringify({...plan,adaptive});
 await input.fill(value);await expect(button).toBeEnabled();
 let calls=0;
 await page.route('**/control/route-bounds',async route=>{
  expect(route.request().method()).toBe('POST');expect(route.request().postDataJSON()).toEqual(adaptive);calls++;
  const report=calls===1?{status:'ready',limit:4096,intents:{NON_RU:4096},groups:['video','work'].map(group=>({group,intent:'NON_RU',upperBound:4096,maxHops:3}))}:
   {status:'over_limit',limit:4096};
  await route.fulfill({json:report});
 });
 await button.click();
 await expect(output).toContainText('Зарубежный интернет - до 4096');await expect(output).toContainText('work - до 4096 цепочек, переходов до 3');
 await button.click();await expect(output).toContainText('Сузьте список узлов');await expect(output).not.toContainText('work - до');
 await expect(input).toHaveValue(value);await expect(page.locator('#save-draft')).toBeEnabled();
 await input.fill(JSON.stringify(plan));await expect(button).toBeHidden();await expect(output).toBeEmpty();expect(calls).toBe(2);
});

test('a delayed candidate count cannot repaint a changed draft',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const input=page.locator('#plan'),button=page.getByRole('button',{name:'Оценить число цепочек'});
 const adaptive={metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}};
 await input.fill(JSON.stringify({...plan,adaptive}));
 let arrived,release;
 const requested=new Promise(resolve=>{arrived=resolve;}),gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/route-bounds',async route=>{
  arrived();await gate;await route.fulfill({json:{status:'over_limit',limit:4096}});
 });
 await button.click();await requested;
 // The editor may keep form controls disabled while the request is active.
 // Dispatch the same input event as restoring a different saved draft.
 await input.evaluate((node,next)=>{node.value=next;node.dispatchEvent(new Event('input',{bubbles:true}));},JSON.stringify(plan));
 release();await expect(page.locator('#save-draft')).toBeEnabled();
 await expect(page.locator('#route-bounds-result')).toBeEmpty();await expect(button).toBeHidden();
});
test('phone source editor inspects assigned API resource metadata and distinguishes planned providers',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});
 await reset(request);await page.goto(origin+'/#sources-title');
 const mode=page.locator('#source-mode'),id=page.getByLabel('ID ресурса Remnawave'),button=page.getByRole('button',{name:'Посмотреть ресурс'}),details=page.locator('#provider-details');
 await expect(id).toBeHidden();await mode.selectOption('resource');await expect(button).toBeDisabled();
 await id.fill('/invalid');await expect(button).toBeDisabled();
 await id.fill('panel-a');await button.click();
 await expect(details.locator('dd')).toHaveText(['Synthetic panel-a','Remnawave','3.4','Включён','3','2','Нет данных']);
 await expect(details).not.toContainText('fixture-impact-hash');
 await id.fill('panel-b');await expect(details).toBeEmpty();await button.click();await expect(details).toContainText('Отключён');
 await id.fill('future-a');await button.click();
 await expect(details).toContainText('3x-ui');await expect(details).toContainText('Поддержка запланирована');
 await expect(details).not.toContainText('Последняя попытка синхронизации');
 await mode.selectOption('manual');await expect(button).toBeHidden();await expect(details).toBeEmpty();
 await mode.selectOption('resource');await button.click();await expect(details).toContainText('Synthetic future-a');
 await id.fill('not-authorized');await button.click();await expect(page.locator('#status')).toContainText('недостаточно прав');
 await expect(details).toBeEmpty();await expect(page.locator('#signin')).toBeVisible();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);expect(state.calls.filter(name=>name==='resource.get')).toHaveLength(5);
});

async function editExistingProvider(page){
 await page.goto(origin+'/#sources-title');
 await page.locator('#source-mode').selectOption('resource');
 await page.getByLabel('ID ресурса Remnawave').fill('panel-a');
 await page.getByRole('button',{name:'Посмотреть ресурс'}).click();
 await page.getByText('Изменить ресурс Remnawave',{exact:true}).click();
 return page.getByRole('button',{name:'Сохранить ресурс'});
}

test('mobile resource rename replays its exact request after a lost response',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});await reset(request,{providerLostReply:true});
 const bodies=[];
 page.on('request',r=>{if(r.url().endsWith('/control/action')&&r.postDataJSON()?.action==='resource.put')bodies.push(r.postData());});
 const save=await editExistingProvider(page);
 await expect(save).toBeDisabled();await page.getByLabel('Название ресурса').fill('Тестовый провайдер');
 await page.getByLabel('Название ресурса').press('Enter');await expect(page.locator('#pending')).toBeVisible();
 await page.locator('#retry-save').click();await expect(page.locator('#provider-details')).toContainText('Тестовый провайдер');
 expect(bodies).toHaveLength(2);expect(bodies[1]).toBe(bodies[0]);
 const payload=JSON.parse(bodies[0]).payload;
 expect(payload.secret).toEqual({operation:'keep'});expect(payload.resource.revision).toBe(3);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(1);
 expect(state.calls).not.toContain('configuration.publish');expect(state.calls).not.toContain('source.put');
});

test('sync changes require acknowledged impact and explicit retry after stronger login',async({page,request})=>{
 await reset(request,{reauthentication:true,providerReauth:true});
 const save=await editExistingProvider(page);
 await page.getByLabel('Разрешить синхронизацию').uncheck();
 await expect(page.locator('#provider-impact-text')).toContainText('Связанные источники: 2');
 await expect(save).toBeDisabled();await page.getByLabel('Подтверждаю изменение синхронизации').check();await save.click();
 await expect(page.locator('#reauthentication')).toBeVisible();
 await request.post(origin+'/fixture/reauth-complete',{data:{}});
 await page.locator('#reauthentication-check').click();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(0);
 await page.locator('#retry-save').click();await expect(page.locator('#provider-details')).toContainText('Отключён');
});

test('a conflicting resource update requires fresh inspection and planned providers stay read-only',async({page,request})=>{
 await reset(request);const save=await editExistingProvider(page);
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action==='resource.put')await route.fulfill({status:409,json:{}});
  else await route.continue();
 });
 await page.getByLabel('Название ресурса').fill('Conflicting edit');await save.click();
 await expect(page.locator('#status')).toContainText('Ресурс или его источники изменились');
 await expect(page.locator('#provider-editor')).toBeHidden();await expect(page.locator('#pending')).toBeHidden();
 await page.getByLabel('ID ресурса Remnawave').fill('future-a');await page.getByRole('button',{name:'Посмотреть ресурс'}).click();
 await expect(page.locator('#provider-details')).toContainText('Поддержка запланирована');
 await expect(page.locator('#provider-editor')).toBeHidden();
});

test('source change and expired session cannot retain a previous resource lookup',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');
 const mode=page.locator('#source-mode'),id=page.getByLabel('ID ресурса Remnawave'),details=page.locator('#provider-details');
 const button=page.getByRole('button',{name:'Посмотреть ресурс'});
 await mode.selectOption('resource');await id.fill('panel-a');
 let arrived,release;
 const requested=new Promise(resolve=>{arrived=resolve}),gate=new Promise(resolve=>{release=resolve});
 await page.route('**/control/action',async route=>{
  if(route.request().postDataJSON().action!=='resource.get'){await route.continue();return;}
  const response=await route.fetch();arrived();await gate;await route.fulfill({response});
 });
 await button.click();await requested;
 await page.locator('#source-owner').evaluate(n=>{n.value='other-fixture';n.dispatchEvent(new Event('input',{bubbles:true}));});
 release();await expect(button).toBeEnabled();await expect(details).toBeEmpty();await page.unroute('**/control/action');
 await button.click();await expect(details).toContainText('Synthetic panel-a');
 await request.post(origin+'/fixture/expire',{data:{}});await button.click();
 await expect(details).toBeEmpty();await expect(page.locator('#signin')).toBeVisible();
});

test('route checks editor changes only its private draft and restores saved checks',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();
 await expect(page.locator('#route-check-add')).toBeDisabled();
 await draft(page);
 const target=page.locator('#route-check-target'),method=page.locator('#route-check-method');
 const list=page.locator('#route-check-list'),add=page.locator('#route-check-add');
 await expect(page.locator('#route-check-path')).toHaveValue('proxy');
 await page.locator('#route-check-required').check();
 await target.fill('home.example.invalid:22');await add.click();
 await expect(list).toContainText('home.example.invalid:22 · обязательная');
 await method.selectOption('https_204');await target.fill('https://health.example.invalid/204');await add.click();
 const expectedIP=page.locator('#route-check-ip');
 await expect(expectedIP).toBeHidden();await method.selectOption('https_exit_ip');await expect(expectedIP).toBeVisible();
 await target.fill('https://health.example.invalid/address');await expectedIP.fill('192.0.2.9');await add.click();
 await expect(list.locator('li')).toHaveCount(3);await expect(list).toContainText('192.0.2.9');
 let state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
 const current=JSON.parse(await page.locator('#plan').inputValue());
 expect(current.network.routeChecks).toEqual([{outbound:'proxy',required:true,checks:[
  {method:'tcp',target:'home.example.invalid:22'},{method:'https_204',target:'https://health.example.invalid/204'},
  {method:'https_exit_ip',target:'https://health.example.invalid/address',expected_ip:'192.0.2.9'},
 ]}]);
 expect(current.graph).toEqual(plan.graph);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await page.locator('#plan').fill('{}');await page.locator('#open-draft').click();
 await expect(list.locator('li')).toHaveCount(3);
 await list.locator('li').first().getByRole('button',{name:'Удалить проверку'}).click();
 await expect(list.locator('li')).toHaveCount(2);
 await target.fill('unsaved.example.invalid:443');await page.locator('#logout').click();
 await expect(target).toHaveValue('');await expect(expectedIP).toHaveValue('');await expect(list).toHaveText('');
 state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('phone edits a NetBird path without changing identity or publishing',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const editor=page.locator('#mesh-path'),raw=page.locator('#plan'),mode=page.locator('#mesh-mode');
 const timer=page.locator('#mesh-ice'),exit=page.locator('#mesh-detour'),apply=page.locator('#mesh-apply');
 const current=async()=>JSON.parse(await raw.inputValue());
 const value=structuredClone(plan);
 const binding={tag:'mesh',overlayId:'team',resourceId:'provider-a',networkId:'team-a',identityEpoch:5,
  managementUrl:'https://control.example.invalid',hostname:'desk'};
 value.graph.netbird={...binding,mode:'direct',directIceTimeoutSeconds:12};
 await expect(editor).toBeHidden();await raw.fill(JSON.stringify(value));
 await expect(editor).toBeVisible();await expect(timer).toHaveValue('12');
 await expect(exit).toBeDisabled();
 for(const invalid of ['1','31','0','2.5','20e0',' 2','02']){
  await timer.fill(invalid);await apply.click();await expect(timer).toBeFocused();
  expect(await current()).toEqual(value);
 }
 await timer.fill('30');await apply.click();value.graph.netbird.directIceTimeoutSeconds=30;
 expect(await current()).toEqual(value);
 await mode.selectOption('vless');await expect(timer).toBeDisabled();
 await expect(exit.locator('option')).toHaveText(['Выберите выход','proxy']);
 await apply.click();await expect(exit).toBeFocused();expect(await current()).toEqual(value);
 await exit.selectOption('proxy');await apply.click();
 value.graph.netbird={...binding,mode:'vless',detour:'proxy'};
 expect(await current()).toEqual(value);
 await mode.selectOption('direct');await expect(timer).toHaveValue('30');
 await timer.fill('');await apply.click();
 value.graph.netbird={...binding,mode:'direct'};expect(await current()).toEqual(value);
 await timer.fill('2');await apply.click();await mode.selectOption('vless');
 await exit.selectOption('proxy');await apply.click();
 value.graph.netbird={...binding,mode:'vless',detour:'proxy'};
 expect(await current()).toEqual(value);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await raw.fill('{}');await expect(editor).toBeHidden();await page.locator('#open-draft').click();
 await expect(mode).toHaveValue('vless');await expect(exit).toHaveValue('proxy');
 await mode.selectOption('direct');await expect(timer).toHaveValue('');
 expect((await current()).graph.netbird).toEqual(value.graph.netbird);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('saved route checks match the Android delivery fixture',async({page,request})=>{
 const rows=JSON.parse(readFileSync(new URL('../tools/testdata/route-check-delivery.json',import.meta.url),'utf8'));
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const value=structuredClone(plan);
 value.graph.profiles={working:{sourceId:'source-a',profileId:'source-a_http'},optional:{sourceId:'source-a',profileId:'source-a_optional'}};
 value.graph.balancers.balanced={type:'selector',members:['working','optional'],default:'working',interruptExisting:false};
 value.graph.final='working';
 const raw=page.locator('#plan');
 await raw.fill(JSON.stringify(value));
 for(const row of rows){
  await page.locator('#route-check-path').selectOption(row.outbound);
  await page.locator('#route-check-required').setChecked(row.required);
  for(const check of row.checks){
   await page.locator('#route-check-method').selectOption(check.method);
   await page.locator('#route-check-target').fill(check.target);
   await page.locator('#route-check-add').click();
  }
 }
 expect(JSON.parse(await raw.inputValue()).network.routeChecks).toEqual(rows);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await raw.fill('{}');await page.locator('#open-draft').click();
 await expect.poll(async()=>JSON.parse(await raw.inputValue()).network?.routeChecks).toEqual(rows);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});

test('each route retains only its own pending probe and required flag on a phone',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const value=structuredClone(plan);
 value.graph.profiles.home={sourceId:'source-a',profileId:'home-a'};
 value.graph.profiles.office={sourceId:'source-a',profileId:'office-a'};
 const raw=page.locator('#plan');await raw.fill(JSON.stringify(value));
 const path=page.locator('#route-check-path'),method=page.locator('#route-check-method');
 const target=page.locator('#route-check-target'),required=page.locator('#route-check-required');
 const add=page.locator('#route-check-add'),verb=page.locator('#route-check-verb'),code=page.locator('#route-check-status');
 await path.selectOption('home');await required.check();await method.selectOption('ssh_banner');
 await expect(required).toBeChecked();await target.fill('home.example.invalid:22');
 await path.selectOption('office');await expect(target).toHaveValue('');await expect(required).not.toBeChecked();
 await method.selectOption('https_status');await target.fill('https://office.example.invalid/health');await verb.selectOption('GET');await code.fill('204');
 await path.selectOption('home');await expect(target).toHaveValue('home.example.invalid:22');await expect(method).toHaveValue('ssh_banner');await expect(required).toBeChecked();await add.click();
 await path.selectOption('office');await expect(method).toHaveValue('https_status');await expect(target).toHaveValue('https://office.example.invalid/health');
 await expect(verb).toHaveValue('GET');await expect(code).toHaveValue('204');await expect(required).not.toBeChecked();await add.click();
 await path.selectOption('proxy');await expect(target).toHaveValue('');await expect(method).toHaveValue('tcp');await target.fill('third.example.invalid:443');await add.click();
 const rows=JSON.parse(await raw.inputValue()).network.routeChecks;
 expect(rows).toEqual([
  {outbound:'home',required:true,checks:[{method:'ssh_banner',target:'home.example.invalid:22'}]},
  {outbound:'office',required:false,checks:[{method:'https_status',target:'https://office.example.invalid/health',http_method:'GET',expected_status:204}]},
  {outbound:'proxy',required:false,checks:[{method:'tcp',target:'third.example.invalid:443'}]},
 ]);
});

test('changing draft ownership or replacing the document drops unsubmitted route parameters',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const target=page.locator('#route-check-target'),method=page.locator('#route-check-method'),required=page.locator('#route-check-required');
 await method.selectOption('https_exit_ip');await target.fill('https://first.example.invalid/address');await page.locator('#route-check-ip').fill('192.0.2.27');await required.check();
 await page.locator('#target-id').fill('another-device');await expect(target).toHaveValue('');await expect(method).toHaveValue('tcp');await expect(required).not.toBeChecked();
 await page.locator('#target-id').fill('device-a');await expect(target).toHaveValue('');await method.selectOption('https_exit_ip');await expect(page.locator('#route-check-ip')).toHaveValue('');
 await target.fill('https://unsaved.example.invalid/address');const raw=page.locator('#plan');await raw.fill(JSON.stringify(plan));
 await expect(target).toHaveValue('');await expect(method).toHaveValue('tcp');expect(JSON.parse(await raw.inputValue()).network.routeChecks).toBeUndefined();
});

test('Exact HTTPS body checks bind the digest to one route and preserve status-only checks',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:390,height:844});await page.goto(origin+'/#draft-title');await draft(page);
 const method=page.locator('#route-check-method'),target=page.locator('#route-check-target');
 const digest=page.getByLabel('SHA-256 ожидаемого ответа',{exact:true});
 const add=page.locator('#route-check-add'),list=page.locator('#route-check-list li');
 const url='https://service.example.invalid/readiness',first='ab'.repeat(32),second='cd'.repeat(32);
 await expect(digest).toBeHidden();await method.selectOption('https_body');
 await expect(digest).toBeVisible();await expect(page.locator('#route-check-verb')).toBeHidden();
 await target.fill(url);
 for(const bad of ['',first.slice(1),first+'a','z'.repeat(64)]){
  await digest.fill(bad);await add.click();await expect(list).toHaveCount(0);
 }
 await target.fill('http://service.example.invalid/readiness');await digest.fill(first);await add.click();
 await expect(list).toHaveCount(0);
 await target.fill(url);await digest.fill(first.toUpperCase());await add.click();await expect(list).toHaveCount(1);
 await expect(digest).toHaveValue('');await target.fill(url);await digest.fill(first);await add.click();
 await expect(list).toHaveCount(1);await digest.fill(second);await add.click();await expect(list).toHaveCount(2);
 await digest.fill(first);await method.selectOption('https_status');await expect(digest).toBeHidden();
 await target.fill(url);await add.click();await expect(list).toHaveCount(3);
 await method.selectOption('https_body');await expect(digest).toHaveValue('');
 await expect(list.first()).toContainText('GET · 200 · SHA-256');
 await expect(list.first()).not.toContainText(first);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await page.locator('#plan').fill('{}');await page.locator('#open-draft').click();
 await expect(list).toHaveCount(3);
 const saved=JSON.parse(await page.locator('#plan').inputValue()).network.routeChecks;
 expect(saved).toEqual([{outbound:'proxy',required:false,checks:[{method:'https_body',target:url,expected_body_sha256:first},
  {method:'https_body',target:url,expected_body_sha256:second},
  {method:'https_status',target:url,http_method:'HEAD',expected_status:200}]}]);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});

test('HTTPS status checks retain the chosen verb and status for each route draft',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const method=page.locator('#route-check-method'),target=page.locator('#route-check-target');
 const verb=page.getByLabel('Метод HTTP',{exact:true}),code=page.getByLabel('Ожидаемый код ответа',{exact:true});
 const add=page.locator('#route-check-add'),list=page.locator('#route-check-list li');
 const url='https://service.example.invalid/ready';
 await expect(verb).toBeHidden();await method.selectOption('https_status');
 await expect(verb).toHaveValue('HEAD');await expect(code).toHaveValue('200');
 await target.fill(url);await code.fill('199');await add.click();await expect(list).toHaveCount(0);
 await code.fill('200');await target.fill('http://service.example.invalid/ready');await add.click();await expect(list).toHaveCount(0);
 await target.fill(url);await add.click();await expect(list).toHaveCount(1);
 await target.fill(url);await add.click();await expect(list).toHaveCount(1);
 await verb.selectOption('GET');await add.click();await expect(list).toHaveCount(2);
 await target.fill(url);await code.fill('302');await add.click();await expect(list).toHaveCount(3);
 await list.filter({hasText:'GET · 200'}).getByRole('button',{name:'Удалить проверку'}).click();
 await expect(list).toHaveCount(2);await expect(list.filter({hasText:'GET · 302'})).toHaveCount(1);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await page.locator('#plan').fill('{}');await page.locator('#open-draft').click();
 await expect(list).toHaveCount(2);await expect(list.filter({hasText:'HEAD · 200'})).toHaveCount(1);
 const saved=JSON.parse(await page.locator('#plan').inputValue()).network.routeChecks[0].checks;
 expect(saved).toEqual([{method:'https_status',target:url,http_method:'HEAD',expected_status:200},
  {method:'https_status',target:url,http_method:'GET',expected_status:302}]);
 await method.selectOption('tcp');await expect(verb).toBeHidden();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('mobile route editor reports invalid HTTPS addresses without changing the draft',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const method=page.locator('#route-check-method'),target=page.getByLabel('Адрес проверки');
 const planField=page.locator('#plan'),original=await planField.inputValue();
 const add=page.locator('#route-check-add'),rows=page.locator('#route-check-list li');
 for(const [kind,invalid] of Object.entries({
  tcp:['[probe.example.invalid]:443','probe.example.invalid','example.123:80','192.0.2.256:80','a:000443'],
  ssh_banner:['[192.0.2.1]:22','[fe80::1%25eth0]:22','[::1]:22/','ssh.example.invalid:0'],
  tls:['HTTPS://probe.example.invalid/','https://[example.invalid]/','https://probe.example.invalid:/'],
  https_204:['https://a.example.invalid/a|b','https://a.example.invalid/x[y]','https://a.example.invalid/?a=%zz',
   'https://a.example.invalid/#',' https://a.example.invalid/','https://a.example.invalid/ ','https://a.example.invalid/a b'],
  https_status:['https://[','https:///path','https://example.invalid:99999/','https://example.invalid/a%','https://@example.invalid/'],
 })){
  await method.selectOption(kind);
  for(const address of invalid){
   await target.fill(address);await add.click();
   await expect(page.locator('#status')).toContainText('Проверьте поля');await expect(planField).toHaveValue(original);
  }
 }
 const escaped='https://service.example.invalid/ready%7C?a[]=ok';
 await target.fill(escaped);await add.click();
 await expect(rows).toContainText('HEAD · 200');
 await expect(page.getByLabel('Ожидаемый код ответа')).toBeVisible();
 expect(JSON.parse(await planField.inputValue()).network.routeChecks[0].checks[0].target).toBe(escaped);
 await rows.first().getByRole('button',{name:'Удалить проверку'}).click();
 const checks=[
  {method:'ssh_banner',target:'[::ffff:192.0.2.1]:22'},
  {method:'tls',target:'https://[2001:db8::1]:443/address'},
  {method:'https_204',target:'https://a.example.invalid:443/ip:6?q=2001:db8::1'},
  {method:'https_204',target:'https://a.example.invalid/?a=%2F'},
 ];
 for(const check of checks){
  await method.selectOption(check.method);await target.fill(check.target);await add.click();
 }
 await expect(rows).toHaveCount(checks.length);
 expect(JSON.parse(await planField.inputValue()).network.routeChecks[0].checks).toEqual(checks);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
});
test('mobile editor saves both exit country classes and removes only the selected predicate',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const method=page.getByLabel('Способ проверки'),target=page.getByLabel('Адрес проверки');
 const country=page.getByLabel('Расположение выхода'),add=page.getByRole('button',{name:'Добавить проверку'});
 const rows=page.locator('#route-check-list li'),input=page.locator('#plan');
 const original=await input.inputValue(),url='https://country.example.invalid:8443/';
 await expect(country).toBeHidden();await method.selectOption('https_exit_country');
 await target.fill(url);await add.click();await expect(input).toHaveValue(original);
 await country.selectOption('RU');
 for(const bad of ['http://country.example.invalid/','https://country.example.invalid/ip','https://country.example.invalid/?',
  'https://country.example.invalid/#','https://country.example.invalid/%2f','https://country.example.invalid/./',
  'https://user@country.example.invalid/','https://country.example.invalid:65536/']){
  await target.fill(bad);await add.click();await expect(input).toHaveValue(original);
 }
 await target.fill(url);await add.click();await expect(rows).toHaveCount(1);
 await target.fill(url);await add.click();await expect(rows).toHaveCount(1);
 await country.selectOption('NON_RU');await add.click();await expect(rows).toHaveCount(2);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await input.fill('{}');await page.locator('#open-draft').click();await expect(rows).toHaveCount(2);
 expect(JSON.parse(await input.inputValue()).network.routeChecks[0].checks).toEqual(['RU','NON_RU'].map(expected_exit_class=>({
  method:'https_exit_country',target:url,expected_exit_class
 })));
 await rows.filter({hasText:'За пределами России'}).getByRole('button',{name:'Удалить проверку'}).click();
 await expect(rows).toHaveCount(1);await expect(rows).toContainText('· Россия');
 await method.selectOption('tcp');await expect(country).toBeHidden();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('structured route profile remains intact while editing another route and previewing the graph',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const input=page.locator('#plan'),selector=page.getByLabel('Выход',{exact:true}),add=page.getByRole('button',{name:'Добавить проверку'});
 const profile={schemaVersion:2,id:'home-health',revision:1,deadlineMs:3000,
  leaves:[{id:'home',check:{method:'tcp',target:'home.example.invalid:443'}}],gates:[],stages:[{leaf:'home'}]};
 const adaptive={metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}};
 await input.fill(JSON.stringify({...plan,adaptive,network:{...plan.network,routeChecks:[{outbound:'proxy',required:true,profile}]}}));
 await selector.selectOption('proxy');await expect(page.getByText('Этот маршрут использует профиль проверок.',{exact:false})).toBeVisible();
 await expect(add).toBeDisabled();await expect(page.getByLabel('Способ проверки')).toBeDisabled();
 await expect(page.locator('#route-check-list')).toContainText('Профиль home-health');
 const required=page.getByLabel('Обязательная проверка при применении');await required.uncheck();
 await selector.selectOption('adaptive-work');await expect(add).toBeEnabled();await expect(page.locator('#route-profile-note')).toBeHidden();
 await page.getByLabel('Адрес проверки').fill('private.example.invalid:443');await add.click();
 const saved=JSON.parse(await input.inputValue()).network.routeChecks;
 expect(saved).toEqual([{outbound:'proxy',required:false,profile},{outbound:'adaptive-work',required:false,checks:[{method:'tcp',target:'private.example.invalid:443'}]}]);
 const bounds=page.getByRole('button',{name:'Оценить число цепочек'});await expect(bounds).toBeEnabled();
 await page.route('**/control/route-bounds',async route=>{
  expect(route.request().postDataJSON()).toEqual(adaptive);
  await route.fulfill({json:{status:'ready',limit:4096,intents:{INTERNAL:1},groups:[{group:'work',intent:'INTERNAL',upperBound:1,maxHops:1}]}});
 });
 await bounds.click();await expect(page.locator('#route-bounds-result')).toContainText('work');
 await input.fill(JSON.stringify({...plan,network:{...plan.network,routeChecks:[{outbound:'proxy',checks:[],profile}]}}));
 await expect(add).toBeDisabled();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(0);
});
test('mobile administrator groups route checks while TLS and exit evidence remain mandatory',async({page,request})=>{
 await page.setViewportSize({width:393,height:852});
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const input=page.locator('#plan'),selector=page.locator('#route-check-path');
 const checks=[
  {method:'tls',target:'https://secure.example.invalid/'},
  {method:'https_exit_country',target:'https://country.example.invalid/',expected_exit_class:'RU'},
  {method:'tcp',target:'a.example.invalid:443'},{method:'tcp',target:'b.example.invalid:443'}
 ];
 const configured={...plan,network:{...plan.network,routeChecks:[{outbound:'direct',required:false,checks}]}};
 await input.fill(JSON.stringify(configured));await expect(selector).toHaveValue('proxy');
 await selector.selectOption('direct');await page.getByRole('button',{name:'Настроить условия проверок'}).click();
 await page.getByLabel('Как объединить проверки').selectOption('quorum');
 await page.getByLabel('Минимум успешных',{exact:true}).fill('1');await page.getByLabel('Общий тайм-аут, мс').fill('6500');
 let validated;
 await page.route('**/control/route-check-profile',async route=>{
  validated=route.request().postDataJSON();await route.fulfill({json:{valid:true}});
 });
 await page.getByRole('button',{name:'Применить условия к черновику'}).click();
 await expect(page.locator('#route-check-list')).toContainText('Профиль health-direct');
 expect(validated.gates).toEqual(['check-1','check-2']);expect(validated.deadlineMs).toBe(6500);
 expect(validated.stages).toEqual([{quorum:{k:1,of:[{leaf:'check-3'},{leaf:'check-4'}]}}]);
 const result=JSON.parse(await input.inputValue());
 expect(result.network.routeChecks).toEqual([{outbound:'direct',required:false,profile:validated}]);
 expect(result.graph).toEqual(configured.graph);
 await page.getByRole('button',{name:'Настроить условия проверок'}).click();
 await expect(page.getByLabel('Как объединить проверки')).toHaveValue('quorum');
 await page.getByLabel('Как объединить проверки').selectOption('any');
 await page.getByRole('button',{name:'Применить условия к черновику'}).click();
 await expect(page.locator('#route-profile-editor')).toBeHidden();
 expect(validated.revision).toBe(2);expect(validated.stages[0].any).toHaveLength(2);
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
test('complex profile stays editable and late validation cannot overwrite a changed draft',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await draft(page);
 const input=page.locator('#plan'),open=page.getByRole('button',{name:'Настроить условия проверок'});
 const leaves=['a','b','c'].map(id=>({id,check:{method:'tcp',target:id+'.example.invalid:443'}}));
 const profile={schemaVersion:2,id:'service',revision:4,deadlineMs:7000,leaves,gates:[],stages:[{any:[{leaf:'a'},{all:[{leaf:'b'},{leaf:'c'}]}]}]};
 const original=JSON.stringify({...plan,network:{...plan.network,routeChecks:[{outbound:'proxy',required:true,profile}]}});
 await input.fill(original);await open.click();
 const mode=page.getByLabel('Как объединить проверки'),advanced=page.getByLabel('Профиль проверок, JSON');
 await expect(mode).toHaveValue('custom');expect(JSON.parse(await advanced.inputValue())).toEqual({...profile,revision:5});
 await expect(mode.locator('option[value="all"]')).toBeDisabled();
 await page.getByRole('button',{name:'Отмена',exact:true}).click();
 await expect(input).toHaveValue(original);await open.click();
 let release;const hold=new Promise(resolve=>{release=resolve;});
 await page.route('**/control/route-check-profile',async route=>{await hold;await route.fulfill({json:{valid:true}});});
 const pending=page.waitForRequest('**/control/route-check-profile');
 await page.getByRole('button',{name:'Применить условия к черновику'}).click();await pending;
 const replacement=JSON.stringify(plan);
 await input.evaluate((field,value)=>{field.value=value;field.dispatchEvent(new Event('input',{bubbles:true}));},replacement);
 release();await expect(page.locator('#route-check-editor')).toBeEnabled();await expect(input).toHaveValue(replacement);
 await expect(advanced).toHaveValue('');
});
test('reserve probe cooldown requires explicit draft opt in and never publishes',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const box=page.locator('#route-reserve-cooldown'),input=page.locator('#plan');
 await expect(box).toBeDisabled();
 const fixture=structuredClone(plan);
 fixture.graph.profiles.reserve={sourceId:'source-a',profileId:'profile-b'};
 fixture.graph.balancers['internal']={type:'selector',members:['proxy','reserve'],default:'proxy',interruptExisting:false};
 fixture.network.routeFailover={selector:'internal',networkMode:'wifi',intent:'INTERNAL'};
 await input.fill(JSON.stringify(fixture,null,2));await expect(box).toBeEnabled();await expect(box).not.toBeChecked();
 await box.check();
 expect(JSON.parse(await input.inputValue()).network.routeFailover.probeCooldown).toBe(true);
 const rolloutId=page.locator('#route-rollout-id'),share=page.locator('#route-rollout-share');
 await rolloutId.fill('fixture-canary');await share.fill('12.34');await page.locator('#route-rollout-save').click();
 expect(JSON.parse(await input.inputValue()).network.routeFailover.probeCooldownRollout).toEqual({id:'fixture-canary',basisPoints:1234});
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await input.fill('{}');await page.locator('#open-draft').click();await expect(box).toBeChecked();
 await expect(rolloutId).toHaveValue('fixture-canary');await expect(share).toHaveValue('12.34');
 const control=page.locator('#route-rollout-control');
 await control.fill('10.25');await share.fill('100');await page.locator('#route-rollout-save').click();
 expect(JSON.parse(await input.inputValue()).network.routeFailover.probeCooldownRollout).toEqual({id:'fixture-canary',basisPoints:10000,controlBasisPoints:1025});
 const before=await input.inputValue();
 await control.fill('100.01');await page.locator('#route-rollout-save').click();
 expect(await input.inputValue()).toBe(before);await expect(control).toHaveValue('10.25');
 await share.fill('0');await page.locator('#route-rollout-save').click();
 expect(JSON.parse(await input.inputValue()).network.routeFailover.probeCooldownRollout.controlBasisPoints).toBe(1025);
 expect(JSON.parse(await input.inputValue()).network.routeFailover.probeCooldownRollout.basisPoints).toBe(0);
 await box.uncheck();const removed=JSON.parse(await input.inputValue()).network.routeFailover;
 expect(removed.probeCooldown).toBeUndefined();expect(removed.probeCooldownRollout).toBeUndefined();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('conservative failover and its cohort stay in the editable draft',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const selection=page.locator('#route-decision'),input=page.locator('#plan');
 await expect(selection).toBeDisabled();
 const fixture=structuredClone(plan);
 fixture.graph.profiles.reserve={sourceId:'source-a',profileId:'profile-b'};
 fixture.graph.balancers['internal']={type:'selector',members:['proxy','reserve'],default:'proxy',interruptExisting:false};
 fixture.network.routeFailover={selector:'internal',networkMode:'wifi',intent:'INTERNAL'};
 await input.fill(JSON.stringify(fixture));await expect(selection).toBeEnabled();
 await selection.selectOption('m4-confirmed-v1');
 const id=page.locator('#route-decision-id'),share=page.locator('#route-decision-share');
 const revision=page.locator('#program-revision'),count=page.locator('#program-confirmations'),interval=page.locator('#program-interval');
 await revision.fill('7');await count.fill('2');await interval.fill('87001');await page.locator('#program-save').click();
 expect(JSON.parse(await input.inputValue()).network.routeFailover.decisionProgram).toBeUndefined();
 await revision.fill('7');await count.fill('4');await interval.fill('87001');await page.locator('#program-save').click();
 await expect.poll(async()=>JSON.parse(await input.inputValue()).network.routeFailover.decisionProgram)
  .toEqual({revision:7,confirmations:4,minSwitchIntervalMs:87001});
 await id.fill('synthetic-algorithm');await share.fill('25.05');await page.locator('#route-decision-control').fill('8.75');await page.locator('#route-decision-save').click();
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await input.fill('{}');await page.locator('#open-draft').click();await expect(selection).toHaveValue('m4-confirmed-v1');
 await expect(revision).toHaveValue('7');await expect(count).toHaveValue('4');await expect(interval).toHaveValue('87001');
 await expect(id).toHaveValue('synthetic-algorithm');await expect(share).toHaveValue('25.05');
 await expect(page.locator('#route-decision-control')).toHaveValue('8.75');
 expect(JSON.parse(await input.inputValue()).network.routeFailover.decisionRollout).toEqual({id:'synthetic-algorithm',basisPoints:2505,controlBasisPoints:875});
 await selection.selectOption('');
 const saved=JSON.parse(await input.inputValue()).network.routeFailover;
 expect(saved.decisionRevision).toBeUndefined();expect(saved.decisionRollout).toBeUndefined();expect(saved.decisionProgram).toBeUndefined();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('console safely renders source metadata and saves/reopens its private draft',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');await expect(page.locator('#load-sources')).toBeEnabled();
 await page.locator('#owner').fill('synthetic-user');await page.locator('#load-sources').click();
 await expect(page.locator('#sources')).toContainText('<img src=x');expect(await page.evaluate(()=>window.injected)).toBeUndefined();expect(await page.locator('#sources img').count()).toBe(0);
 await page.getByRole('button',{name:'Показать профили'}).click();await expect(page.locator('#profiles')).toContainText('profile-a');await expect(page.locator('#source-details')).toContainText('snapshot-a');
 await page.locator('#more-sources').click();await expect(page.locator('#sources li')).toHaveCount(2);
 await page.getByRole('link',{name:'Черновики'}).click();
 await draft(page);await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 await page.locator('#plan').fill('{}');await page.locator('#open-draft').click();await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('lost save response retries identical operation without another revision',async({page,request})=>{
 await reset(request,{failSave:true});await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);await page.locator('#save-draft').click();
 await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#plan')).toBeDisabled();await page.locator('#retry-save').click();
 await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#draft-version')).toHaveText('Версия черновика: 1');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(1);expect(state.drafts[0].revision).toBe(1);
});
test('invalid plan keeps edit available, revoked rights and logout clear private memory',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);await page.locator('#plan').fill('{"schemaVersion":1}');await page.locator('#save-draft').click();
 await expect(page.locator('#status')).toContainText('Проверьте поля');await expect(page.locator('#plan')).toBeEnabled();await expect(page.locator('#pending')).toBeHidden();
 await page.locator('#plan').fill(JSON.stringify(plan));await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#save-draft').click();
 await expect(page.locator('#status')).toContainText('Доступ отозван');await expect(page.locator('#plan')).toHaveValue('');await expect(page.locator('#save-draft')).toBeDisabled();
 await reset(request);await page.reload();await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);await page.locator('#logout').click();await expect(page.locator('#plan')).toHaveValue('');await expect(page.locator('#target-id')).toHaveValue('');
 expect(await page.evaluate(()=>localStorage.length)).toBe(0);expect(await page.evaluate(()=>sessionStorage.length)).toBe(0);
});
test('phone stays dark and desktop light within the viewport; expiry clears both drafts',async({page,request})=>{
 for(const [width,scheme] of [[360,'dark'],[769,'light']]){
  await reset(request);
  await page.setViewportSize({width,height:800});
  await page.goto(origin+'/#draft-title');
  await expect(page.locator('#save-draft')).toBeEnabled();
  await draft(page);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await expect(page.locator('html')).toHaveCSS('color-scheme',scheme);
  await request.post(origin+'/fixture/expire',{data:{}});
  await page.locator('#save-draft').click();
  await expect(page.locator('#status')).toContainText('Сессия завершена');
  await expect(page.locator('#plan')).toHaveValue('');
  await page.goto('about:blank');
 }
});

async function newSource(page){await page.locator('#owner').fill('synthetic-user');await page.locator('#new-source').click();await page.locator('#source-name').fill('Provider subscription');await page.locator('#source-secret-operation').selectOption('replace');await page.locator('#source-secret').fill(JSON.stringify({url:'https://provider.example.invalid/subscription'}));}
async function openManualRefresh(page,request,width,options){
 await reset(request,{refreshScenario:true,...options});
 await page.setViewportSize({width,height:852});await page.goto(origin+'/#sources-title');
 await expect(page.locator('#load-sources')).toBeEnabled();await page.locator('#owner').fill('synthetic-user');
 await page.locator('#load-sources').click();
 const select=async id=>{
  await page.locator('#sources li[data-source-id="'+id+'"]').getByRole('button',{name:'Настроить источник'}).click();
  await expect(page.locator('#source-id')).toHaveValue(id);
 };
 await select('source-a');
 return {select,run:page.locator('#sync-source'),inspect:page.locator('#source-job'),history:page.locator('#source-history'),
  panel:page.locator('#job-status'),pending:page.locator('#pending')};
}
test('desktop manual source refresh follows the current job and recovers from conflicts',async({page,request})=>{
 const {select,run,inspect,history,panel,pending}=await openManualRefresh(page,request,1366,{syncConflictOnce:true,syncRunningOnce:true});
 const syncCalls=async()=>(await(await request.post(origin+'/fixture/state',{data:{}})).json()).calls.filter(call=>call==='source.sync');
 await run.click();await expect(panel).toContainText('Задание уже есть');await expect(panel).toContainText('Загрузить историю');
 await expect(pending).toBeHidden();await expect(history).toBeEnabled();await expect(page.locator('#load-sources')).toBeEnabled();
 await history.click();await expect(panel).toContainText('scheduled-job');await expect(panel).toContainText('Выполняется');
 await expect(run).toBeDisabled();await expect(inspect).toBeEnabled();await run.dispatchEvent('click');
 await inspect.click();await expect(panel).toContainText('Завершено');await expect(run).toBeEnabled();
 expect(await syncCalls()).toHaveLength(1);
 await run.click();await expect(panel).toContainText('В очереди');await expect(panel).toContainText('refresh-2');
 await expect(panel).toContainText('Проверить задание');await expect(run).toBeDisabled();
 await inspect.click();await expect(panel).toContainText('Выполняется');await expect(run).toBeDisabled();
 // Only a different completed job is visible on this page.
 await page.route('**/control/action',async route=>{
  expect(route.request().postDataJSON().action).toBe('job.list');
  const job={id:'scheduled-job',sourceId:'source-a',sourceRevision:1,kind:'fetch',phase:'succeeded',attempts:1,reason:''};
  await route.fulfill({json:{sourceId:job.sourceId,jobs:[{job,updatedAt:1800000020,nextAttemptAt:0}],next:'',observedAt:1800000020}});
 },{times:1});
 await history.click();await expect(page.locator('#source-history-list')).toContainText('Завершено');
 await expect(panel).toContainText('refresh-2');await expect(run).toBeDisabled();
 await select('source-b');await expect(panel).toBeEmpty();await expect(inspect).toBeDisabled();await expect(run).toBeEnabled();
 await select('source-a');await history.click();await expect(panel).toContainText('refresh-2');await expect(run).toBeDisabled();
 await page.locator('#source-name').fill('Updated provider');await page.locator('#save-source').click();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 2');
 await history.click();await expect(page.locator('#source-history-list')).toContainText('Отменено');
 await expect(panel).toBeEmpty();await expect(inspect).toBeDisabled();await expect(run).toBeEnabled();
 expect(await syncCalls()).toHaveLength(2);
});
test('mobile manual source refresh retries uncertain requests without duplicating jobs',async({page,request})=>{
 const {run,inspect,history,panel,pending}=await openManualRefresh(page,request,393,{syncFailOnce:true,syncWrongReceiptOnce:true});
 const sent=[];
 await page.route('**/control/action',async route=>{
  const req=route.request(),op=req.postDataJSON();
  if(op.action==='source.sync'){
   sent.push(req.postData());
   if(sent.length===3)return route.abort('failed');
   if(sent.length===4)return route.fulfill({status:409,json:{}});
  }
  return route.fallback();
 });
 const retry=page.locator('#retry-save');
 await run.click();await expect(panel).toContainText('Не удалось подтвердить запуск');await expect(panel).toContainText('Повторить операцию');
 await expect(pending).toBeVisible();await expect(retry).toBeEnabled();await expect(run).toBeDisabled();await expect(inspect).toBeDisabled();
 expect(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 expect(sent).toHaveLength(1);await retry.click();await expect(panel).toContainText('В очереди');
 await expect(panel).toContainText('refresh-1');await expect(run).toBeDisabled();await expect(pending).toBeHidden();
 expect(sent).toEqual([sent[0],sent[0]]);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(1);
 await page.route('**/control/action',async route=>{
  expect(route.request().postDataJSON().action).toBe('job.get');
  return route.fulfill({status:503,json:{}});
 },{times:1});
 await inspect.click();await expect(page.locator('#status')).toContainText('Состояние задания не подтверждено');
 await expect(inspect).toBeEnabled();await expect(run).toBeDisabled();
 await inspect.click();await expect(panel).toContainText('Завершено');await expect(run).toBeEnabled();
 // The next request never reached the queue. An explicit replay now gets a conflict.
 await run.click();await expect(panel).toContainText('Не удалось подтвердить запуск');await expect(retry).toBeEnabled();
 expect(sent).toHaveLength(3);await retry.click();await expect(panel).toContainText('Задание уже есть');
 await expect(pending).toBeHidden();await expect(history).toBeEnabled();await expect(inspect).toBeDisabled();
 expect(sent[2]).not.toBe(sent[0]);expect(sent[3]).toBe(sent[2]);
 // A mismatched receipt is inconclusive, even after HTTP 200. Discarding the
 // replay must leave the accepted job discoverable without another write.
 await run.click();await expect(panel).toContainText('Не удалось подтвердить запуск');await expect(retry).toBeVisible();
 await page.locator('#discard-save').click();await expect(pending).toBeHidden();await expect(panel).toContainText('Повтор отменён');
 await expect(panel).not.toContainText('Повторить операцию');await history.click();
 await expect(panel).toContainText('refresh-2');await expect(run).toBeDisabled();await expect(inspect).toBeEnabled();
 await request.post(origin+'/fixture/revoke',{data:{}});await history.click();
 await expect(page.locator('#status')).toContainText('Доступ отозван');await expect(panel).toBeEmpty();
 await expect(page.locator('#source-id')).toHaveValue('');await expect(run).toBeDisabled();await expect(history).toBeDisabled();
 expect(sent).toHaveLength(5);
});
test('source editor saves metadata without exposing prior secrets and tracks sync job',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');await expect(page.locator('#new-source')).toBeEnabled();await newSource(page);const id=await page.locator('#source-id').inputValue();
 await page.locator('#save-source').click();await expect(page.locator('#source-version')).toContainText('Версия источника: 1');await expect(page.locator('#source-secret')).toHaveValue('');await expect(page.locator('#source-secret-operation')).toHaveValue('keep');
 await page.locator('#sync-source').click();await expect(page.locator('#job-status')).toContainText('В очереди');await page.locator('#source-job').click();await expect(page.locator('#job-status')).toContainText('Завершено');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.sources.find(s=>s.id===id).name).toBe('Provider subscription');expect(state.operations).toBe(2);expect(state.calls).not.toContain('configuration.publish');
 await page.locator('#load-sources').click();await page.locator('#sources li').filter({hasText:'Provider subscription'}).getByRole('button',{name:'Настроить источник'}).click();await expect(page.locator('#source-secret')).toHaveValue('');await expect(page.locator('#source-id')).toBeDisabled();
});
function sourceImpactHash(n){return Buffer.alloc(32,n).toString('base64url');}
function expectRetirementPayload(payload,hash){
 expect(Object.keys(payload).sort()).toEqual(['impactHash','secret','source']);
 expect(payload.impactHash===hash).toBe(true);
 expect(Object.hasOwn(payload.source,'impactHash')).toBe(false);
 expect(Object.hasOwn(payload.secret,'impactHash')).toBe(false);
 expect(payload.source.enabled).toBe(false);
}
async function expectPrivateImpact(page,...hashes){
 const exposed=await page.evaluate(values=>{
  const surfaces=[document.documentElement.outerHTML,JSON.stringify(localStorage),JSON.stringify(sessionStorage),
   ...Array.from(document.querySelectorAll('input,textarea,select'),field=>field.value)];
  return values.some(value=>surfaces.some(text=>text.includes(value)));
 },hashes);
 expect(exposed).toBe(false);
}

test('retiring a subscription clears abandoned secrets and sends only the removal',async({page,request})=>{
 await reset(request);await page.setViewportSize({width:390,height:820});await page.goto(origin+'/#sources-title');
 await expect(page.locator('#new-source')).toBeEnabled();await newSource(page);
 await page.locator('#save-source').click();await expect(page.locator('#source-version')).toContainText('Версия источника: 1');
 const operation=page.locator('#source-secret-operation'), input=page.locator('#source-secret');
 await operation.selectOption('replace');await input.fill(JSON.stringify({url:'https://abandoned.example.invalid/'}));
 await operation.selectOption('keep');await expect(input).toHaveValue('');
 await operation.selectOption('replace');await expect(input).toHaveValue('');await input.fill('abandoned replacement');
 await operation.selectOption('delete');await expect(input).toHaveValue('');await expect(input).toBeDisabled();
 await expect(page.locator('#source-withdraw-hint')).toBeVisible();await expect(page.locator('#save-source')).toBeDisabled();
 await page.locator('#source-enabled').uncheck();
 await expect(page.locator('#save-source')).toBeDisabled();
 await expect(page.locator('#source-retire-summary')).toContainText('Используемые профили - 0');
 await page.locator('#source-retire-confirm').check();await expect(page.locator('#save-source')).toBeEnabled();
 const outgoing=page.waitForRequest(r=>r.url().endsWith('/control/action')&&r.method()==='POST'&&r.postDataJSON()?.action==='source.put');
 await page.locator('#save-source').click();
 const sent=(await outgoing).postDataJSON();expect(sent.payload.secret).toEqual({operation:'delete'});
 expectRetirementPayload(sent.payload,sourceImpactHash(0));
 await expect(page.locator('#source-version')).toContainText('Версия источника: 2 · Источник отключён');
 await expect(page.locator('#source-secret-operation')).toHaveValue('keep');await expect(input).toHaveValue('');
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});
async function openRetirement(page,request,options={}){
 await reset(request);
 await page.setViewportSize({width:320,height:820});
 const state={
  source:{id:'source-bound',owner:'synthetic-user',name:'Provider subscription',mode:'resource',format:'uri',
   enabled:true,state:'active',revision:7,resourceId:'panel-a',externalUserId:'42',networkModes:['wifi'],
   validUntil:Math.floor(Date.now()/60000)*60+3631,refreshSeconds:3600,maxStaleSeconds:86400},
  impact:{profileIds:['profile-a','profile-b'],incomplete:false,publishedReferences:4,layerReferences:2,impactHash:sourceImpactHash(1)},
  reads:0,writes:[],...options
 };
 Object.assign(state.source,state.original);
 await page.route('**/control/action',async route=>{
  const body=route.request().postDataJSON();
  if(body.action==='source.list')return route.fulfill({json:{sources:[state.source],next:''}});
  if(body.action==='source.get'){
   state.reads++;
   if(state.beforeRead)await state.beforeRead();
   if(state.expiredSession)return route.fulfill({status:401,json:{}});
   if(state.readTimeout)return route.abort('timedout');
   if(state.reenabled&&!state.source.enabled)return route.fulfill({json:{...state.source,revision:9,enabled:true,state:'active',routeDependencies:state.impact}});
   if(state.readFailure)return route.fulfill({status:503,json:{}});
   return route.fulfill({json:{...state.source,resourceDisabled:state.stoppedProvider===true,routeDependencies:state.impact}});
  }
  if(body.action==='source.put'){
   state.writes.push(route.request().postData());
   if(state.conflictOnce&&state.writes.length===1)return route.fulfill({status:409,json:{code:'catalog_revision_conflict'}});
   if(state.loseOnce&&state.writes.length===1)return route.fulfill({status:503,json:{}});
   if(!state.dropReply||state.writes.length===1){
    state.source={...body.payload.source,revision:body.payload.source.revision+1,state:body.payload.source.enabled?'active':'disabled'};
    if(state.dropReply)return route.abort('failed');
   }
   if(state.failAfterAck)state.readFailure=true;
   return route.fulfill({json:state.source});
  }
  return route.fallback();
 });
 await page.goto(origin+'/#sources-title');
 await page.locator('#owner').fill(state.source.owner);
 await page.locator('#load-sources').click();
 await page.getByRole('button',{name:'Настроить источник'}).first().click();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 const enabled=page.locator('#source-enabled'),confirm=page.locator('#source-retire-confirm'),save=page.locator('#save-source');
 const reload=page.locator('#source-retire-reload'),summary=page.locator('#source-retire-summary');
 await expect(enabled).toBeChecked();
 await expect(page.locator('#source-retire')).toBeHidden();
 await enabled.uncheck();
 await expect(summary).toBeVisible();
 await expect(save).toBeDisabled();
 return {state,enabled,confirm,save,reload,summary};
}

test('retirement rechecks published and layer counts and preserves the exact resource binding on mobile',async({page,request})=>{
 const {state,confirm,save,summary}=await openRetirement(page,request);
 const original=state.source;
 await expect(summary).toContainText('Используемые профили - 2');
 await expect(summary).toContainText('Отдельные слои могут быть не учтены');
 await expect(summary).toContainText('Пары «устройство и профиль» - 4. Учтённые ссылки в слоях - 2.');
 await expect(page.locator('#source-dependencies-summary')).toContainText('Учтённые ссылки в слоях - 2.');
 await confirm.focus();await page.keyboard.press('Space');await expect(save).toBeEnabled();
 await page.locator('#owner').fill('another-owner');
 await expect(confirm).toBeDisabled();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 await page.locator('#owner').fill(original.owner);
 await confirm.check();
 await page.locator('#source-name').fill('Revised source');
 await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 await confirm.check();
 state.impact.publishedReferences++;
 await save.click();
 await expect(page.locator('#status')).toContainText('Зависимости изменились');
 await expect(summary).toContainText('Пары «устройство и профиль» - 5.');
 await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 await expect(page.locator('#source-name')).toHaveValue('Revised source');
 expect(state.writes.length).toBe(0);
 await confirm.check();state.impact.layerReferences++;await save.click();
 await expect(summary).toContainText('Учтённые ссылки в слоях - 3.');
 await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 expect(state.writes.length).toBe(0);
 const fits=await page.locator('#source-retire').evaluate(el=>[el,...el.querySelectorAll('button,label,p')].every(node=>{
  const {left,right}=node.getBoundingClientRect();
  return left>=-1&&right<=innerWidth+1&&node.scrollWidth<=node.clientWidth+1;
 }));
 expect(fits).toBe(true);
 await confirm.check();await save.click();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8 · Источник отключён');
 await expect(page.locator('#status')).toContainText('Активные политики меняются отдельной публикацией');
 await expect(page.locator('#source-retire')).toBeHidden();
 await expect(page.locator('#sync-source')).toBeDisabled();
 await expect(page.locator('#source-dependencies-summary')).toContainText('Учтённые ссылки в слоях - 3.');
 expect(state.reads).toBe(5);expect(state.writes.length).toBe(1);
 const {payload}=JSON.parse(state.writes[0]);
 const {state:previousState,...stored}=original;
 expect(previousState).toBe('active');
 expectRetirementPayload(payload,state.impact.impactHash);
 expect(payload.source).toEqual({...stored,name:'Revised source',enabled:false});expect(payload.secret).toEqual({operation:'keep'});
});

test('retirement treats malformed and missing impact as unknown and labels incomplete coverage',async({page,request})=>{
 const {state,confirm,save,reload,summary,enabled}=await openRetirement(page,request,{impact:null});
 await expect(summary).toContainText('Зависимости неизвестны');
 await expect(confirm).toBeDisabled();
 for(const impact of [
  {profileIds:[],incomplete:false,publishedReferences:0},
  {profileIds:['a'],incomplete:false,publishedReferences:0,layerReferences:0},
  {profileIds:['a'],incomplete:false,publishedReferences:-1,layerReferences:2},
  {profileIds:['a'],incomplete:false,publishedReferences:2.5,layerReferences:0},
  {profileIds:[],incomplete:true,publishedReferences:1,layerReferences:0},
  {profileIds:['a','a'],incomplete:false,publishedReferences:2,layerReferences:0}
 ]){
  state.impact={...impact,impactHash:sourceImpactHash(1)};
  await reload.click();await expect(reload).toBeEnabled();
  await expect(summary).toContainText('Зависимости неизвестны');await expect(confirm).toBeDisabled();
  await expect(save).toBeDisabled();
 }
 state.impact={profileIds:['profile-a'],incomplete:true,publishedReferences:2,layerReferences:1,impactHash:sourceImpactHash(1)};
 await reload.click();
 await expect(summary).toContainText('не менее 2');await expect(summary).toContainText('Могут быть другие зависимости');
 await expect(summary).toContainText('Учтённые ссылки в слоях - не менее 1.');
 await expect(page.locator('#source-replace')).toBeHidden();
 await confirm.check();await expect(save).toBeEnabled();
 await enabled.check();await expect(page.locator('#source-retire')).toBeHidden();
 await enabled.uncheck();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 state.impact={profileIds:['profile-a'],incomplete:false,impactHash:sourceImpactHash(1)};
 await reload.click();await expect(confirm).toBeEnabled();
 await expect(summary).toContainText('Используемые профили - 1');
 await expect(summary).not.toContainText('Учтённые ссылки в слоях');expect(state.writes.length).toBe(0);
});

test('retirement without a canonical impact hash keeps dependency details and ordinary edits available',async({page,request})=>{
 const {state,enabled,confirm,save,reload,summary}=await openRetirement(page,request);
 const hash=state.impact.impactHash;
 async function blocked(){
  await expect(reload).toBeEnabled();
  await expect(summary).toContainText('Сервер не подтвердил версию зависимостей');
  await expect(summary).toContainText('Пары «устройство и профиль» - 4. Учтённые ссылки в слоях - 2.');
  await expect(page.locator('#source-dependencies-profiles li')).toHaveText(['profile-a','profile-b']);
  await expect(page.locator('#source-replace')).toBeVisible();
  await expect(confirm).not.toBeChecked();await expect(confirm).toBeDisabled();await expect(save).toBeDisabled();
  expect(state.writes.length).toBe(0);
 }
 // Losing the hash on the final read must also invalidate an existing confirmation.
 await confirm.check();delete state.impact.impactHash;await save.click();await blocked();
 // A 43-character base64url string can still have non-zero unused bits in its last digit.
 for(const invalid of [null,[hash],'',hash.slice(1),hash+'=','+'+hash.slice(1),hash.slice(0,-1)+'B']){
  state.impact.impactHash=invalid;await reload.click();await blocked();
 }
 await enabled.check();await expect(page.locator('#source-retire')).toBeHidden();
 await page.locator('#source-name').fill('Edited without retirement');
 await expect(save).toBeEnabled();await save.click();
 await expect(page.locator('#status')).toContainText('Источник сохранён');
 expect(state.writes.length).toBe(1);
 const {payload}=JSON.parse(state.writes[0]);
 expect(Object.keys(payload).sort()).toEqual(['secret','source']);
 expect(Object.hasOwn(payload.source,'impactHash')).toBe(false);
 expect(payload.source).toMatchObject({name:'Edited without retirement',enabled:true,revision:7});
 expect(payload.secret).toEqual({operation:'keep'});
});

test('retirement requires fresh consent when only the impact hash changes',async({page,request})=>{
 const first=sourceImpactHash(1),next=sourceImpactHash(255);
 let logged=false;
 page.on('console',message=>{if([first,next].some(hash=>message.text().includes(hash)))logged=true;});
 const {state,enabled,confirm,save,summary}=await openRetirement(page,request);
 await expectPrivateImpact(page,first);
 const before=await summary.textContent();
 await confirm.check();state.impact.impactHash=next;await save.click();
 await expect(page.locator('#status')).toContainText('Зависимости изменились');
 await expect(summary).toHaveText(before);
 await expect(page.locator('#source-dependencies-profiles li')).toHaveText(['profile-a','profile-b']);
 await expect(confirm).toBeEnabled();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 expect(state.reads).toBe(2);expect(state.writes.length).toBe(0);
 await expectPrivateImpact(page,first,next);
 await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Источник отключён');
 expect(state.reads).toBe(4);expect(state.writes.length).toBe(1);
 expectRetirementPayload(JSON.parse(state.writes[0]).payload,next);
 await expectPrivateImpact(page,first,next);
 // The post-write read also contains a valid hash. Re-enabling must not echo it.
 await enabled.check();await save.click();
 await expect(page.locator('#status')).toContainText('Источник сохранён');
 expect(state.reads).toBe(4);expect(state.writes.length).toBe(2);
 const {payload}=JSON.parse(state.writes[1]);
 expect(Object.keys(payload).sort()).toEqual(['secret','source']);
 expect(Object.hasOwn(payload.source,'impactHash')).toBe(false);
 expect(payload.source).toMatchObject({revision:8,enabled:true});
 await expectPrivateImpact(page,first,next);expect(logged).toBe(false);
});

test('retirement conflict with zero dependencies requires a fresh read and a new confirmed request',async({page,request})=>{
 const first=sourceImpactHash(2),next=sourceImpactHash(3);
 const {state,confirm,save,reload,summary}=await openRetirement(page,request,{conflictOnce:true,
  impact:{profileIds:[],incomplete:false,publishedReferences:0,layerReferences:0,impactHash:first}});
 await expect(summary).toContainText('Используемые профили - 0');
 await expect(summary).toContainText('Пары «устройство и профиль» - 0. Учтённые ссылки в слоях - 0.');
 await page.locator('#source-name').fill('Pending edit');
 await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Источник или его зависимости изменились');
 await expect(page.locator('#pending')).toBeHidden();
 await expect(summary).toContainText('Зависимости неизвестны');
 await expect(confirm).toBeDisabled();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 expect(state.reads).toBe(2);expect(state.writes.length).toBe(1);
 const rejected=JSON.parse(state.writes[0]);
 expectRetirementPayload(rejected.payload,first);
 delete state.impact.impactHash;await reload.click();
 await expect(summary).toContainText('Сервер не подтвердил версию зависимостей');
 await expect(confirm).toBeDisabled();await expect(save).toBeDisabled();
 expect(state.reads).toBe(3);expect(state.writes.length).toBe(1);
 state.impact.impactHash=next;await reload.click();
 await expect(summary).toContainText('Используемые профили - 0');
 await expect(confirm).toBeEnabled();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 await expect(page.locator('#source-name')).toHaveValue('Pending edit');
 expect(state.reads).toBe(4);expect(state.writes.length).toBe(1);
 await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Источник отключён');
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8');
 expect(state.reads).toBe(6);expect(state.writes.length).toBe(2);
 const accepted=JSON.parse(state.writes[1]);
 expectRetirementPayload(accepted.payload,next);
 expect(accepted.requestId).toBeTruthy();expect(accepted.requestId).not.toBe(rejected.requestId);
 expect(accepted.payload.source).toEqual(rejected.payload.source);
 expect(accepted.payload.source.name).toBe('Pending edit');
});

test('retirement invalidates a failed read and rejects changed identity or revision',async({page,request})=>{
 const {state,confirm,save,reload,summary}=await openRetirement(page,request);
 await confirm.check();state.readFailure=true;await save.click();
 await expect(summary).toContainText('Зависимости неизвестны');await expect(confirm).not.toBeChecked();
 await expect(page.locator('#pending')).toBeHidden();await expect(save).toBeDisabled();
 state.readFailure=false;await reload.click();await confirm.check();
 state.source.externalUserId='43';await save.click();
 await expect(page.locator('#status')).toContainText('Отключение не отправлено');await expect(confirm).toBeDisabled();
 state.source.externalUserId='42';await reload.click();await confirm.check();
 state.source.revision++;await save.click();
 await expect(summary).toContainText('Зависимости неизвестны');await expect(confirm).toBeDisabled();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 expect(state.writes.length).toBe(0);
});

test('leaving the sources workspace cancels an outstanding retirement review',async({page,request})=>{
 const {state,confirm,save}=await openRetirement(page,request);
 await confirm.check();
 let resume,started;
 const pause=new Promise(done=>{resume=done;});
 const reading=new Promise(done=>{started=done;});
 state.beforeRead=async()=>{started();await pause;};
 try{
  await save.click();await reading;
  await page.evaluate(()=>{location.hash='#draft-title';});
  await expect(page.locator('#source-retire')).toBeHidden();
 }finally{resume();}
 await page.evaluate(()=>{location.hash='#sources-title';});
 await expect(confirm).toBeEnabled();await expect(confirm).not.toBeChecked();
 await expect(save).toBeDisabled();await expect(page.locator('#pending')).toBeHidden();
 expect(state.writes.length).toBe(0);
});

test('retirement conflict with a new revision keeps edits locked until the source is reopened',async({page,request})=>{
 const {state,confirm,save,reload}=await openRetirement(page,request,{conflictOnce:true});
 const name=page.locator('#source-name'),item=page.locator('#sources li');
 await name.fill('Unsubmitted name');await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Источник или его зависимости изменились');
 await expect(item).not.toContainText('Показать профили');
 await expect(page.locator('#sync-source')).toBeDisabled();
 const updated={...state.source,revision:8,name:'Updated elsewhere'};
 state.source=updated;await reload.click();
 await expect(page.locator('#status')).toContainText('нажмите «Настроить источник»');
 await expect(name).toHaveValue('Unsubmitted name');await expect(name).toBeDisabled();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 7');
 await expect(confirm).not.toBeChecked();await expect(confirm).toBeDisabled();
 await expect(save).toBeDisabled();await expect(page.locator('#pending')).toBeHidden();
 await expect(item).not.toContainText('Показать профили');
 const reopen=item.getByRole('button',{name:'Настроить источник'});
 state.source={...updated,revision:7,name:'Old response'};await reopen.click();
 await expect(page.locator('#status')).toContainText('Не удалось получить актуальную версию источника');
 await expect(name).toHaveValue('Unsubmitted name');await expect(save).toBeDisabled();
 await expect(item).not.toContainText('Показать профили');
 state.source=updated;await reopen.click();
 await expect(name).toHaveValue('Updated elsewhere');await expect(name).toBeEnabled();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8');
 await expect(item).toContainText('Updated elsewhere');await expect(item).toContainText('v8');
 await expect(item).toContainText('Показать профили');await expect(page.locator('#source-enabled')).toBeChecked();
 await page.locator('#source-enabled').uncheck();
 await expect(confirm).toBeEnabled();await expect(confirm).not.toBeChecked();await expect(save).toBeDisabled();
 expect(state.reads).toBe(5);expect(state.writes.length).toBe(1);
});

async function lostRetirement(page,request,showProfiles=false){
 const {state,confirm,save}=await openRetirement(page,request,{dropReply:true});
 if(showProfiles){
  await page.getByRole('button',{name:'Показать профили',exact:true}).click();
  await expect(page.locator('#profiles')).toContainText('profile-a');
 }
 await confirm.check();await save.click();
 await expect(page.locator('#pending')).toBeVisible();
 expect(state.reads).toBe(2);expect(state.writes.length).toBe(1);
 expectRetirementPayload(JSON.parse(state.writes[0]).payload,state.impact.impactHash);
 return state;
}

test('discarding a lost retirement reply refreshes the source and removes obsolete actions',async({page,request})=>{
 const state=await lostRetirement(page,request,true);
 await page.locator('#discard-save').click();
 await expect(page.locator('#status')).toContainText('Повтор отменён. Показано текущее состояние источника');
 await expect(page.locator('#pending')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8 · Источник отключён');
 await expect(page.locator('#source-enabled')).not.toBeChecked();
 await expect(page.locator('#source-retire')).toBeHidden();
 await expect(page.locator('#sync-source')).toBeDisabled();await expect(page.locator('#source-history')).toBeEnabled();
 await expect(page.locator('#source-details')).toBeHidden();await expect(page.locator('#profiles')).toBeEmpty();
 const item=page.locator('#sources li');
 await expect(item).toHaveCount(1);await expect(item).toContainText('Источник отключён · v8');
 await expect(item).toContainText('Настроить источник');await expect(item).not.toContainText('Показать профили');
 expect(state.reads).toBe(3);expect(state.writes.length).toBe(1);
});

test('failed retirement recovery removes the previous confirmation and stale controls',async({page,request})=>{
 for(const failure of ['network','timeout','older','expired']){
  const state=await lostRetirement(page,request);
  if(failure==='network')state.readFailure=true;
  if(failure==='timeout')state.readTimeout=true;
  if(failure==='older')state.source.revision=6;
  if(failure==='expired')state.expiredSession=true;
  await page.locator('#discard-save').click();
  if(failure==='expired'){
   await expect(page.locator('#status')).toContainText('Сессия завершена');
   await expect(page.locator('#workspace')).toBeHidden();await expect(page.locator('#sources')).toBeEmpty();
  }else{
   await expect(page.locator('#status')).toContainText('Не удалось проверить версию');
   await expect(page.locator('#sources li')).toContainText('Настроить источник');
   await expect(page.locator('#sources li')).not.toContainText('Показать профили');
  }
  await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#source-id')).toHaveValue('');
  await expect(page.locator('#source-retire-confirm')).not.toBeChecked();
  await expect(page.locator('#sync-source')).toBeDisabled();await expect(page.locator('#source-history')).toBeDisabled();
  expect(state.reads).toBe(3);expect(state.writes.length).toBe(1);
  await page.unroute('**/control/action');await page.goto('about:blank');
 }
});

test('late retirement recovery cannot restore a previous owner or workspace',async({page,request})=>{
 for(const change of ['workspace','owner']){
  const state=await lostRetirement(page,request);
  let arrive,release;
  const started=new Promise(resolve=>{arrive=resolve;}),gate=new Promise(resolve=>{release=resolve;});
  state.beforeRead=async()=>{arrive();await gate;};
  try{
   await page.locator('#discard-save').click();await started;
   await expect(page.locator('#source-id')).toHaveValue('');
   await expect(page.locator('#sources li')).not.toContainText('Показать профили');
   if(change==='workspace'){
    await page.evaluate(()=>{location.hash='#draft-title';});await expect(page.locator('#draft-title')).toBeVisible();
    await page.evaluate(()=>{location.hash='#sources-title';});await expect(page.locator('#sources-title')).toBeVisible();
   }else{
    await page.locator('#owner').evaluate(field=>{
     const initial=field.value;
     for(const value of ['another-owner',initial]){field.value=value;field.dispatchEvent(new Event('input',{bubbles:true}));}
    });
   }
  }finally{release();}
  await expect(page.locator('#load-sources')).toBeEnabled();
  await expect(page.locator('#source-version')).toHaveText('Источник не выбран');
  await expect(page.locator('#source-id')).toHaveValue('');await expect(page.locator('#source-retire')).toBeHidden();
  await expect(page.locator('#sync-source')).toBeDisabled();await expect(page.locator('#source-history')).toBeDisabled();
  await expect(page.locator('#sources')).not.toContainText('Показать профили');
  if(change==='owner')await expect(page.locator('#sources')).toBeEmpty();
  expect(state.reads).toBe(3);expect(state.writes.length).toBe(1);
  await page.unroute('**/control/action');await page.goto('about:blank');
 }
});

test('retirement replays only the unacknowledged write and keeps follow-up reads separate',async({page,request})=>{
 const {state,confirm,save}=await openRetirement(page,request,{dropReply:true,failAfterAck:true});
 const reviewed=state.impact.impactHash;
 await confirm.check();await save.click();
 await expect(page.locator('#pending')).toBeVisible();
 expect(state.reads).toBe(2);expect(state.writes.length).toBe(1);
 expectRetirementPayload(JSON.parse(state.writes[0]).payload,reviewed);
 await expectPrivateImpact(page,reviewed);
 state.impact.impactHash=sourceImpactHash(4);
 await page.locator('#retry-save').click();
 await expect(page.locator('#status')).toContainText('Источник отключён. Не удалось обновить зависимости');
 await expect(page.locator('#pending')).toBeHidden();
 await expect(page.locator('#source-enabled')).not.toBeChecked();await expect(page.locator('#source-retire')).toBeHidden();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 8');
 state.readFailure=false;await page.locator('#source-dependencies-refresh').click();
 await expect(page.locator('#source-dependencies-summary')).toContainText('Учтённые ссылки в слоях - 2.');
 expect(state.writes.length).toBe(2);expect(state.writes[1]===state.writes[0]).toBe(true);
 expectRetirementPayload(JSON.parse(state.writes[1]).payload,reviewed);
 expect(state.reads).toBe(4);
});

test('retirement of a disabled provider retains the original name and blocks impossible refreshes',async({page,request})=>{
 const name='  Synthetic provider  ';
 const {state,confirm,save}=await openRetirement(page,request,{original:{name,state:'resource_disabled'},stoppedProvider:true});
 await expect(page.locator('#sync-source')).toBeDisabled();await expect(page.locator('#source-name')).toBeDisabled();
 await expect(page.locator('#source-version')).toContainText('Ресурс отключён');
 const before=state.source;
 await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Активные политики меняются отдельной публикацией');
 expect(state.writes.length).toBe(1);
 const {payload}=JSON.parse(state.writes[0]);
 expectRetirementPayload(payload,state.impact.impactHash);
 expect(payload.source).toEqual({id:before.id,owner:before.owner,name,mode:'resource',enabled:false,revision:7,
  resourceId:'panel-a',externalUserId:'42',format:'uri',networkModes:['wifi'],validUntil:before.validUntil,
  refreshSeconds:3600,maxStaleSeconds:86400});
 expect(payload.secret).toEqual({operation:'keep'});
 await expect(page.locator('#sync-source')).toBeDisabled();
 await expect(page.locator('#source-history')).toBeEnabled();
 await expect(page.locator('#source-enabled')).toBeDisabled();await expect(save).toBeDisabled();
 await expect(page.locator('#source-resource-disabled')).toBeVisible();
 await expect(page.locator('#sources li')).toHaveCount(1);
 await expect(page.locator('#sources li')).toContainText('Источник отключён · v8');
 await expect(page.locator('#sources li')).toContainText('Настроить источник');
 await expect(page.locator('#sources li')).not.toContainText('Показать профили');
 await expect(page.locator('#source-details')).toBeHidden();
 state.stoppedProvider=false;await page.locator('#source-dependencies-refresh').click();
 await expect(page.locator('#source-enabled')).toBeEnabled();await expect(page.locator('#source-enabled')).not.toBeChecked();
 await expect(page.locator('#source-resource-disabled')).toBeHidden();
 await expect(page.locator('#sync-source')).toBeDisabled();
 expect(state.writes.length).toBe(1);
});

test('a replayed retirement receipt cannot present an older state as current',async({page,request})=>{
 const {state,confirm,save}=await openRetirement(page,request,{loseOnce:true,reenabled:true});
 await confirm.check();await save.click();
 await expect(page.locator('#pending')).toBeVisible();
 await page.locator('#retry-save').click();
 await expect(page.locator('#status')).toContainText('После отключения источник изменился');
 await expect(page.locator('#source-version')).toHaveText('Источник не выбран');
 await expect(page.locator('#source-id')).toHaveValue('');
 await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#sync-source')).toBeDisabled();
 expect(state.writes.length).toBe(2);expect(state.writes[0]===state.writes[1]).toBe(true);
 expectRetirementPayload(JSON.parse(state.writes[0]).payload,state.impact.impactHash);
});

test('an expired or disabled manual source never starts an import',async({page,request})=>{
 const {state,confirm,save}=await openRetirement(page,request,{original:{mode:'manual',resourceId:'',externalUserId:'',
  validUntil:Math.floor(Date.now()/1000)-120,state:'expired'}});
 await expect(page.locator('#source-import-file')).toBeDisabled();
 await expect(page.locator('#source-import')).toBeDisabled();
 await confirm.check();await save.click();
 await expect(page.locator('#status')).toContainText('Активные политики меняются отдельной публикацией');
 await expect(page.locator('#source-import-file')).toBeDisabled();await expect(page.locator('#source-import')).toBeDisabled();
 expect(state.writes.length).toBe(1);
 expectRetirementPayload(JSON.parse(state.writes[0]).payload,state.impact.impactHash);
});

test('device subscription saves an immutable Wi-Fi binding without retaining the credential',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');await expect(page.locator('#new-source')).toBeEnabled();
 await newSource(page);const id=await page.locator('#source-id').inputValue(),binding=page.locator('#source-device');
 await expect(binding).toBeHidden();
 await page.locator('#source-mode').selectOption('device');await expect(binding).toBeEnabled();
 await binding.fill('device-a');await page.locator('#source-modes').selectOption('cellular');
 await page.locator('#save-source').click();await expect(page.locator('#status')).toContainText('Проверьте');
 await page.locator('#source-modes').selectOption('wifi');await page.locator('#save-source').click();
 await expect(page.locator('#source-version')).toContainText('Версия источника: 1');
 await expect(binding).toHaveValue('device-a');await expect(binding).toBeDisabled();
 await expect(page.locator('#source-mode')).toBeDisabled();await expect(page.locator('#source-secret')).toHaveValue('');
 await page.locator('#sync-source').click();await expect(page.locator('#job-status')).toContainText('В очереди');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.sources.find(s=>s.id===id)).toMatchObject({mode:'device',fetchDeviceId:'device-a',networkModes:['wifi']});
 expect(state.calls.filter(call=>call==='source.put')).toHaveLength(1);
 expect(state.calls).not.toContain('configuration.publish');
 await page.locator('#logout').click();await expect(binding).toHaveValue('');await expect(binding).toBeHidden();
});
test('source mutation lost acknowledgment retries the same request and clears new secret on success',async({page,request})=>{
 await reset(request,{failSave:true});await page.goto(origin+'/#sources-title');await expect(page.locator('#new-source')).toBeEnabled();await newSource(page);await page.locator('#save-source').click();await expect(page.locator('#pending')).toBeVisible();await expect(page.locator('#source-secret')).toBeDisabled();
 await page.locator('#retry-save').click();await expect(page.locator('#pending')).toBeHidden();await expect(page.locator('#source-version')).toContainText('Версия источника: 1');await expect(page.locator('#source-secret')).toHaveValue('');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.operations).toBe(1);expect(state.sources.filter(s=>s.name==='Provider subscription')).toHaveLength(1);
});
test('source permission withdrawal erases unsent credentials and disables mutation',async({page,request})=>{
 await reset(request);await page.goto(origin+'/#sources-title');await expect(page.locator('#new-source')).toBeEnabled();await newSource(page);await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#save-source').click();
 await expect(page.locator('#status')).toContainText('Доступ отозван');await expect(page.locator('#source-secret')).toHaveValue('');await expect(page.locator('#source-name')).toHaveValue('');await expect(page.locator('#save-source')).toBeDisabled();
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
});

test('desired device view keeps revision provenance and hostile content separate from activation',async({page,request})=>{
 await reset(request);await page.goto(origin);await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.locator('#inventory-device').fill('device-a');await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-view')).toBeVisible();await expect(page.locator('#inventory-state')).toHaveText('Назначены · версия 7');
 await expect(page.locator('#inventory-meta')).toContainText('Желаемая версия7');await expect(page.locator('#inventory-meta')).toContainText('Версия выданной политики23');
 await expect(page.locator('#inventory-meta')).toContainText('Источник выданной политикиСоответствует желаемой');
 await expect(page.locator('#inventory-issued-algorithm')).toHaveText('Алгоритм m4-confirmed-v1');
 await expect(page.locator('#inventory-report')).toHaveText('Откат · политика 23');
 await expect(page.locator('#inventory-meta')).toContainText('Откат · политика 23');await expect(page.locator('#inventory-meta')).toContainText('Активная политика на момент отчёта21');
 await expect(page.locator('#inventory-meta')).toContainText('a'.repeat(64));
 await expect(page.locator('#inventory-layers')).toContainText('template-a');await expect(page.locator('#inventory-fields')).toContainText('/network/dnsStrategy');await expect(page.locator('#inventory-fields')).toContainText('template-a');
 await expect(page.locator('#inventory-restrictions')).toContainText('choice');await expect(page.locator('#inventory-effective')).toContainText('<img src=x');
 expect(await page.locator('#inventory-view img').count()).toBe(0);expect(await page.evaluate(()=>window.injected)).toBeUndefined();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();expect(state.calls).toContain('configuration.inventory.get');expect(state.calls).not.toContain('configuration.publish');expect(state.operations).toBe(0);
 await page.setViewportSize({width:360,height:800});expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('#logout').click();await expect(page.locator('#inventory-view')).toBeHidden();await expect(page.locator('#inventory-effective')).toHaveText('');
});

test('desired device view distinguishes unassigned expired and mismatched responses',async({page,request})=>{
 await reset(request);await page.goto(origin);await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.locator('#inventory-device').fill('device-unassigned');await page.locator('#load-inventory').click();await expect(page.locator('#inventory-state')).toHaveText('Слои не назначены');await expect(page.locator('#inventory-effective')).toHaveText('Настройки из управляемых слоёв отсутствуют.');
 await page.getByText('Настройки выданной политики',{exact:true}).click();
 await expect(page.locator('#inventory-issued-config')).toBeVisible();
 await expect(page.locator('#inventory-issued-config')).toContainText('"routeFinal": "direct"');
 await expect(page.locator('#inventory-issued-algorithm')).toHaveText('Алгоритм m1-local-v1');
 await expect(page.locator('#layer-from-device')).toBeDisabled();
 await expect(page.locator('#inventory-meta')).toContainText('Ожидаем результат применения');
 await expect(page.locator('#inventory-meta')).toContainText('Источник не зафиксирован');
 await page.locator('#inventory-device').fill('device-expired');await page.locator('#load-inventory').click();await expect(page.locator('#inventory-state')).toHaveText('Срок назначения истёк · версия 7');
 await expect(page.locator('#inventory-meta')).toContainText('Применение политики 23 не подтверждено. Архивный отчёт · Откат политики 22');
 await expect(page.locator('#inventory-meta')).toContainText('Выдана из другой ревизии');
 await expect(page.locator('#inventory-issued-algorithm')).toBeHidden();
 await expect(page.locator('#inventory-issued-algorithm')).toHaveText('');
 await page.locator('#inventory-device').fill('device-mismatch');await page.locator('#load-inventory').click();await expect(page.locator('#status')).toContainText('Проверьте поля');await expect(page.locator('#inventory-view')).toBeHidden();
 await page.locator('#inventory-device').fill('device-a');await page.locator('#load-inventory').click();await expect(page.locator('#inventory-view')).toBeVisible();
 await request.post(origin+'/fixture/revoke',{data:{}});await page.locator('#load-inventory').click();await expect(page.locator('#inventory-view')).toBeHidden();await expect(page.locator('#inventory-meta')).toHaveText('');
});


test('mobile inventory separates layer assignment from an issued policy and clears previous device details',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:320,height:720});
 await page.goto(origin);
 const input=page.locator('#inventory-device'),note=page.locator('#inventory-assignment-note');
 async function select(device){
  await input.fill(device);
  await input.press('Enter');
 }
 await select('device-unassigned');
 await expect(page.getByRole('heading',{name:'Назначение управляемых слоёв'})).toBeVisible();
 await expect(note).toHaveText('Сервер выдал политику версии 3. Подробнее в разделе «Настройки выданной политики».');
 await expect(page.locator('#inventory-report')).toHaveText('Ожидаем результат применения');
 await page.getByText('Настройки выданной политики',{exact:true}).click();
 await expect(page.locator('#inventory-issued-config')).toContainText('m1-local-v1');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await select('device-summary-only');
 await expect(note).toHaveText('Сервер выдал политику версии 3.');
 await expect(page.locator('#inventory-issued-settings')).toBeHidden();
 await expect(page.locator('#inventory-issued-config')).toHaveText('');
 await select('device-no-policy');
 await expect(page.locator('#inventory-issued')).toHaveText('Ещё не выдана');
 await expect(note).toBeHidden();
 await expect(note).toHaveText('');
 await select('device-unassigned');
 await expect(note).toBeVisible();
 await request.post(origin+'/fixture/revoke',{data:{}});
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-view')).toBeHidden();
 await expect(note).toHaveText('');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
});

test('device workspace is private until sign in and opens a safe linked device',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:360,height:800});
 await page.route('**/session',route=>route.fulfill({status:401,json:{}}));
 await page.goto(origin+'/#device=device-a');
 await expect(page.locator('#status')).toHaveText('Войдите с административной учётной записью.');
 await expect(page.locator('#login')).toBeEnabled();
 await expect(page.locator('#workspace')).toBeHidden();
 const engineBuild=page.locator('#android-engine-build');
 await expect(engineBuild).toBeHidden();
 let state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls).not.toContain('configuration.inventory.get');
 await page.unroute('**/session');
 await page.reload();
 await expect(page.locator('#inventory-view')).toBeVisible();
 const manifest=JSON.parse(readFileSync(new URL('../console-ui/android-engine-build.json',import.meta.url),'utf8'));
 await engineBuild.locator('summary').click();
 await expect(engineBuild).toContainText('Android '+manifest.versionName+' · код '+manifest.versionCode);
 for(const [name,revision] of Object.entries(manifest.engines)){
  await expect(engineBuild.getByText(name,{exact:true})).toBeVisible();
  await expect(engineBuild.getByText(revision,{exact:true})).toBeVisible();
 }
 await expect(engineBuild.getByRole('link')).toHaveAttribute('href','https://github.com/nd4y/syn443-android/tree/'+manifest.androidRevision);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await expect(page.locator('#inventory-device')).toHaveValue('device-a');
 await expect(page.locator('#inventory-issued')).toHaveText('Версия 23');
 await expect(page.locator('#inventory-report-time')).toHaveAttribute('datetime',/^20/);
 expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
 await page.goto(origin+'/#device=bad%2Fid');
 await page.reload();
 await expect(page.locator('#workspace')).toBeVisible();
 await expect(page.locator('#inventory-device')).toHaveValue('');
 await expect(page.locator('#inventory-view')).toBeHidden();
 state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls.filter(call=>call==='configuration.inventory.get')).toHaveLength(1);
 expect(state.operations).toBe(0);
});

test('mobile device form submits by keyboard and cannot keep a stale device selected',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:360,height:800});
 await page.goto(origin+'/#draft-title');
 const input=page.locator('#inventory-device'),view=page.locator('#inventory-view');
 await expect(page.locator('#console-nav-toggle')).toBeVisible();
 await draft(page);
 await page.locator('#console-nav-toggle').click();
 await page.getByRole('link',{name:'Устройства'}).click();
 await expect(input).toBeEnabled();
 await input.fill('device-a');
 await input.press('Enter');
 await expect(view).toBeVisible();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await expect(page.locator('#inventory-details')).not.toHaveAttribute('open','');
 await expect(page.locator('#layer-from-device')).toBeEnabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await input.fill('device-unassigned');
 await expect(view).toBeHidden();
 await expect(page.locator('#layer-from-device')).toBeDisabled();
 await expect(page.locator('#inventory-meta')).toHaveText('');
 await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 await input.press('Enter');
 await expect(page.locator('#inventory-state')).toHaveText('Слои не назначены');
 await expect(page.locator('#layer-from-device')).toBeDisabled();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls.filter(call=>call==='configuration.inventory.get')).toHaveLength(2);
 expect(state.operations).toBe(0);
});

async function rgbContrast(locator,background){
 return locator.evaluate((node,fallback)=>{
  const rgb=value=>value.match(/[0-9.]+/g).slice(0,3).map(Number);
  const luminance=channels=>channels.map(value=>value/255).map(value=>value<=0.04045?value/12.92:((value+0.055)/1.055)**2.4).reduce((total,value,index)=>total+value*[0.2126,0.7152,0.0722][index],0);
  const style=getComputedStyle(node),surface=style.backgroundColor==='rgba(0, 0, 0, 0)'?getComputedStyle(document.querySelector(fallback)).backgroundColor:style.backgroundColor;
  const values=[luminance(rgb(style.color)),luminance(rgb(surface))].sort((a,b)=>b-a);
  return (values[0]+0.05)/(values[1]+0.05);
 },background);
}

test('phone uses the native dark surface, readable controls and a reversible desktop breakpoint',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:320,height:840});
 await page.emulateMedia({colorScheme:'light'});
 await page.goto(origin+'/#inventory-title');
 const field=page.locator('#inventory-device');
 const primary=page.locator('#load-inventory');
 const toggle=page.locator('#console-nav-toggle');
 await expect(primary).toBeEnabled();
 await field.fill('unsent-device');
 for(const width of [320,390,768,769,390]){
  await page.setViewportSize({width,height:840});
  const phone=width<=768;
  await expect(page.locator('html')).toHaveCSS('color-scheme',phone?'dark':'light');
  await expect(page.locator('html')).toHaveCSS('font-family',phone?/Roboto/:/Red Hat/);
  await expect(field).toHaveValue('unsent-device');
  if(!phone){
   await expect(page.locator('#desktop-nav-toggle')).toBeVisible();
   await expect(toggle).toBeHidden();
   continue;
  }
  await expect(page.locator('body')).toHaveCSS('background-color','rgb(20, 19, 24)');
  await expect(primary).toHaveCSS('background-color','rgb(208, 188, 255)');
  for(const item of [toggle, page.locator('#logout'), primary, page.locator('#device-revocation-read'), field]){
   const box=await item.boundingBox();
   expect(Math.min(box.width,box.height)).toBeGreaterThanOrEqual(48);
   expect(await rgbContrast(item,'.masthead')).toBeGreaterThanOrEqual(4.5);
  }
  await expect(page.locator('.brand-mark path')).toHaveCSS('stroke','rgb(56, 30, 114)');
  for(const button of [primary, page.locator('#logout'), page.locator('#device-revocation-read')]){
   const offset=await button.evaluate(node=>{
    const rect=node.getBoundingClientRect();
    const label=node.querySelector('.pf-v6-c-button__text').getBoundingClientRect();
    return Math.abs(rect.y+rect.height/2-label.y-label.height/2);
   });
   expect(offset).toBeLessThan(2);
  }
  await toggle.press('Enter');
  const current=page.locator('#console-nav a[aria-current="page"]');
  await expect(current).toBeFocused();
  await expect(current).toHaveCSS('outline-style','solid');
  await expect(current).toHaveCSS('background-color','rgb(74, 68, 88)');
  for(const link of await page.locator('#console-nav').getByRole('link').all()){
   expect((await link.boundingBox()).height).toBeGreaterThanOrEqual(48);
   expect(await rgbContrast(link,'#console-navigation')).toBeGreaterThanOrEqual(4.5);
  }
  await page.keyboard.press('Escape');
  await expect(toggle).toBeFocused();
 }
 await expect(field).toHaveValue('unsent-device');
 expect((await (await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});

test('phone honors reduced motion and system colors without losing navigation or focus',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:360,height:640});
 await page.emulateMedia({reducedMotion:'reduce',colorScheme:'dark'});
 await page.goto(origin+'/#inventory-title');
 const toggle=page.locator('#console-nav-toggle');
 const draft=page.locator('#console-nav a[href="#draft-title"]');
 await expect(toggle).toBeVisible();
 await expect(toggle).toHaveCSS('transition-duration','0s');
 await expect(toggle).toHaveCSS('animation-name','none');
 await page.emulateMedia({reducedMotion:'reduce',forcedColors:'active'});
 await toggle.press('Enter');
 await expect(draft).toHaveCSS('forced-color-adjust','auto');
 await expect(page.locator('#console-nav a[aria-current="page"]')).toHaveCSS('border-inline-start-width','4px');
 await draft.focus();
 await expect(draft).toHaveCSS('outline-width','3px');
 await draft.press('Enter');
 await expect(page.locator('#draft-title')).toBeFocused();
 await expect(page.locator('.console-content')).toHaveJSProperty('inert',false);
 await expect(page.locator('#console-nav-backdrop')).toBeHidden();
 await page.emulateMedia({reducedMotion:'reduce',forcedColors:'none'});
 await expect(page.locator('html')).toHaveCSS('color-scheme','dark');
});

async function expectSeparateInventoryReports(page){
 const summary=page.locator('#inventory-view .inventory-summary');
 const vpn=summary.locator('.pf-v6-c-card:has(#inventory-runtime)');
 const policy=summary.locator('.pf-v6-c-card:has(#inventory-report)');
 await expect(vpn.getByRole('heading',{level:3,name:'Состояние VPN',exact:true})).toBeVisible();
 await expect(vpn.locator('#inventory-runtime')).toBeVisible();
 await expect(vpn.locator('#inventory-runtime')).toHaveText('Нет отчёта');
 await expect(vpn.locator('#inventory-runtime-detail')).toBeVisible();
 await expect(vpn.locator('#inventory-runtime-detail')).toHaveText('Отчёт о VPN приходит отдельно.');
 await expect(policy.getByRole('heading',{level:3,name:'Применение политики',exact:true})).toBeVisible();
 await expect(policy.locator('#inventory-report')).toBeVisible();
 await expect(policy.locator('#inventory-report')).toHaveText('Откат · политика 23');
}

test('console shell keeps the active section and keyboard focus visible on desktop',async({page,request})=>{
 await reset(request);
 await page.setViewportSize({width:1440,height:960});
 await page.goto(origin+'/#device=device-a');
 const nav=page.getByRole('navigation',{name:'Разделы управления'});
 await expect(page.getByRole('heading',{level:1,name:'Устройства'})).toBeVisible();
 await expect(nav.getByRole('group',{name:'Главная'}).getByRole('link',{name:'Устройства'})).toHaveAttribute('aria-current','page');
 await expect(nav.getByRole('group',{name:'Конфигурация'}).getByRole('link')).toHaveCount(3);
 await expect(nav.getByRole('group',{name:'Наблюдение'}).getByRole('link',{name:'Телеметрия'})).toBeVisible();
 const toggle=page.locator('#desktop-nav-toggle');
 await expect(toggle).toHaveAttribute('aria-expanded','true');
 await toggle.press('Enter');
 await expect(toggle).toHaveAttribute('aria-expanded','false');
 await expect(nav).toBeHidden();
 await expect(page.locator('#inventory-view')).toBeVisible();
 await toggle.press('Enter');
 await expect(toggle).toHaveAttribute('aria-expanded','true');
 await expect(nav).toBeVisible();
 await expect(page.locator('#inventory-view')).toBeVisible();
 await expect(page.locator('#inventory-state')).toHaveAttribute('data-tone','success');
 await expect(page.locator('#inventory-issued')).toHaveAttribute('data-tone','info');
 await expect(page.locator('#inventory-report')).toHaveAttribute('data-tone','danger');
 await expectSeparateInventoryReports(page);
 for(const item of await nav.getByRole('link').all())expect(await rgbContrast(item,'#console-navigation')).toBeGreaterThanOrEqual(4.5);
 for(const heading of await nav.getByRole('heading').all())expect(await rgbContrast(heading,'#console-navigation')).toBeGreaterThanOrEqual(4.5);
 await expect(page.locator('#logout')).toBeEnabled();
 // PatternFly animates the disabled-to-enabled surface. Measure its settled
 // interactive state, retaining the same minimum contrast requirement.
 await expect.poll(()=>rgbContrast(page.locator('#logout'),'.masthead')).toBeGreaterThanOrEqual(4.5);
 await page.screenshot({path:'test-results/console-visual/desktop.png',animations:'disabled'});
 const skip=page.getByRole('link',{name:'К рабочей области'});
 const historyBeforeSkip=await page.evaluate(()=>history.length);
 await skip.focus();
 await skip.press('Enter');
 await expect(page.locator('#workspace')).toBeFocused();
 await expect(page).toHaveURL(/#device=device-a$/);
 expect(await page.evaluate(()=>history.length)).toBe(historyBeforeSkip);
 const sources=nav.getByRole('link',{name:'Источники'});
 await sources.focus();
 await sources.press('Enter');
 await expect(sources).toHaveAttribute('aria-current','page');
 await expect(nav.getByRole('link',{name:'Устройства'})).not.toHaveAttribute('aria-current','page');
 await expect(page.locator('#sources-title')).toBeFocused();
 await expect(page.locator('#inventory-title')).toBeHidden();
 await expect(page.locator('#workspace .workspace-page:visible')).toHaveCount(1);
 const geometry=await page.evaluate(()=>{
  const top=id=>document.getElementById(id).getBoundingClientRect().top;
  return {heading:top('sources-title'),banner:document.getElementById('status').getBoundingClientRect().bottom};
 });
 expect(geometry.heading).toBeGreaterThanOrEqual(geometry.banner);
 await skip.focus();await skip.press('Enter');
 await expect(page.locator('#workspace')).toBeFocused();
 await expect(page).toHaveURL(/#sources-title$/);
 await expect(sources).toHaveAttribute('aria-current','page');
 await expect(page.locator('#sources-title')).toBeVisible();
 await page.goBack();
 await expect(nav.getByRole('link',{name:'Устройства'})).toHaveAttribute('aria-current','page');
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
});

test('console shell fits a narrow screen and retains a keyboard scroll region',async({page,request})=>{
 page.setDefaultTimeout(8000);
 await reset(request);
 await page.setViewportSize({width:320,height:900});
 const hosts=new Set();
 page.on('request',request=>hosts.add(new URL(request.url()).origin));
 await page.goto(origin+'/#device=device-a');
 const nav=page.getByRole('navigation',{name:'Разделы управления'});
 await expect(page.locator('#inventory-view')).toBeVisible();
 await expectSeparateInventoryReports(page);
 const toggle=page.locator('#console-nav-toggle');
 await expect(toggle).toHaveAttribute('aria-expanded','false');
 await expect(nav).toBeHidden();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 const menu=await toggle.boundingBox();
 const menuIcon=await toggle.locator('svg.pf-v6-svg').boundingBox();
 const brand=await page.locator('.masthead .brand').boundingBox();
 const logout=await page.locator('#logout').boundingBox();
 const masthead=await page.locator('.masthead').boundingBox();
 expect(masthead.height).toBeLessThanOrEqual(72);
 expect(Math.min(menu.width,menu.height)).toBeGreaterThanOrEqual(48);
 expect(Math.abs(menuIcon.y+menuIcon.height/2-menu.y-menu.height/2)).toBeLessThan(2);
 expect(menu.x+menu.width).toBeLessThanOrEqual(brand.x);
 expect(logout.x).toBeGreaterThan(brand.x+brand.width);
 expect(Math.abs(logout.y+logout.height/2-brand.y-brand.height/2)).toBeLessThan(4);
 const report=await page.locator('#inventory-report-time').boundingBox();
 expect(report.y+report.height).toBeLessThanOrEqual(900);
 await page.screenshot({path:'test-results/console-visual/mobile.png',animations:'disabled',timeout:8000});
 await toggle.press('Enter');
 await expect(toggle).toHaveAttribute('aria-expanded','true');
 await expect(nav.getByRole('link')).toHaveText(['Устройства','Приглашения','Источники','Черновики','Публикация','Телеметрия','Чат поддержки']);
 const telemetry=nav.getByRole('link',{name:'Телеметрия'});
 const target=await telemetry.boundingBox();
 expect(target.height).toBeGreaterThanOrEqual(48);
 await telemetry.focus();
 await telemetry.press('Escape');
 await expect(toggle).toBeFocused();
 await expect(nav).toBeHidden();
 await toggle.click();
 await telemetry.click();
 await expect(toggle).toHaveAttribute('aria-expanded','false');
 await expect(toggle).toHaveAccessibleName('Разделы: Телеметрия');
 await page.locator('#telemetry-hour').fill('2026-01-02T01:00');
 await page.locator('#load-telemetry').click();
 await expect(page.locator('#telemetry-rows').locator('tr')).toHaveCount(1);
 const table=page.getByRole('region',{name:'Таблица технической телеметрии'});
 await table.focus();
 await expect(table).toBeFocused();
 expect(await table.evaluate(el=>el.scrollWidth>el.clientWidth)).toBe(true);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect([...hosts]).toEqual([origin]);
});

test('console sign-in is the only entry when no session is present',async({page,request})=>{
 await reset(request);
 await request.post(origin+'/fixture/expire',{data:{}});
 await page.setViewportSize({width:390,height:844});
 await page.goto(origin+'/#device=device-a');
 const login=page.getByRole('button',{name:'Войти через Keycloak'});
 await expect(page.getByRole('heading',{level:1,name:'Вход в панель управления'})).toBeVisible();
 await expect(login).toBeEnabled();
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#console-nav')).toBeHidden();
 await expect(page.getByRole('button',{name:'Выйти'})).toHaveCount(0);
 await page.keyboard.press('Tab');
 await expect(login).toBeFocused();
 await expect(page.locator('html')).toHaveCSS('color-scheme','dark');
 expect((await login.boundingBox()).height).toBeGreaterThanOrEqual(48);
 expect(await rgbContrast(login,'#signin')).toBeGreaterThanOrEqual(4.5);
 await page.screenshot({path:'test-results/console-visual/signin.png',animations:'disabled'});
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.calls).toEqual([]);
});

test('PatternFly resources are same-origin and section history keeps an unsaved draft',async({page,request})=>{
 await reset(request);
 const assetResponses=new Map(),failures=[];
 page.on('response',response=>{
  const url=new URL(response.url());
  if(url.pathname.startsWith('/ui/'))assetResponses.set(url.href,response.status());
 });
 page.on('pageerror',error=>failures.push(error.message));
 page.on('console',message=>{if(message.type()==='error')failures.push(message.text());});
 await page.goto(origin+'/#draft-title');
 await expect(page.locator('header.pf-v6-c-masthead')).toBeVisible();
 await expect(page.locator('nav.pf-v6-c-nav')).toBeVisible();
 await expect(page.locator('#save-draft.pf-v6-c-button')).toBeEnabled();
 await expect(page.locator('#plan').locator('..')).toHaveClass(/pf-v6-c-form-control/);
 await draft(page);
 const nav=page.getByRole('navigation',{name:'Разделы управления'});
 await nav.getByRole('link',{name:'Источники'}).click();
 await expect(page.locator('#sources-title')).toBeFocused();
 await expect(page.locator('#draft-title')).toBeHidden();
 await expect(nav.getByRole('link',{name:'Источники'})).toHaveClass(/pf-m-current/);
 await page.goBack();
 await expect(page.locator('#draft-title')).toBeFocused();
 await expect(page.locator('#plan')).toHaveValue(JSON.stringify(plan,null,2));
 await page.goForward();
 await expect(page.locator('#sources-title')).toBeFocused();
 await page.evaluate(()=>document.fonts.ready.then(()=>true));
 expect(assetResponses.get(origin+'/ui/console.js')).toBe(200);
 expect(assetResponses.get(origin+'/ui/console.css')).toBe(200);
 expect([...assetResponses].some(([url,status])=>url.startsWith(origin+'/ui/')&&url.endsWith('.woff2')&&status===200)).toBe(true);
 expect([...assetResponses].every(([url,status])=>url.startsWith(origin+'/ui/')&&status===200)).toBe(true);
 expect(failures).toEqual([]);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
});


async function openCohortDraft(page,request){
 await reset(request);await page.setViewportSize({width:393,height:852});
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const fixture=structuredClone(plan);
 fixture.graph.profiles.reserve={sourceId:'source-a',profileId:'profile-b'};
 fixture.graph.balancers['internal']={type:'selector',members:['proxy','reserve'],default:'proxy',interruptExisting:false};
 fixture.network.routeFailover={selector:'internal',networkMode:'wifi',intent:'INTERNAL',probeCooldown:true,
  decisionRevision:'m4-confirmed-v1',decisionRollout:{id:'fixture-canary',basisPoints:2129,controlBasisPoints:2873},
  probeCooldownRollout:{id:'fixture-canary',basisPoints:2129,controlBasisPoints:2873}};
 await page.locator('#plan').fill(JSON.stringify(fixture,null,2));
 await expect(page.getByLabel('ID устройства для предпросмотра группы')).toBeVisible();
}
test('phone previews treatment baseline and permanent control from unsaved fields',async({page,request})=>{
 await openCohortDraft(page,request);
 const planBefore=await page.locator('#plan').inputValue(),requests=[];
 await page.route('**/control/rollout-preview',async route=>{
  const body=route.request().postDataJSON();requests.push(body);
  await route.fulfill({json:body.device==='synthetic-b'?{decision:'control',probeCooldown:'control'}:{decision:'treatment',probeCooldown:'baseline'}});
 });
 const device=page.getByLabel('ID устройства для предпросмотра группы'),run=page.getByRole('button',{name:'Проверить группу'}),result=page.locator('#cohort-result');
 await device.fill('synthetic-a');await run.click();
 await expect(result).toContainText('Алгоритм переключения - тестовая версия');
 await expect(result).toContainText('Пауза проверок резервного маршрута - базовая версия вне контрольной группы');
 await page.locator('#route-decision-share').fill('55.23');await expect(result).toBeEmpty();
 await device.fill('synthetic-b');await run.click();
 await expect(result.locator('li')).toHaveCount(2);
 await expect(result.locator('li').first()).toContainText('постоянная контрольная группа');
 await expect(result.locator('li').last()).toContainText('постоянная контрольная группа');
 expect(requests[1]).toEqual({device:'synthetic-b',decision:{id:'fixture-canary',basisPoints:5523,controlBasisPoints:2873},probeCooldown:{id:'fixture-canary',basisPoints:2129,controlBasisPoints:2873}});
 expect(await page.locator('#plan').inputValue()).toBe(planBefore);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);expect(state.calls).not.toContain('configuration.publish');
});
test('phone pauses and resumes the draft algorithm without changing either share',async({page,request})=>{
 await openCohortDraft(page,request);
 const id=page.getByLabel('ID устройства для предпросмотра группы');
 const run=page.getByRole('button',{name:'Проверить группу'});
 const paused=page.getByRole('checkbox',{name:'Приостановить выпуск версии алгоритма'});
 const apply=page.getByRole('button',{name:'Применить настройку алгоритма к черновику',exact:true});
 await expect(page.getByRole('button',{name:'Применить настройку проверок к черновику',exact:true})).toBeVisible();
 const result=page.locator('#cohort-result'),planField=page.locator('#plan'),requests=[];
 await page.route('**/control/rollout-preview',async route=>{
  const body=route.request().postDataJSON();requests.push(body);
  await route.fulfill({json:{decision:body.decision.paused?'baseline':'treatment',probeCooldown:'baseline'}});
 });
 const original=JSON.parse(await planField.inputValue()).network.routeFailover.decisionRollout;
 await id.fill('synthetic-a');await run.click();
 await expect(result).toContainText('Алгоритм переключения - тестовая версия');
 await paused.check();await expect(result).toBeEmpty();
 await run.click();await expect(result).toContainText('Алгоритм переключения - базовая версия вне контрольной группы');
 expect(requests[1].decision).toEqual({...original,paused:true});
 await apply.click();
 await expect(paused).toBeChecked();
 expect(JSON.parse(await planField.inputValue()).network.routeFailover.decisionRollout).toEqual({...original,paused:true});
 await paused.uncheck();await apply.click();
 await expect(paused).not.toBeChecked();
 expect(JSON.parse(await planField.inputValue()).network.routeFailover.decisionRollout).toEqual(original);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);expect(state.calls).not.toContain('configuration.publish');
});
test('phone drops a late cohort preview after a change of target',async({page,request})=>{
 await openCohortDraft(page,request);
 let entered,release;const started=new Promise(ok=>entered=ok),gate=new Promise(ok=>release=ok);
 await page.route('**/control/rollout-preview',async route=>{
  entered();await gate;
  await route.fulfill({json:{decision:'treatment',probeCooldown:'control'}}).catch(()=>{});
 });
 await page.locator('#cohort-device').fill('synthetic-a');await page.locator('#cohort-run').click();await started;
 await page.locator('#target-id').fill('device-b');release();
 await expect(page.locator('#cohort-device')).toHaveValue('');await expect(page.locator('#cohort-result')).toBeEmpty();
 await expect(page.locator('#cohort-run')).toBeDisabled();
});

test('phone reads the issued NetBird network and distinguishes direct from emergency VLESS',async({page,request})=>{
 const binding={tag:'mesh',overlayId:'home',resourceId:'provider-a',networkId:'network-a'};
 await openIssuedPaths(page,request,{routeFinal:'mesh',outbounds:[{tag:'mesh',type:'netbird'}],netbird:{...binding,transport:'direct'}});
 const steps=page.locator('#issued-path-steps li');
 await expect(steps).toHaveCount(1);await expect(steps.first()).toContainText('транспорт по политике: прямое соединение');
 await expect(steps.first()).toContainText('сеть: network-a · ресурс: provider-a · подключение: home');
 await expect(steps.first()).not.toContainText(/резерв|активен|подключено/i);
 await page.unroute('**/control/action');await page.goto('about:blank');
 await openIssuedPaths(page,request,{routeFinal:'mesh',outbounds:[{tag:'mesh',type:'netbird',detour:'entry'},{tag:'entry',type:'vless'}],netbird:{...binding,transport:'vless'}});
 await expect(steps).toHaveCount(2);await expect(steps.first()).toContainText('entry · VLESS');
 await expect(steps.last()).toContainText('транспорт по политике: через VLESS (entry)');
 await expect(steps.last()).not.toContainText(/подключено|relay|P2P/i);
});
const issuedMesh={tag:'mesh',transport:'direct',overlayId:'home',resourceId:'provider-a',networkId:'network-a'};
test('phone separates the assigned NetBird fallback, keeps dial order and omits unprojected fields',async({page,request})=>{
 const exit='z'.repeat(64),netbird={...issuedMesh,restrictedDetour:exit};
 const outbounds=[{tag:'mesh',type:'netbird'},{tag:exit,type:'vless',detour:'middle'},
  {tag:'middle',type:'socks',detour:'entry'},{tag:'entry',type:'http'}];
 const extra='synthetic-field-not-in-projection';
 await openIssuedPaths(page,request,{routeFinal:'mesh',dnsFinal:'resolver',routeRuleCount:3,
  outbounds:outbounds.map(row=>({...row,server:extra})),netbird:{...netbird,managementUrl:extra,peers:[extra],directReturnIPv4:extra},
  activation:{timeoutSeconds:30,allowDegraded:false,checks:[{type:'https_204',required:true,target:extra}]}});
 const section=page.locator('#inventory-issued-settings'),steps=page.locator('#issued-path-steps');
 const reserve=page.getByRole('list',{name:'Резервный путь NetBird'});
 await expect(steps).toContainText('основной путь напрямую, резерв при ограничениях через VLESS');
 await expect(steps).toContainText('сеть: network-a · ресурс: provider-a · подключение: home');
 await expect(steps).not.toContainText(/подключено|активен|используется|relay|P2P/i);
 await expect(reserve.getByRole('listitem')).toHaveText(['entry · HTTP','middle · SOCKS',exit+' · VLESS','mesh · NetBird']);
 await expect(section).not.toContainText(extra);
 const projected=JSON.parse(await page.locator('#inventory-issued-config').textContent());
 expect(projected.netbird).toEqual(netbird);expect(projected.outbounds).toEqual(outbounds);
 expect(projected.dnsFinal).toBe('resolver');expect(projected.routeRuleCount).toBe(3);
 expect(projected.activation).toEqual({timeoutSeconds:30,allowDegraded:false,checks:[{type:'https_204',required:true}]});
 await expect.poll(()=>page.locator('#issued-path').evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
 const select=page.getByLabel('Выход для просмотра');
 await select.selectOption(exit);await expect(reserve).toHaveCount(0);
 await expect(steps.locator('li')).toHaveText(['entry · HTTP','middle · SOCKS',exit+' · VLESS']);
 await select.selectOption('mesh');await expect(reserve).toBeVisible();
 await page.locator('#logout').click();await expect(steps).toBeEmpty();
 await expect(page.locator('#inventory-issued-config')).toBeEmpty();
});
test('phone leaves NetBird backup exit and entry selectors to the device',async({page,request})=>{
 await openIssuedPaths(page,request,{routeFinal:'mesh',netbird:{...issuedMesh,restrictedDetour:'backup'},outbounds:[
  {tag:'mesh',type:'netbird'},{tag:'backup',type:'selector',outbounds:['east','west'],default:'east'},
  {tag:'east',type:'vless',detour:'entry'},{tag:'west',type:'vless'},
  {tag:'entry',type:'selector',outbounds:['one','two'],default:'one'},
  {tag:'one',type:'ssh'},{tag:'two',type:'socks'}]});
 const reserve=page.getByRole('list',{name:'Резервный путь NetBird'});
 await expect(page.locator('#issued-path-note')).toContainText('выбирает устройство');
 await expect(reserve.getByRole('listitem')).toHaveText(['backup · Селектор · варианты: east, west','mesh · NetBird']);
 await page.getByLabel('Выход для просмотра').selectOption('east');
 await expect(page.locator('#issued-path-steps li')).toHaveText(['entry · Селектор · варианты: one, two','east · VLESS']);
 await expect(reserve).toHaveCount(0);
});
test('phone never guesses a NetBird fallback from a broken graph or conflicting projection',async({page,request})=>{
 const peer={tag:'mesh',type:'netbird'},exit={tag:'exit',type:'vless'},selector={tag:'pool',type:'selector'};
 const issued={routeFinal:'mesh'};
 const cases=[
  [{restrictedDetour:'missing'},[peer,exit]],
  [{restrictedDetour:'mesh'},[peer,exit]],
  [{restrictedDetour:null},[peer,exit]],
  [{restrictedDetour:'bad/value'},[peer,exit]],
  [{restrictedDetour:'exit',transport:'vless'},[{...peer,detour:'exit'},exit]],
  [{restrictedDetour:'exit'},[peer,{...exit,detour:'mesh'}]],
  [{restrictedDetour:'exit'},[peer,{...exit,detour:'missing'}]],
  [{restrictedDetour:'pool'},[peer,exit,{...selector,outbounds:['exit','pool']}]],
  [{restrictedDetour:'pool'},[peer,exit,{...selector,outbounds:['exit','missing']}]],
  [{restrictedDetour:'pool'},[peer,exit,{...selector,outbounds:['exit','other']},{tag:'other',type:'ssh'}]],
  [{restrictedDetour:'exit'},[peer,{...exit,detour:'a'},{tag:'a',type:'ssh',detour:'b'},
   {tag:'b',type:'socks',detour:'c'},{tag:'c',type:'http'}]],
 ];
 for(const [index,[fields,outbounds]] of cases.entries()){
  Object.assign(issued,{outbounds,netbird:{...issuedMesh,...fields}});
  if(index===0)await openIssuedPaths(page,request,issued);
  else{
   await page.locator('#load-inventory').click();
   await page.getByText('Настройки выданной политики',{exact:true}).click();
  }
  const steps=page.locator('#issued-path-steps');
  await expect(steps).toContainText('транспорт не указан в сохранённой сводке');
  await expect(steps.locator('li')).toHaveCount(1);
  await expect(steps).not.toContainText(/напрямую|прямое соединение|через VLESS|network-a/);
  await expect(page.locator('#inventory-issued-config')).not.toContainText(/restrictedDetour|bad\/value|network-a/);
 }
});
test('phone keeps a historical NetBird summary unknown and ignores another overlay tag',async({page,request})=>{
 const legacy={routeFinal:'mesh',outbounds:[{tag:'mesh',type:'netbird'}]};
 for(const extra of [{},{netbird:{tag:'other-mesh',transport:'direct',networkId:'other-network',overlayId:'home',resourceId:'provider-a'}}]){
  await openIssuedPaths(page,request,{...legacy,...extra});
  const steps=page.locator('#issued-path-steps');
  await expect(steps).toContainText('транспорт не указан в сохранённой сводке');
  await expect(steps).not.toContainText(/прямое соединение|other-network/i);
  await expect(page.locator('#inventory-issued-config')).not.toContainText('other-network');
  await page.unroute('**/control/action');await page.goto('about:blank');
 }
});

const syntheticHomeProbe=['10','61','1','4'].join('.');
async function openAdaptiveNetworkDraft(page,request,viewport={width:393,height:852}){
 await reset(request);await page.setViewportSize(viewport);
 await page.goto(origin+'/#draft-title');await expect(page.locator('#save-draft')).toBeEnabled();await draft(page);
 const adaptive={metadataB64:'synthetic',bindingsB64:'synthetic',groups:{work:'adaptive-work'}};
 const document={...structuredClone(plan),adaptive};
 await page.locator('#plan').fill(JSON.stringify(document));
 await expect(page.getByRole('group',{name:'Проверка домашнего Wi-Fi'})).toBeVisible();
 return document;
}
test('phone changes only the home TLS endpoint in an unpublished adaptive draft',async({page,request})=>{
 const original=await openAdaptiveNetworkDraft(page,request);
 const address=syntheticHomeProbe,hostname='proof.example.invalid',pin='A'.repeat(43);
 await page.getByLabel('Локальный IP-адрес').fill(address);
 await page.getByLabel('Имя узла в сертификате').fill(hostname);
 await page.getByLabel('Порт TLS').fill('8443');
 await page.getByLabel('Отпечаток ключа сертификата').fill(pin);
 await page.getByRole('button',{name:'Записать узел в черновик'}).click();
 await expect(page.locator('#home-feedback')).toHaveText('Узел записан в черновик.');
 const expected=structuredClone(original);expected.network.homeProof={address,hostname,port:8443,spkiSha256:pin};
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 await page.getByRole('button',{name:'Удалить узел из черновика'}).click();
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(original);
 await expect(page.getByLabel('Имя узла в сертификате')).toHaveValue('');
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
test('phone rejects invalid home credentials and clears unsaved fields on a target change',async({page,request})=>{
 const original=await openAdaptiveNetworkDraft(page,request),raw=await page.locator('#plan').inputValue();
 const address=page.getByLabel('Локальный IP-адрес'),hostname=page.getByLabel('Имя узла в сертификате');
 const port=page.getByLabel('Порт TLS'),pin=page.getByLabel('Отпечаток ключа сертификата');
 const apply=page.getByRole('button',{name:'Записать узел в черновик'});
 await hostname.fill('proof.example.invalid');await port.fill('443');await pin.fill('A'.repeat(43));
 for(const invalid of ['127.0.0.1','2001:db8::1','fd13::1%wlan0','0x0a000001']){
  await address.fill(invalid);await apply.click();await expect(address).toBeFocused();await expect(page.locator('#plan')).toHaveValue(raw);
 }
 await address.fill('fd13::2');await pin.fill('A'.repeat(42)+'B');await apply.click();
 await expect(pin).toBeFocused();await expect(page.locator('#plan')).toHaveValue(raw);
 await page.locator('#target-id').fill('other-synthetic-device');
 await expect(pin).toHaveValue('');await expect(address).toHaveValue('');await expect(hostname).toHaveValue('');
 const regular=structuredClone(original);delete regular.adaptive;
 await page.locator('#plan').fill(JSON.stringify(regular));await expect(page.locator('#home-proof')).toBeHidden();
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});

test('phone assigns a preferred mode and bounded temporary permission in the local draft',async({page,request})=>{
 const original=await openAdaptiveNetworkDraft(page,request);
 await page.getByLabel('Режим по умолчанию').selectOption('WIFI');
 await page.locator('#mode-allow-WIFI').check();
 await page.getByLabel('Максимальный срок выбора в минутах').fill('45');
 await page.getByRole('button',{name:'Записать режим в черновик'}).click();
 const expected=structuredClone(original);
 expected.network.modeSelection={preferredMode:'WIFI',userModes:['WIFI'],maxOverrideMinutes:45};
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 await page.locator('#mode-allow-WIFI').uncheck();
 await expect(page.locator('#mode-minutes')).toBeDisabled();
 await page.locator('#mode-apply').click();
 expected.network.modeSelection={preferredMode:'WIFI',userModes:[],maxOverrideMinutes:0};
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(expected);
 await page.getByRole('button',{name:'Убрать назначение режима'}).click();
 expect(JSON.parse(await page.locator('#plan').inputValue())).toEqual(original);
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
test('phone rejects unverified home selection and drops stale mode edits when the recipient changes',async({page,request})=>{
 await openAdaptiveNetworkDraft(page,request);
 const raw=await page.locator('#plan').inputValue();
 await page.locator('#mode-allow-HOME_WIFI').check();
 await page.locator('#mode-apply').click();
 await expect(page.locator('#mode-feedback')).toContainText('Сначала укажите узел');
 await expect(page.locator('#plan')).toHaveValue(raw);
 await page.locator('#mode-allow-HOME_WIFI').uncheck();
 await page.locator('#mode-allow-WIFI').check();await page.locator('#mode-minutes').fill('1441');
 await page.locator('#mode-apply').click();await expect(page.locator('#mode-minutes')).toBeFocused();
 await expect(page.locator('#plan')).toHaveValue(raw);
 await page.locator('#target-id').fill('other-synthetic-device');
 await expect(page.locator('#mode-allow-WIFI')).not.toBeChecked();
 await expect(page.locator('#mode-minutes')).toBeDisabled();
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});

const cellularDraftEndpoints=[
 {address:'2001:4860::8844',hostname:'control.example.invalid',port:443,path:'/generate_204',spkiSha256:'A'.repeat(43)},
 {address:'1.1.1.1',hostname:'comparison-1.example.invalid',port:8443,path:'/ready'},
 {address:'9.9.9.9',hostname:'comparison-2.example.invalid',port:443,path:'/v1/ready'},
];
async function openNetBirdReserveDraft(page,request){
 const value=await openAdaptiveNetworkDraft(page,request);
 await expect(page.locator('#target-kind')).toHaveValue('device');
 const [control,...comparisons]=structuredClone(cellularDraftEndpoints);
 value.network.cellularDetection={control,comparisons};
 const binding={tag:'mesh',overlayId:'team',resourceId:'provider-a',networkId:'team-a',identityEpoch:5,
  managementUrl:'https://overlay.example.invalid',hostname:'desk'};
 value.graph.netbird={...binding,mode:'direct',directIceTimeoutSeconds:12};
 const raw=page.locator('#plan');
 await raw.fill(JSON.stringify(value));
 return {value,binding,raw,mode:page.locator('#mesh-mode'),timer:page.locator('#mesh-ice'),
  exit:page.locator('#mesh-detour'),address:page.locator('#mesh-return'),apply:page.locator('#mesh-apply'),
  feedback:page.locator('#mesh-feedback')};
}
test('phone saves and reopens a direct NetBird reserve before returning to direct or fixed VLESS',async({page,request})=>{
 const {value,binding,raw,mode,timer,exit,address,apply}=await openNetBirdReserveDraft(page,request);
 const current=async()=>JSON.parse(await raw.inputValue());
 const remove=page.locator('#cellular-remove');
 await expect(mode).toHaveValue('direct');
 await mode.selectOption('restricted');await expect(timer).toHaveValue('12');
 await timer.fill('20');await exit.selectOption('proxy');await address.fill('1.1.1.1');
 expect(await current()).toEqual(value);
 await apply.click();
 const reserve={...binding,mode:'direct',restrictedDetour:'proxy',directReturnIPv4:'1.1.1.1'};
 value.graph.netbird={...reserve,directIceTimeoutSeconds:20};
 expect(await current()).toEqual(value);
 await page.locator('#save-draft').click();await expect(page.locator('#draft-version')).toContainText('Версия черновика: 1');
 await raw.fill('{}');await expect(page.locator('#mesh-path')).toBeHidden();
 await page.locator('#open-draft').click();
 await expect(mode).toHaveValue('restricted');await expect(timer).toHaveValue('20');
 await expect(exit).toHaveValue('proxy');await expect(address).toHaveValue('1.1.1.1');
 await address.fill('8.8.4.4');await timer.fill('8');
 await page.locator('#open-draft').click();
 await expect(address).toHaveValue('1.1.1.1');await expect(timer).toHaveValue('20');
 expect(await current()).toEqual(value);
 await page.getByText('Узлы проверки мобильной сети',{exact:true}).click();
 const saved=await raw.inputValue();
 await remove.click();await expect(page.locator('#cellular-feedback')).toContainText('Сначала отключите резерв');
 await expect(raw).toHaveValue(saved);
 await mode.selectOption('direct');await apply.click();
 value.graph.netbird={...binding,mode:'direct',directIceTimeoutSeconds:20};
 expect(await current()).toEqual(value);await expect(remove).toBeEnabled();
 await mode.selectOption('restricted');await timer.fill('');
 await exit.selectOption('proxy');await address.fill('1.1.1.1');await apply.click();
 value.graph.netbird=reserve;expect(await current()).toEqual(value);
 await mode.selectOption('vless');await exit.selectOption('proxy');await apply.click();
 value.graph.netbird={...binding,mode:'vless',detour:'proxy'};
 expect(await current()).toEqual(value);await expect(remove).toBeEnabled();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(1);expect(state.calls).not.toContain('configuration.publish');
});
test('phone rejects unsafe NetBird reserves and drops unapplied inputs on draft replacement',async({page,request})=>{
 const {value,raw,mode,timer,exit,address,apply,feedback}=await openNetBirdReserveDraft(page,request);
 async function edit(document){
  await raw.fill(JSON.stringify(document));
  await mode.selectOption('restricted');await exit.selectOption('proxy');await address.fill('1.1.1.1');
 }
 async function reject(){
  const before=await raw.inputValue();
  await apply.click();await expect(raw).toHaveValue(before);
 }
 const {control,comparisons}=value.network.cellularDetection;
 for(const detection of [undefined,null,[],true,{control:null,comparisons},{control,comparisons:[comparisons[0]]},
  {control,comparisons:[...comparisons,control]},{control,comparisons:[comparisons[0],[]]}]){
  const other=structuredClone(value);
  if(detection===undefined)delete other.network.cellularDetection;
  else other.network.cellularDetection=detection;
  await edit(other);await reject();await expect(feedback).toContainText('проверку мобильной сети');
 }
 const ordinary=structuredClone(value);delete ordinary.adaptive;
 await edit(ordinary);await reject();await expect(feedback).toContainText('проверку мобильной сети');
 for(const managementUrl of ['https://1.1.1.1','https://peer.localhost','http://overlay.example.invalid',
  'https://overlay.example.invalid:443','https://overlay.example.invalid/']){
  const other=structuredClone(value);other.graph.netbird.managementUrl=managementUrl;
  await edit(other);await reject();await expect(feedback).toContainText('HTTPS-адрес управления NetBird');
 }
 await edit(value);
 for(const invalid of ['',syntheticHomeProbe,'127.0.0.1','0.0.0.0','192.0.2.1','198.51.100.1','203.0.113.1','224.0.0.1','1.1.1.01','2001:4860::8844','bad.invalid']){
  await address.fill(invalid);await reject();await expect(address).toBeFocused();
 }
 await address.fill('1.1.1.1');await exit.selectOption('');await reject();await expect(exit).toBeFocused();
 await exit.selectOption('proxy');await timer.fill('28');
 const replacement=structuredClone(value);replacement.graph.netbird.hostname='other-desk';
 await raw.fill(JSON.stringify(replacement));await expect(mode).toHaveValue('direct');
 await mode.selectOption('restricted');await expect(timer).toHaveValue('12');
 await expect(exit).toHaveValue('');await expect(address).toHaveValue('');
 expect(JSON.parse(await raw.inputValue())).toEqual(replacement);
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);expect(state.calls).not.toContain('configuration.publish');
});
async function cellularDraftControls(page){
 const panel=page.getByRole('group',{name:'Определение режима мобильной сети'});
 await expect(panel).toBeVisible();
 await panel.getByText('Узлы проверки мобильной сети',{exact:true}).click();
 const rows=['Контрольный узел','Узел сравнения 1','Узел сравнения 2'].map(name=>{
  const row=panel.getByRole('group',{name,exact:true});
  return {
   address:row.getByLabel('Публичный IP-адрес'),
   hostname:row.getByLabel('Имя сервера для TLS'),
   port:row.getByLabel('TLS-порт'),
   path:row.getByLabel('Путь HTTPS'),
   pin:row.getByLabel('SHA-256 ключа сертификата (base64url, необязательно)',{exact:true}),
  };
 });
 return {panel,rows};
}
async function fillCellularDraft(rows){
 for(const [index,row] of rows.entries()){
  const endpoint=cellularDraftEndpoints[index];
  for(const [field,input] of Object.entries(row))
   await input.fill(String(endpoint[field==='pin'?'spkiSha256':field]??''));
 }
}
test('mobile edits and clears exactly the cellular detection grant without saving or publishing',async({page,request})=>{
 const original=await openAdaptiveNetworkDraft(page,request);
 original.network.modeSelection={preferredMode:'WIFI',userModes:['CELLULAR'],maxOverrideMinutes:60};
 const raw=page.locator('#plan');
 await raw.fill(JSON.stringify(original));
 const {panel,rows}=await cellularDraftControls(page);
 await fillCellularDraft(rows);
 const feedback=panel.getByRole('status');
 await rows[2].path.press('Enter');
 await expect(feedback).toHaveText('Проверки мобильной сети записаны в черновик.');
 const expected=structuredClone(original);
 const [control,...comparisons]=cellularDraftEndpoints;
 expected.network.cellularDetection={control,comparisons};
 expect(JSON.parse(await raw.inputValue())).toEqual(expected);
 await raw.fill(JSON.stringify(expected));
 await expect(rows[0].pin).toHaveValue(control.spkiSha256);
 await expect(rows[1].pin).toHaveValue('');
 await expect(rows[1].port).toHaveValue('8443');
 const clear=panel.getByRole('button',{name:'Удалить проверки мобильной сети'});
 await clear.click();
 await expect(feedback).toHaveText('Проверки мобильной сети удалены из черновика.');
 expect(JSON.parse(await raw.inputValue())).toEqual(original);
 await expect(rows[0].address).toHaveValue('');
 await expect(clear).toBeDisabled();
 const state=await(await request.post(origin+'/fixture/state',{data:{}})).json();
 expect(state.operations).toBe(0);
 expect(state.calls).not.toContain('configuration.publish');
});

test('desktop rejects invalid cellular fields and discards unsubmitted inputs on recipient change',async({page,request})=>{
 const original=await openAdaptiveNetworkDraft(page,request,{width:1280,height:900});
 const raw=page.locator('#plan'),before=await raw.inputValue();
 const {panel,rows}=await cellularDraftControls(page);
 await fillCellularDraft(rows);
 const apply=panel.getByRole('button',{name:'Записать проверки в черновик'});
 for(const [field,invalid] of [
  ['address','2001:4860:0:0:0:0:0:8844'],['address','name.example.invalid'],
  ['hostname',cellularDraftEndpoints[0].hostname],['port','65536'],['path','/ready?source=probe'],
  ['pin','A'.repeat(42)+'B'],
 ]){
  await rows[1][field].fill(invalid);
  await apply.click();
  await expect(rows[1][field]).toBeFocused();
  await expect(raw).toHaveValue(before);
  const key=field==='pin'?'spkiSha256':field;
  await rows[1][field].fill(String(cellularDraftEndpoints[1][key]??''));
 }
 await page.locator('#target-id').fill('other-synthetic-device');
 await expect(rows[0].address).toHaveValue('');
 await expect(rows[2].hostname).toHaveValue('');
 const ordinary=structuredClone(original);delete ordinary.adaptive;
 await raw.fill(JSON.stringify(ordinary));
 await expect(panel).toBeHidden();
 expect((await(await request.post(origin+'/fixture/state',{data:{}})).json()).operations).toBe(0);
});
