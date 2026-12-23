import {test,expect} from '@playwright/test';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
const origin='http://127.0.0.1:17851',chatOrigin='http://127.0.0.1:17850';
const state=async request=>(await request.post(origin+'/fixture/state',{data:{}})).json();
const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP478DwHwAFwAI/Ko64jQAAAABJRU5ErkJggg==','base64');
test.beforeEach(async({request})=>{
 for(const host of [origin,chatOrigin])expect((await request.post(host+'/fixture/reset',{data:{}})).status()).toBe(200);
});
async function open(page){
 await page.goto(origin+'/#support-title');
 await expect(page.locator('#support-title')).toBeVisible();
 await page.locator('#support-inbox').getByRole('button',{name:/Пользователь/}).click();
 await expect(page.locator('#support-text')).toBeEnabled();
 await expect(page.locator('#support-send')).toBeDisabled();
}

async function openPreviewChat(page,surface,files){
 const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
 await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
 await el('inbox').getByRole('button',{name:/Пользователь/}).click();
 await expect(el('file')).toBeEnabled();
 await el('file').setInputFiles(files);
 await el('send').click();
 await expect(el('messages').getByRole('button',{name:/^Скачать:/})).toHaveCount(files.length);
 return el;
}

async function jpegPhoto(page){
 return Buffer.from(await page.evaluate(async()=>{
  const canvas=document.createElement('canvas');
  canvas.width=1600;canvas.height=2;
  const context=canvas.getContext('2d');
  context.fillStyle='rgb(208,64,32)';
  context.fillRect(0,0,canvas.width,canvas.height);
  const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',0.85));
  return Array.from(new Uint8Array(await blob.arrayBuffer()));
 }));
}

function jpegSegment(marker,payload){
 const header=Buffer.from([0xff,marker,0,0]);
 header.writeUInt16BE(payload.length+2,2);
 return Buffer.concat([header,payload]);
}

for (const surface of ['standalone', 'console']) {
 test(`chat downloads hostile file content as inert bytes with a safe basename on ${surface}`,async({page})=>{
  const input=Buffer.from('<html><svg><title>synthetic attachment</title></svg></html>');
  await page.addInitScript(()=>{
   const create=URL.createObjectURL.bind(URL);
   URL.createObjectURL=blob=>{
    const url=create(blob);
    window.fixturePreparedFile={url,type:blob.type};
    return url;
   };
  });
  await page.route('**/chat/messages',async route=>{
   const response=await route.fetch();
   const json=await response.json();
   for(const row of json.messages)for(const item of row.attachments)item.name='../other\\unsafe.html';
   await route.fulfill({response,json});
  });
  const el=await openPreviewChat(page,surface,[{name:'fixture.bin',mimeType:'application/octet-stream',buffer:input}]);
  const row=el('messages');
  await expect(row.getByRole('button',{name:/Предпросмотр:|Показать первый кадр:/})).toHaveCount(0);
  await expect(row.locator('iframe,object,embed,script,svg')).toHaveCount(0);
  await row.getByRole('button',{name:/^Скачать: attachment\.bin/}).click();
  const link=el('download-ready').getByRole('link',{name:'Сохранить файл: attachment.bin'});
  await expect(link).toHaveAttribute('download','attachment.bin');
  expect(await link.evaluate(a=>window.fixturePreparedFile.url===a.href&&window.fixturePreparedFile.type)).toBe('application/octet-stream');
  const event=page.waitForEvent('download');
  await link.click();
  const saved=await event;
  expect(saved.suggestedFilename()).toBe('attachment.bin');
  expect(await fs.readFile(await saved.path())).toEqual(input);
 });
 test(`JPEG photo preview strips metadata and renders a bounded raster on ${surface}`,async({page})=>{
  await page.addInitScript(()=>{
   const decode=window.createImageBitmap.bind(window);
   window.createImageBitmap=async(blob,...args)=>{
    if(blob.type==='image/jpeg')window.fixtureJpegDecoderBytes=Array.from(new Uint8Array(await blob.arrayBuffer()));
    return decode(blob,...args);
   };
  });
  const photo=await jpegPhoto(page);
  const exif=Buffer.from('Exif\0\0synthetic photo metadata');
  const comment=Buffer.from('synthetic image comment');
  const upload=Buffer.concat([photo.subarray(0,2),jpegSegment(0xe1,exif),jpegSegment(0xfe,comment),photo.subarray(2)]);
  const el=await openPreviewChat(page,surface,[{name:'phone-photo.jpg',mimeType:'image/jpeg',buffer:upload}]);
  await el('messages').getByRole('button',{name:'Предпросмотр: phone-photo.jpg'}).click();
  const region=el('attachment-preview'),canvas=region.getByRole('img',{name:'Предпросмотр: phone-photo.jpg'});
  await expect(canvas).toBeVisible();
  const result=await canvas.evaluate(node=>({
   width:node.width,height:node.height,pixel:Array.from(node.getContext('2d').getImageData(0,0,1,1).data),
  }));
  expect(result).toMatchObject({width:1024,height:1});
  for(const [index,expected] of [208,64,32,255].entries())expect(Math.abs(result.pixel[index]-expected)).toBeLessThan(6);
  const sanitized=Buffer.from(await page.evaluate(()=>window.fixtureJpegDecoderBytes));
  expect(upload.includes(exif)).toBe(true);
  expect(upload.includes(comment)).toBe(true);
  expect(sanitized.includes(exif)).toBe(false);
  expect(sanitized.includes(comment)).toBe(false);
  await region.getByRole('button',{name:'Закрыть предпросмотр'}).click();
  await expect(canvas).toHaveCount(0);
  await el('messages').getByRole('button',{name:/^Скачать: phone-photo/}).click();
  const download=page.waitForEvent('download');
  await el('download-ready').getByRole('link',{name:'Сохранить файл: phone-photo.jpg'}).click();
  expect(await fs.readFile(await (await download).path())).toEqual(upload);
 });

 test(`JPEG preview refuses oversized and unsupported frame markers before decoding on ${surface}`,async({page})=>{
  await page.addInitScript(()=>{
   window.jpegDecodeCalls=0;
   const decode=window.createImageBitmap.bind(window);
   window.createImageBitmap=(...args)=>{window.jpegDecodeCalls++;return decode(...args);};
  });
  const photo=await jpegPhoto(page),frame=photo.indexOf(Buffer.from([0xff,0xc0]));
  expect(frame).toBeGreaterThan(1);
  const tooWide=Buffer.from(photo),progressive=Buffer.from(photo);
  tooWide.writeUInt16BE(1601,frame+7);
  progressive[frame+1]=0xc2;
  const el=await openPreviewChat(page,surface,[
   {name:'too-wide.jpg',mimeType:'image/jpeg',buffer:tooWide},
   {name:'unsupported-frame.jpg',mimeType:'image/jpeg',buffer:progressive},
  ]);
  for(const name of ['too-wide.jpg','unsupported-frame.jpg']){
   await el('messages').getByRole('button',{name:'Предпросмотр: '+name}).click();
   await expect(el('status')).toContainText('Предпросмотр JPEG недоступен');
   await expect(el('attachment-preview')).toBeHidden();
   expect(await page.evaluate(()=>window.jpegDecodeCalls)).toBe(0);
  }
 });

 test(`PNG preview renders verified pixels and preserves download on ${surface}`,async({page})=>{
  const el=await openPreviewChat(page,surface,[{name:'one-pixel.png',mimeType:'image/png',buffer:png}]);
  const preview=el('messages').getByRole('button',{name:'Предпросмотр: one-pixel.png'});
  const region=el('attachment-preview');
  await expect(region).toBeHidden();
  await preview.click();
  const canvas=region.getByRole('img',{name:'Предпросмотр: one-pixel.png'});
  await expect(canvas).toBeVisible();
  expect(await canvas.evaluate(image=>Array.from(image.getContext('2d').getImageData(0,0,1,1).data))).toEqual([255,64,0,255]);
  const close=region.getByRole('button',{name:'Закрыть предпросмотр'});
  await expect(close).toBeFocused();
  await close.press('Enter');
  await expect(region).toBeHidden();
  await expect(canvas).toHaveCount(0);
  await el('messages').getByRole('button',{name:/^Скачать: one-pixel/}).click();
  const download=page.waitForEvent('download');
  await el('download-ready').getByRole('link',{name:'Сохранить файл: one-pixel.png'}).click();
  expect(await fs.readFile(await (await download).path())).toEqual(png);
 });

 test(`PNG preview rejects large bounds and unverified bytes on ${surface}`,async({page})=>{
  await page.clock.install();
  await page.addInitScript(()=>{
   window.previewDecodeCalls=0;
   const decode=window.createImageBitmap.bind(window);
   window.createImageBitmap=(...args)=>{window.previewDecodeCalls++;return decode(...args);};
  });
  const largeDimensions=Buffer.from(png);
  largeDimensions.writeUInt32BE(1025,16);
  const largeFile=Buffer.alloc(1024*1024+1);
  png.copy(largeFile);
  const el=await openPreviewChat(page,surface,[
   {name:'too-many-bytes.png',mimeType:'image/png',buffer:largeFile},
   {name:'too-wide.png',mimeType:'image/png',buffer:largeDimensions},
   {name:'wrong-digest.png',mimeType:'image/png',buffer:png},
   {name:'opaque.bin',mimeType:'application/octet-stream',buffer:png},
  ]);
  const messages=el('messages'),region=el('attachment-preview');
  await expect(messages.getByRole('button',{name:'Предпросмотр: too-many-bytes.png'})).toHaveCount(0);
  await expect(messages.getByRole('button',{name:'Предпросмотр: opaque.bin'})).toHaveCount(0);
  await messages.getByRole('button',{name:'Предпросмотр: too-wide.png'}).click();
  await expect(el('status')).toContainText('Предпросмотр PNG недоступен');
  await expect(region).toBeHidden();
  let polls=0;
  page.on('request',request=>{if(new URL(request.url()).pathname==='/chat/inbox')polls++;});
  await page.clock.fastForward(25000);
  await expect.poll(()=>polls).toBeGreaterThan(0);
  await expect(el('text')).toBeEnabled();
  await page.route('**/chat/download',async route=>{
   const upstream=await route.fetch();
   const reply=await upstream.json();
   await route.fulfill({response:upstream,json:{...reply,sha256:'0'.repeat(64)}});
  });
  await messages.getByRole('button',{name:'Предпросмотр: wrong-digest.png'}).click();
  await expect(el('status')).toContainText('Не удалось завершить операцию');
  await expect(region.getByRole('img')).toHaveCount(0);
  expect(await page.evaluate(()=>window.previewDecodeCalls)).toBe(0);
 });

 test(`PNG preview discards late decode and clears revoked chat on ${surface}`,async({page})=>{
  await page.addInitScript(()=>{
   const decode=window.createImageBitmap.bind(window);
   const close=ImageBitmap.prototype.close;
   window.previewBitmapsClosed=0;
   ImageBitmap.prototype.close=function(){window.previewBitmapsClosed++;close.call(this);};
   window.createImageBitmap=async(...args)=>{
    const bitmap=await decode(...args);
    await new Promise(resolve=>{window.releaseFixtureBitmap=resolve;});
    return bitmap;
   };
  });
  const el=await openPreviewChat(page,surface,[{name:'stale.png',mimeType:'image/png',buffer:png}]);
  const preview=el('messages').getByRole('button',{name:'Предпросмотр: stale.png'});
  await preview.click();
  await page.waitForFunction(()=>typeof window.releaseFixtureBitmap==='function');
  if(surface==='console'){
   await page.getByRole('link',{name:'Устройства',exact:true}).click();
   await expect(el('title')).toBeHidden();
  }else{
   await page.evaluate(()=>{
    Object.defineProperty(document,'hidden',{configurable:true,value:true});
    document.dispatchEvent(new Event('visibilitychange'));
   });
  }
  await page.evaluate(()=>window.releaseFixtureBitmap());
  await expect.poll(()=>page.evaluate(()=>window.previewBitmapsClosed)).toBe(1);
  await expect(el('attachment-preview').getByRole('img')).toHaveCount(0);
  if(surface==='console'){
   await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
  }else{
   await page.evaluate(()=>{
    Object.defineProperty(document,'hidden',{configurable:true,value:false});
    document.dispatchEvent(new Event('visibilitychange'));
   });
  }
  await expect(el('text')).toBeEnabled();
  await page.route('**/chat/download',route=>route.fulfill({status:403,json:{}}));
  await preview.click();
  await expect(el('status')).toContainText('Доступ к чату не разрешён.');
  await expect(el('messages').locator('li')).toHaveCount(0);
  await expect(el('attachment-preview')).toBeHidden();
  expect(await page.evaluate(()=>window.previewBitmapsClosed)).toBe(1);
 });

 test(`explicit send preserves composition and exact Unicode on ${surface}`, async ({page,request}) => {
  const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
  const attempts=[];
  page.on('request',req=>{if(new URL(req.url()).pathname==='/chat/send')attempts.push(req.postDataJSON().text);});
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await el('inbox').getByRole('button',{name:/Пользователь/}).click();
  const draft=el('text'),send=el('send');
  await draft.fill('編');
  await draft.dispatchEvent('compositionstart',{data:'編'});
  await expect(send).toBeDisabled();
  await draft.dispatchEvent('keydown',{key:'Enter',isComposing:true});
  await el('compose').evaluate(form=>form.requestSubmit());
  await expect(send).toBeDisabled();
  await send.evaluate(button=>button.click());
  await expect(draft).toHaveValue('編');
  await draft.dispatchEvent('compositionend',{data:'編'});
  await expect(send).toBeEnabled();
  await el('compose').evaluate(form=>form.requestSubmit());
  await draft.evaluate(input=>{input.value=String.fromCharCode(0xd800);input.dispatchEvent(new Event('input'));});
  await send.click();
  await expect(el('status')).toContainText('недопустимый символ');
  expect(await draft.evaluate(input=>input.value.charCodeAt(0))).toBe(0xd800);
  expect(attempts).toEqual([]);
  const finalText='編\n🛰️ \uFFFD';
  await draft.fill(finalText);
  await send.focus();
  await page.keyboard.press('Enter');
  await expect(el('messages').locator('li')).toHaveCount(1);
  await expect(draft).toHaveValue('');
  expect(attempts).toEqual([finalText]);
  const fixture=await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json();
  expect(fixture.messages).toBe(1);
 });
 test(`mismatched send receipts retain the exact draft and files on ${surface}`, async ({page,request}) => {
  const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
  const attempts=[];
  await page.route('**/chat/send',async route=>{
   attempts.push(route.request().postDataJSON());
   const response=await route.fetch();
   expect(response.status()).toBe(200);
   const message=await response.json();
   switch(attempts.length) {
    case 1: message.conversation='foreign';break;
    case 2: message.clientId='unrelated';break;
    case 3: message.attachments[0].sha256='0'.repeat(64);break;
    case 4: message.attachments[1]=message.attachments[0];break;
    case 5: message.sequence=0;break;
    default: message.attachments.reverse();
   }
   await route.fulfill({json:message});
  });
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await el('inbox').getByRole('button',{name:/Пользователь/}).click();
  await el('text').fill('synthetic receipt retry');
  await el('file').setInputFiles(['one','two'].map(name=>({name:name+'.txt',mimeType:'text/plain',buffer:Buffer.from(name)})));
  for(let i=0;i<5;i++) {
   await el('send').click();
   await expect(el('send')).toBeEnabled();
   await expect(el('status')).toContainText('повторить');
   await expect(el('text')).toHaveValue('synthetic receipt retry');
   await expect(el('text')).toBeDisabled();
   expect(await el('file').evaluate(input=>input.files.length)).toBe(2);
  }
  await el('send').click();
  await expect(el('text')).toHaveValue('');
  await expect(el('messages').locator('li')).toHaveCount(1);
  expect(attempts).toHaveLength(6);
  for(const attempt of attempts)expect(attempt).toEqual(attempts[0]);
  const fixture=await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json();
  expect(fixture.messages).toBe(1);
  expect(fixture.uploads).toBe(2);
 });
 test(`only displayed chat tails acknowledge and only outgoing rows show receipts on ${surface}`,async({page})=>{
  await page.setViewportSize({width:1600,height:1800});
  await page.clock.install();
  const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
  let total=20,peerRead=0;
  const reads=[];
  await page.route('**/chat/messages',async route=>{
   const {after,conversation}=route.request().postDataJSON();
   const messages=Array.from({length:total},(_,i)=>({
    id:String(i+1),sequence:i+1,conversation,sender:(i===18?'A':'B').repeat(43),
    senderRole:'admin',text:'Message '+(i+1),attachments:[],createdAt:1700000000+i
   })).filter(row=>row.sequence>after).slice(-20);
   await route.fulfill({json:{messages,peerRead}});
  });
  await page.route('**/chat/read',async route=>{
   reads.push(route.request().postDataJSON().sequence);
   await route.fulfill({json:{}});
  });
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await el('inbox').getByRole('button',{name:/Пользователь/}).click();
  const list=el('messages'),items=list.locator('li');
  await expect(items).toHaveCount(20);
  await expect(items.nth(18)).toContainText('отправлено');
  await expect(items.last()).not.toContainText('отправлено');
  await expect.poll(()=>reads).toEqual([20]);
  const tick=async()=>{
   const poll=page.waitForResponse(r=>r.url().endsWith('/chat/messages'));
   await page.clock.fastForward(22000);await poll;
   await expect(el('older')).toBeEnabled();
  };
  await list.evaluate(node=>{node.scrollTop=0;});
  peerRead=20;total=21;
  await tick();
  await expect(items).toHaveCount(21);
  await expect(items.nth(18)).toContainText('прочитано');
  await expect(items.nth(19)).not.toContainText('прочитано');
  await expect(items.last()).not.toBeInViewport();
  expect(reads).toEqual([20]);
  await items.last().scrollIntoViewIfNeeded();
  await tick();
  await expect.poll(()=>reads).toEqual([20,21]);
  await tick();
  expect(reads).toEqual([20,21]);
 });

 test(`long inbox and message history remain navigable after new messages on ${surface}`, async ({page}) => {
  // Keep the transcript visible as well as its independently scrolling inbox.
  await page.setViewportSize({width:1600,height:1800});
  const prefix=surface==='console'?'support-':'';
  const el=name=>page.locator('#'+prefix+name);
  const conversations=Array.from({length:212},(_,i)=>({
   id:i.toString(16).padStart(32,'0'),owner:'owner-'+String(i).padStart(4,'0'),
   updatedAt:2_000_000_000-Math.floor(i/3),lastSeq:241,readSeq:0
  }));
  const message=sequence=>({id:String(sequence),sequence,senderRole:'user',text:'Message #'+sequence+'.',attachments:[],createdAt:1700000000+sequence});
  const reads=[];
  let total=241;
  await page.clock.install();
  await page.route('**/chat/inbox',async route=>{
   const {before,beforeId}=route.request().postDataJSON();
   const start=before?conversations.findIndex(row=>row.id===beforeId&&row.updatedAt===before)+1:0;
   if(before)expect(start).toBeGreaterThan(0);
   await route.fulfill({json:conversations.slice(start,start+50)});
  });
  await page.route('**/chat/messages',async route=>{
   const {conversation,before,after}=route.request().postDataJSON();
   expect(conversation).toBe(conversations[211].id);
   const rows=Array.from({length:total},(_,i)=>message(i+1));
   const results=after?rows.filter(row=>row.sequence>after).slice(0,20):
    rows.filter(row=>!before||row.sequence<before).slice(-20).reverse();
   await route.fulfill({json:{messages:results,peerRead:0}});
  });
  await page.route('**/chat/read',async route=>{
   reads.push(route.request().postDataJSON().sequence);
   await route.fulfill({json:{}});
  });
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  for(let i=0;i<4;i++){
   await el('more').click();
   await expect(el('inbox').locator('li').first()).toContainText(conversations[(i+1)*50].owner);
  }
  await expect(el('inbox').locator('li')).toHaveCount(12);
  await expect(el('more')).toBeDisabled();
  await el('inbox').getByRole('button',{name:/owner-0211/}).click();
  const items=el('messages').locator('li');
  await expect(items.last()).toContainText('Message #241.');
  for(let end=221;end>=21;end-=20){
   await el('older').click();
   await expect(items.last()).toContainText('Message #'+end+'.');
   await expect(items).toHaveCount(20);
  }
  await el('older').click();
  await expect(items).toHaveCount(1);await expect(items.first()).toContainText('Message #1.');
  await expect(el('older')).toBeDisabled();
  total=242;
  const poll=page.waitForResponse(r=>r.url().endsWith('/chat/messages')&&r.request().postDataJSON().before===2);
  await page.clock.fastForward(22000);await poll;
  await expect(el('newer')).toBeEnabled();
  await expect(items).toHaveCount(1);
  expect(reads).toEqual([241]);
  await expect(el('inbox').locator('li')).toHaveCount(12);
  await el('newer').click();await expect(items.last()).toContainText('Message #21.');
  await el('latest').click();await expect(items.last()).toContainText('Message #242.');
  await expect.poll(()=>reads.at(-1)).toBe(242);
  const readBeforeGrowth=[...reads];
  await el('older').click();await expect(items.last()).toContainText('Message #222.');
  total=247;
  await el('newer').click();await expect(items.last()).toContainText('Message #242.');
  await el('newer').click();await expect(items.first()).toContainText('Message #243.');
  await expect(items.last()).toContainText('Message #247.');await expect(items).toHaveCount(5);
  await expect(el('newer')).toBeDisabled();
  expect(reads).toEqual(readBeforeGrowth);
  total=277;
  const grown=page.waitForResponse(r=>r.url().endsWith('/chat/messages')&&r.request().postDataJSON().after===242);
  await page.clock.fastForward(22000);await grown;
  // Polling fills this same page without jumping past messages the reader has not opened.
  await expect(items.first()).toContainText('Message #243.');
  await expect(items.last()).toContainText('Message #262.');await expect(items).toHaveCount(20);
  await expect(el('newer')).toBeEnabled();expect(reads).toEqual(readBeforeGrowth);
  await el('newer').click();await expect(items.first()).toContainText('Message #263.');
  await expect(items.last()).toContainText('Message #277.');await expect(items).toHaveCount(15);
  await expect(el('newer')).toBeDisabled();expect(reads).toEqual(readBeforeGrowth);
  await el('latest').click();await expect(items.last()).toContainText('Message #277.');
  await expect(el('latest')).toBeHidden();await expect(el('newer')).toBeHidden();
  await expect.poll(()=>reads.at(-1)).toBe(277);
  total=278;
  const live=page.waitForResponse(r=>r.url().endsWith('/chat/messages')&&r.request().postDataJSON().after===277);
  await page.clock.fastForward(22000);await live;
  await expect(items.last()).toContainText('Message #278.');
  await expect.poll(()=>reads.at(-1)).toBe(278);
  await el('inbox-first').click();
  await expect(el('inbox').locator('li').first()).toContainText(conversations[0].owner);
  await expect(el('inbox-first')).toBeHidden();
 });

 test(`switching conversations clears the previous history and file on ${surface}`, async ({page}) => {
  const prefix=surface==='console'?'support-':'';
  const el=name=>page.locator('#'+prefix+name);
  const second={id:'b'.repeat(32),owner:'B'.repeat(43),lastSeq:0,readSeq:0,updatedAt:1700000000};
  await page.route('**/chat/inbox',async route=>{
   const response=await route.fetch();
   await route.fulfill({response,json:[...(await response.json()),second]});
  });
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await el('inbox').getByRole('button',{name:/Пользователь A/}).click();
  await el('text').fill('Message for the first fixture account');
  await el('file').setInputFiles({name:'first-thread.txt',mimeType:'text/plain',buffer:Buffer.from('first thread')});
  await el('send').click();
  await el('messages').getByRole('button',{name:/Скачать: first-thread/}).click();
  const link=el('download-ready').getByRole('link');
  await expect(link).toBeVisible();
  const href=await link.getAttribute('href');
  await page.evaluate(()=>{
   const original=URL.revokeObjectURL;
   window.revokedFixtureUrls=[];
   URL.revokeObjectURL=url=>{window.revokedFixtureUrls.push(url);original.call(URL,url);};
  });
  let release;
  const blocked=new Promise(resolve=>{release=resolve;});
  await page.route('**/chat/messages',async route=>{
   if(route.request().postDataJSON().conversation!==second.id){await route.continue();return;}
   await blocked;
   await route.fulfill({status:503,json:{}});
  });
  try {
   await el('inbox').getByRole('button',{name:/Пользователь B/}).click();
   await expect(el('thread-title')).toContainText(second.owner.slice(0,10));
   await expect(el('messages').locator('li')).toHaveCount(0);
   await expect(link).toHaveCount(0);
   expect(await page.evaluate(()=>window.revokedFixtureUrls)).toContain(href);
  } finally { release(); }
  await expect(el('status')).toContainText('повторить');
  await expect(el('messages').locator('li')).toHaveCount(0);
  await expect(link).toHaveCount(0);
 });
}

test('leaving support during final file verification cannot publish a save link',async({page})=>{
 await open(page);
 await page.locator('#support-file').setInputFiles({name:'verification.txt',mimeType:'text/plain',buffer:Buffer.from('synthetic')});
 await page.locator('#support-send').click();
 const download=page.locator('#support-messages').getByRole('button',{name:/Скачать: verification/});
 await expect(download).toBeVisible();
 await page.evaluate(()=>{
  const original=SubtleCrypto.prototype.digest;
  let calls=0;
  SubtleCrypto.prototype.digest=async function(...args){
   const result=await original.apply(this,args);
   if(++calls===2)await new Promise(resolve=>{window.releaseFileDigest=resolve;});
   return result;
  };
 });
 await download.click();
 await page.waitForFunction(()=>typeof window.releaseFileDigest==='function');
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await page.evaluate(()=>window.releaseFileDigest());
 await expect(page.locator('#support-file')).toBeEnabled();
 await expect(page.locator('#support-download-ready a')).toHaveCount(0);
 await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 await expect(page.locator('#support-text')).toBeEnabled();
 await expect(page.locator('#support-download-ready a')).toHaveCount(0);
});

test('PatternFly console chat sends hostile text safely without leaving device administration',async({page})=>{
 await open(page);
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 await expect(page.locator('#support-title')).toBeFocused();
 const text='<img src=x onerror="window.executed=true">';
 await page.locator('#support-text').fill(text);await page.locator('#support-send').click();
 await expect(page.locator('#support-messages')).toContainText(text);
 await expect(page.locator('#support-messages img')).toHaveCount(0);
 expect(await page.evaluate(()=>window.executed)).toBeUndefined();
 await expect(page.locator('#support-send')).toBeDisabled();
 await page.getByRole('link',{name:'Устройства',exact:true}).click();
 await expect(page.locator('#inventory-title')).toBeVisible();
 await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 await expect(page.locator('#support-messages')).toContainText(text);
});

test('PatternFly console chat transfers and verifies a full 25 MiB file',async({page})=>{
 await open(page);const bytes=Buffer.alloc(25*1024*1024,37);
 await page.locator('#support-file').setInputFiles({name:'synthetic-console.bin',mimeType:'application/octet-stream',buffer:bytes});
 await page.locator('#support-send').click();
 const download=page.locator('#support-messages').getByRole('button',{name:/Скачать: synthetic-console.bin/});
 await expect(download).toBeVisible({timeout:90000});await download.click();
 const save=page.getByRole('link',{name:'Сохранить файл: synthetic-console.bin',exact:true});
 await expect(save).toBeVisible({timeout:90000});const event=page.waitForEvent('download');await save.click();
 const result=await event,received=await fs.readFile(await result.path());
 expect(received.length).toBe(bytes.length);
 expect(crypto.createHash('sha256').update(received).digest('hex')).toBe(crypto.createHash('sha256').update(bytes).digest('hex'));
 await page.locator('#logout').click();await expect(save).toHaveCount(0);
});

test('PatternFly console chat retries a lost acknowledgment without duplicate delivery',async({page,request})=>{
 await request.post(chatOrigin+'/fixture/reset',{data:{failSend:true}});
 await open(page);await page.locator('#support-text').fill('synthetic immutable console retry');await page.locator('#support-send').click();
 await expect(page.locator('#support-status')).toContainText('повторить');
 await page.locator('#support-inbox').getByRole('button',{name:/Пользователь/}).click();
 await expect(page.locator('#support-status')).toContainText('Сначала отправьте');
 await page.locator('#support-send').click();
 await expect(page.locator('#support-messages li')).toHaveCount(1);
 const receipt=await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json();expect(receipt.messages).toBe(1);
});

test('offline support avoids polling and preserves an unconfirmed send for explicit retry',async({page,request})=>{
 await request.post(chatOrigin+'/fixture/reset',{data:{failSend:true}});
 await page.clock.install();
 const requests=[],sends=[];
 page.on('request',outgoing=>{
  const path=new URL(outgoing.url()).pathname;
  if(!path.startsWith('/chat/'))return;
  requests.push(path);
  if(path==='/chat/send')sends.push(outgoing.postData());
 });
 await open(page);
 const status=page.locator('#support-status'),text=page.locator('#support-text'),send=page.locator('#support-send');
 await text.fill('synthetic pending reply');
 await send.click();
 await expect(status).toContainText('повторить');
 expect(sends).toHaveLength(1);
 try {
  await page.context().setOffline(true);
  await expect(status).toHaveText('Нет сети. Отправка не подтверждена.');
  await expect(send).toBeDisabled();
  await expect(text).toHaveValue('synthetic pending reply');
  const before=requests.length;
  await page.clock.fastForward(310_000);
  expect(requests).toHaveLength(before);
 } finally {
  await page.context().setOffline(false);
 }
 await expect(status).toContainText('Связь восстановлена.');
 await expect(send).toBeEnabled();
 await expect(text).toHaveValue('synthetic pending reply');
 expect(sends).toHaveLength(1);
 await send.click();
 await expect(page.locator('#support-messages li')).toHaveCount(1);
 await expect(text).toHaveValue('');
 expect(sends).toHaveLength(2);
 expect(sends[1]).toBe(sends[0]);
 const receipt=await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json();
 expect(receipt.messages).toBe(1);
});

test('chat authority withdrawal erases its thread and preserves an unrelated console draft',async({page,request})=>{
 await page.goto(origin+'/#draft-title');await expect(page.locator('#draft-id')).toBeEnabled();await page.locator('#draft-id').fill('synthetic-unsaved-chat-draft');
 await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 await page.locator('#support-inbox').getByRole('button',{name:/Пользователь/}).click();
 await page.locator('#support-text').fill('synthetic retained SQL history');await page.locator('#support-send').click();
 await expect(page.locator('#support-messages li')).toHaveCount(1);
 await request.post(origin+'/fixture/chat-revoke',{data:{}});await page.locator('#support-older').click();
 await expect(page.locator('#support-status')).toContainText('не разрешён');
 await expect(page.locator('#support-messages li')).toHaveCount(0);await expect(page.locator('#support-text')).toHaveValue('');
 await page.getByRole('link',{name:'Черновики',exact:true}).click();
 await expect(page.locator('#draft-id')).toHaveValue('synthetic-unsaved-chat-draft');
 await expect(page.locator('#logout')).toBeVisible();
 expect((await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json()).messages).toBe(1);
});

test('console logout cancels a late chat response and never paints the previous session',async({page})=>{
 let release,arrived=0,released=false;const gate=new Promise(resolve=>{release=resolve;});
 await page.route('**/chat/messages',async route=>{
  arrived++;await gate;
  try{await route.fulfill({json:{messages:[{id:'b'.repeat(32),sequence:1,senderRole:'user',text:'synthetic late private history',attachments:[],createdAt:1800000000}],peerRead:0}});}
  catch{/* The owned request was cancelled when its session ended. */}finally{released=true;}
 });
 try{
  await page.goto(origin+'/#support-title');await page.locator('#support-inbox').getByRole('button',{name:/Пользователь/}).click();
  await expect.poll(()=>arrived).toBe(1);await page.locator('#logout').click();
  await expect(page.locator('#workspace')).toBeHidden();release();await expect.poll(()=>released).toBe(true);
  await expect(page.locator('#support-messages li')).toHaveCount(0);await expect(page.locator('#support-text')).toHaveValue('');
  await expect(page.locator('#support-text')).toBeDisabled();await expect(page.locator('#signin')).toBeVisible();
 }finally{release();}
});

test('console 429 survives manual refresh, navigation and visibility changes until Retry-After',async({page})=>{
 await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
 await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
 const paths=[];
 await page.route('**/chat/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  paths.push(path);
  if(paths.length===1)return route.fulfill({status:429,headers:{'Retry-After':'90'},json:{}});
  await route.continue();
 });
 await page.goto(origin+'/#support-title');
 const retry=page.locator('#support-retry');
 const show=()=>page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 const hide=()=>page.getByRole('link',{name:'Устройства',exact:true}).click();
 await expect(page.locator('#support-status')).toContainText('Слишком много запросов');
 await expect(retry).toBeDisabled();
 expect(paths).toEqual(['/chat/self']);
 // Exercise the handler independently of the browser's disabled button.
 await retry.evaluate(button=>button.onclick());
 await hide();
 await page.clock.runFor(60_000);
 await show();
 await expect(retry).toBeDisabled();
 await page.evaluate(()=>{
  for(const hidden of [true,false]){
   Object.defineProperty(document,'hidden',{configurable:true,value:hidden});
   document.dispatchEvent(new Event('visibilitychange'));
  }
  delete document.hidden;
  window.dispatchEvent(new Event('online'));
 });
 await page.clock.runFor(29_999);
 await expect(retry).toBeDisabled();
 await retry.evaluate(button=>button.onclick());
 await hide();
 await page.clock.runFor(1);
 expect(paths).toEqual(['/chat/self']);
 await show();
 await expect(page.locator('#support-inbox').getByRole('button',{name:/Пользователь/})).toBeVisible();
 await expect(retry).toBeEnabled();
 expect(paths).toEqual(['/chat/self','/chat/self','/chat/inbox']);
});

test('console chat backs off failures and hidden navigation cannot bypass its admission',async({page,request})=>{
 await request.post(origin+'/fixture/reset',{data:{chatUnavailable:true}});await page.clock.install();await page.goto(origin+'/#support-title');
 await expect(page.locator('#support-status')).toContainText('повторить');
 const before=(await state(request)).chatCalls.length;expect(before).toBe(1);
 await page.clock.pauseAt(new Date(Date.now()+1000));await page.clock.runFor(50000);
 expect((await state(request)).chatCalls.length).toBe(before);
 await page.locator('#support-retry').click();await expect.poll(async()=>(await state(request)).chatCalls.length).toBe(before+1);
 await expect(page.locator('#support-retry')).toBeDisabled();
 await page.getByRole('link',{name:'Устройства',exact:true}).click();await page.clock.runFor(180000);
 expect((await state(request)).chatCalls.length).toBe(before+1);
 await request.post(origin+'/fixture/chat-available',{data:{}});await page.getByRole('link',{name:'Чат поддержки',exact:true}).click();
 await expect(page.locator('#support-inbox').getByRole('button',{name:/Пользователь/})).toBeVisible();
});

test('console chat has a narrow empty state and rejects oversize attachments locally',async({page,request})=>{
 await page.setViewportSize({width:390,height:844});await request.post(origin+'/fixture/reset',{data:{chatEmpty:true}});await page.goto(origin+'/#support-title');
 await expect(page.locator('#support-empty')).toHaveText('Диалогов пока нет.');await expect(page.locator('#support-empty')).toBeVisible();
 await expect(page.locator('#support-send')).toBeDisabled();
 await request.post(origin+'/fixture/reset',{data:{}});await page.reload();
 await page.locator('#support-inbox').getByRole('button',{name:/Пользователь/}).click();await expect(page.locator('#support-text')).toBeEnabled();
 await page.locator('#support-file').setInputFiles({name:'synthetic-too-large.bin',mimeType:'application/octet-stream',buffer:Buffer.alloc(25*1024*1024+1)});
 await page.locator('#support-send').click();await expect(page.locator('#support-status')).toContainText('25 МБ');
 await expect(page.locator('#support-cancel-files')).toBeEnabled();
 await expect(page.locator('#support-discard')).toBeDisabled();
 expect((await (await request.post(chatOrigin+'/fixture/state',{data:{}})).json()).uploads).toBe(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
});

for (const surface of ['standalone','console']) {
 test(`look up an exact incident without opening or acknowledging a thread on ${surface}`, async ({page})=>{
  const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
  const ref='SYN-0123456789ab';
  const text='Обращение '+ref+'\n<svg/onload=invalid>';
  const lookups=[];
  let readCalls=0;
  page.on('request',req=>{if(new URL(req.url()).pathname==='/chat/read')readCalls++;});
  await page.route('**/chat/incident/lookup',async route=>{
   const value=route.request().postDataJSON().reference;
   lookups.push(value);
   const reply=value===ref?{reference:ref,state:'found',report:{text,createdAt:1700000000}}:
    {reference:value,state:value.endsWith('1')?'ambiguous':'missing'};
   await route.fulfill({json:reply});
  });
  await page.setViewportSize({width:390,height:844});
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await expect(el('inbox').getByRole('button',{name:/Пользователь/})).toBeVisible();
  await el('incident-ref').fill('SYN-0123');
  await expect(el('incident-find')).toBeDisabled();
  await el('incident-ref').fill(ref);
  expect(lookups).toEqual([]);
  await el('incident-ref').press('Enter');
  await expect(el('incident-result')).toContainText(text);
  await expect(el('incident-result').locator('svg')).toHaveCount(0);
  await el('incident-ref').fill('SYN-000000000001');
  await expect(el('incident-result')).toBeHidden();
  await el('incident-find').click();
  await expect(el('incident-result')).toContainText('совпал у нескольких');
  await el('incident-ref').fill('SYN-000000000002');
  await el('incident-find').click();
  await expect(el('incident-result')).toContainText('не найдено');
  expect(lookups).toHaveLength(3);
  expect(readCalls).toBe(0);
 });
}
test('late incident lookup cannot disclose the previous query on the phone',async({page})=>{
 let release;const pause=new Promise(r=>release=r);
 const ref='SYN-0123456789ab';
 await page.route('**/chat/incident/lookup',async route=>{
  await pause;await route.fulfill({json:{reference:ref,state:'found',report:{text:'Обращение '+ref+'\nprivate fixture text',createdAt:1700000000}}});
 });
 await page.goto(origin+'/#support-title');
 await expect(page.locator('#support-inbox').getByRole('button',{name:/Пользователь/})).toBeVisible();
 const field=page.locator('#support-incident-ref');
 await field.fill(ref);
 const started=page.waitForRequest(request=>new URL(request.url()).pathname==='/chat/incident/lookup');
 await page.locator('#support-incident-find').click();await started;
 await field.fill('SYN-000000000001');
 release();
 await expect(page.locator('#support-incident-find')).toBeEnabled();
 await expect(page.locator('#support-incident-result')).toBeHidden();
 await expect(page.locator('#support-incident-result')).toHaveText('');
});

for(const surface of ['standalone','console']){
 async function compose(page){
  const el=name=>page.locator('#'+(surface==='console'?'support-':'')+name);
  await page.setViewportSize({width:390,height:840});
  await page.goto(surface==='console'?origin+'/#support-title':chatOrigin+'/');
  await el('inbox').getByRole('button',{name:/Пользователь/}).click();
  await expect(el('file')).toBeEnabled();
  await el('text').fill('Keep this reply');
  return el;
 }
 const file=name=>({name,mimeType:'text/plain',buffer:Buffer.from('Synthetic attachment')});
 const stored=async request=>(await request.post(chatOrigin+'/fixture/state',{data:{}})).json();

 test(`429 holds an unconfirmed send for one minute and a network failure keeps the same IDs on ${surface}`,async({page,request})=>{
  await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
  await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
  const paths=[],sends=[],uploads=[];
  await page.route('**/chat/**',async route=>{
   const req=route.request(),path=new URL(req.url()).pathname;
   paths.push(path);
   if(path==='/chat/uploads/begin')uploads.push(req.postData());
   if(path==='/chat/send'){
    sends.push(req.postData());
    if(sends.length===1)return route.fulfill({status:429,headers:{'Retry-After':'1'},json:{}});
    if(sends.length===2)return route.abort('failed');
   }
   await route.continue();
  });
  const el=await compose(page);
  await el('file').setInputFiles(file('retry.txt'));
  await el('send').click();
  await expect(el('status')).toContainText('Отправка не подтверждена. Слишком много запросов');
  await expect(el('send')).toBeDisabled();
  await expect(el('discard')).toBeEnabled();
  await expect(el('text')).toHaveValue('Keep this reply');
  await expect(el('messages').locator('li')).toHaveCount(0);
  const before=paths.length;
  await el('inbox').getByRole('button',{name:/Пользователь/}).click();
  if(surface==='console'){
   await expect(el('retry')).toBeDisabled();
   await el('retry').evaluate(button=>button.onclick());
  }
  await page.clock.runFor(59_999);
  await expect(el('send')).toBeDisabled();
  expect(paths).toHaveLength(before);
  await page.clock.runFor(1);
  await expect(el('status')).toContainText('Повторите отправку');
  await expect(el('send')).toBeEnabled();
  expect(sends).toHaveLength(1);
  expect((await stored(request)).messages).toBe(0);
  // An ordinary transport failure still permits immediate explicit retry.
  await el('send').click();
  await expect(el('status')).toContainText('Не удалось завершить операцию');
  await expect(el('send')).toBeEnabled();
  await expect(el('text')).toHaveValue('Keep this reply');
  await el('send').evaluate(button=>{button.click();button.click();});
  await expect(el('messages').locator('li')).toHaveCount(1);
  await expect(el('text')).toHaveValue('');
  await expect(el('text')).toBeEnabled();
  await expect(el('send')).toBeDisabled();
  expect(sends).toEqual([sends[0],sends[0],sends[0]]);
  expect(uploads).toEqual([uploads[0],uploads[0],uploads[0]]);
  const saved=await stored(request);
  expect(saved.messages).toBe(1);
  expect(saved.uploads).toBe(1);
 });

 for(const stage of ['prepared','resumed']){
  test(`stale chat context rejects a ${stage} upload before publication on ${surface}`,async({page,request})=>{
   const host=surface==='console'?origin:chatOrigin;
   await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
   await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
   // Capture the actual fixture response before the browser consumes it.
   // Chromium may release its network body by the time the composer opens.
   let chatContext;
   await page.route(host+'/session',async route=>{
    const response=await route.fetch();
    const body=await response.json();
    if(chatContext===undefined)chatContext=body.chatContext;
    await route.fulfill({response});
   });
   const el=await compose(page);
   expect(typeof chatContext==='string'&&/^[A-Za-z0-9_-]{43}$/.test(chatContext)).toBe(true);
   const writes=[],afterSwitch=[];
   let switched=false;
   page.on('request',req=>{
    const path=new URL(req.url()).pathname;
    if(switched&&(path==='/session'||path.startsWith('/chat/')))afterSwitch.push(path);
    if(path==='/chat/send'||path.startsWith('/chat/uploads/')){
     writes.push({path,original:req.headers()['x-syn443-chat-context']===chatContext});
    }
   });
   if(stage==='prepared'){
    await el('file').setInputFiles(file('staged.txt'));
    // Hold only this synthetic file's read, before the first server reservation.
    await el('file').evaluate(input=>{
     const selected=input.files[0],read=selected.arrayBuffer.bind(selected);
     selected.arrayBuffer=async()=>{
      const data=await read();
      await new Promise(resolve=>{window.fixtureReleaseRead=resolve;});
      return data;
     };
    });
    await el('send').click();
    await expect.poll(()=>page.evaluate(()=>typeof window.fixtureReleaseRead==='function')).toBe(true);
    expect(writes).toHaveLength(0);
   }else{
    // Store one part under the original session. Interrupt the second part only.
    let parts=0;
    await page.route('**/chat/uploads/part',route=>++parts===2?
     route.fulfill({status:503,json:{}}):route.continue());
    await el('file').setInputFiles({...file('partial.txt'),buffer:Buffer.alloc(256*1024+1,65)});
    await el('send').click();
    await expect(el('status')).toContainText('Не удалось завершить операцию');
    await expect(el('send')).toBeEnabled();
    expect(writes.map(w=>w.path)).toEqual(['/chat/uploads/begin','/chat/uploads/part','/chat/uploads/part']);
    expect(await stored(request)).toMatchObject({uploads:1,messages:0});
   }

   // A different tab has changed the session. The old page still owns the draft.
   expect((await request.post(host+'/fixture/rotate-chat-context',{data:{}})).status()).toBe(200);
   switched=true;
   const denied=page.waitForResponse(r=>r.url()===host+'/chat/uploads/begin');
   if(stage==='prepared')await page.evaluate(()=>window.fixtureReleaseRead());
   else await el('send').click();
   expect((await denied).status()).toBe(401);
   await expect(el('status')).toContainText('Войдите снова');
   await expect(el('text')).toHaveValue('');
   await expect(el('file')).toHaveValue('');
   await expect(el('attachment')).toBeEmpty();
   await expect(el('inbox').locator('li')).toHaveCount(0);
   await expect(el('messages').locator('li')).toHaveCount(0);
   await expect(el('cancel-files')).toBeHidden();
   await expect(el('discard')).toBeDisabled();
   await expect(el('send')).toBeDisabled();
   await page.clock.fastForward(70_000);
   expect(afterSwitch).toEqual(['/chat/uploads/begin']);
   expect(writes.every(w=>w.original)).toBe(true);
   expect(await stored(request)).toMatchObject({uploads:stage==='prepared'?0:1,messages:0});
  });
 }

 test(`local attachment errors preserve the draft and polling on ${surface}`,async({page,request})=>{
  await page.clock.install({time:new Date('2027-01-01T12:00:00Z')});
  await page.clock.pauseAt(new Date('2027-01-01T12:01:00Z'));
  const el=await compose(page),writes=[];
  page.on('request',req=>{
   const path=new URL(req.url()).pathname;
   if(path==='/chat/send'||path.startsWith('/chat/uploads/'))writes.push(path);
  });
  const valid=Array.from({length:4},(_,i)=>file('part-'+i+'.txt'));
  for(const [selection,problem] of [
   [[...valid,file('extra.txt')],'не больше 4 файлов'],
   [[valid[0],{...file('empty.txt'),buffer:Buffer.alloc(0)}],'пустой файл']
  ]){
   await el('file').setInputFiles(selection);
   await el('send').click();
   await expect(el('status')).toContainText(problem);
   await expect(el('text')).toBeEnabled();
   await expect(el('text')).toHaveValue('Keep this reply');
   await expect(el('file')).toBeEnabled();
   expect(await el('file').evaluate(input=>input.files.length)).toBe(selection.length);
   await expect(el('cancel-files')).toHaveText('Убрать файлы');
   await expect(el('cancel-files')).toBeEnabled();
   await expect(el('discard')).toBeDisabled();
   await expect(el('progress')).toBeHidden();
  }
  const poll=page.waitForResponse(r=>r.url().endsWith('/chat/messages'));
  await page.clock.fastForward(20000);
  expect((await poll).ok()).toBe(true);
  await expect(el('file')).toBeEnabled();
  await el('cancel-files').click();
  await expect(el('file')).toHaveValue('');
  await expect(el('text')).toHaveValue('Keep this reply');
  await expect(el('cancel-files')).toBeHidden();
  expect(writes).toEqual([]);

  await el('file').setInputFiles(valid);
  await el('send').click();
  await expect(el('messages').getByRole('button',{name:/^Скачать:/})).toHaveCount(4);
  await expect(el('text')).toHaveValue('');
  expect(writes.filter(path=>path==='/chat/send')).toHaveLength(1);
  expect(await stored(request)).toMatchObject({uploads:4,messages:1});
 });

 test(`cancelling a partially uploaded reply preserves text and retires its files on ${surface}`,async({page,request})=>{
  const el=await compose(page),cancel=el('cancel-files');
  const calls=[],published=[];
  let holding=false,release,settled=false;
  const barrier=new Promise(resolve=>{release=resolve;});
  await page.route('**/chat/uploads/*',async route=>{
   const action=route.request().url().split('/').at(-1);
   const body=route.request().postDataJSON();
   calls.push({action,id:body.upload||body.clientId});
   const response=await route.fetch();
   if(action==='part'&&calls.filter(c=>c.action==='part').length===2){
    holding=true;
    await barrier;
    // The browser can already have aborted its side of this request.
    try{await route.fulfill({response});}catch{}
    settled=true;
    return;
   }
   await route.fulfill({response});
  });
  await page.route('**/chat/send',async route=>{
   published.push(route.request().postDataJSON());
   await route.continue();
  });
  await el('file').setInputFiles(file('choose-again.txt'));
  await expect(cancel).toHaveText('Убрать файлы');
  await cancel.click();
  await expect(el('text')).toHaveValue('Keep this reply');
  await expect(el('file')).toHaveValue('');
  expect(calls).toHaveLength(0);

  const second={...file('second.txt'),buffer:Buffer.alloc(256*1024+1,65)};
  await el('file').setInputFiles([file('first.txt'),second]);
  await el('send').click();
  try{
   await expect.poll(()=>holding).toBe(true);
   await expect(cancel).toHaveText('Отменить загрузку');
   await cancel.click();
  }finally{release();}
  await expect.poll(()=>settled).toBe(true);
  await expect(el('status')).toContainText('Загрузка отменена');
  await expect(el('file')).toBeEnabled();
  expect(calls.map(c=>c.action)).toEqual(['begin','part','complete','begin','part','cancel','cancel']);
  expect(calls.slice(-2).map(c=>c.id)).toEqual([calls[1].id,calls[4].id]);
  expect(calls[1].id).not.toBe(calls[0].id);
  expect(calls[4].id).not.toBe(calls[3].id);
  expect(await stored(request)).toMatchObject({uploads:0,messages:0});
  expect(published).toHaveLength(0);
  await expect(el('text')).toHaveValue('Keep this reply');
  await expect(el('progress')).toBeHidden();
  await expect(el('attachment')).toBeEmpty();
  await expect(el('file')).toHaveValue('');
  await el('send').click();
  await expect(el('messages').locator('li')).toHaveCount(1);
  expect(published).toHaveLength(1);
  expect(published[0]).toMatchObject({attachments:[],text:'Keep this reply'});
 });

 test(`cancellation respects loss of chat authority before cleanup on ${surface}`,async({page,request})=>{
  const el=await compose(page);
  const actions=[];
  await page.route('**/chat/uploads/*',async route=>{
   const action=route.request().url().split('/').at(-1);
   actions.push(action);
   if(action==='part'&&actions.filter(a=>a==='part').length===2){
    await route.fulfill({status:503,json:{}});
   }else await route.continue();
  });
  await el('file').setInputFiles([file('one.txt'),file('two.txt')]);
  await el('send').click();
  await expect(el('status')).toContainText('Не удалось завершить операцию');
  expect(await stored(request)).toMatchObject({uploads:2,messages:0});
  expect((await request.post(chatOrigin+'/fixture/revoke',{data:{}})).status()).toBe(200);
  await el('cancel-files').click();
  await expect(el('status')).toContainText('Доступ к чату не разрешён');
  await expect(el('text')).toHaveValue('');
  await expect(el('inbox').locator('li')).toHaveCount(0);
  await expect(el('send')).toBeDisabled();
  expect(actions.filter(a=>a==='cancel')).toHaveLength(1);
  expect(await stored(request)).toMatchObject({uploads:2,messages:0});
 });

 test(`an unconfirmed publication cannot be cancelled as an upload on ${surface}`,async({page,request})=>{
  expect((await request.post(chatOrigin+'/fixture/reset',{data:{failSend:true}})).status()).toBe(200);
  const el=await compose(page),attempts=[],cancelled=[];
  await page.route('**/chat/send',async route=>{
   attempts.push(route.request().postDataJSON());
   await route.continue();
  });
  await page.route('**/chat/uploads/cancel',async route=>{
   cancelled.push(route.request().postDataJSON());
   await route.continue();
  });
  await el('file').setInputFiles(file('published.txt'));
  await el('send').click();
  await expect(el('status')).toContainText('Не удалось завершить операцию');
  await expect(el('cancel-files')).toBeHidden();
  await el('cancel-files').dispatchEvent('click');
  await expect(el('file')).toBeDisabled();
  await el('send').click();
  await expect(el('messages').locator('li')).toHaveCount(1);
  expect(attempts).toHaveLength(2);
  expect(attempts[1]).toEqual(attempts[0]);
  expect(cancelled).toHaveLength(0);
  expect(await stored(request)).toMatchObject({uploads:1,messages:1});
 });
}
