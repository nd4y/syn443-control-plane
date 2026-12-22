// Synthetic browser UI fixture only. SQL/OAuth/DPoP are tested by the Go suites.
import http from 'node:http';import fs from 'node:fs';import crypto from 'node:crypto';
const conversation='a'.repeat(32),owner='A'.repeat(43);let messages=[],uploads=new Map(),calls=0,auth=true,denied=false,failSend=false;
const hash=data=>crypto.createHash('sha256').update(data).digest('hex');
let chatContext=crypto.randomBytes(32).toString('base64url');
const server=http.createServer(async(req,res)=>{
 // Fixture controls use a dedicated closed connection. The Playwright request
 // pool can otherwise reuse its idle pre-upload socket at the Node keep-alive
 // deadline after a long25MiB browser transfer (ECONNRESET). Browser data-path
 // requests retain normal connection behavior; no retries/timeouts are relaxed.
 const send=(status,data)=>{const headers={'Content-Type':'application/json','Cache-Control':'no-store'};if(req.url.startsWith('/fixture/'))headers.Connection='close';res.writeHead(status,headers);res.end(JSON.stringify(data));};
 if(req.method==='GET'&&['/','/app.js','/style.css','/support-controller.js','/support-video.js'].includes(req.url)){const name=req.url==='/'?'index.html':req.url.slice(1);res.writeHead(200,{'Content-Type':name.endsWith('js')?'text/javascript':name.endsWith('css')?'text/css':'text/html','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"});res.end(fs.readFileSync(new URL('../internal/chatweb/assets/'+name,import.meta.url)));return;}
 let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>360448){send(413,{});return;}}const body=JSON.parse(raw||'{}');
 if(req.url==='/fixture/rotate-chat-context'){chatContext=crypto.randomBytes(32).toString('base64url');send(200,{});return;}
 if(req.url==='/fixture/reset'){chatContext=crypto.randomBytes(32).toString('base64url');messages=[];uploads=new Map();calls=0;auth=true;denied=false;failSend=!!body.failSend;send(200,{});return;}
 if(req.url==='/fixture/state'){send(200,{messages:messages.length,uploads:uploads.size,calls});return;}
 if(req.url==='/fixture/revoke'){denied=true;send(200,{});return;}
 if(req.url==='/fixture/expire'){auth=false;send(200,{});return;}
 calls++;if(req.headers['x-syn443-csrf']!=='1'||req.headers.origin!=='http://127.0.0.1:17850'){send(403,{});return;}
 if(!auth){send(401,{});return;}
 if(req.url.startsWith('/chat/')&&req.headers['x-syn443-chat-context']!==chatContext){send(401,{});return;}
 if(req.url==='/session'){send(200,{chatContext,authenticated:true});return;}
 if(req.url==='/logout'){auth=false;send(200,{ok:true});return;}
 if(denied&&req.url.startsWith('/chat/')){send(403,{});return;}
 switch(req.url){
 case '/chat/self':send(200,{admin:true,conversation:{id:conversation,owner,lastSeq:messages.length,readSeq:0,updatedAt:1800000000}});break;
 case '/chat/inbox':send(200,[{id:conversation,owner,lastSeq:messages.length,readSeq:0,updatedAt:1800000000}]);break;
 case '/chat/messages':send(200,{messages:messages.filter(m=>m.sequence>body.after&&(!body.before||m.sequence<body.before)).slice(-20),peerRead:messages.length});break;
 case '/chat/read':send(200,{ok:true});break;
 case '/chat/uploads/begin':{
  let u=[...uploads.values()].find(row=>row.clientId===body.clientId);
  if(!u){
   const id=crypto.randomBytes(16).toString('hex');
   u={clientId:body.clientId,attachment:{id,name:body.name,mime:body.mime,size:body.size,sha256:body.sha256,kind:body.kind},parts:new Map(),complete:false};
   uploads.set(id,u);
  }
  send(200,{attachment:u.attachment,complete:u.complete,parts:[...u.parts.keys()]});break;
 }
 case '/chat/uploads/part':{const u=uploads.get(body.upload),bytes=Buffer.from(body.data,'base64');if(!u||hash(bytes)!==body.sha256){send(400,{});break;}u.parts.set(body.part,bytes);send(200,{ok:true});break;}
 case '/chat/uploads/cancel':{
  const linked=messages.some(message=>message.attachments.some(file=>file.id===body.upload));
  if(linked){send(409,{});break;}
  if(!uploads.delete(body.upload)){send(404,{});break;}
  send(200,{ok:true});break;
 }
 case '/chat/uploads/complete':{const u=uploads.get(body.upload),bytes=Buffer.concat([...u.parts.entries()].sort((a,b)=>a[0]-b[0]).map(x=>x[1]));if(bytes.length!==u.attachment.size||hash(bytes)!==u.attachment.sha256){send(409,{});break;}u.complete=true;send(200,{attachment:u.attachment,complete:true,parts:[...u.parts.keys()]});break;}
 case '/chat/send':{let message=messages.find(m=>m.clientId===body.clientId);if(!message){message={id:body.clientId,clientId:body.clientId,conversation,sequence:messages.length+1,sender:owner,senderRole:'admin',text:body.text,createdAt:1800000000,attachments:body.attachments.map(id=>uploads.get(id).attachment)};messages.push(message);}if(failSend){failSend=false;send(503,{});}else send(200,message);break;}
 case '/chat/download':{const data=uploads.get(body.attachment).parts.get(body.part);send(200,{data:data.toString('base64'),sha256:hash(data)});break;}
 default:send(404,{});
 }
});server.listen(17850,'127.0.0.1');
