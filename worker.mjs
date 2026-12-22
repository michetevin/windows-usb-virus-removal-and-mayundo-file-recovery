const shape=(x,fields)=>x && typeof x==='object' && !Array.isArray(x) &&
  Object.keys(x).every(k=>!k.includes(',')) && Object.keys(x).sort().join(',')===fields;
function valid(x){
  return shape(x,'evidence,outcome,scope,utc,version') && [1,2].includes(x.version) &&
    ['pc','drive'].includes(x.scope) && ['detected','processed','incomplete'].includes(x.outcome) &&
    typeof x.utc==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(x.utc) &&
    Array.isArray(x.evidence) && x.evidence.length<=16 && x.evidence.every(h=>
    shape(h,x.version===1?'family,hosts,sha256':'family,hosts,sha256,signals') && ['MAYUNDO','GPLControl','review'].includes(h.family) &&
    typeof h.sha256==='string' && /^[A-F0-9]{64}$/.test(h.sha256) &&
    Array.isArray(h.hosts) && h.hosts.length<=4 && (x.version===1 || (Array.isArray(h.signals) && h.signals.length===h.hosts.length && h.signals.every(s=>['static','dns','connection','dns+connection'].includes(s)))) &&
    h.hosts.every(s=>typeof s==='string' && /^[a-z0-9.-]{3,253}$/.test(s)));
}

const page=String.raw`<!doctype html><html lang="en"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>GLP Removal · Review</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f5f7;color:#142939;font:15px/1.5 system-ui,sans-serif}header{background:#102636;color:white}main,.wrap{max-width:1170px;margin:auto;padding:26px 4%}.wrap,.line,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.wrap{padding-block:18px}.logo{background:#77edcb;color:#102636;padding:4px 9px;border-radius:9px;font-weight:900}.grow{flex:1}a{color:inherit}h1{font-size:30px;letter-spacing:-1px;margin:8px 0}p{color:#536975;margin:6px 0 16px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:20px 0}.cards div,section{background:white;border:1px solid #d8e3e8;border-radius:14px;padding:20px}.cards b{display:block;font-size:30px}.cards div{color:#456170}.cards b{color:#123948}button,input,select{font:inherit;border-radius:8px;border:1px solid #c7d5db;padding:9px 13px;background:white;color:#173342;max-width:100%}button{cursor:pointer;font-weight:600}button:hover{border-color:#00876c}button[aria-pressed=true]{background:#116651;color:white;border-color:#116651}nav{margin-bottom:20px}details{border-top:1px solid #deeaed;padding:15px 0}summary{cursor:pointer;font-weight:600;overflow-wrap:anywhere}summary span{display:inline-block;margin-right:18px}small{color:#5b7280}code{display:block;overflow-wrap:anywhere;background:#f2f6f8;padding:8px;margin:7px 0;font-size:13px}article{padding:14px 18px;border-left:3px solid #68c7aa;margin:12px 0}em{background:#e3f7ef;color:#09654f;border-radius:6px;padding:3px 8px;font-size:13px;font-style:normal}#empty{text-align:center;padding:45px 0}#empty b{font-size:20px}#list{overflow-wrap:anywhere}#msg{font-weight:600}footer{padding:18px 0;color:#526e79;font-size:13px}
</style>
<header><div class=wrap><span class=logo>GLP</span><strong>GLP Removal</strong><span class=grow> / Private review</span>OWNER_LINK<form method=post action="/logout"><button>Sign out</button></form></div></header>
<main><div class=line><h1 class=grow>Report inbox</h1><button id=refresh>Refresh</button></div>
<p>Approved submissions · 30-day retention · UTC</p><div id=msg role=status></div>
<div class=cards id=counts></div>
<section><nav><button data-tab="Reports">Reports</button><button data-tab="Variants">Variants</button><button data-tab="Domains">Domains</button><span class=grow></span><select aria-label="Evidence" id=filter><option value="">All evidence</option><option value="dns">DNS observed</option><option value="connection">Connection observed</option><option value="static">Static only</option></select><input id=q type=search placeholder="Search host, hash or family" aria-label="Search"></nav>
<div id=list></div></section>
<footer>Variants group distinct SHA-256 hashes. Hostnames are displayed as text only. A matching Windows event can come from another program. Treat submissions as unverified. Older clients report static hosts only.</footer></main>
<script nonce="NONCE">
const $=s=>document.querySelector(s),buttons=[...document.querySelectorAll('[data-tab]')];
let reports=[],tab='Reports';
const el=(tag,text)=>{const e=document.createElement(tag);e.textContent=text;return e};
const defang=h=>h.replaceAll('.','[.]');
const label=h=>h.sha256==='1C98DCB9FD0181016E50A12EBA10A4C51202B6A9C977C0F70D083D7E9501FCEC'?'MAYUNDO':h.sha256==='3F3E84744C41D44CE8EC2CBBB6E97B837B5EA9E18CADEE57781497AD23D80E09'?'GPLControl':'Unclassified';
function render(){
 const list=$('#list'),counts=$('#counts'),term=$('#q').value.trim().toLowerCase().replaceAll('[.]','.'),mode=$('#filter').value;
 list.replaceChildren();counts.replaceChildren();
 buttons.forEach(b=>b.setAttribute('aria-pressed',b.dataset.tab===tab));
 const variants=new Map(),domains=new Map(),selected=new Map(),connections=new Set();
 function add(map,key,item){if(!map.has(key))map.set(key,[]);map.get(key).push(item)}
 for(const r of reports){
  if(!mode&&!term&&!r.evidence.length)selected.set(r,[]);
  for(const h of r.evidence){
   const matches=[r.scope,r.outcome,h.sha256,label(h),h.family,r.utc].join(' ').toLowerCase().includes(term);
   const hosts=h.hosts.filter((host,i)=>{
    const s=h.signals?.[i]||'static';
    return (matches||host.includes(term))&&(!mode||s.includes(mode));
   });
   if(!hosts.length&&(mode||!matches))continue;
   const item={r,h,hosts};
   add(selected,r,item);add(variants,h.sha256,item);
   for(const host of hosts){add(domains,host,{r,h,hosts:[host]});if(h.signals?.[h.hosts.indexOf(host)]?.includes('connection'))connections.add(host)}
  }
 }
 for(const [title,n] of [['Reports',selected.size],['Distinct hashes',variants.size],['Hosts',domains.size],['Hosts with connections',connections.size]]){
  const c=el('div',title);c.append(el('b',n));counts.append(c)
 }
 const map=tab==='Reports'?selected:tab==='Variants'?variants:domains;
 if(!map.size){const box=el('div','');box.id='empty';box.append(el('b',reports.length?'No matching entries':'No reports yet'),el('p',reports.length?'Change the filters or check another view.':'In GLP Removal, choose Review & send and approve one summary.'));list.append(box)}
 for(const [key,items] of map){
  const row=el('details',''),summary=el('summary','');
  const r=tab==='Reports'?key:items[0].r;
  const title=tab==='Reports'?r.received.replace('T',' ').slice(0,19)+' UTC  /  '+r.scope:tab==='Variants'?label(items[0].h)+'  /  '+key.slice(0,16)+'…':defang(key);
  summary.append(el('span',title),el('em',tab==='Reports'?r.outcome:new Set(items.map(i=>i.r)).size+' reports'),el('small','  '+(tab==='Domains'?new Set(items.map(i=>i.h.sha256)).size+' hashes':items.length+' findings')));
  row.append(summary);
  row.ontoggle=()=>{if(!row.open || row.childElementCount>1)return;
   if(!items.length)row.append(el('p','No hash or domain evidence supplied.'));
   for(const {r,h,hosts} of items){
    const card=el('article','');
    card.append(el('b',label(h)+' · '+r.scope+' · '+r.outcome),el('code',h.sha256),el('small','Client time '+r.utc+' · Expires '+r.expires));
    if(!hosts.length)card.append(el('p','No static host reported.'));
    for(const host of hosts){
     const s=h.signals?.[h.hosts.indexOf(host)]||'static';
     card.append(el('div',defang(host)+' — '+({'static':'Static only','dns':'DNS lookup','connection':'Sysmon connection','dns+connection':'DNS lookup and Sysmon connection'})[s]));
    }row.append(card);
   }
  };list.append(row);
 }
}
async function load(){
 $('#refresh').disabled=true;$('#msg').textContent='Loading reports…';
 let cursor='',next=[];
 try{do{
 const res=await fetch('/dashboard',{headers:{'X-Report-Page':cursor||'first'},cache:'no-store',redirect:'error'});
 if(!res.ok)throw Error();
 const data=await res.json();next.push(...data.rows);cursor=data.cursor;
 }while(cursor);
 reports=next.sort((a,b)=>b.received.localeCompare(a.received));render();$('#msg').textContent='';
 }catch{reports=[];$('#counts').replaceChildren();$('#list').replaceChildren();$('#msg').textContent='Could not load reports. Reload the page to sign in again.'}
 finally{$('#refresh').disabled=false}
}
buttons.forEach(b=>b.onclick=()=>{tab=b.dataset.tab;render()});
$('#q').oninput=render;$('#filter').onchange=render;$('#refresh').onclick=load;load();
</script></html>`;
const reviewOrigin='https://review.innova.bi';
const security={'cache-control':'private, no-store','referrer-policy':'same-origin','x-content-type-options':'nosniff','x-frame-options':'DENY','content-security-policy':"default-src 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"};
const cookie=(name,v,seconds)=>'__Host-'+name+'='+v+'; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age='+seconds;
const readCookie=(request,name)=>(request.headers.get('Cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith('__Host-'+name+'='))?.split('=')[1]||'';
const clean=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const digest=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))),n=>n.toString(16).padStart(2,'0')).join('');
const redirect=(location,token)=>new Response(null,{status:303,headers:{...security,location,...(token?{'set-cookie':token}:{})}});
function screen(title,content,status=200,token){
 return new Response(`<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${title} · GLP Removal</title>
 <style>*{box-sizing:border-box}body{margin:0;background:#102636;color:#142939;font:16px/1.55 system-ui}main{max-width:560px;margin:8vh auto;padding:20px}header{color:white;display:flex;gap:14px;align-items:center;margin-bottom:24px}strong{background:#77edcb;color:#102636;padding:6px 10px;border-radius:9px}section{background:white;border-radius:18px;padding:clamp(18px,5vw,36px)}h1{margin:0 0 14px;letter-spacing:-1px;font-size:28px}p,small{color:#516978}input,button{font:inherit;border-radius:9px;padding:12px;width:100%;margin:6px 0 15px}input{border:1px solid #a5b7c4}button{border:none;background:#116651;color:white;cursor:pointer;font-weight:600}button:hover{background:#0b4738}a{color:#086850}div{display:flex;align-items:center;justify-content:space-between;gap:8px;border-top:1px solid #d4e0e3;overflow-wrap:anywhere}div button{font-size:14px;width:auto;background:#fff0eb;color:#902d10;margin:8px 0}div button:hover{background:#ffdacf}</style>
 <main><header><strong>GLP</strong> GLP Removal / Private review</header><section><h1>${title}</h1>${content}</section></main></html>`,{status,headers:{...security,'content-type':'text/html; charset=utf-8',...(token?{'set-cookie':token}:{})}});
}
const login=()=>screen('Reviewer sign-in','<p>Enter an authorized email address to receive a single-use code.</p><form method=post action="/code"><label>Email address<input type=email name=email maxlength=254 autocomplete=email required autofocus></label><button>Send sign-in code</button></form><small>Access is by invitation only.</small>');
const verify=(error=false,token)=>screen('Check your email',`<p>${error?'Invalid or expired code. Try again or request a new code.':'If your address is authorized, an eight-digit code will arrive shortly. It expires in 10 minutes.'}</p><form action="/verify" method=post><label>Sign-in code<input name=code inputmode=numeric autocomplete=one-time-code pattern="[0-9]{8}" maxlength=8 required autofocus></label><button>Sign in</button></form><a href="/">Request another code</a>`,error?401:200,token);
const emailOK=s=>s.length<=254 && /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}$/.test(s);
async function review(request,env,ctx){
 const path=new URL(request.url).pathname,now=Math.floor(Date.now()/1000),db=env.AUTH;
 const sql=(q,...args)=>db.prepare(q).bind(...args);
 const deny=()=>new Response('Access denied',{status:403,headers:security});
 const post=request.method==='POST';
 if(post && (request.headers.get('origin')!==reviewOrigin || request.headers.get('content-type')?.split(';')[0]!=='application/x-www-form-urlencoded'||!(Number(request.headers.get('content-length'))>0 && Number(request.headers.get('content-length'))<=1024)))return deny();
 if(!post && request.method!=='GET')return deny();
 const params=post?new URLSearchParams(await request.text()):null;
 const email=(params?.get('email')||'').trim().toLowerCase();
 if(post && (path==='/code'||path==='/verify')){
  const limit=await env.LOGIN_LIMIT.limit({key:request.headers.get('CF-Connecting-IP')||'unknown'});
  if(!limit.success)return screen('Please wait','<p>Try again in one minute.</p><a href="/">Back to sign-in</a>',429);
  if(path==='/code'){
   const id=crypto.randomUUID(),code=String(crypto.getRandomValues(new Uint32Array(1))[0]%100000000).padStart(8,'0');
   const send=async()=>{
    if(!emailOK(email))return;
    const saved=await sql('INSERT INTO challenge(email,id,digest,created) SELECT email,?,?,? FROM reviewers WHERE email=? ON CONFLICT(email) DO UPDATE SET id=excluded.id,digest=excluded.digest,created=excluded.created,tries=0,delivery=NULL WHERE challenge.created<=?',id,await digest(id+code),now,email,now-60).run();
    if(!saved.meta.changes)return;
    let status='accepted';
    try {await env.EMAIL.send({from:'login@mail.glp-removal.innova.bi',to:email,subject:'Your GLP Removal sign-in code',text:'Your code is '+code+'. Enter it only at review.innova.bi in the browser that requested it. It expires in 10 minutes. Do not share it. Ignore this message if you did not request it.'});}
    catch(e){ status='failed:'+String(e.code||e.name||'unknown').replace(/[^a-z0-9_-]/gi,'').slice(0,50); }
    await sql('UPDATE challenge SET delivery=? WHERE id=?',status,id).run();
   };
   ctx.waitUntil(send());
   return verify(false,cookie('challenge',id,600));
  }
  const id=readCookie(request,'challenge'),code=params.get('code')||'';
  if(!id||!/^\d{8}$/.test(code))return verify(true);
  const row=await sql('DELETE FROM challenge WHERE id=? AND digest=? AND tries<5 AND created>? RETURNING email',id,await digest(id+code),now-600).first();
  if(!row){await sql('UPDATE challenge SET tries=tries+1 WHERE id=? AND tries<5',id).run();return verify(true)}
  const session=crypto.randomUUID()+crypto.randomUUID();
  await sql('INSERT INTO sessions(hash,email,expires) VALUES (?,?,?)',await digest(session),row.email,now+28800).run();
  return redirect('/dashboard',cookie('session',session,28800));
 }
 const token=readCookie(request,'session'),hash=token?await digest(token):'';
 const user=hash?await sql('SELECT email FROM sessions JOIN reviewers USING(email) WHERE hash=? AND expires>?',hash,now).first():null;
 if(post && path==='/logout'){
  if(user)await sql('DELETE FROM sessions WHERE hash=?',hash).run();
  return redirect('/',cookie('session','',0));
 }
 if(!user)return post||request.headers.has('X-Report-Page')?deny():login();
 const owner=user.email===env.OWNER;
 if(path==='/people' && owner){
  if(post){
   const action=params.get('action');
   if(!emailOK(email)||email===env.OWNER||!['add','remove'].includes(action))return deny();
   if(action==='add')await sql('INSERT OR IGNORE INTO reviewers VALUES (?,?)',email,crypto.randomUUID()).run();
   else await sql('DELETE FROM reviewers WHERE email=?',email).run();
   return redirect('/people');
  }
  const {results}=await db.prepare('SELECT email FROM reviewers ORDER BY email').all();
  return screen('Authorized reviewers',`<p>Reviewers can read every retained report. Only you can change this list. Adding an address does not send an invitation.</p><form method=post><label>Reviewer email<input type=email name=email required maxlength=254></label><button name=action value=add>Authorize reviewer</button></form>${results.map(r=>'<div>'+clean(r.email)+(r.email===env.OWNER?'<b>Owner</b>':'<form method=post><input type=hidden name=email value="'+clean(r.email)+'"><button name=action value=remove>Remove</button></form>')+'</div>').join('')}<p><a href="/dashboard">Back to dashboard</a></p>`);
 }
 if(post)return deny();
 if(path==='/')return redirect('/dashboard');
 if(path!=='/dashboard')return deny();
 return dashboard(request,env,owner);
}
async function dashboard(request,env,owner){
 const headers={'cache-control':'private, no-store','referrer-policy':'same-origin','x-content-type-options':'nosniff','x-frame-options':'DENY'};

 const cursor=request.headers.get('X-Report-Page');
 if(!cursor){
 const nonce=crypto.randomUUID();
 headers['content-security-policy']="default-src 'none'; frame-ancestors 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'";
 headers['content-type']='text/html; charset=utf-8';
 return new Response(page.replace('NONCE',nonce).replace('OWNER_LINK',owner?'<a href="/people">Reviewers</a>':''),{headers});
 }
 const list=await env.REPORTS.list({prefix:'report:',limit:40,...(cursor==='first'?{}:{cursor})});
 const rows=[];
 await Promise.all(list.keys.map(async k=>{
  if(!(k.expiration*1000>Date.now()))return;
  const v=await env.REPORTS.get(k.name,'json');
  if(v&&valid(v))rows.push({...v,received:new Date((k.expiration-2592000)*1000).toISOString(),expires:new Date(k.expiration*1000).toISOString()});
 }));
 return Response.json({rows,cursor:list.list_complete?'':list.cursor},{headers});
}
export default {
 async scheduled(event,env){await env.AUTH.batch([env.AUTH.prepare("DELETE FROM sessions WHERE expires<=unixepoch()"),env.AUTH.prepare("DELETE FROM challenge WHERE created<=unixepoch()-600")])},
 async fetch(request,env,ctx) {
  const url=new URL(request.url);
  const reply=(status,body=null)=>new Response(body,{status,headers:{'content-type':'text/plain; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'"}});
  if(url.origin===reviewOrigin && !url.search)return review(request,env,ctx);
  if(!['antivirus.innova.bi','glp-removal.innova.bi'].includes(url.hostname)||url.protocol!=='https:'||url.search)return reply(400);
  if(url.pathname==='/dashboard'||url.pathname==='/dashboard/')return redirect(reviewOrigin+'/');
  if(url.pathname==='/' && request.method==='GET')return new Response(`<!doctype html><html lang="en"><meta charset=utf-8><meta name="viewport" content="width=device-width,initial-scale=1"><title>GLP Removal · USB threat reports</title><style>body{background:#102636;color:#f4faf9;font:17px/1.65 system-ui;margin:12vh auto;padding:0 7%;max-width:660px}a{background:#77edcb;color:#102636;display:inline-block;border-radius:8px;font-weight:700;padding:12px 20px;text-decoration:none}small{color:#92dcca;letter-spacing:.1em}</style><small>INNOVA / SECURITY</small><h1>GLP Removal</h1><p>Windows USB virus removal and MAYUNDO file recovery</p><p><a href="https://github.com/michetevin/windows-usb-virus-removal-and-mayundo-file-recovery/releases/tag/v0.4.1-beta.1">Download for Windows &rarr;</a></p><p>Private review of USB threats, including GPLControl and MAYUNDO. Sharing is optional. In GLP Removal, select <strong>Review &amp; send</strong> and confirm each report individually.</p><p>Review your summary in the Windows app before you send it. It can include the scan time, scope, result, file hashes, malware families, hostnames and matching DNS or connection indicators.</p><p>Reports expire after 30 days. Access is restricted to authorized reviewers. Cloudflare processes connection data including IP addresses.</p><a href="https://review.innova.bi/">Sign in to dashboard &rarr;</a></html>`,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"}});
  if(url.pathname!=='/api/v1/reports')return reply(404);
  if(request.method!=='POST')return reply(405);
  if(request.headers.get('X-MayundoGuard-Consent')!=='reviewed-once-v1')return reply(403);
  if(request.headers.get('content-type')!=='application/json'||request.headers.has('content-encoding'))return reply(415);
  const n=Number(request.headers.get('content-length'));
  if(!n||n>24000)return reply(413);
  const limited=await env.LIMIT.limit({key:request.headers.get('CF-Connecting-IP')||'unknown'});
  if(!limited.success)return reply(429);
  let data;
  try {
   const body=await request.text();
   if(body.length!==n || /[^ -~]/.test(body))return reply(400);
   data=JSON.parse(body);
   if(!valid(data)||JSON.stringify(data)!==body)return reply(400);
  }catch{return reply(400);}
  try{
   await env.REPORTS.put('report:'+crypto.randomUUID(),JSON.stringify(data),{expirationTtl:2592000});
  }catch{return reply(503);}
  return reply(201);
 }
};








