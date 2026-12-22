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
<header><div class=wrap><span class=logo>GLP</span><strong>GLP Removal</strong><span class=grow> / Private review</span><a href="/cdn-cgi/access/logout">Sign out</a></div></header>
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
const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),x=>x.charCodeAt(0));
async function authorized(req,env){
 try{
 const jwt=req.headers.get('Cf-Access-Jwt-Assertion')||'';
 const [head,body,sig]=jwt.split('.');
 if(!env.AUD||!env.ISSUER||!env.OWNER||!sig||jwt.split('.').length!==3)return false;
 const parse=s=>JSON.parse(new TextDecoder().decode(decode(s)));
 const h=parse(head),c=parse(body),now=Date.now()/1000;
 if(h.alg!=='RS256'||c.iss!==env.ISSUER||!Array.isArray(c.aud)||!c.aud.includes(env.AUD)||!(c.exp>now)||c.nbf>now||c.email?.toLowerCase()!==env.OWNER.toLowerCase())return false;
 const keys=await (await fetch(env.ISSUER+'/cdn-cgi/access/certs',{redirect:'error',cf:{cacheTtl:300}})).json();
 const key=await crypto.subtle.importKey('jwk',keys.keys.find(x=>x.kid===h.kid),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
 return crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(sig),new TextEncoder().encode(head+'.'+body));
 }catch{return false}
}
async function dashboard(request,env){
 const headers={'cache-control':'private, no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff','x-frame-options':'DENY'};
 if(request.method!=='GET'||!await authorized(request,env))return new Response('Access denied',{status:403,headers});
 const cursor=request.headers.get('X-Report-Page');
 if(!cursor){
 const nonce=crypto.randomUUID();
 headers['content-security-policy']="default-src 'none'; frame-ancestors 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'";
 headers['content-type']='text/html; charset=utf-8';
 return new Response(page.replace('NONCE',nonce),{headers});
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
 async fetch(request,env) {
  const url=new URL(request.url);
  const reply=(status,body=null)=>new Response(body,{status,headers:{'content-type':'text/plain; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'"}});
  if(!['antivirus.innova.bi','glp-removal.innova.bi'].includes(url.hostname)||url.protocol!=='https:'||url.search)return reply(400);
  if(url.pathname==='/dashboard'||url.pathname==='/dashboard/')return url.hostname==='glp-removal.innova.bi'? Response.redirect('https://antivirus.innova.bi/dashboard',302):dashboard(request,env);
  if(url.pathname==='/' && request.method==='GET')return new Response(`<!doctype html><html lang="en"><meta charset=utf-8><meta name="viewport" content="width=device-width,initial-scale=1"><title>GLP Removal · USB threat reports</title><style>body{background:#102636;color:#f4faf9;font:17px/1.65 system-ui;margin:12vh auto;padding:0 7%;max-width:660px}a{background:#77edcb;color:#102636;display:inline-block;border-radius:8px;font-weight:700;padding:12px 20px;text-decoration:none}small{color:#92dcca;letter-spacing:.1em}</style><small>INNOVA / SECURITY</small><h1>GLP Removal</h1><p>Windows USB virus removal and MAYUNDO file recovery</p><p><a href="https://github.com/michetevin/windows-usb-virus-removal-and-mayundo-file-recovery/releases/tag/v0.4.1-beta.1">Download for Windows &rarr;</a></p><p>Private review of USB threats, including GPLControl and MAYUNDO. Sharing is optional. In GLP Removal, select <strong>Review &amp; send</strong> and confirm each report individually.</p><p>Review your summary in the Windows app before you send it. It can include the scan time, scope, result, file hashes, malware families, hostnames and matching DNS or connection indicators.</p><p>Reports expire after 30 days. Access is restricted to the reviewer. Cloudflare processes connection data including IP addresses.</p><a href="/dashboard">Sign in to dashboard &rarr;</a></html>`,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"}});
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






