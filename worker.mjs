const shape=(x,fields)=>x && typeof x==='object' && !Array.isArray(x) &&
  Object.keys(x).every(k=>!k.includes(',')) && Object.keys(x).sort().join(',')===fields;
function valid(x){
  return shape(x,'evidence,outcome,scope,utc,version') && x.version===1 &&
    ['pc','drive'].includes(x.scope) && ['detected','processed','incomplete'].includes(x.outcome) &&
    typeof x.utc==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(x.utc) &&
    Array.isArray(x.evidence) && x.evidence.length<=16 && x.evidence.every(h=>
    shape(h,'family,hosts,sha256') && ['MAYUNDO','GPLControl','review'].includes(h.family) &&
    typeof h.sha256==='string' && /^[A-F0-9]{64}$/.test(h.sha256) &&
    Array.isArray(h.hosts) && h.hosts.length<=4 &&
    h.hosts.every(s=>typeof s==='string' && /^[a-z0-9.-]{3,253}$/.test(s)));
}

export default {
 async fetch(request,env) {
  const url=new URL(request.url);
  const reply=(status,body=null)=>new Response(body,{status,headers:{'content-type':'text/plain; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'"}});
  if(url.hostname!=='antivirus.innova.bi'||url.protocol!=='https:'||url.search)return reply(400);
  if(url.pathname==='/' && request.method==='GET')return reply(200,'MayundoGuard report intake\n\nSubmit only after reviewing and confirming in the Windows app. Reports may include UTC time, scan scope, outcome, file hashes, malware families and hostnames. Reports expire after 30 days. No public access to stored reports. Cloudflare processes connection data including IP addresses. No file uploads.');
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

