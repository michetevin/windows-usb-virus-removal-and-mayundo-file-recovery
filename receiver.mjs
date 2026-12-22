// Optional Node 22+ receiver. Bind only to loopback behind your own HTTPS proxy.
import http from 'node:http';
import {mkdir,writeFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {isAbsolute,join} from 'node:path';
const dir=process.env.REVIEW_DIRECTORY;
if(!dir || !isAbsolute(dir)) throw Error('Set REVIEW_DIRECTORY to a private absolute directory outside the web root.');
await mkdir(dir,{recursive:true,mode:0o700});
const shape=(x,fields)=>x && typeof x==='object' && !Array.isArray(x) &&
  Object.keys(x).sort().join(',')===fields;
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
http.createServer({requestTimeout:10000},async(req,res)=>{
  const end=n=>res.writeHead(n,{'Cache-Control':'no-store'}).end();
  if(req.method!=='POST'||req.url!=='/api/v1/reports')return end(404);
  if(req.headers['content-type']!=='application/json')return end(415);
  if(!(Number(req.headers['content-length'])<=24000))return end(413);
  let body='';
  try{
    for await (const chunk of req){body+=chunk.toString('latin1');if(body.length>24000)return end(413);}
    const data=JSON.parse(body);
    if(!valid(data))return end(400);
    try {await writeFile(join(dir,randomUUID()+'.json'),JSON.stringify(data),{flag:'wx',mode:0o600});}
    catch{return end(503);}
    end(201);
  } catch {end(400);}
}).listen(Number(process.env.PORT||8787),'127.0.0.1');
