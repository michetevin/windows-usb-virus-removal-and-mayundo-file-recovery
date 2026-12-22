import assert from 'node:assert/strict';
import vm from 'node:vm';
import worker from './worker.mjs';
import {generateKeyPairSync,sign} from 'node:crypto';
const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
const env={OWNER:'owner@example.invalid',ISSUER:'https://test.invalid',AUD:'demo',REPORTS:{},LIMIT:{limit:async()=>({success:true})}};
globalThis.fetch=async()=>Response.json({keys:[{kid:'demo',...publicKey.export({format:'jwk'})}]});
function token(claims={}){
 const raw=enc({alg:'RS256',kid:'demo'})+'.'+enc({email:env.OWNER,iss:env.ISSUER,aud:[env.AUD],exp:Date.now()/1000+600,...claims});
 return raw+'.'+sign('RSA-SHA256',Buffer.from(raw),privateKey).toString('base64url');
}
const base='https://antivirus.innova.bi';
const get=(jwt='',data=false)=>worker.fetch(new Request(base+'/dashboard',{headers:{'Cf-Access-Jwt-Assertion':jwt,...(data?{'X-Report-Page':'first'}:{})}}),env);
for(const jwt of ['',token({email:'other@example.invalid'}),token({exp:1}),token({aud:['other']}),token()+'broken']){
 assert.equal((await get(jwt,true)).status,403);
}
const store=new Map();
env.REPORTS.put=async(k,v,o)=>{assert.equal(o.expirationTtl,2592000);store.set(k,JSON.parse(v))};
env.REPORTS.get=async k=>store.get(k);
env.REPORTS.list=async()=>({keys:[...store.keys()].map(name=>({name,expiration:Date.now()/1000+2592000})),list_complete:true});
for(const version of [1,2]){
 const payload={version,scope:'drive',outcome:'detected',utc:'2026-01-01T00:00:00Z',evidence:[{family:'review',sha256:'A'.repeat(64),hosts:['test.invalid'],...(version===2?{signals:['dns+connection']}:{})}]};
 const body=JSON.stringify(payload);
 const res=await worker.fetch(new Request(base+'/api/v1/reports',{method:'POST',body,headers:{'Content-Type':'application/json','Content-Length':String(body.length),'X-MayundoGuard-Consent':'reviewed-once-v1'}}),env);
 assert.equal(res.status,201);
}
const reports=await (await get(token(),true)).json();
assert.equal(reports.rows.length,2);
const html=await (await get(token())).text();
class Element {
 constructor(){this.value='';this.children=[]}
 replaceChildren(){this.children=[]}
 append(...items){this.children.push(...items)}
 setAttribute(){}
 get childElementCount(){return this.children.length}
}
const nodes={},buttons=['Reports','Variants','Domains'].map(tab=>Object.assign(new Element(),{dataset:{tab}}));
const document={querySelector:s=>nodes[s]??=new Element(),querySelectorAll:()=>buttons,createElement:()=>new Element()};
vm.runInNewContext(html.split(/<script nonce="[^"]+">/)[1].split('</script>')[0],{document,fetch:async()=>Response.json(reports)});
await new Promise(r=>setTimeout(r,25));
const list=nodes['#list'];
assert.equal(list.children.length,2);
buttons[1].onclick();assert.equal(list.children.length,1);
buttons[2].onclick();assert.equal(list.children.length,1);
nodes['#filter'].value='connection';nodes['#filter'].onchange();
const row=list.children[0];row.open=true;row.ontoggle();
assert.equal(row.children.length,2);
assert.match(JSON.stringify(row),/test\[\.\]invalid/);
console.log('Owner checks, expiry, v1/v2 ingestion, inbox, hash groups, domain filters and details passed.');
const alias='https://glp-removal.innova.bi';
const login=await worker.fetch(new Request(alias+'/dashboard'),env);
assert.equal(login.status,302);
assert.equal(login.headers.get('location'),base+'/dashboard');
assert.match(await (await worker.fetch(new Request(alias),env)).text(),/GLP Removal/);
assert.equal((await worker.fetch(new Request(alias+'/api/v1/reports'),env)).status,405);


