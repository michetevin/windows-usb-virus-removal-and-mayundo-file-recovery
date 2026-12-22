import assert from 'node:assert/strict';
import vm from 'node:vm';
import worker from './worker.mjs';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
const db=new DatabaseSync(':memory:');
db.exec('PRAGMA foreign_keys=ON;'+readFileSync('auth.sql','utf8'));
const owner='owner@example.invalid';
db.prepare('INSERT INTO reviewers VALUES (?,?)').run(owner,'v1');
let sent=[];
const allowed=async()=>({success:true});
const env={OWNER:owner,REPORTS:{},LIMIT:{limit:allowed},LOGIN_LIMIT:{limit:allowed},EMAIL:{send:async o=>sent.push(o)},AUTH:{prepare(q){
 const stmt=db.prepare(q);let args=[];
 return {bind(...a){args=a;return this},run(){return {meta:stmt.run(...args)}},first(){return stmt.get(...args)},all(){return {results:stmt.all(...args)}}};
}}};
const base='https://antivirus.innova.bi',origin='https://review.innova.bi';
async function call(path,cookie='',params=null,headers={}){
 const body=params?new URLSearchParams(params).toString():null;
 const jobs=[];
 const res=await worker.fetch(new Request(origin+path,{method:body?'POST':'GET',body,headers:{origin,cookie,...(body?{'content-type':'application/x-www-form-urlencoded','content-length':String(body.length)}:{}),...headers}}),env,{waitUntil:p=>jobs.push(p)});
 await Promise.all(jobs);return res;
}
const get=(c='',data=false)=>call('/dashboard',c,null,data?{'X-Report-Page':'first'}:{});
const cookie=res=>res.headers.get('set-cookie').split(';')[0];
assert.equal((await get('',true)).status,403);
await call('/code','',{email:'outsider@example.invalid'});
assert.equal(sent.length,0);
async function loginAs(email){
 const c=cookie(await call('/code','',{email}));
 const code=sent.at(-1).text.match(/\d{8}/)[0];
 const res=await call('/verify',c,{code});
 assert.equal(res.status,303);
 assert.equal((await call('/verify',c,{code})).status,401);
 return cookie(res);
}
assert.equal((await call('/')).headers.get('referrer-policy'),'same-origin');
const session=await loginAs(owner),email='reader@example.invalid';
assert.equal((await call('/people',session,{email,action:'add'},{origin:'https://evil.invalid'})).status,403);
assert.equal((await call('/people',session,{email,action:'add'})).status,303);
const reader=await loginAs(email);
assert.equal((await get(reader)).status,200);
assert.equal((await call('/people',reader)).status,403);
await call('/people',session,{email,action:'remove'});
assert.equal((await get(reader,true)).status,403);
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
const reports=await (await get(session,true)).json();
assert.equal(reports.rows.length,2);
const html=await (await get(session)).text();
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
console.log('OTP, revocation, v1/v2 ingestion, inbox, hash groups, domain filters and details passed.');
const alias='https://glp-removal.innova.bi';
const login=await worker.fetch(new Request(alias+'/dashboard'),env);
assert.equal(login.status,303);
assert.equal(login.headers.get('location'),origin+'/');
assert.match(await (await worker.fetch(new Request(alias),env)).text(),/GLP Removal/);
assert.equal((await worker.fetch(new Request(alias+'/api/v1/reports'),env)).status,405);




await call('/logout',session,{submit:'ok'});
assert.equal((await get(session,true)).status,403);

