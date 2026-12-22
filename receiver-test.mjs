import {spawn} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtemp,readdir,readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
import {setTimeout as wait} from 'node:timers/promises';
const dir=await mkdtemp(join(tmpdir(),'mg-test-'));
const server=spawn(process.execPath,['receiver.mjs'],{env:{...process.env,REVIEW_DIRECTORY:dir,PORT:'38974'},stdio:'inherit'});
const url='http://127.0.0.1:38974/api/v1/reports';
const send=body=>fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
try{
  await wait(800);
  assert.equal(server.exitCode,null);
  const report={version:1,scope:'drive',outcome:'detected',utc:'2026-01-01T00:00:00Z',evidence:[{family:'review',hosts:['example.invalid'],sha256:'A'.repeat(64)}]};
  assert.equal((await send({...report,path:'private'})).status,400);
  assert.equal((await send({...report,scope:'x'.repeat(25000)})).status,413);
  assert.equal((await send(report)).status,201);
  const files=await readdir(dir);
  assert.equal(files.length,1);
  assert.deepEqual(JSON.parse(await readFile(join(dir,files[0]),'utf8')),report);
  console.log('Loopback receiver tests passed');
}finally{server.kill();}
