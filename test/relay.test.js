import assert from 'node:assert/strict';
import worker, { sanitizeText } from '../src/index.js';

class Stmt {
  constructor(db, sql) { this.db = db; this.sql = sql; this.args = []; }
  bind(...args) { this.args = args; return this; }
  async first() { return this.db.first(this.sql, this.args); }
  async all() { return { results: this.db.all(this.sql, this.args) }; }
  async run() { return { meta: { changes: this.db.run(this.sql, this.args) } }; }
}
class DB {
  constructor() { this.pairing = new Map(); this.devices = new Map(); this.questions = new Map(); }
  prepare(sql) { return new Stmt(this, sql); }
  async batch(stmts) { for (const s of stmts) await s.run(); }
  first(sql, a) {
    if (sql.includes('FROM pairing_codes') && !sql.includes('used_at IS NULL')) return this.pairing.get(a[0])||null;
    if (sql.includes('FROM pairing_codes')) { const r=this.pairing.get(a[0]); return r && !r.used_at && r.expires_at>a[1] ? r : null; }
    if (sql.includes('FROM devices')) { const r=this.devices.get(a[0]); return r && !r.revoked_at ? r : null; }
    if (sql.includes('idempotency_key=?')) return [...this.questions.values()].find(q=>q.device_hash===a[0]&&q.idempotency_key===a[1])||null;
    if (sql.includes('WHERE id=? AND device_hash=?')) { const q=this.questions.get(a[0]); return q&&q.device_hash===a[1]?q:null; }
    return null;
  }
  all(sql) { return sql.includes("status='queued'") ? [...this.questions.values()].filter(q=>q.status==='queued') : []; }
  run(sql,a) {
    if (sql.startsWith('UPDATE pairing_codes')) { const r=this.pairing.get(a[1]); if(r){r.used_at=a[0];return 1;} return 0; }
    if (sql.startsWith('INSERT INTO pairing_codes')) { this.pairing.set(a[0],{code_hash:a[0],expires_at:a[1],used_at:a[2]}); return 1; }
    if (sql.startsWith('INSERT INTO devices')) { this.devices.set(a[0],{token_hash:a[0],created_at:a[1],revoked_at:null}); return 1; }
    if (sql.startsWith('INSERT INTO questions')) { this.questions.set(a[0],{id:a[0],device_hash:a[1],idempotency_key:a[2],sanitized_text:a[3],status:a[4],created_at:a[5],expires_at:a[6],answer:null,failure_reason:null,answered_at:null}); return 1; }
    if (sql.startsWith('UPDATE questions SET status')) { const q=this.questions.get(a[5]); if(q&&q.status==='queued'){Object.assign(q,{status:a[0],answer:a[1],failure_reason:a[2],answered_at:a[3],expires_at:a[4]});return 1;} return 0; }
    if (sql.startsWith('DELETE FROM questions')) { let n=0; for(const [id,q] of this.questions) if(q.expires_at<=a[0]){this.questions.delete(id);n++;} return n; }
    if (sql.startsWith('DELETE FROM pairing_codes')) { let n=0; for(const [id,r] of this.pairing) if(r.expires_at<=a[0]&&!r.used_at){this.pairing.delete(id);n++;} return n; }
    return 0;
  }
}
async function hash(v){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(v));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');}
const db=new DB();
db.pairing.set(await hash('123456'),{code_hash:await hash('123456'),expires_at:Date.now()+600000,used_at:null});
const env={DB:db,AGENT_TOKEN_HASH:await hash('agent-secret-test')};
const req=(path,opts={})=>new Request('https://relay.example'+path,opts);

assert.equal(sanitizeText('نور غيار 450 تليفون 01012345678 العنوان شارع كذا لوكيشن 30.12345,31.12345'), 'نور غيار 450 تليفون');
let r=await worker.fetch(req('/v1/pair',{method:'POST',body:JSON.stringify({code:'123456'})}),env);
assert.equal(r.status,201); const {deviceToken}=await r.json(); assert.ok(deviceToken.length>=64);
r=await worker.fetch(req('/v1/pair',{method:'POST',body:JSON.stringify({code:'123456'})}),env); assert.equal(r.status,401);
const headers={Authorization:'Bearer '+deviceToken,'Idempotency-Key':'k1'};
r=await worker.fetch(req('/v1/questions',{method:'POST',headers,body:JSON.stringify({sanitizedText:'عميل وهمي غيار 450 01012345678'})}),env);
assert.equal(r.status,202); const q=await r.json(); assert.equal(q.status,'queued');
assert.equal([...db.questions.values()][0].sanitized_text,'عميل وهمي غيار 450');
r=await worker.fetch(req('/v1/questions',{method:'POST',headers,body:JSON.stringify({sanitizedText:'تكرار'})}),env); assert.equal((await r.json()).id,q.id);
r=await worker.fetch(req('/v1/agent/questions',{headers:{Authorization:'Bearer wrong'}}),env); assert.equal(r.status,401);
r=await worker.fetch(req('/v1/agent/questions',{headers:{Authorization:'Bearer agent-secret-test'}}),env); assert.equal((await r.json()).questions.length,1);
r=await worker.fetch(req(`/v1/agent/questions/${q.id}/answer`,{method:'POST',headers:{Authorization:'Bearer agent-secret-test'},body:JSON.stringify({answer:'جواب وهمي'})}),env); assert.equal(r.status,200);
r=await worker.fetch(req(`/v1/questions/${q.id}`,{headers:{Authorization:'Bearer '+deviceToken}}),env); const done=await r.json(); assert.equal(done.status,'answered'); assert.equal(done.answer,'جواب وهمي');
for(const row of db.questions.values()) row.expires_at=Date.now()-1;
await worker.scheduled({},env); assert.equal(db.questions.size,0);
// Deploy-button bootstrap hash works once and cannot replay after cleanup.
const bootDb=new DB(); const bootEnv={DB:bootDb,AGENT_TOKEN_HASH:await hash('agent'),PAIRING_CODE_HASH:await hash('654321')};
r=await worker.fetch(req('/v1/pair',{method:'POST',body:JSON.stringify({code:'654321'})}),bootEnv); assert.equal(r.status,201);
await worker.scheduled({},bootEnv);
r=await worker.fetch(req('/v1/pair',{method:'POST',body:JSON.stringify({code:'654321'})}),bootEnv); assert.equal(r.status,401);
console.log('RELAY TESTS PASS 14');
