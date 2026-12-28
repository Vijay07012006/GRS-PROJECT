// SQLite-backed Durable Object for one private OAuth preview. Contains only
// hashes, short expiry dates and bounded counters, never GitHub tokens/identity.
const deny=()=>{throw Error('OAUTH_STATE_REFUSED');};
const HEX=/^[a-f0-9]{64}$/;
export const STATE_TTL_MS=300000, SESSION_TTL_MS=900000;
const MIN=60000,DAY=86400000;
const fields=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const hash=v=>typeof v==='string'&&HEX.test(v);
const answer=(ok,expiresAt)=>Object.freeze(expiresAt===undefined?{ok}:{ok,expiresAt});
export function createOAuthStateStore(storage,{clock=Date.now}={}){
 if(!storage||typeof storage.sql?.exec!=='function'||typeof storage.transactionSync!=='function'||typeof clock!=='function')deny();
 const sql=(q,...p)=>storage.sql.exec(q,...p).toArray(),txn=f=>storage.transactionSync(f);
 txn(()=>{
  sql('CREATE TABLE IF NOT EXISTS oauth_attempt (slot INTEGER PRIMARY KEY CHECK(slot=1), state_hash TEXT NOT NULL, binding_hash TEXT NOT NULL, status INTEGER NOT NULL CHECK(status IN (0,1)), expires INTEGER NOT NULL)');
  sql('CREATE TABLE IF NOT EXISTS oauth_code_replay (code_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL)');
  sql('CREATE TABLE IF NOT EXISTS oauth_session (slot INTEGER PRIMARY KEY CHECK(slot=1), token_hash TEXT NOT NULL, csrf_hash TEXT NOT NULL, expires INTEGER NOT NULL)');
  sql('CREATE TABLE IF NOT EXISTS oauth_budget (slot INTEGER PRIMARY KEY CHECK(slot=1), minute_start INTEGER NOT NULL, minute_hits INTEGER NOT NULL, day_start INTEGER NOT NULL, day_hits INTEGER NOT NULL)');
 });
 function current(){const now=clock();if(!Number.isSafeInteger(now)||now<1||now>Number.MAX_SAFE_INTEGER-DAY)deny();return now;}
 function cleanup(now){sql('DELETE FROM oauth_attempt WHERE expires<=?',now);sql('DELETE FROM oauth_session WHERE expires<=?',now);sql('DELETE FROM oauth_code_replay WHERE expires<=?',now);}
 function invoke(op,input){
  try{return txn(()=>{
   const now=current();cleanup(now);
   if(op==='begin'){
    if(!fields(input,['stateHash','bindingHash'])||!hash(input.stateHash)||!hash(input.bindingHash)||input.stateHash===input.bindingHash)deny();
    // One pending attempt and one active owner session. Anonymous requests
    // cannot evict or replace either; expired rows removed by cleanup.
    if(sql('SELECT slot FROM oauth_attempt').length||sql('SELECT slot FROM oauth_session').length)return answer(false);
    const minute=Math.floor(now/MIN)*MIN,day=Math.floor(now/DAY)*DAY,[budget]=sql('SELECT * FROM oauth_budget WHERE slot=1');
    if(budget&&(budget.minute_start>minute||budget.day_start>day))return answer(false);
    const mh=budget?.minute_start===minute?budget.minute_hits:0,dh=budget?.day_start===day?budget.day_hits:0;
    if(mh>=5||dh>=20)return answer(false);
    sql('INSERT INTO oauth_budget(slot,minute_start,minute_hits,day_start,day_hits) VALUES(1,?,?,?,?) ON CONFLICT(slot) DO UPDATE SET minute_start=excluded.minute_start,minute_hits=excluded.minute_hits,day_start=excluded.day_start,day_hits=excluded.day_hits',minute,mh+1,day,dh+1);
    const expires=now+STATE_TTL_MS;sql('INSERT INTO oauth_attempt VALUES(1,?,?,0,?)',input.stateHash,input.bindingHash,expires);return answer(true,expires);
   }
   if(op==='consume'){
    if(!fields(input,['stateHash','bindingHash','codeHash'])||!Object.values(input).every(hash)||new Set(Object.values(input)).size!==3)deny();
    if(sql('SELECT code_hash FROM oauth_code_replay WHERE code_hash=?',input.codeHash).length||sql('SELECT COUNT(*) AS n FROM oauth_code_replay')[0].n>=40)return answer(false);
    const rows=sql('UPDATE oauth_attempt SET status=1 WHERE slot=1 AND state_hash=? AND binding_hash=? AND status=0 AND expires>? RETURNING expires',input.stateHash,input.bindingHash,now);
    if(rows.length!==1)return answer(false);
    sql('INSERT INTO oauth_code_replay VALUES(?,?)',input.codeHash,now+600000);return answer(true);
   }
   if(op==='abort'){
    if(!fields(input,['stateHash','bindingHash'])||!hash(input.stateHash)||!hash(input.bindingHash))deny();
    return answer(sql('DELETE FROM oauth_attempt WHERE slot=1 AND state_hash=? AND binding_hash=? AND status=1 RETURNING slot',input.stateHash,input.bindingHash).length===1);
   }
   if(op==='complete'){
    if(!fields(input,['stateHash','bindingHash','sessionHash','csrfHash'])||!Object.values(input).every(hash)||new Set(Object.values(input)).size!==4)deny();
    if(sql('SELECT slot FROM oauth_session').length)return answer(false);
    const rows=sql('DELETE FROM oauth_attempt WHERE slot=1 AND state_hash=? AND binding_hash=? AND status=1 AND expires>? RETURNING slot',input.stateHash,input.bindingHash,now);
    if(rows.length!==1)return answer(false);
    const expires=now+SESSION_TTL_MS;sql('INSERT INTO oauth_session VALUES(1,?,?,?)',input.sessionHash,input.csrfHash,expires);return answer(true,expires);
   }
   if(op==='check'){
    if(!fields(input,['sessionHash'])||!hash(input.sessionHash))deny();
    const rows=sql('SELECT expires FROM oauth_session WHERE slot=1 AND token_hash=? AND expires>?',input.sessionHash,now);return rows.length===1?answer(true,rows[0].expires):answer(false);
   }
   if(op==='logout'){
    if(!fields(input,['sessionHash','csrfHash'])||!hash(input.sessionHash)||!hash(input.csrfHash))deny();
    return answer(sql('DELETE FROM oauth_session WHERE slot=1 AND token_hash=? AND csrf_hash=? AND expires>? RETURNING slot',input.sessionHash,input.csrfHash,now).length===1);
   }
   deny();
  });}catch{return answer(false);}
 }
 return Object.freeze({invoke});
}
// Fixed native DO class. Worker stub calls only exact internal fetch target.
// No public URL route is bound to this object; no caller-supplied credentials.
export class GithubOAuthState {
 constructor(ctx){this.storage=ctx.storage;this.store=createOAuthStateStore(this.storage);}
 async fetch(request){
  try{
   const u=new URL(request.url);if(request.method!=='POST'||u.origin!=='https://oauth-state.invalid'||u.search||u.hash||!/^\/(?:begin|consume|abort|complete|check|logout)$/.test(u.pathname)||request.headers.get('content-type')!=='application/json')deny();
   const reader=request.body?.getReader();if(!reader)deny();let n=0,chunks=[];try{for(;;){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>1024)deny();chunks.push(value);}}finally{reader.releaseLock();}
   const bytes=new Uint8Array(n);let pos=0;for(const c of chunks){bytes.set(c,pos);pos+=c.byteLength;}
   const result=this.store.invoke(u.pathname.slice(1),JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));await this.storage.sync();
   return new Response(JSON.stringify(result),{headers:{'content-type':'application/json','cache-control':'no-store'}});
  }catch{return new Response('{"ok":false}',{status:403,headers:{'content-type':'application/json','cache-control':'no-store'}});}
 }
}
export function durableOAuthStateClient(binding,policyDigest){
 if(!binding||typeof binding.idFromName!=='function'||typeof binding.get!=='function'||!hash(policyDigest))deny();
 const stub=binding.get(binding.idFromName('grs-github-oauth-v1:'+policyDigest));
 if(!stub||typeof stub.fetch!=='function')deny();
 return Object.freeze({async invoke(op,input){
  try{if(!/^(?:begin|consume|abort|complete|check|logout)$/.test(op))deny();const r=await stub.fetch('https://oauth-state.invalid/'+op,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(input)});if(r.status!==200||r.headers.get('content-type')!=='application/json')deny();
   const result=await r.json();if(!result||typeof result.ok!=='boolean'||!fields(result,result.expiresAt===undefined?['ok']:['ok','expiresAt'])||result.expiresAt!==undefined&&(!result.ok||!Number.isSafeInteger(result.expiresAt)))deny();return result;
  }catch{return answer(false);}
 }});
}
