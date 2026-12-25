const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {MongoRateLimitStore,assertRateLimitIndexes}=require('../middleware/mongoRateLimitStore');
const secret=randomBytes(32).toString('hex');
const indexes=[{key:{keyHash:1,windowStart:1},unique:true},{key:{expiresAt:1},expireAfterSeconds:0}];
function fakeCollection(){
 const rows=new Map(),calls=[];let missing=false,duplicate=false,outage=false;
 const id=f=>f.keyHash+':'+f.windowStart.valueOf();
 return {rows,calls,missing:()=>missing=true,duplicate:()=>duplicate=true,outage:()=>outage=true,
  indexes:async()=>{if(outage)throw Error('Unavailable');return missing?[]:indexes;},
  findOneAndUpdate:async(f,update,opts)=>{calls.push({f,update,opts});const key=id(f);if(duplicate){duplicate=false;rows.set(key,{hits:1});throw Object.assign(Error('Duplicate'),{code:11000});}const cap=update[0].$set.hits.$min[0];const row={hits:Math.min(cap,(rows.get(key)?.hits||0)+1)};rows.set(key,row);return row;},
  findOne:async f=>rows.get(id(f)),updateOne:async()=>{},deleteOne:async()=>{}};
}
function store(scope,collection,clock){const s=new MongoRateLimitStore({scope,secret,collection,clock});s.init({windowMs:60000,limit:8});return s;}
test('shared rate counters use domain separated HMAC, fixed windows and saturation',async()=>{
 const c=fakeCollection();let now=120001;const a=store('auth',c,()=>now),b=store('auth',c,()=>now),api=store('api',c,()=>now),source='2001:db8::/56';
 assert.equal((await a.increment(source)).totalHits,1);assert.equal((await b.increment(source)).totalHits,2);
 for(let i=0;i<15;i++)await a.increment(source);
 assert.equal((await b.get(source)).totalHits,9);assert.equal((await api.increment(source)).totalHits,1);assert.equal(c.rows.size,2);
 assert(!JSON.stringify(c.calls).includes(source));assert(!JSON.stringify(c.calls).includes(secret));assert.match(c.calls[0].f.keyHash,/^[a-f0-9]{64}$/);
 assert.equal(c.calls[0].update[0].$set.expiresAt.valueOf(),240000);now=180000;const next=await b.increment(source);assert.equal(next.totalHits,1);assert.equal(next.resetTime.valueOf(),240000);
});
test('duplicate insertion contention retries without upsert and missing indexes fail closed',async()=>{
 const c=fakeCollection(),s=store('auth',c,()=>120000);c.duplicate();assert.equal((await s.increment('127.0.0.1')).totalHits,2);assert.equal(c.calls[1].opts.upsert,false);
 c.missing();await assert.rejects(s.increment('127.0.0.1'),{code:'GRS_RATE_LIMIT_UNAVAILABLE'});await assert.rejects(assertRateLimitIndexes(c),{code:'GRS_RATE_LIMIT_UNAVAILABLE'});
 c.outage();await assert.rejects(s.increment('127.0.0.1'),{code:'GRS_RATE_LIMIT_UNAVAILABLE'});
});

test('protected HTTP returns 503 without falling back when shared protection is unavailable',async()=>{
 const Bucket=require('../model/RateLimitBucket'),saved={...process.env},original=Bucket.collection.indexes;
 Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',GRS_DISTRIBUTED_RATE_LIMIT:'true',PUBLIC_REGISTRATION_ENABLED:'false',FRONTEND_URL:'http://127.0.0.1:43198',JWT_SECRET:randomBytes(32).toString('hex')});Bucket.collection.indexes=async()=>[];
 delete require.cache[require.resolve('../index')];const app=require('../index'),server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 try{const r=await fetch('http://127.0.0.1:'+server.address().port+'/api/v2/context');assert.equal(r.status,503);assert.deepEqual(await r.json(),{success:false,message:'Request protection unavailable'});}
 finally{await new Promise(r=>server.close(r));Bucket.collection.indexes=original;for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});
