const {createHmac}=require('node:crypto');
const Bucket=require('../model/RateLimitBucket');
const MAX_MS=1500;
class RateLimitUnavailable extends Error{
 constructor(){super('Shared rate limit unavailable');this.code='GRS_RATE_LIMIT_UNAVAILABLE';}
}
async function assertRateLimitIndexes(collection=Bucket.collection){
 try{
  const rows=await collection.indexes({maxTimeMS:MAX_MS});
  const unique=rows.some(x=>x.unique===true&&!x.sparse&&!x.partialFilterExpression&&JSON.stringify(x.key)===JSON.stringify({keyHash:1,windowStart:1}));
  const ttl=rows.some(x=>x.expireAfterSeconds===0&&!x.partialFilterExpression&&JSON.stringify(x.key)===JSON.stringify({expiresAt:1}));
  if(!unique||!ttl)throw new RateLimitUnavailable();
 }catch{throw new RateLimitUnavailable();}
}
// Throttle across all instances using the same isolated DB, signing secret,
// clock window and scope. Express-rate-limit supplies its normalized key
// (including IPv6 subnet normalization); the raw key never reaches MongoDB.
class MongoRateLimitStore{
 constructor({scope,secret,collection=Bucket.collection,clock=()=>Date.now()}){
  if(!['auth','api','gate','staging-auth','account-security','passkey-source','passkey-identity','email-test'].includes(scope)||typeof secret!=='string'||Buffer.byteLength(secret)<32)throw new RateLimitUnavailable();
  this.prefix='grs-v2-'+scope+':';this.localKeys=false;this.collection=collection;this.clock=clock;
  this.material=createHmac('sha256',secret).update('grs:rate-limit:v1:'+scope).digest();
 }
 init(options){
  if(!Number.isSafeInteger(options.windowMs)||options.windowMs<1000||options.windowMs>3600000||!Number.isSafeInteger(options.limit)||options.limit<1||options.limit>=1000000)throw new RateLimitUnavailable();
  this.windowMs=options.windowMs;this.cap=options.limit+1;
 }
 bucket(key){
  if(typeof key!=='string'||key.length===0||key.length>256||!this.windowMs)throw new RateLimitUnavailable();
  const time=this.clock();if(!Number.isSafeInteger(time)||time<0)throw new RateLimitUnavailable();
  const start=Math.floor(time/this.windowMs)*this.windowMs;
  return {filter:{keyHash:createHmac('sha256',this.material).update(key,'utf8').digest('hex'),windowStart:new Date(start)},resetTime:new Date(start+this.windowMs),expiresAt:new Date(start+2*this.windowMs)};
 }
 async increment(key){
  try{
   await assertRateLimitIndexes(this.collection);const {filter,resetTime,expiresAt}=this.bucket(key);
   const update=[{$set:{keyHash:filter.keyHash,windowStart:filter.windowStart,expiresAt,hits:{$min:[this.cap,{$add:[{$ifNull:['$hits',0]},1]}]}}}];
   const options={upsert:true,returnDocument:'after',projection:{hits:1},maxTimeMS:MAX_MS,writeConcern:{w:'majority'}};
   let row;
   try{row=await this.collection.findOneAndUpdate(filter,update,options);}
   catch(e){if(e?.code!==11000)throw e;row=await this.collection.findOneAndUpdate(filter,update,{...options,upsert:false});}
   if(!row||!Number.isSafeInteger(row.hits)||row.hits<1||row.hits>this.cap)throw new RateLimitUnavailable();
   return {totalHits:row.hits,resetTime};
  }catch{throw new RateLimitUnavailable();}
 }
 async get(key){
  try{await assertRateLimitIndexes(this.collection);const {filter,resetTime}=this.bucket(key);const row=await this.collection.findOne(filter,{projection:{hits:1},maxTimeMS:MAX_MS});if(!row)return undefined;if(!Number.isSafeInteger(row.hits)||row.hits<0||row.hits>this.cap)throw new RateLimitUnavailable();return {totalHits:row.hits,resetTime};}catch{throw new RateLimitUnavailable();}
 }
 // No request handler exposes these methods; skipFailed/SuccessfulRequests
 // remain disabled so rate limits cannot be rolled back by HTTP responses.
 async decrement(key){try{await assertRateLimitIndexes(this.collection);const {filter}=this.bucket(key);await this.collection.updateOne({...filter,hits:{$gt:0}},{$inc:{hits:-1}},{maxTimeMS:MAX_MS,writeConcern:{w:'majority'}});}catch{throw new RateLimitUnavailable();}}
 async resetKey(key){try{await assertRateLimitIndexes(this.collection);const {filter}=this.bucket(key);await this.collection.deleteOne(filter,{maxTimeMS:MAX_MS,writeConcern:{w:'majority'}});}catch{throw new RateLimitUnavailable();}}
}
module.exports={MongoRateLimitStore,RateLimitUnavailable,assertRateLimitIndexes};
