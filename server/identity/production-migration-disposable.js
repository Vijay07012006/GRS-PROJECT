'use strict';
// This executable rehearsal never reads a URI, hostname or credentials from
// arguments/environment. Only the fixed integration replica can be reached.
const mongoose=require('mongoose');
const {randomBytes}=require('node:crypto');
const {ROLE_NAMES}=require('./production-identity-schema');
const URI='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
async function openDisposable(){
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');
 const connection=mongoose.createConnection(URI,{dbName:name,serverSelectionTimeoutMS:4000,maxPoolSize:3,autoIndex:false,autoCreate:false});
 try{
  await connection.asPromise();
  if(connection.name!==name||connection.host!=='127.0.0.1'||connection.port!==27029)throw Error('Disposable unavailable');
  const hello=await connection.db.admin().command({hello:1});
  if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true||(await connection.db.listCollections().toArray()).length!==0)throw Error('Disposable unavailable');
  await connection.db.createCollection('grs_test_owner');
  await connection.db.collection('grs_test_owner').insertOne({marker});
  return {connection,db:connection.db,marker};
 }catch(e){await connection.close();throw e;}
}
async function closeDisposable({connection,db,marker},{drop=false,requireDrop=false}={}){
 let dropped=false;
 try{
  if(drop&&connection.name===db.databaseName&&/^grs_test_[a-f0-9]{24}$/.test(connection.name)&&connection.host==='127.0.0.1'&&connection.port===27029&&
    (await db.admin().command({hello:1})).setName==='grsrs'&&await db.collection('grs_test_owner').countDocuments({},{limit:2})===1&&
    await db.collection('grs_test_owner').countDocuments({marker},{limit:2})===1){
   for(const role of Object.values(ROLE_NAMES)){
    const found=await db.command({rolesInfo:{role,db:db.databaseName}});
    if(found.roles?.length===1)await db.command({dropRole:role});
   }
   const result=await db.dropDatabase();
   if(requireDrop)dropped=result===true&&(await db.listCollections({},{nameOnly:true}).toArray()).length===0;
  }
  if(requireDrop&&!dropped)throw Error('Disposable cleanup refused');
  if(requireDrop)return {status:'dropped'};
 }catch(e){if(requireDrop)throw Error('Disposable cleanup refused');throw e;}finally{try{await connection.close();}catch(e){if(requireDrop)throw Error('Disposable cleanup refused');throw e;}}
}
module.exports={openDisposable,closeDisposable};
