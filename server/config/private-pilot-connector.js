'use strict';
const mongoose=require('mongoose');
const {DATABASE}=require('./production-reservation');
const {isPrivatePilotConfig}=require('./private-pilot-config');
const {assertAuthenticatedPilotPrincipal}=require('./production-principal-verification');
const refuse=()=>{throw Error('Private pilot connection refused');};
async function defaultConnect(uri,options){const conn=mongoose.createConnection(uri,options);try{await conn.asPromise();return conn;}catch{await conn.close().catch(()=>{});refuse();}}
// Requires branded validated private configuration. Actual caller must supply
// the authorized dedicated environment; tests inject a no-network connector.
async function connectVerifiedPilot(config,kind,{connect=defaultConnect}={}){
 if(!isPrivatePilotConfig(config,kind)||typeof connect!=='function')refuse();
 let connection;
 try{
  connection=await connect(config.uri,{dbName:DATABASE,tls:true,serverSelectionTimeoutMS:10000,maxPoolSize:5,autoCreate:false,autoIndex:false,readPreference:'primary'});
  // Ordering is security-critical: authenticate effective role first, before
  // marker/catalog reads or any route/DDL construction.
  const observed=await assertAuthenticatedPilotPrincipal(connection,{host:config.host,kind});
  if(observed.releaseApproved!==false||observed.status!=='observed')refuse();
  const hello=await connection.db.admin().command({hello:1});
  if(hello?.isWritablePrimary!==true||typeof hello.setName!=='string'||!hello.setName)refuse();
  return {connection,replicaSet:hello.setName,close:()=>connection.close()};
 }catch{if(connection)await connection.close().catch(()=>{});refuse();}
}
module.exports={connectVerifiedPilot};
