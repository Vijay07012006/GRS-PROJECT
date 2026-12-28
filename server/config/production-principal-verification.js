'use strict';
const {DATABASE,PRINCIPAL,MIGRATOR}=require('./production-reservation');
const {CATALOG,runtimeActions}=require('./production-preflight');
const expected=Object.freeze({runtime:{user:PRINCIPAL,role:'grs_pilot_runtime'},migration:{user:MIGRATOR,role:'grs_pilot_schema_migrator'}});
const refuse=()=>{throw Error('Pilot authenticated principal refused');};
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
const sameSet=(a,b)=>Array.isArray(a)&&a.length===b.length&&new Set(a).size===a.length&&b.every(v=>a.includes(v));
// Read-only production role plan. This does not provision Atlas users/roles,
// grant access, connect to a database or authorize a production runtime.
function plannedProductionPrivileges(kind){
 if(!Object.hasOwn(expected,kind))refuse();
 const privileges=Object.keys(CATALOG).map(collection=>({resource:{db:DATABASE,collection},actions:kind==='runtime'?runtimeActions(collection):['find','createIndex','createCollection',...(collection==='pilot_migration_marker'?['insert','update']:[])]}));
 if(kind==='migration')privileges.push({resource:{db:DATABASE,collection:''},actions:['listCollections','listIndexes']});
 return {user:expected[kind].user,role:expected[kind].role,authenticationDb:'admin',roleDb:'admin',privileges};
}
function assertObservedPrivileges(authInfo,kind){
 const plan=plannedProductionPrivileges(kind);
 const users=authInfo?.authenticatedUsers,roles=authInfo?.authenticatedUserRoles,privileges=authInfo?.authenticatedUserPrivileges;
 if(!Array.isArray(users)||users.length!==1||!exact(users[0],['user','db'])||users[0].user!==plan.user||users[0].db!==plan.authenticationDb||
 !Array.isArray(roles)||roles.length!==1||!exact(roles[0],['role','db'])||roles[0].role!==plan.role||roles[0].db!==plan.roleDb||
 !Array.isArray(privileges)||privileges.length!==plan.privileges.length)refuse();
 for(const row of privileges){if(!exact(row,['resource','actions'])||!exact(row.resource,['db','collection'])||row.resource.db!==DATABASE)refuse();}
 for(const p of plan.privileges){
  const matches=privileges.filter(v=>v.resource.collection===p.resource.collection);
  if(matches.length!==1||!sameSet(matches[0].actions,p.actions))refuse();
 }
 return Object.freeze({status:'observed',kind,privileges:plan.privileges.length,releaseApproved:false});
}
// Future explicit startup verifier: accepts an already-established connection
// from a separately reviewed connector. No current runtime imports/calls it.
// It observes actual authentication and effective privileges, never trusts
// a declared role name or a manifest alone.
async function assertAuthenticatedPilotPrincipal(connection,{host,kind,expectedReplicaSet}={}){
 const plan=plannedProductionPrivileges(kind);
 if(typeof host!=='string'||!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.mongodb\.net$/.test(host)||
   connection?.readyState!==1||connection.name!==DATABASE||connection.db?.databaseName!==DATABASE)refuse();
 try{
  const options=connection.getClient()?.options;
  if(options?.srvHost!==host||options.tls!==true||options.credentials?.username!==plan.user||options.credentials?.source!==plan.authenticationDb)refuse();
  const hello=await connection.db.admin().command({hello:1});
  if(hello?.isWritablePrimary!==true||typeof hello.setName!=='string'||!hello.setName||expectedReplicaSet!==undefined&&hello.setName!==expectedReplicaSet)refuse();
  const status=await connection.db.command({connectionStatus:1,showPrivileges:true});
  if(status?.ok!==1)refuse();
  return assertObservedPrivileges(status.authInfo,kind);
 }catch{refuse();}
}
module.exports={plannedProductionPrivileges,assertObservedPrivileges,assertAuthenticatedPilotPrincipal};
