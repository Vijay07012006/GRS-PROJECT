'use strict';
const mongoose=require('mongoose');
// Shared fail-closed guard for unmounted synthetic identity foundation modules.
// Explicit marker only, never an environment secret or production connection string.
function createDisposableIdentityGuard(marker,label){
 if(!['Pending proof','Canonical identity'].includes(label))throw Error('Invalid disposable identity scope');
 if(typeof marker!=='string'||!/^[a-f0-9]{32}$/.test(marker))throw Error(label+' requires expected disposable marker');
 return async()=>{
  const connection=mongoose.connection;
  if(connection.readyState!==1||connection.host!=='127.0.0.1'||connection.port!==27029||!/^grs_test_[a-f0-9]{24}$/.test(connection.name))throw Error(label+' requires isolated test database');
  const hello=await connection.db.admin().command({hello:1});
  const ownership=connection.db.collection('grs_test_owner');
  if(hello.setName!=='grsrs'||await ownership.countDocuments({}, {limit:2})!==1||await ownership.countDocuments({marker},{limit:2})!==1)throw Error(label+' requires owned disposable replica');
 };
}
module.exports={createDisposableIdentityGuard};
