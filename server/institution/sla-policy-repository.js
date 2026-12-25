const Model=require('../model/InstitutionSlaPolicy');const {hours,validHours}=require('../workflow/sla');const {PolicyError}=require('../workflow/policy');
async function assertPolicyReady(){const indexes=await Model.collection.indexes();if(!indexes.some(x=>x.unique===true&&!x.sparse&&!x.partialFilterExpression&&JSON.stringify(x.key)===JSON.stringify({institutionId:1,version:-1})))throw Error('SLA policy storage not provisioned');}
async function currentPolicy(institutionId,s){
 await assertPolicyReady();const row=await Model.findOne({institutionId}).sort({version:-1}).select('version hours publishedAt').session(s).lean();
 if(!row)return {version:0,hours:{...hours},publishedAt:null};
 if(!Number.isSafeInteger(row.version)||row.version<1||!validHours(row.hours))throw Error('Invalid institution SLA policy');return {version:row.version,hours:row.hours,publishedAt:row.publishedAt};
}
function createSlaPolicyRepository(scoped){return {transaction:scoped.transaction,checkActor:scoped.checkActor,current:currentPolicy,async history(org,limit,before,s){await assertPolicyReady();return Model.find({institutionId:org,...(before!==undefined?{version:{$lt:before}}:{})}).select('version hours publishedAt').sort({version:-1}).limit(limit).maxTimeMS(2500).session(s).lean();},async append(data,s){try{const [row]=await Model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)throw new PolicyError('CONFLICT');throw e;}}};}
module.exports={createSlaPolicyRepository,currentPolicy};
