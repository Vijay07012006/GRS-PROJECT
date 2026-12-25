// Strict, bounded fields before persistence or query construction.
const fields=Object.freeze({
 college:Object.freeze({name:{max:120,required:true},code:{max:40,required:true},location:{max:200}}),
 complaintType:Object.freeze({name:{max:120,required:true},description:{max:1000},isActive:{boolean:true}}),
 session:Object.freeze({name:{max:120,required:true},description:{max:1000},isActive:{boolean:true}})
});
function catalogBody(kind,mode){
 const schema=fields[kind];if(!schema||!['create','update'].includes(mode))throw Error('Invalid catalog validation policy');
 return(req,res,next)=>{
  const body=req.body;
  if(!body||typeof body!=='object'||Array.isArray(body)||!Object.keys(body).length)return res.status(400).json({msg:'Invalid catalog fields'});
  const result={};
  for(const [k,v] of Object.entries(body)){
   if(!Object.hasOwn(schema,k))return res.status(400).json({msg:'Unknown field'});
   const rule=schema[k];
   if(rule.boolean){if(typeof v!=='boolean')return res.status(400).json({msg:'Invalid catalog field'});result[k]=v;continue;}
   if(typeof v!=='string'||v.length>rule.max||(rule.required&&!v.trim()))return res.status(400).json({msg:'Invalid catalog field'});
   result[k]=v.trim();
  }
  if(mode==='create'&&Object.entries(schema).some(([k,v])=>v.required&&!Object.hasOwn(result,k)))return res.status(400).json({msg:'Missing required field'});
  req.body=result;next();
 }
}
module.exports={catalogBody};
