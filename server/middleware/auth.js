const jwt=require("jsonwebtoken");
const objectId=value=>typeof value==="string"&&/^[a-f0-9]{24}$/i.test(value);
function requireRole(...roles){
 return (req,res,next)=>{
  res.set("Cache-Control","no-store");
  const secret=process.env.JWT_SECRET;
  if(typeof secret!=="string"||secret.length<32)return res.status(503).json({msg:"Authentication unavailable"});
  const header=req.get("authorization");
  if(typeof header!=="string"||header.length>4096||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(header))return res.status(401).json({msg:"Unauthorized"});
  try{
   const claims=jwt.verify(header.slice(7),secret,{algorithms:["HS256"]});
   if(!roles.includes(claims.role)||!objectId(claims.id)||!Number.isSafeInteger(claims.exp))return res.status(403).json({msg:"Forbidden"});
   req.auth={id:claims.id.toLowerCase(),role:claims.role};
   if(claims.role==="Admin")req.adminId=req.auth.id;
   return next();
  }catch{return res.status(401).json({msg:"Unauthorized"});}
 };
}
const ownStudent=(source,key)=>(req,res,next)=>{
 const value=req[source]?.[key];
 if(!objectId(value)||value.toLowerCase()!==req.auth?.id)return res.status(403).json({msg:"Forbidden"});
 return next();
};
module.exports={requireRole,ownStudent};
