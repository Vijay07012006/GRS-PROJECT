const jwt=require("jsonwebtoken");
const {rolesFor}=require("./permissions");
const {readSessionCookie,clearSessionCookie}=require("./sessionCookie");
const {workflowEnabled}=require("../workflow/feature");
const {normalizeStaffEmail}=require("../identity/policy");
const {requiresMfa,mfaKey,requiresStudentMfa,studentMfaKey}=require("../identity/mfa-crypto");
const issuer="grs-api", audience="grs-web";
const Admin=require("../model/Admin"),Student=require("../model/student");
const objectId=value=>typeof value==="string"&&/^[a-f0-9]{24}$/i.test(value);
const versionOf=user=>{const version=user?.sessionVersion;if(version===undefined)return 0;if(!Number.isSafeInteger(version)||version<0)throw Error("Invalid stored session version");return version;};
const versionFilter=user=>versionOf(user)===0?{$or:[{sessionVersion:0},{sessionVersion:{$exists:false}}]}:{sessionVersion:versionOf(user)};
function signSession(user,role,assurance={}){
 return jwt.sign({id:String(user._id),role,authVersion:4,sessionVersion:versionOf(user),...(["Admin","Student"].includes(role)&&assurance.mfaVerified===true?{mfaVerified:true}:{})},process.env.JWT_SECRET,{algorithm:"HS256",issuer,audience,expiresIn:role==="Admin"?"30m":"1h"});
}
function requireRole(...roles){
 return async(req,res,next)=>{
  res.set("Cache-Control","no-store");
  const secret=process.env.JWT_SECRET;
  if(typeof secret!=="string"||Buffer.byteLength(secret)<32)return res.status(503).json({msg:"Authentication unavailable"});
  const credential=readSessionCookie(req);
  if(!credential)return res.status(401).json({msg:"Unauthorized"});
  try{
   const claims=jwt.verify(credential,secret,{algorithms:["HS256"],issuer,audience});
   if(!roles.includes(claims.role)||!objectId(claims.id)||!Number.isSafeInteger(claims.exp))return res.status(403).json({msg:"Forbidden"});
   if(claims.authVersion!==4||!Number.isSafeInteger(claims.sessionVersion)||claims.sessionVersion<0)return res.status(401).json({msg:"Sign in again"});
   const Model=claims.role==="Admin"?Admin:claims.role==="Student"?Student:null;
   if(!Model)return res.status(403).json({msg:"Forbidden"});
   const user=await Model.findById(claims.id).select("sessionVersion disabled name loginKey email mfaEnabled verifiedEnrollmentAt");
   if(!user||user.disabled===true||versionOf(user)!==claims.sessionVersion){clearSessionCookie(res);return res.status(401).json({msg:"Sign in again"});}
   if(claims.role==='Student'){
    const managed=typeof user.loginKey==='string';
    if((workflowEnabled()&&(!managed||normalizeStaffEmail(user.loginKey)!==user.loginKey||user.email!==user.loginKey||!(user.verifiedEnrollmentAt instanceof Date)||!Number.isFinite(user.verifiedEnrollmentAt.valueOf())||user.verifiedEnrollmentAt>new Date()))||(!workflowEnabled()&&(managed||user.mfaEnabled===true))){clearSessionCookie(res);return res.status(403).json({msg:'Forbidden'});}
    if(workflowEnabled()&&(requiresStudentMfa()||user.mfaEnabled===true)){
     if(!studentMfaKey()){clearSessionCookie(res);return res.status(503).json({msg:'Authentication unavailable'});}
     if(user.mfaEnabled!==true||claims.mfaVerified!==true){clearSessionCookie(res);return res.status(401).json({msg:'Multifactor sign-in required'});}
    }
   }
   if(claims.role==='Admin'){
    const managed=typeof user.loginKey==='string';
    // Managed pilot staff must never inherit legacy broad Admin privileges.
    if((workflowEnabled()&&(!managed||normalizeStaffEmail(user.loginKey)!==user.loginKey||user.email!==user.loginKey))||(!workflowEnabled()&&(managed||user.mfaEnabled===true))){clearSessionCookie(res);return res.status(403).json({msg:'Forbidden'});}
    if(workflowEnabled()&&(requiresMfa()||user.mfaEnabled===true)){
     if(!mfaKey()){clearSessionCookie(res);return res.status(503).json({msg:'Authentication unavailable'});}
     if(user.mfaEnabled!==true||claims.mfaVerified!==true){clearSessionCookie(res);return res.status(401).json({msg:'Multifactor sign-in required'});}
    }
   }
   req.auth={id:claims.id.toLowerCase(),role:claims.role,sessionVersion:claims.sessionVersion,name:typeof user.name==="string"?user.name:undefined};
   if(claims.role==="Admin")req.adminId=req.auth.id;
   return next();
  }catch{clearSessionCookie(res);return res.status(401).json({msg:"Unauthorized"});}
 };
}
const ownStudent=(source,key)=>(req,res,next)=>{
 const value=req[source]?.[key];
 if(!objectId(value)||value.toLowerCase()!==req.auth?.id)return res.status(403).json({msg:"Forbidden"});
 return next();
};
const requirePermission=permission=>requireRole(...rolesFor(permission));
const validObjectId=key=>(req,res,next)=>objectId(req.params[key])?next():res.status(400).json({msg:"Invalid resource ID"});
module.exports={requirePermission,validObjectId,requireRole,ownStudent,signSession,versionFilter,versionOf,objectId};
