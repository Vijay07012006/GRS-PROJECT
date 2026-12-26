'use strict';
const {syntheticKey}=require('../identity/policy');
const CAPTURE=new WeakSet();
// Same narrow send/settle status vocabulary as Brevo OTP sender, but this
// disposable-only adapter cannot issue a provider request or accept real mail.
// The private capture sink is an explicit in-process test capability.
function createOwnerMailboxCapture({capture}={}){
 if(typeof capture!=='function')throw Error('Mailbox capture unavailable');
 const adapter=Object.freeze({async send(message){
  if(!message||message.purpose!=='mailbox-owner-possession'||!syntheticKey(message.email)||typeof message.otp!=='string'||!/^\d{6}$/.test(message.otp)||!Number.isSafeInteger(message.expiresAt))return {status:'rejected'};
  try{return {status:await capture(Object.freeze({...message}))===true?'accepted':'rejected'};}catch{return {status:'unknown'};}
 }});
 CAPTURE.add(adapter);return adapter;
}
const isOwnerMailboxCapture=adapter=>CAPTURE.has(adapter);
module.exports={createOwnerMailboxCapture,isOwnerMailboxCapture};
