'use strict';
const { hostedStagingConfig } = require('../config/hosted-staging');
const { createBrevoOtpSender } = require('./brevo-otp');
const { createDailyProbeReservation } = require('./hosted-email-probe');
function controlledEmailConfig(env = process.env, fetchImpl = fetch) {
 if (env.GRS_BREVO_MODE !== 'controlled-test') return null;
 try {
  hostedStagingConfig(env);
  const value=env.GRS_EMAIL_OTP_HMAC_KEY;
  if (typeof value!=='string'||! /^[a-f0-9]{64}$/.test(value)||[env.JWT_SECRET,env.GRS_STAGING_MARKER,env.GRS_STAGING_ACCESS_KEY].includes(value)) return null;
  const key=Buffer.from(value,'hex');
  if ([env.GRS_MFA_ENCRYPTION_KEY,env.GRS_STUDENT_MFA_ENCRYPTION_KEY].some(v=>Buffer.from(v,'base64url').equals(key))) return null;
  const email=env.GRS_BREVO_SENDER_EMAIL;
  if(email!==env.GRS_BREVO_TEST_RECIPIENT)return null;
  const reserve=createDailyProbeReservation({signingSecret:env.JWT_SECRET,kind:'controlled-test'});
  const sender=createBrevoOtpSender({apiKey:env.GRS_BREVO_API_KEY,senderEmail:email,testRecipient:email,mode:'controlled-test',reserveSlot:reserve},fetchImpl);
  return {email,key,sender};
 }catch{return null;}
}
module.exports={controlledEmailConfig};
