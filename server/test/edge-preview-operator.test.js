'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createEdgeFixtureOperator,allowedEdgeMailbox}=require('../identity/edge-preview-operator');
const {fixtureEmails}=require('../identity/edge-preview-fixture');
test('fixed edge mailbox roles and purposes exclude all legacy/real/arbitrary recipients',()=>{
 const [owner,triage,resolver,supervisor,auditor,student,next]=fixtureEmails;
 assert(allowedEdgeMailbox(owner,'mailbox-owner-possession'));assert(!allowedEdgeMailbox(owner,'staff-account'));
 for(const email of [triage,resolver,supervisor,auditor]){assert(allowedEdgeMailbox(email,'staff-account'));assert(allowedEdgeMailbox(email,'staff-invite-email-verification'));assert(!allowedEdgeMailbox(email,'student-account'))}
 for(const email of [student,next]){assert(allowedEdgeMailbox(email,'student-account'));assert(allowedEdgeMailbox(email,'student-email-verification'));assert(!allowedEdgeMailbox(email,'staff-account'))}
 for(const email of fixtureEmails){assert(allowedEdgeMailbox(email,'canonical-email-change-old'));assert(allowedEdgeMailbox(email,'canonical-email-change-new'));assert(!allowedEdgeMailbox(email,'staging-email-test'))}
 for(const email of ['owner@grs-preview.invalid','owner@example.invalid','owner@example.org','OWNER@grs-edge-preview.invalid',null])for(const p of ['mailbox-owner-possession','staff-account','student-account','canonical-email-change-old','staff-invite-email-verification','student-email-verification'])assert(!allowedEdgeMailbox(email,p));
});
test('operator cannot be created with copied/fake context or fixture before database access',async()=>{
 let touched=false;const connection={get db(){touched=true;throw Error('Unexpected');}},context=Object.freeze({scope:'private-synthetic-edge-preview'}),fixture={emails:fixtureEmails};
 await assert.rejects(createEdgeFixtureOperator({context,connection,fixture}),/EDGE_OPERATOR_REFUSED/);assert.equal(touched,false);
});
