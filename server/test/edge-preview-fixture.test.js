'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createEdgeFixtureMaterial,ensureEdgeFixtureSchool,fixtureEmails}=require('../identity/edge-preview-fixture');
test('edge fixture creation and governance reject fake contexts and arbitrary identities before DB',async()=>{
 let touched=false;const conn={get db(){touched=true;throw Error('Unexpected');}},fake=Object.freeze({origin:'https://review.example.workers.dev',connection:conn});
 assert(fixtureEmails.every(x=>x.endsWith('@grs-edge-preview.invalid')));
 await assert.rejects(createEdgeFixtureMaterial(fake,conn),/EDGE_FIXTURE_REFUSED/);
 await assert.rejects(ensureEdgeFixtureSchool({},fake,conn,{institutionId:'a'.repeat(24)}),/EDGE_FIXTURE_REFUSED/);
 assert.equal(touched,false);
});
