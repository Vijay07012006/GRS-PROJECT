'use strict';
// Real compiled casework entry + intercepted same-origin API. This never
// connects to a live host or sends institutional records.
const assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),{chromium}=require('playwright'),{readPrivateCaseworkAssets}=require('../identity/private-casework-assets');
const origin='https://casework-fixture.example.invalid',id=()=>randomBytes(12).toString('hex'),school=id(),identity=id(),department=id(),enrollment=id(),csrf=randomBytes(32).toString('base64url'),caseId=id();
let stage='launch';
async function main(){
 const assets=readPrivateCaseworkAssets(),browser=await chromium.launch({headless:true,...(process.env.GRS_BROWSER_TEST_EXECUTABLE?{executablePath:process.env.GRS_BROWSER_TEST_EXECUTABLE}:{})});
 try{
  const context=await browser.newContext({viewport:{width:390,height:844}}),page=await context.newPage();let errors=0,external=0,created=false;page.on('pageerror',()=>errors++);
  await context.addCookies([{name:'__Host-grs_real_member_session_csrf',value:csrf,url:origin,httpOnly:false,secure:true,sameSite:'Strict'},{name:'__Host-grs_real_member_session',value:randomBytes(32).toString('base64url'),url:origin,httpOnly:true,secure:true,sameSite:'Strict'}]);
  const at=new Date().toISOString(),row={id:caseId,title:'Fictional lab concern',description:'Test-only concern',category:'academic',state:'submitted',priority:'normal',revision:0,departmentId:department,dueAt:at,slaState:'on_track',slaTargetHours:24,createdAt:at,updatedAt:at,events:[{kind:'submitted',actorRole:'Student',to:'submitted',revision:0,at}],feedback:null};
  const {description,events,feedback,...summary}=row;assert(description&&events&&feedback===null);
  await context.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());if(url.origin!==origin){external++;return route.abort();}
   const headers={'cache-control':'no-store','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"};
   const asset=assets.asset(url.pathname);if(asset)return route.fulfill({status:200,headers,contentType:asset.type,body:asset.bytes});
   if(url.pathname==='/member-casework')return route.fulfill({status:200,headers,contentType:'text/html',body:assets.index});
   const reply=(data,status=200)=>route.fulfill({status,headers,contentType:'application/json',body:JSON.stringify(data)});
   if(req.headers()['x-grs-pilot']!=='1')return reply({},403);
   if(url.pathname==='/api/pilot/member-session/session')return reply({identityId:identity,institutionId:school,purpose:'student-account',access:'active',role:'Student',relationId:enrollment,departmentId:department,revision:0,expiresAt:new Date(Date.now()+300000).toISOString()});
   if(req.headers()['x-grs-csrf']!==csrf)return reply({},403);
   const base='/api/pilot/grievances/'+school+'/student/cases';
   if(url.pathname==='/api/pilot/memberships/context/'+school+'/student')return reply({identityId:identity,institutionId:school,role:'Student',departmentId:department,enrollmentId:enrollment,revision:0});
   if(url.pathname===base&&req.method()==='GET')return reply({items:created?[summary]:[],nextCursor:null});
   if(url.pathname===base&&req.method()==='POST'){assert.deepEqual(req.postDataJSON(),{title:row.title,description:row.description,category:row.category});created=true;return reply(row,201);}
   return reply({},403);
  });
  stage='compiled entry';await page.goto(origin+'/member-casework');await page.getByRole('button',{name:'Check access',exact:true}).click();await page.getByRole('heading',{name:'My grievances',exact:true}).waitFor();
  stage='responsive layout';for(const width of [320,390,768,1280]){await page.setViewportSize({width,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));}await page.setViewportSize({width:390,height:844});
  const form=page.locator('.grs-case-submit');
  stage='submission title';await form.locator('input[name="title"]').fill(row.title);
  stage='submission category';await form.locator('select[name="category"]').selectOption(row.category);
  stage='submission description';await form.locator('textarea[name="description"]').fill(row.description);
  stage='submission HTTP';const [response]=await Promise.all([page.waitForResponse(r=>new URL(r.url()).pathname==='/api/pilot/grievances/'+school+'/student/cases'&&r.request().method()==='POST'),form.getByRole('button',{name:'Submit grievance',exact:true}).click()]);assert.equal(response.status(),201);
  stage='submission confirmed detail';await page.getByRole('heading',{name:row.title,exact:true}).waitFor();assert(created);assert.equal(external,0);assert.equal(errors,0);assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);assert(!await page.evaluate(()=>document.cookie.includes('__Host-grs_real_member_session=')));
  console.log('PRIVATE_CASEWORK_BROWSER_OK');
 }finally{await browser.close();}
}
main().catch(error=>{const kind=['TimeoutError','AssertionError'].includes(error?.name)?error.name:'TestError';console.error('PRIVATE_CASEWORK_BROWSER_FAILED',stage,kind);process.exitCode=1;});
