const {createHash}=require('node:crypto');
// Static brand asset only. Encode as a data image so no ungated endpoint or
// external asset is necessary. Keep script, connection and frame sources denied.
const favicon='data:image/svg+xml,'+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-labelledby="grs-icon-title">  <title id="grs-icon-title">GRS</title>  <rect x="2" y="2" width="60" height="60" rx="15" fill="#153e38"/>  <path d="M32 10.5 51 17.5v15c0 10-7.8 17.3-19 22-11.2-4.7-19-12-19-22v-15L32 10.5Z" fill="#b8e8ce"/>  <path d="M21 31.5 29 39.5 43 24.5" fill="none" stroke="#086b59" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>');
// Static, self-contained gateway. No request data or credentials enter HTML,
// no external fonts/assets, and the stylesheet is pinned by its CSP hash.
const css=`
:root{color-scheme:light;--ink:#123a36;--muted:#536b67;--line:#d9e6e0;--accent:#086b59;--paper:#f1f6f3;font-family:"Segoe UI Variable","Segoe UI",system-ui,-apple-system,BlinkMacSystemFont,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);min-height:100vh;min-height:100svh}
.shell{width:min(1190px,100%);margin:auto;min-height:100vh;min-height:100svh;display:grid;grid-template-columns:1.06fr .94fr;align-items:stretch;padding:clamp(16px,4vw,52px);gap:clamp(20px,5vw,60px)}
.brand{display:flex;align-items:center;gap:12px;font-weight:750;letter-spacing:.015em;font-size:19px}
.brand-mark{display:grid;place-items:center;width:40px;height:40px;border-radius:11px;background:#b8e8ce;color:#154238;font-size:22px;font-weight:800}
.brand small{display:block;font-size:11px;font-weight:500;letter-spacing:.08em;color:#b0d1c7;margin-top:2px;text-transform:uppercase}
.story{position:relative;overflow:hidden;display:flex;flex-direction:column;justify-content:space-between;gap:clamp(24px,5vh,64px);padding:clamp(27px,4vw,50px);border-radius:22px;background:#153e38;color:white;min-height:580px;isolation:isolate}
.story:after{content:"";position:absolute;z-index:-1;inset:auto -130px -180px 5%;height:420px;border:1px solid #39927a;border-radius:50%;box-shadow:0 0 0 42px #ffffff0a,0 0 0 86px #ffffff0a,0 0 0 130px #ffffff07;transform:rotate(-20deg)}
.eyebrow{font-size:11px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;margin:0 0 14px;color:#42766b}
.story .eyebrow{color:#a4d5c2}
.story h1{font-size:clamp(34px,4.6vw,62px);line-height:1.05;font-weight:680;letter-spacing:-.046em;margin:0 0 20px;max-width:510px}
.story p:not(.eyebrow){color:#c6ded5;line-height:1.65;font-size:16px;max-width:460px;margin:0}
.steps{display:grid;gap:12px;margin-top:28px}
.step{display:flex;gap:13px;align-items:center;color:#d4eee4;font-size:13px}
.step b{display:grid;place-items:center;flex:none;width:29px;height:29px;border-radius:8px;background:#ffffff14;border:1px solid #ffffff25;font-size:12px;color:#d5eadf}
.story-foot{padding-top:17px;border-top:1px solid #ffffff22;display:flex;gap:14px;justify-content:space-between;align-items:center;font-size:11px;color:#aad1c5}
.status{display:inline-flex;gap:7px;align-items:center;white-space:nowrap}.status:before{content:"";width:7px;height:7px;background:#9ee4bd;border-radius:50%}
.panel{display:flex;flex-direction:column;justify-content:center;min-width:0;padding:clamp(8px,2vw,24px)}
.inner{max-width:430px;width:100%;margin:auto}
.badge{display:inline-flex;align-items:center;gap:7px;letter-spacing:.04em;font-size:11px;font-weight:700;color:#286255;border:1px solid #bddbd0;background:#e7f3ed;border-radius:100px;padding:8px 11px;margin-bottom:23px}
.panel h2{font-size:clamp(32px,4vw,43px);line-height:1.12;margin:0 0 14px;letter-spacing:-.04em;font-weight:730}
.intro{color:var(--muted);font-size:15px;line-height:1.6;margin:0 0 28px}
form{display:grid;gap:12px}label{font-size:13px;font-weight:700}
input{width:100%;min-width:0;padding:14px 15px;border:1px solid #a9c6b9;border-radius:9px;background:white;color:var(--ink);font:inherit;font-size:16px;min-height:50px}
input::placeholder{color:#6d827d;font-size:13px}
input:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid #157c6b;outline-offset:3px}
.hint{font-size:12px;color:var(--muted);line-height:1.55;margin:0}
button{cursor:pointer;background:var(--accent);color:white;border:0;border-radius:9px;padding:14px 18px;font:inherit;font-weight:700;min-height:50px;margin-top:8px;display:flex;justify-content:space-between;align-items:center;gap:12px}
button:hover{background:#075444}button span{font-size:19px;font-weight:500}
.alert{border:1px solid #e6c0b9;background:#fff4f1;color:#7b332c;padding:13px 15px;border-radius:9px;font-size:13px;line-height:1.5;margin:0 0 18px}
.guard{margin-top:30px;border-top:1px solid var(--line);padding-top:19px;display:grid;gap:10px;color:var(--muted);font-size:12px;line-height:1.5}
.guard div{display:flex;align-items:flex-start;gap:9px}.guard strong{color:var(--ink)}
.guard-icon{flex:none;width:19px;height:19px;background:#dcece3;color:#286255;border-radius:5px;display:grid;place-items:center;font-size:11px;font-weight:750}
@media(max-width:820px){.shell{grid-template-columns:1fr;max-width:640px;padding:14px 16px 30px;gap:26px}.story{min-height:0;padding:25px;gap:25px}.story h1{font-size:clamp(30px,6vw,46px)}.story .steps{display:none}.story-foot{font-size:10px}.panel{padding:4px 8px}.inner{max-width:100%}.badge{margin-bottom:14px}}
@media(max-width:360px){.story{padding:19px}.story-foot{flex-wrap:wrap}.panel{padding-inline:3px}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}
`;
const errorText=Object.freeze({
 forbidden:'This request could not be verified. Open this access page again and submit the key directly.',
 unauthorized:'Access key not accepted. Check that you copied the staging access key, not a role password, and try again.',
 limited:'Too many access attempts. Wait until the current 15-minute window ends before trying again.'
});
function stagingAccessPage(res,{status=200,error}={}){
 const message=Object.hasOwn(errorText,error)?errorText[error]:'';
 const hash=createHash('sha256').update(css).digest('base64');
 // Native form POSTs inherit the document's Referrer-Policy. no-referrer
 // serializes Origin as null. Restrict disclosure to this origin, never
 // permit null/cross-site Origin at the authentication endpoint.
 return res.status(status).set({
  'Referrer-Policy':'same-origin','Cache-Control':'no-store',
  'Content-Security-Policy':"default-src 'none'; img-src data:; style-src 'sha256-"+hash+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none';"
 }).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Secure access · GRS</title><link rel="icon" type="image/svg+xml" href="${favicon}"><style>${css}</style></head><body><main class="shell"><section class="story" aria-labelledby="purpose"><div class="brand"><span class="brand-mark" aria-hidden="true">G</span><span>GRS<small>Grievance redressal system</small></span></div><div><p class="eyebrow">Institutional case operations</p><h1 id="purpose">Accountability, from intake to resolution.</h1><p>An authenticated workspace for reporting concerns, coordinating case ownership and reviewing decisions with appropriate access controls.</p><div class="steps" aria-label="Access steps"><div class="step"><b>01</b> Open the private verification environment</div><div class="step"><b>02</b> Sign in with an assigned account and MFA</div><div class="step"><b>03</b> Work in your verified role scope</div></div></div><footer class="story-foot"><span>GRS / OPERATIONS</span><span class="status">Synthetic staging</span></footer></section><section class="panel" aria-labelledby="access-title"><div class="inner"><div class="badge">PRIVATE WORKSPACE &nbsp; / &nbsp; ACCESS 01</div><p class="eyebrow">Owner verification</p><h2 id="access-title">Welcome to GRS.</h2><p class="intro">Enter your private access key to open the staging workspace. You will sign in with your assigned role separately.</p>${message?'<p class="alert" role="alert">'+message+'</p>':''}<form action="/staging-access" method="post" enctype="application/x-www-form-urlencoded"><label for="access-key">Private staging access key</label><input id="access-key" name="key" type="password" placeholder="Enter your 64-character access key" required minlength="64" maxlength="64" pattern="[0-9a-f]{64}" autocomplete="off" spellcheck="false" aria-describedby="key-hint"><p class="hint" id="key-hint">Use the saved staging access key. Do not enter a database password or account password.</p><button type="submit">Continue to GRS <span aria-hidden="true">→</span></button></form><div class="guard"><div><span class="guard-icon" aria-hidden="true">✓</span><span><strong>Role access is separate.</strong> Opening this gate does not create an account or grant permissions.</span></div><div><span class="guard-icon" aria-hidden="true">✓</span><span><strong>Test records only.</strong> Do not enter real student or institutional information.</span></div></div></div></section></main></body></html>`);
}
module.exports={stagingAccessPage};
