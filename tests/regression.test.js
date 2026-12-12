import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {createAppServer} from '../server.js';
import {analyzeMessage} from '../engine/scamAnalyzer.js';
import {LOW_RISK_VERDICT} from '../engine/riskPipeline.js';
import {checkUpiPayment} from '../engine/upiGuard.js';
import {inspectVoiceDeepfake,inspectPaymentReceipt} from '../engine/deepfakeInspector.js';
const upi=(payload,extra={})=>checkUpiPayment({payload,...extra});
for(const payload of ['not a vpa','upi://pay?pn=Example','upi://pay?pa=person@bank&am=-1','upi://pay?pa=person@bank&am=NaN','upi://pay?pa=person@bank&pa=other@bank','upi://unknown?pa=person@bank','person@bank extra','upi://pay?pa=person@bank&am=0']){
 test('Reject invalid payment: '+payload,()=>assert.equal(upi(payload).verdict,'INVALID'));
}
test('Unknown payee remains unverified',()=>assert.equal(upi('person@bank').verdict,'UNVERIFIED'));
test('Collect request is never low risk',()=>assert.equal(upi('person@bank',{flowType:'collect'}).verdict,'CAUTION'));
test('Explicit credential request is critical',()=>assert.equal(analyzeMessage('Please share your OTP').verdict,'CRITICAL'));
test('Negative security reminder is not itself a credential request',()=>assert.equal(analyzeMessage('Never share your OTP.').verdict,LOW_RISK_VERDICT));
test('Disclaimer cannot erase a separate warning',()=>assert.equal(analyzeMessage('Never share your OTP. Please share your PIN.').verdict,'CRITICAL'));
test('Task fraud warning',()=>assert.notEqual(analyzeMessage('Complete a prepaid task for guaranteed cashback').verdict,LOW_RISK_VERDICT));
test('Blank message cannot be safe',()=>assert.equal(analyzeMessage(' ').verdict,'INVALID'));
test('Emergency payment context flagged',()=>assert.notEqual(analyzeMessage('Mom hospital urgent transfer money').verdict,LOW_RISK_VERDICT));
test('Audio and receipt cannot establish authenticity',()=>{assert.equal(inspectVoiceDeepfake().syntheticProbability,null);assert.equal(inspectPaymentReceipt().tamperProbability,null);});
async function withServer(fn){const s=createAppServer({dbPath:':memory:'});await new Promise(r=>s.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+s.address().port;try{await fn(base);}finally{await new Promise(r=>s.close(r));}}
function client(base){let cookie='';let csrf='';return async (route,data,extra={})=>{const method=data===undefined?'GET':'POST';const res=await fetch(base+route,{method,headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{}),...(method!=='GET'&&csrf?{'X-CSRF-Token':csrf}:{}),...extra},...(data===undefined?{}:{body:typeof data==='string'?data:JSON.stringify(data)})});const set=res.headers.get('set-cookie');if(set)cookie=set.split(';')[0];const parsed=await res.json();if(parsed&&parsed.csrfToken)csrf=parsed.csrfToken;return {status:res.status,data:parsed};};}
test('Session isolation, validation, reporting, reset and evidence integrity',()=>withServer(async base=>{
 const a=client(base),b=client(base);
 assert.equal((await a('/api/health')).status,200);
 await a('/api/session',{});await b('/api/session',{});
 assert.equal((await a('/api/guardian/freeze',{active:true})).status,401);
 assert.equal((await a('/api/auth/register',{username:'reg_user_a',displayName:'A',password:'Password123!'})).status,201);
 assert.equal((await b('/api/auth/register',{username:'reg_user_b',displayName:'B',password:'Password123!'})).status,201);
 assert.equal((await a('/api/guardian/freeze',{active:true})).status,200);
 assert.equal((await b('/api/guardian/state')).data.protectedUser.paymentFreezeActive,false);
 assert.equal((await a('/api/guardian/freeze',{active:'false'})).status,400);
 assert.equal((await a('/api/analyze','{')).status,400);
 assert.equal((await a('/api/analyze',{text:42})).status,400);
 assert.equal((await a('/api/deepfake/inspect',{mode:'unknown'})).status,400);
 assert.equal((await a('/api/does-not-exist')).status,404);
 assert.equal((await a('/api/guardian/freeze',{active:false},{Origin:'https://example.invalid'})).status,403);
 assert.ok((await a('/api/radar?q=Nagpur')).data.count>0);
 assert.equal((await a('/api/radar/report',{type:'upi',identifier:'not-a-vpa',summary:'test'})).status,400);
 const report={type:'upi',identifier:'sample@demo',summary:'Local regression fixture'};
 assert.equal((await a('/api/radar/report',report)).data.record.riskScore,40);
 assert.equal((await a('/api/radar/report',report)).status,409);
 assert.equal((await b('/api/radar?q=sample%40demo')).data.count,0);
 const move={scenarioId:'digital_arrest',optionId:'b',currentScore:999};
 assert.equal((await a('/api/gym/evaluate',move)).data.immunityScore,545);
 assert.equal((await a('/api/gym/evaluate',move)).data.delta,0);
 const packet=(await a('/api/incident-1930',{})).data;assert.deepEqual(packet.suspectIdentifiers,[]);assert.equal(packet.riskScore,null);
 await a('/api/demo/reset',{});assert.equal((await a('/api/guardian/state')).data.protectedUser.paymentFreezeActive,false);assert.equal((await a('/api/gym/scenarios')).data.score,500);
}));
const hasOCR=spawnSync(process.env.TESSERACT_BIN||'tesseract',['--version']).status===0;
test('Real OCR extracts labeled reference from synthetic test image',{skip:!hasOCR},()=>withServer(async base=>{
 const a=client(base);await a('/api/session',{});const image=(await fs.readFile(new URL('./fixtures/ocr-test.png',import.meta.url))).toString('base64');const result=await a('/api/receipt/ocr',{image});assert.equal(result.status,200);assert.equal(result.data.utr,'123456789012');assert.equal(result.data.claimedAmount,1250);
}));
