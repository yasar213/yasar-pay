import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import app from '../src/worker.mjs';
const enc=v=>Buffer.from(typeof v==='string'?v:JSON.stringify(v)).toString('base64url');
test('authenticated errors return JSON and blank ledger rows keep their physical positions',async()=>{
 const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);jwk.kid='test-key';
 const now=Math.floor(Date.now()/1000),payload=enc({alg:'RS256',kid:jwk.kid})+'.'+enc({iss:'https://test.cloudflareaccess.com',aud:['test-aud'],email:'owner@example.com',iat:now,exp:now+300});
 const token=payload+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',pair.privateKey,new TextEncoder().encode(payload))).toString('base64url');
 const env={CF_ACCESS_TEAM_DOMAIN:'test.cloudflareaccess.com',CF_ACCESS_AUD:'test-aud',OWNER_EMAIL:'owner@example.com'};
 const oldFetch=globalThis.fetch;let changes;
 globalThis.fetch=async(url,options)=>{
  if(String(url).endsWith('/cdn-cgi/access/certs'))return Response.json({keys:[jwk]});
  if(String(url)==='https://oauth2.googleapis.com/token')return Response.json({access_token:'fake-token',expires_in:3600});
  if(String(url).includes('values:batchUpdate')){changes=JSON.parse(options.body);return Response.json({});}
  if(String(url).includes('/values/'))return Response.json({values:[['a','2026-10-01'],[],['b','2026-10-02']]});
  throw Error('Unexpected network request');
 };
 try{
  const headers={'Cf-Access-Jwt-Assertion':token};
  const response=await app.fetch(new Request('https://app.example/api/dashboard?from=2026-10-01&to=2026-10-31',{headers}),env);
  assert.equal(response.status,503);assert.match((await response.json()).error,/SHEET_ID/);
  const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
  Object.assign(env,{SHEET_ID:'test-sheet',GOOGLE_SERVICE_ACCOUNT_JSON:JSON.stringify({client_email:'test@example.com',private_key:`-----BEGIN PRIVATE KEY-----\n${privateKey}\n-----END PRIVATE KEY-----`})});
  const trash=await app.fetch(new Request('https://app.example/api/trash',{method:'POST',headers:{...headers,'Content-Type':'application/json',Origin:'https://app.example'},body:JSON.stringify({ids:['b'],deleted:true})}),env);
  assert.equal(trash.status,200);assert.equal(changes.data[0].range,"'Transactions'!O4");assert.equal(changes.data[1].range,"'Transactions'!Q4");
  const bulkFetch=globalThis.fetch;
  globalThis.fetch=async(url,options)=>{if(decodeURIComponent(String(url)).includes("'_YasarPayPlanner'!A2:D"))return Response.json({values:[]});return bulkFetch(url,options);};
  const categorize=body=>app.fetch(new Request('https://app.example/api/categories/bulk',{method:'POST',headers:{...headers,'Content-Type':'application/json',Origin:'https://app.example'},body:JSON.stringify(body)}),env);
  const categorized=await categorize({ids:['a','b'],category:'Shopping'});assert.equal(categorized.status,200);assert.equal((await categorized.json()).changed,2);assert.deepEqual(changes.data.map(c=>c.range),["'Transactions'!F2","'Transactions'!Q2","'Transactions'!F4","'Transactions'!Q4"]);assert.equal(changes.data[0].values[0][0],'Shopping');
  assert.equal((await categorize({ids:['a','a'],category:'Shopping'})).status,400);
  assert.equal((await categorize({ids:['missing'],category:'Shopping'})).status,409);
  assert.equal((await categorize({ids:['a'],category:'Unknown category'})).status,400);
  assert.equal((await categorize({ids:[],category:'Shopping'})).status,400);
  globalThis.fetch=bulkFetch;
  const forged=await app.fetch(new Request('https://app.example/',{headers:{'Cf-Access-Jwt-Assertion':token.slice(0,-10)+'AAAAAAAAAA'}}),env);assert.equal(forged.status,403);

  const records=[];
  globalThis.fetch=async(url,options={})=>{const u=decodeURIComponent(String(url));
   if(u.includes('?fields=sheets'))return Response.json({sheets:[{properties:{title:'_YasarPayPlanner'}},{properties:{title:'_YasarPaySettings'}}]});
   if(u.includes(':append')){records.push(...JSON.parse(options.body).values);return Response.json({});}
   if(u.includes('values:batchUpdate')){for(const c of JSON.parse(options.body).data){const row=Number(c.range.match(/!A(\d+)/)[1]);records[row-2]=c.values[0];}return Response.json({});}
   if(u.includes("'_YasarPayPlanner'!A2:D"))return Response.json({values:records});
   if(u.includes("'Transactions'!A2:Q"))return Response.json({values:[['a','2026-09-01','Debit',100,'Arun','Other','','','','','Bank','Expense','','UPI',false],[],['b','2026-11-01','Debit',50,'Arun','Other','','','','','Bank','Expense','','UPI',false]]});
   throw Error('Unexpected planner request');
  };
  const post=body=>app.fetch(new Request('https://app.example/api/planner',{method:'POST',headers:{...headers,'Content-Type':'application/json',Origin:'https://app.example'},body:JSON.stringify(body)}),env);
  const list=async()=>{const r=await app.fetch(new Request('https://app.example/api/planner',{headers}),env);assert.equal(r.status,200);return r.json();};
  assert.equal((await post({kind:'category',name:'Content creation'})).status,200);
  assert.equal((await post({kind:'category',name:'content creation'})).status,409);
  assert.equal((await list()).categories[0].name,'Content creation');
  const exclude=body=>app.fetch(new Request('https://app.example/api/excluded',{method:'POST',headers:{...headers,'Content-Type':'application/json',Origin:'https://app.example'},body:JSON.stringify(body)}),env);
  let ex=await exclude({ids:['a','b'],excluded:true});assert.equal(ex.status,200);assert.equal((await ex.json()).changed,2);
  ex=await exclude({ids:['a','b'],excluded:true});assert.equal((await ex.json()).changed,0);
  assert.equal((await exclude({ids:['a','missing'],excluded:false})).status,409);assert.equal(records.filter(r=>r[0]==='tx_exclusion').length,2);
  const history=await app.fetch(new Request('https://app.example/api/recipient?id=b',{headers}),env);assert.equal(history.status,200);const h=await history.json();assert.equal(h.earlierTotal,100);assert.equal(h.transactions[0].excluded,true);
  assert.equal((await exclude({ids:['a'],excluded:false})).status,200);assert.equal(records.filter(r=>r[0]==='tx_exclusion').length,2);

  assert.equal((await post({kind:'goal',name:'Emergency fund',target:10000,saved:1000,monthly:500,deadline:'2027-01-31'})).status,200);
  const goal=(await list()).goals[0];
  assert.equal((await post({kind:'goal',id:goal.id,updatedAt:goal.updatedAt,action:'contribute',amount:200})).status,200);
  assert.equal((await list()).goals[0].saved,1200);
  assert.equal((await post({kind:'goal',id:goal.id,updatedAt:'stale',action:'contribute',amount:200})).status,409);
  assert.equal((await post({kind:'emi',name:'Laptop',loanAmount:50000,monthly:2500,months:24,paid:10,firstDue:'2025-01-31'})).status,200);
  const emi=(await list()).emis[0];
  assert.equal(emi.remainingScheduled,35000);
  assert.equal((await post({kind:'emi',id:emi.id,updatedAt:emi.updatedAt,action:'pay'})).status,200);
  assert.equal((await list()).emis[0].remainingMonths,13);

  const funds=body=>app.fetch(new Request('https://app.example/api/funds',{method:'POST',headers:{...headers,'Content-Type':'application/json',Origin:'https://app.example'},body:JSON.stringify(body)}),env);
  assert.equal((await funds({action:'init',operationId:'funds-init-00000001',amount:10000})).status,200);
  let current=await list(),g=current.goals[0];
  const allocation={action:'allocate',operationId:'funds-allocate-0001',walletUpdatedAt:current.wallet.updatedAt,targetId:g.id,targetUpdatedAt:g.updatedAt,amount:1000};
  assert.equal((await funds(allocation)).status,200);
  assert.equal((await funds(allocation)).status,200); // Safe retry, no double deduction.
  current=await list();assert.equal(current.wallet.balance,9000);assert.equal(current.goals[0].saved,2200);
  assert.equal((await funds({action:'release',operationId:'funds-release-0001',walletUpdatedAt:current.wallet.updatedAt,targetId:g.id,targetUpdatedAt:current.goals[0].updatedAt,amount:200})).status,200);
  current=await list();assert.equal(current.wallet.balance,9200);assert.equal(current.goals[0].saved,2000);
  assert.equal((await funds({action:'undo',operationId:'funds-undo-0000001',walletUpdatedAt:current.wallet.updatedAt,movementId:current.movements[0].id})).status,200);
  current=await list();assert.equal(current.wallet.balance,9000);assert.equal(current.goals[0].saved,2200);
  const e=current.emis[0];
  assert.equal((await funds({action:'allocate',operationId:'funds-emi-00000001',walletUpdatedAt:current.wallet.updatedAt,targetId:e.id,targetUpdatedAt:e.updatedAt,amount:2500})).status,200);
  current=await list();assert.equal(current.wallet.balance,6500);assert.equal(current.emis[0].paid,12);assert.equal(current.emis[0].loanAmount,50000);
  assert.equal((await funds({action:'allocate',operationId:'funds-failed-00001',walletUpdatedAt:current.wallet.updatedAt,targetId:g.id,targetUpdatedAt:current.goals[0].updatedAt,amount:10000})).status,400);
  assert.equal((await list()).wallet.balance,6500);
 }finally{globalThis.fetch=oldFetch;}
});
