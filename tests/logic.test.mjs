import {test} from 'node:test';
import assert from 'node:assert/strict';
import app,{isoDate,normalizeRecord,summarize,validForm} from '../src/worker.mjs';
const base=(id,date,type,amt,name,category='Other',accountType='Bank',direction='Expense',deleted=false)=>[id,date,type,amt,name,category,'','','', '',accountType,direction,accountType==='Credit Card'?'1077':'','UPI',deleted,'',''];
const range={from:'2026-10-01',to:'2026-10-31'};
test('date formatting tolerates Indian and ISO dates',()=>{assert.equal(isoDate('30/10/2026'),'2026-10-30');assert.equal(isoDate('2026-10-30'),'2026-10-30');assert.equal(isoDate('31/02/2026'),'');assert.equal(isoDate('Oct 30 2026'),'');});
test('bank, card, refund, income, transfer totals are counted correctly',()=>{
 const rows=[base('a','2026-10-30','Debit',2937.9,'Redbus','Travel','Credit Card'),base('b','2026-10-29','Debit',500,'Groceries','Groceries'),base('c','2026-10-27','Credit',200,'Refund','Travel','Credit Card','Refund'),base('d','2026-10-26','Credit',50000,'Salary','Income','Bank','Income'),base('e','2026-10-25','Debit',2937.9,'Card payment','Transfers','Bank','Transfer')];
 const data=summarize(rows,range,18000);assert.equal(data.spend,3237.9);assert.equal(data.cardSpend,2937.9);assert.equal(data.income,50000);assert.equal(data.transfers,2937.9);assert.equal(data.count,5);assert.equal(data.budget,18000);
});
test('soft-delete removes totals; restoring includes them again',()=>{
 const rows=[base('a','2026-10-20','Debit',300,'Food'),base('b','2026-10-20','Debit',100,'Bus')];
 assert.equal(summarize(rows,range).spend,400);rows[0][14]=true;assert.equal(summarize(rows,range).spend,100);assert.equal(summarize(rows,range).deleted,1);rows[0][14]=false;assert.equal(summarize(rows,range).spend,400);
});
test('manual data is validated before writing to sheet',()=>{
 const tx={date:'2026-10-30',amount:100,merchant:'Coffee',type:'Debit',direction:'Expense',category:'Other',accountType:'Bank',mode:'UPI'};
 assert.equal(validForm(tx).amount,100);assert.throws(()=>validForm({...tx,direction:'Dangerous'}));assert.throws(()=>validForm({...tx,amount:-20}));assert.throws(()=>validForm({...tx,date:'invalid'}));
});
test('missing Cloudflare Access authentication fails closed',async()=>{
 const res=await app.fetch(new Request('https://yasar-pay.example.workers.dev/api/dashboard?from=2026-10-01&to=2026-10-31'),{});
 assert.equal(res.status,403);const data=await res.json();assert.match(data.error,/Access denied/);
});
test('no unauthenticated access to icon or HTML',async()=>{
 const res=await app.fetch(new Request('https://yasar-pay.example.workers.dev/'),{ASSETS:{fetch:()=>{throw Error('Should not run')}}});assert.equal(res.status,403);
});

test('formatted INR amounts retain numeric totals',()=>{const rows=[base('a','2026-10-20','Debit','₹1,234.50','Food'),base('b','2026-10-21','Credit','INR 2,00,000.00','Salary','Income','Bank','Income')];const data=summarize(rows,range);assert.equal(data.spend,1234.5);assert.equal(data.income,200000);});
