/** Yasar Pay Pearl: Cloudflare Worker. All banking data stays in the existing private Google Sheet.
 * WARNING: Turn on Cloudflare Access (all traffic) BEFORE entering Google credentials.
 */
const CATEGORIES = ['Groceries','Food & Dining','Shopping','Transport','Bills','Rent','Health','Education','Entertainment','Travel','Subscriptions','Transfers','Income','Other'];
const DIRECTIONS = ['Expense','Income','Refund','Transfer'];
const ACCOUNTS = ['Bank','Credit Card'];
const MODES = ['UPI','Card','Bank','Bill Payment','Cash','Other'];
const COLS = ['EmailID','Date','Type','AmountINR','Merchant','Category','AccountLast4','UPIReference','Description','ImportedAt','AccountType','Direction','CardLast4','TransactionMode','Deleted','Notes','EditedAt'];
const textEncoder = new TextEncoder();
let accessKeysCache = {at:0, keys:[]};
let googleTokenCache = {at:0, token:''};
function b64url(bytes){let b='';for(const x of bytes)b+=String.fromCharCode(x);return btoa(b).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function decode64(s){const value=s.replace(/-/g,'+').replace(/_/g,'/');const raw=atob(value.padEnd(Math.ceil(value.length/4)*4,'='));return Uint8Array.from(raw,c=>c.charCodeAt(0));}
function parse64JSON(s){return JSON.parse(new TextDecoder().decode(decode64(s)));}
function isoDate(s){if(typeof s!=='string')return '';const v=s.trim();if(/^\d{4}-\d{2}-\d{2}$/.test(v)){const d=new Date(v+'T00:00:00Z');return !isNaN(d)&&d.toISOString().slice(0,10)===v?v:'';}let m=v.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4})$/);if(!m)return '';const x=`${m[3]}-${m[2].padStart(2,'0')}-${m[1].padStart(2,'0')}`;return isoDate(x);}
function monthValid(s){return /^\d{4}-(0[1-9]|1[0-2])$/.test(s||'');}
function asBool(v){return v===true||String(v).toLowerCase()==='true';}
function safe(v,max=150){const s=String(v??'').replace(/[\r\n\t]+/g,' ').trim().slice(0,max);return /^[=+@-]/.test(s)?"'"+s:s;}
function json(data,status=200,extra={}){return new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...extra}});}
function assert(c,msg,status=400){if(!c)throw Object.assign(new Error(msg),{status});}
function onlyDateOrThrow(v){const d=isoDate(v);assert(d,'Invalid date. Use YYYY-MM-DD.');return d;}
function normalizeRecord(r){const type=String(r[2]||'Debit');return {id:String(r[0]||''),date:isoDate(String(r[1]||'')),type,amount:Number(String(r[3]??0).replace(/₹|INR|,/gi,'').trim()),merchant:String(r[4]||''),category:String(r[5]||'Other'),account:String(r[6]||''),reference:String(r[7]||''),accountType:String(r[10]||'Bank'),direction:String(r[11]||(type==='Credit'?'Income':'Expense')),card:String(r[12]||''),mode:String(r[13]||'Bank'),deleted:asBool(r[14]),excluded:asBool(r._excluded),notes:String(r[15]||''),manual:String(r[0]||'').startsWith('manual_')};}
function summarize(raw,range,budget=0){const from=onlyDateOrThrow(range.from),to=onlyDateOrThrow(range.to);assert(from<=to,'Date range is reversed.');assert((Date.parse(to)-Date.parse(from))/86400000<=730,'Choose a range of at most two years.');const selected=raw.map(normalizeRecord).filter(r=>r.date>=from&&r.date<=to).sort((a,b)=>b.date.localeCompare(a.date)||b.id.localeCompare(a.id));const active=selected.filter(r=>!r.deleted&&!r.excluded);let income=0,grossSpend=0,refunds=0,cardSpend=0,transfers=0;const cat={},trend={};for(const r of active){if(r.direction==='Income')income+=r.amount;else if(r.direction==='Expense'){grossSpend+=r.amount;if(r.accountType==='Credit Card')cardSpend+=r.amount;cat[r.category]=(cat[r.category]||0)+r.amount;trend[r.date]=(trend[r.date]||0)+r.amount;}else if(r.direction==='Refund'){refunds+=r.amount;trend[r.date]=(trend[r.date]||0)-r.amount;}else if(r.direction==='Transfer')transfers+=r.amount;}return {from,to,rows:selected.slice(0,3000),count:active.length,deleted:selected.filter(r=>r.deleted).length,excluded:selected.filter(r=>!r.deleted&&r.excluded).length,truncated:selected.length>3000,income,grossSpend,refunds,spend:grossSpend-refunds,cardSpend,transfers,net:income-grossSpend+refunds,categories:Object.entries(cat).sort((a,b)=>b[1]-a[1]),trend:Object.entries(trend).sort((a,b)=>a[0].localeCompare(b[0])),categoriesAllowed:CATEGORIES,directions:DIRECTIONS,accounts:ACCOUNTS,modes:MODES,budget};}

// Verify the REAL Access-signed RS256 JWT, rather than trusting caller headers.
async function authorised(request,env){
  const team=String(env.CF_ACCESS_TEAM_DOMAIN||'').trim().replace(/^https?:\/\//,'').replace(/\/$/,'');
  const aud=String(env.CF_ACCESS_AUD||'').trim(), owner=String(env.OWNER_EMAIL||'').trim().toLowerCase();
  if(!team||!aud||!owner)return false;
  const token=request.headers.get('Cf-Access-Jwt-Assertion');
  if(!token)return false;
  try{
    const parts=token.split('.');if(parts.length!==3)return false;
    const header=parse64JSON(parts[0]),body=parse64JSON(parts[1]);
    if(header.alg!=='RS256'||typeof header.kid!=='string')return false;
    const now=Math.floor(Date.now()/1000);
    if(!Number.isFinite(body.exp)||now>=body.exp||!Number.isFinite(body.iat)||body.iat>now+60|| (body.nbf&&body.nbf>now+60))return false;
    if(body.iss!==`https://${team}` ||!(Array.isArray(body.aud)?body.aud.includes(aud):body.aud===aud))return false;
    if(String(body.email||'').toLowerCase()!==owner)return false;
    if(Date.now()-accessKeysCache.at>3600000){const response=await boundedFetch(`https://${team}/cdn-cgi/access/certs`,{headers:{Accept:'application/json'}});if(!response.ok)return false;const data=await response.json();accessKeysCache={at:Date.now(),keys:data.keys||[]};}
    const jwk=accessKeysCache.keys.find(k=>k.kid===header.kid);if(!jwk)return false;
    const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode64(parts[2]),textEncoder.encode(parts[0]+'.'+parts[1]));
  }catch{return false;}
}
async function googleToken(env){
 if(googleTokenCache.token&&Date.now()<googleTokenCache.at)return googleTokenCache.token;
 assert(env.GOOGLE_SERVICE_ACCOUNT_JSON,'Missing service-account configuration.',503);
 let sa;try{sa=JSON.parse(env.GOOGLE_SERVICE_ACCOUNT_JSON);}catch{throw Object.assign(new Error('Invalid Google service-account JSON.'),{status:503});}
 assert(sa.client_email&&sa.private_key,'Service-account JSON is missing fields.',503);
 const now=Math.floor(Date.now()/1000);
 const h=b64url(textEncoder.encode(JSON.stringify({alg:'RS256',typ:'JWT'})));
 const p=b64url(textEncoder.encode(JSON.stringify({iss:sa.client_email,scope:'https://www.googleapis.com/auth/spreadsheets',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600})));
 const der=decode64(sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,''));
 const key=await crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 const signature=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,textEncoder.encode(h+'.'+p));
 const assertion=h+'.'+p+'.'+b64url(new Uint8Array(signature));
 const rsp=await boundedFetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})});
 if(!rsp.ok)throw Object.assign(new Error('Google service-account authorization failed. Check the credentials and enabled Sheets API.'),{status:502});
 const data=await rsp.json();assert(data.access_token,'No Google access token returned.',502);
 googleTokenCache={token:data.access_token,at:Date.now()+Math.max(60,Number(data.expires_in||3600)-120)*1000};return data.access_token;
}
async function sheets(env,range,{method='GET',body=null,query={}}={}){
 assert(env.SHEET_ID,'Missing SHEET_ID secret.',503);
 const url=new URL(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(env.SHEET_ID)}/values/${encodeURIComponent(range)}`);
 Object.entries(query).forEach(([k,v])=>url.searchParams.set(k,String(v)));
 const response=await boundedFetch(url.toString(),{method,headers:{Authorization:'Bearer '+await googleToken(env),...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});
 if(!response.ok){let msg='';try{const data=await response.json();msg=data.error?.message||'';}catch{}throw Object.assign(new Error(response.status===403?'Sheet access denied. Share the existing Sheet with the service-account email.':`Google Sheets error (${response.status}): ${msg.slice(0,160)}`),{status:502});}
 return response.json();
}
async function append(env,range,values){
 assert(env.SHEET_ID,'Missing SHEET_ID secret.',503);
 const url=`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(env.SHEET_ID)}/values/${encodeURIComponent(range)}:append?valueInputOption=RAW&insertDataOption=INSERT_ROWS`;
 const r=await boundedFetch(url,{method:'POST',headers:{Authorization:'Bearer '+await googleToken(env),'Content-Type':'application/json'},body:JSON.stringify({majorDimension:'ROWS',values})});
 if(!r.ok)throw Object.assign(new Error('Could not add transaction to Google Sheet.'),{status:502});return r.json();
}
async function batch(env,data){assert(env.SHEET_ID,'Missing SHEET_ID secret.',503);const url=`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(env.SHEET_ID)}/values:batchUpdate`;const r=await boundedFetch(url,{method:'POST',headers:{Authorization:'Bearer '+await googleToken(env),'Content-Type':'application/json'},body:JSON.stringify({valueInputOption:'RAW',data})});if(!r.ok)throw Object.assign(new Error('Could not save changes to Google Sheet.'),{status:502});return r.json();}
async function allRows(env){const result=await sheets(env,"'Transactions'!A2:Q",{query:{valueRenderOption:'FORMATTED_VALUE',dateTimeRenderOption:'FORMATTED_STRING'}});return result.values||[]; /* Preserve physical row positions, including blank rows. */}
async function budgets(env){try{const r=await sheets(env,"'_YasarPaySettings'!A2:B");return r.values||[];}catch(e){if(e.message.includes('Unable to parse range')||e.message.includes('not found'))return [];throw e;}}
async function getBudget(env,month){const list=await budgets(env);return Number((list.find(x=>x[0]===month)||[])[1]||0)||0;}
function validForm(p,categories=CATEGORIES){assert(p&&typeof p==='object'&&!Array.isArray(p),'Invalid transaction.');const date=onlyDateOrThrow(p.date),amount=Number(p.amount);assert(Number.isFinite(amount)&&amount>0&&amount<1e9,'Amount must be positive.');const merchant=safe(p.merchant,100);assert(merchant,'Merchant required.');for(const [value,choices,label] of [[p.type,['Debit','Credit'],'type'],[p.direction,DIRECTIONS,'direction'],[p.category,categories,'category'],[p.accountType,ACCOUNTS,'account'],[p.mode,MODES,'mode']])assert(choices.includes(value),'Invalid '+label);return {date,amount,merchant,type:p.type,direction:p.direction,category:p.category,accountType:p.accountType,mode:p.mode,card:/^\d{4}$/.test(String(p.card||''))?String(p.card):'',notes:safe(p.notes,300)};}
function isoNow(){return new Date().toISOString();}
async function saveTx(env,p){const v=validForm(p,await categoryChoices(env)),rows=await allRows(env),idx=p.id?rows.findIndex(r=>String(r[0])===String(p.id)):-1;assert(!p.id||idx!==-1,'Transaction no longer exists. Refresh and retry.',404);if(idx<0){const id='manual_'+crypto.randomUUID();await append(env,"'Transactions'!A:Q",[[id,v.date,v.type,v.amount,v.merchant,v.category,'','','Manual entry',isoNow(),v.accountType,v.direction,v.card,v.mode,false,v.notes,isoNow()]]);return {ok:true,id};}const current=rows[idx];const rowNum=idx+2;const updated=[String(current[0]),v.date,v.type,v.amount,v.merchant,v.category,String(current[6]||''),String(current[7]||''),String(current[8]||''),String(current[9]||''),v.accountType,v.direction,v.card,v.mode,asBool(current[14]),v.notes,isoNow()];await batch(env,[{range:`'Transactions'!A${rowNum}:Q${rowNum}`,values:[updated]}]);return {ok:true,id:p.id};}
async function updateTrash(env,ids,deleted){assert(Array.isArray(ids)&&ids.length>0&&ids.length<=500,'Select 1–500 transactions.');assert(typeof deleted==='boolean','Invalid action.');const unique=new Set(ids);assert(unique.size===ids.length&&ids.every(x=>typeof x==='string'&&x.length>0&&x.length<151),'Invalid transaction selection.');const rows=await allRows(env);const byId=new Map(rows.map((r,i)=>[String(r[0]),{row:r,index:i}]));for(const id of unique)assert(byId.has(id),'One or more transactions not found. Refresh.',409);const changes=[];for(const id of unique){const {row,index}=byId.get(id);if(asBool(row[14])===deleted)continue;changes.push({range:`'Transactions'!O${index+2}`,values:[[deleted]]},{range:`'Transactions'!Q${index+2}`,values:[[isoNow()]]});}if(changes.length)await batch(env,changes);return {ok:true,changed:changes.length/2,requested:unique.size};}
async function updateCategories(env,ids,category){
 assert(Array.isArray(ids)&&ids.length>0&&ids.length<=500,'Select 1–500 transactions.');
 const unique=new Set(ids);assert(unique.size===ids.length&&ids.every(id=>typeof id==='string'&&id.length>0&&id.length<151),'Invalid transaction selection.');
 const choices=await categoryChoices(env);assert(choices.includes(category),'Choose an existing category.');
 const rows=await allRows(env),byId=new Map();rows.forEach((row,index)=>{const id=String(row[0]||'');if(unique.has(id)){assert(!byId.has(id),'Duplicate transaction ID. Check the ledger before editing.',409);byId.set(id,{row,index});}});
 for(const id of unique){assert(byId.has(id),'A selected transaction no longer exists. Refresh.',409);assert(!asBool(byId.get(id).row[14]),'Restore trashed transactions before changing their category.',409);}
 const changes=[],stamp=isoNow();for(const id of unique){const {row,index}=byId.get(id);if(row[5]===category)continue;changes.push({range:`'Transactions'!F${index+2}`,values:[[category]]},{range:`'Transactions'!Q${index+2}`,values:[[stamp]]});}
 if(changes.length)await batch(env,changes);return {ok:true,changed:changes.length/2,requested:ids.length};
}
async function saveBudget(env,month,value){assert(monthValid(month),'Invalid month.');const n=Number(value);assert(Number.isFinite(n)&&n>=0&&n<1e9,'Invalid budget.');await ensurePlannerStorage(env);const r=await budgets(env);const idx=r.findIndex(x=>x[0]===month),row=idx>=0?idx+2:r.length+2;await batch(env,[{range:`'_YasarPaySettings'!A${row}:B${row}`,values:[[month,n]]}]);return {ok:true};}

// Planner records are kept separately from the Gmail-owned Transactions tab.
const PLANNER_TAB='_YasarPayPlanner';
function validName(value,label='Name',max=60){const s=String(value??'').trim().replace(/\s+/g,' ');assert(s.length>0&&s.length<=max,label+' must be 1–'+max+' characters.');assert(!/^[=+@-]|[\x00-\x1f]/.test(s),'Use a plain-text '+label.toLowerCase()+'.');return s;}
function amountValue(value,label,positive=false){const n=Number(value);assert(Number.isFinite(n)&&n>=(positive?0.01:0)&&n<=1e8,label+' must be '+(positive?'positive':'zero or more')+' and at most ₹10 crore.');assert(Math.abs(n*100-Math.round(n*100))<0.0001,label+' can have at most two decimal places.');return Math.round(n*100)/100;}
function validGoal(p){return {name:validName(p.name),target:amountValue(p.target,'Target',true),saved:amountValue(p.saved??0,'Saved amount'),deadline:onlyDateOrThrow(p.deadline),monthly:amountValue(p.monthly??0,'Monthly plan'),notes:safe(p.notes,300),archived:!!p.archived};}
function validEmi(p){const months=Number(p.months),paid=Number(p.paid);assert(Number.isInteger(months)&&months>=1&&months<=600,'Tenure must be 1–600 months.');assert(Number.isInteger(paid)&&paid>=0&&paid<=months,'Paid instalments must be between 0 and the total tenure.');return {name:validName(p.name),loanAmount:p.loanAmount===undefined||p.loanAmount===null||p.loanAmount===''?null:amountValue(p.loanAmount,'Total loan amount',true),monthly:amountValue(p.monthly,'Monthly EMI',true),months,paid,firstDue:onlyDateOrThrow(p.firstDue),notes:safe(p.notes,300),archived:!!p.archived};}
function addMonths(date,count){const d=new Date(onlyDateOrThrow(date)+'T00:00:00Z');const day=d.getUTCDate();d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()+count);const last=new Date(Date.UTC(d.getUTCFullYear(),d.getUTCMonth()+1,0)).getUTCDate();d.setUTCDate(Math.min(day,last));return d.toISOString().slice(0,10);}
function emiProjection(p){const remainingMonths=p.months-p.paid,cents=Math.round(p.monthly*100);return {remainingMonths,totalScheduled:cents*p.months/100,paidScheduled:cents*p.paid/100,remainingScheduled:cents*remainingMonths/100,nextDue:remainingMonths?addMonths(p.firstDue,p.paid):null,lastDue:addMonths(p.firstDue,p.months-1),progress:p.paid/p.months*100};}
function goalProjection(p,today=new Date().toLocaleDateString('en-CA',{timeZone:'Asia/Kolkata'})){const remaining=Math.max(0,Math.round((p.target-p.saved)*100)/100),a=onlyDateOrThrow(today),b=onlyDateOrThrow(p.deadline);const months=Math.max(1,(Number(b.slice(0,4))-Number(a.slice(0,4)))*12+Number(b.slice(5,7))-Number(a.slice(5,7))+1);return {remaining,months,requiredMonthly:Math.ceil(remaining/months*100)/100,progress:Math.min(100,p.saved/p.target*100),overdue:remaining>0&&b<a};}
async function sheetMetadata(env){assert(env.SHEET_ID,'Missing SHEET_ID secret.',503);const r=await boundedFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(env.SHEET_ID)}?fields=sheets(properties(sheetId,title))`,{headers:{Authorization:'Bearer '+await googleToken(env)}});assert(r.ok,'Could not inspect planner storage.',502);return r.json();}
async function ensurePlannerStorage(env){const meta=await sheetMetadata(env),names=new Set((meta.sheets||[]).map(s=>s.properties.title));const missing=[PLANNER_TAB,'_YasarPaySettings'].filter(t=>!names.has(t));if(missing.length){const r=await boundedFetch(`https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(env.SHEET_ID)}:batchUpdate`,{method:'POST',headers:{Authorization:'Bearer '+await googleToken(env),'Content-Type':'application/json'},body:JSON.stringify({requests:missing.map(title=>({addSheet:{properties:{title,gridProperties:{rowCount:1000,columnCount:4,frozenRowCount:1}}}}))})});if(!r.ok){const again=await sheetMetadata(env);assert(missing.every(t=>again.sheets?.some(s=>s.properties.title===t)),'Could not create private planner tabs.',502);}const headers=missing.map(t=>({range:`'${t}'!A1:${t===PLANNER_TAB?'D':'B'}1`,values:[t===PLANNER_TAB?['Kind','ID','JSON','UpdatedAt']:['Month','Budget']]}));await batch(env,headers);}}
async function plannerRows(env){try{const r=await sheets(env,`'${PLANNER_TAB}'!A2:D`,{query:{valueRenderOption:'UNFORMATTED_VALUE'}});return (r.values||[]).map((row,index)=>{if(!row[0])return null;let record;try{record=JSON.parse(row[2]);}catch{throw Object.assign(new Error('A planner record is unreadable. Check the private planner tab.'),{status:502});}return {kind:row[0],id:String(row[1]),...record,updatedAt:String(row[3]||''),row:index+2};}).filter(Boolean);}catch(e){if(e.message.includes('Unable to parse range'))return [];throw e;}}
async function categoryChoices(env){const rows=await plannerRows(env);return [...new Set([...CATEGORIES,...rows.filter(r=>r.kind==='category').map(r=>r.name)])];}
async function plannerList(env){const rows=await plannerRows(env);return {wallet:rows.find(r=>r.kind==='wallet')?{balance:rows.find(r=>r.kind==='wallet').balance,updatedAt:rows.find(r=>r.kind==='wallet').updatedAt}:null,movements:rows.filter(r=>r.kind==='movement').slice(-30).reverse().map(({row,beforeTarget,...r})=>r),categories:rows.filter(r=>r.kind==='category').map(({row,...r})=>r),goals:rows.filter(r=>r.kind==='goal').map(({row,...r})=>({...r,...goalProjection(r)})),emis:rows.filter(r=>r.kind==='emi').map(({row,...r})=>({...r,...emiProjection(r)}))};}
async function savePlanner(env,p){assert(p&&['category','goal','emi'].includes(p.kind),'Invalid planner type.');await ensurePlannerStorage(env);const rows=await plannerRows(env);const old=p.id?rows.find(r=>r.id===p.id&&r.kind===p.kind):null;assert(!p.id||old,'Planner record not found. Refresh and retry.',404);if(old)assert(p.updatedAt===old.updatedAt,'This plan changed on another screen. Refresh before saving.',409);let record;
 if(p.kind==='category'){assert(!p.id,'Category names cannot be changed after creation.');const name=validName(p.name,'Category',40);assert(![...CATEGORIES,...rows.filter(r=>r.kind==='category').map(r=>r.name)].some(s=>s.toLowerCase()===name.toLowerCase()),'That category already exists.',409);assert(rows.filter(r=>r.kind==='category').length<100,'You can create up to 100 custom categories.');record={name};}
 else if(p.action==='contribute'){assert(old&&p.kind==='goal','Choose an existing savings goal.');record=validGoal({...old,saved:Math.round((old.saved+amountValue(p.amount,'Contribution',true))*100)/100});}
 else if(p.action==='pay'){assert(old&&p.kind==='emi','Choose an existing EMI.');assert(old.paid<old.months,'This EMI is already complete.');record=validEmi({...old,paid:old.paid+1});}
 else record=p.kind==='goal'?validGoal(p):validEmi({...p,loanAmount:p.loanAmount===undefined?old?.loanAmount:p.loanAmount});
 assert(old||rows.filter(r=>r.kind===p.kind).length<100,'You can keep up to 100 records of each type.');const id=old?.id||crypto.randomUUID(),values=[[p.kind,id,JSON.stringify(record),isoNow()]];if(old)await batch(env,[{range:`'${PLANNER_TAB}'!A${old.row}:D${old.row}`,values}]);else await append(env,`'${PLANNER_TAB}'!A:D`,values);return {ok:true,id};}


function fundTransition(balance,action,value,target=null){const amount=amountValue(value,'Amount',true),cents=Math.round(amount*100),current=Math.round(balance*100);let next=current,updatedTarget=null;
 if(action==='topup')next+=cents;
 else if(action==='remove')next-=cents;
 else if(action==='allocate'){assert(target&&!target.archived,'Choose an active savings or EMI plan.');next-=cents;if(target.kind==='goal')updatedTarget=validGoal({...target,saved:(Math.round(target.saved*100)+cents)/100});else{assert(target.kind==='emi'&&target.paid<target.months,'Choose an unpaid EMI.');assert(cents===Math.round(target.monthly*100),'Allocate exactly one monthly EMI: ₹'+target.monthly);updatedTarget=validEmi({...target,paid:target.paid+1});}}
 else if(action==='release'){assert(target?.kind==='goal'&&!target.archived,'Choose an active savings goal.');assert(cents<=Math.round(target.saved*100),'This goal does not have that much saved.');next+=cents;updatedTarget=validGoal({...target,saved:(Math.round(target.saved*100)-cents)/100});}
 else assert(false,'Invalid balance action.');assert(next>=0,'Not enough available balance. Add funds or choose a smaller amount.');return {balance:amountValue(next/100,'Balance'),target:updatedTarget,amount};}
async function saveFunds(env,p){assert(p&&['init','topup','remove','allocate','release','undo'].includes(p.action),'Invalid balance action.');assert(typeof p.operationId==='string'&&/^[a-zA-Z0-9-]{16,80}$/.test(p.operationId),'Invalid operation identifier.');await ensurePlannerStorage(env);const rows=await plannerRows(env);if(rows.some(r=>r.kind==='movement'&&r.id===p.operationId))return {ok:true,alreadySaved:true};const wallet=rows.find(r=>r.kind==='wallet');assert(p.action==='init'?!wallet:!!wallet,p.action==='init'?'Balance is already set. Refresh.':'Set your starting available balance first.',409);if(wallet)assert(p.walletUpdatedAt===wallet.updatedAt,'Your balance changed on another screen. Refresh before transferring.',409);
 const nextRow=Math.max(1,...rows.map(r=>r.row))+1,version=isoNow()+'_'+crypto.randomUUID(),write=[],note=safe(p.note,160);let balance,amount,updatedTarget,target,label,beforeTarget=null;
 if(p.action==='init'){balance=amountValue(p.amount,'Opening balance');amount=balance;label='Starting available balance';}
 else if(p.action==='undo'){const moves=rows.filter(r=>r.kind==='movement'),last=moves[moves.length-1];assert(last&&['allocate','release'].includes(last.action)&&last.id===p.movementId,'Only the most recent plan transfer can be undone.',409);target=rows.find(r=>r.id===last.targetId&&r.kind===last.targetKind);assert(target&&target.updatedAt===last.targetVersion,'That plan has changed. Correct it manually instead of undoing this move.',409);balance=last.beforeBalance;updatedTarget=last.beforeTarget;amount=last.amount;label='Undo: '+last.label;}
 else{target=['allocate','release'].includes(p.action)?rows.find(r=>r.id===p.targetId&&['goal','emi'].includes(r.kind)):null;if(target)assert(p.targetUpdatedAt===target.updatedAt,'This plan changed. Refresh before transferring.',409);const result=fundTransition(wallet.balance,p.action,p.amount,target);balance=result.balance;amount=result.amount;updatedTarget=result.target;label=p.action==='topup'?'Funds added':p.action==='remove'?'Balance adjustment':p.action==='release'?'From savings: '+target.name:'To '+(target.kind==='goal'?'savings: ':'EMI: ')+target.name;if(updatedTarget){const {id,kind,row,updatedAt,remaining,...record}=target;beforeTarget=target.kind==='goal'?validGoal(record):validEmi(record);}}
 if(updatedTarget)write.push({range:`'${PLANNER_TAB}'!A${target.row}:D${target.row}`,values:[[target.kind,target.id,JSON.stringify(updatedTarget),version]]});
 const walletRow=wallet?.row||nextRow,movementRow=wallet?nextRow:nextRow+1;write.push({range:`'${PLANNER_TAB}'!A${walletRow}:D${walletRow}`,values:[['wallet',wallet?.id||'available-balance',JSON.stringify({balance}),version]]});
 const event={action:p.action,amount,label,note,balanceAfter:balance,beforeBalance:wallet?.balance||0,targetId:target?.id||'',targetKind:target?.kind||'',targetVersion:updatedTarget?version:'',beforeTarget,createdAt:isoNow()};write.push({range:`'${PLANNER_TAB}'!A${movementRow}:D${movementRow}`,values:[['movement',p.operationId,JSON.stringify(event),version]]});await batch(env,write);return {ok:true,balance};}

// Flags live outside the Gmail-owned ledger so later imports preserve the user's choice.
async function withExclusions(env,raw,records=null){const flags=new Map((records||await plannerRows(env)).filter(r=>r.kind==='tx_exclusion').map(r=>[r.id,!!r.excluded]));return raw.map(row=>Object.assign([...row],{_excluded:flags.get(String(row[0]))||false}));}
async function setExcluded(env,ids,excluded){
 assert(Array.isArray(ids)&&ids.length>0&&ids.length<=500,'Select 1–500 transactions.');assert(typeof excluded==='boolean','Invalid exclusion value.');const unique=new Set(ids);assert(unique.size===ids.length&&ids.every(id=>typeof id==='string'&&id.length>0&&id.length<=150),'Invalid transaction selection.');
 const raw=await allRows(env),byId=new Map();for(const row of raw){if(unique.has(String(row[0]))){assert(!byId.has(String(row[0])),'Duplicate transaction IDs. Check the ledger.',409);byId.set(String(row[0]),row);}}
 for(const id of ids){assert(byId.has(id),'A selected transaction is missing. Refresh.',409);assert(!asBool(byId.get(id)[14]),'Restore trashed transactions first.',409);}
 await ensurePlannerStorage(env);const records=await plannerRows(env),flags=new Map(records.filter(r=>r.kind==='tx_exclusion').map(r=>[r.id,r]));let next=Math.max(1,...records.map(r=>r.row))+1;const updates=[],stamp=isoNow();
 for(const id of ids){const old=flags.get(id);if(!!old?.excluded===excluded)continue;const row=old?.row||next++;updates.push({range:`'${PLANNER_TAB}'!A${row}:D${row}`,values:[['tx_exclusion',id,JSON.stringify({excluded}),stamp]]});}
 if(updates.length)await batch(env,updates);return {ok:true,changed:updates.length};
}
function recipientHistory(raw,id){
 const rows=raw.map(normalizeRecord),selected=rows.find(r=>r.id===id);assert(selected,'Transaction not found.',404);
 const eligible=r=>!r.deleted&&r.accountType==='Bank'&&['Debit','Credit'].includes(r.type)&&r.mode!=='Bill Payment';
 if(!eligible({...selected,deleted:false}))return {available:false,message:'Person history is available for bank transactions other than bill payments.'};
 const key=s=>String(s||'').normalize('NFKC').trim().toLocaleLowerCase('en-IN').replace(/^(mr|mrs|ms|miss)\.?\s+/,'').replace(/\s+/g,' ');const name=key(selected.merchant);
 if(name.length<2||['unknown','transfer','upi','bank transfer','payment','debit'].includes(name))return {available:false,message:'This entry needs a specific person name to match history.'};
 const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
 const matched=rows.filter(r=>eligible(r)&&key(r.merchant)===name&&r.date&&r.date<=today).sort((a,b)=>b.date.localeCompare(a.date)||b.id.localeCompare(a.id));
 const sent=matched.filter(r=>r.type==='Debit'),received=matched.filter(r=>r.type==='Credit'),sum=rs=>rs.reduce((n,r)=>n+Math.round(r.amount*100),0)/100;
 const prior=sent.filter(r=>r.id!==id&&r.date<selected.date&&['Expense','Transfer'].includes(r.direction)),sameDay=sent.filter(r=>r.id!==id&&r.date===selected.date);
 return {available:true,recipient:selected.merchant,selectedDate:selected.date,asOf:today,sentTotal:sum(sent),receivedTotal:sum(received),sentCount:sent.length,receivedCount:received.length,totalCount:matched.length,earlierTotal:sum(prior),earlierCount:prior.length,sameDayCount:sameDay.length,transactions:matched,note:'All saved dates through today, including this transaction and same-day entries. Matches the displayed name (ignoring titles and case), not verified account ownership. Not calculated entries remain in history; Trash and card bill payments are omitted.'};
}
function searchTransactions(raw,query){
 const clean=s=>String(s||'').normalize('NFKC').toLocaleLowerCase('en-IN').replace(/\s+/g,' ').trim();
 const q=clean(query);assert(q.length<=100,'Use at most 100 search characters.');const parts=q.split('*').map(x=>x.trim()).filter(Boolean);assert(parts.join('').length>=2,'Enter at least two letters or numbers.');
 const rows=raw.map(normalizeRecord).filter(r=>{const hay=clean([r.merchant,r.category,r.amount,r.notes,r.mode,r.accountType,r.date,r.reference].join(' '));let pos=0;for(const part of parts){const i=hay.indexOf(part,pos);if(i<0)return false;pos=i+part.length;}return true;}).sort((a,b)=>b.date.localeCompare(a.date)||b.id.localeCompare(a.id));
 return {rows,query:q,scope:'all-dates',count:rows.length};
}
export {searchTransactions};
async function routeApi(request,env,path,url){
 const method=request.method, read=async()=>{assert(Number(request.headers.get('Content-Length')||0)<100000,'Request too large.',413);const raw=await request.text();assert(raw.length<100000,'Request too large.',413);try{return JSON.parse(raw);}catch{throw Object.assign(new Error('Invalid JSON body.'),{status:400});}};
 if(path==='/api/search'&&method==='GET')return json(searchTransactions(await withExclusions(env,await allRows(env)),url.searchParams.get('q')));
 if(path==='/api/excluded'&&method==='POST'){const b=await read();return json(await setExcluded(env,b.ids,b.excluded));}
 if(path==='/api/recipient'&&method==='GET')return json(recipientHistory(await withExclusions(env,await allRows(env)),url.searchParams.get('id')));
 if(path==='/api/funds'&&method==='POST')return json(await saveFunds(env,await read()));
 if(path==='/api/planner'&&method==='GET')return json(await plannerList(env));
 if(path==='/api/planner'&&method==='POST')return json(await savePlanner(env,await read()));
 if(path==='/api/dashboard'&&method==='GET'){
  const from=onlyDateOrThrow(url.searchParams.get('from')),to=onlyDateOrThrow(url.searchParams.get('to'));
  assert(from<=to,'Invalid date range.');
  assert(env.SHEET_ID,'Missing SHEET_ID secret.',503);await googleToken(env);
  const [raw,budget,records]=await Promise.all([allRows(env),getBudget(env,from.slice(0,7)),plannerRows(env)]);
  const out=summarize(await withExclusions(env,raw,records),{from,to},budget);
  out.categoriesAllowed=[...new Set([...CATEGORIES,...records.filter(r=>r.kind==='category').map(r=>r.name),...raw.map(r=>r[5]).filter(Boolean)])];
  out.lastSync='';out.historyCheckpoint='';out.sheetUrl=`https://docs.google.com/spreadsheets/d/${encodeURIComponent(env.SHEET_ID)}/edit`;
  out.syncNote='Gmail scanning continues through your existing Google Apps Script trigger, not this dashboard.';
  return json(out);
 }
 if(path==='/api/transaction'&&method==='POST')return json(await saveTx(env,await read()));
 if(path==='/api/categories/bulk'&&method==='POST'){const body=await read();return json(await updateCategories(env,body.ids,body.category));}
 if(path==='/api/trash'&&method==='POST'){const body=await read();return json(await updateTrash(env,body.ids,body.deleted));}
 if(path==='/api/budget'&&method==='POST'){const body=await read();return json(await saveBudget(env,body.month,body.value));}
 if(path==='/api/status'&&method==='GET')return json({ok:true,sync:'Existing Apps Script runs Gmail scanning on its scheduled trigger.'});
 return json({error:'Not found'},404);
}
export default {async fetch(request,env){
 try{
  if(!await authorised(request,env))return json({error:'Access denied. Configure Cloudflare Access for this Worker and sign in with the approved account.'},403);
  const url=new URL(request.url);
  if(url.pathname.startsWith('/api/')){if(request.method==='POST'){const origin=request.headers.get('Origin');if(origin&&origin!==url.origin)return json({error:'Request origin not allowed'},403);const type=request.headers.get('Content-Type')||'';if(!type.toLowerCase().includes('application/json'))return json({error:'JSON required'},415);}return await routeApi(request,env,url.pathname,url);}
  const r=await env.ASSETS.fetch(request);const h=new Headers(r.headers);h.set('Cache-Control',url.pathname==='/'||url.pathname.endsWith('.html')?'private, no-store':'private, max-age=3600');h.set('X-Robots-Tag','noindex, nofollow');h.set('X-Content-Type-Options','nosniff');h.set('Referrer-Policy','no-referrer');h.set('Content-Security-Policy',"default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");return new Response(r.body,{status:r.status,statusText:r.statusText,headers:h});
 }catch(e){return json({error:e.message||'Server error'},e.status||500);}
}};
export {isoDate,normalizeRecord,summarize,validForm,validGoal,validEmi,emiProjection,goalProjection,addMonths,fundTransition};

export {recipientHistory};

async function boundedFetch(url,options={}){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);try{return await fetch(url,{...options,signal:controller.signal});}catch(e){if(e.name==='AbortError')throw Object.assign(new Error('Google connection timed out. Please retry.'),{status:504});throw e;}finally{clearTimeout(timer);}}
