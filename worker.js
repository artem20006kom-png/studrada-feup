
const enc=new TextEncoder(), dec=new TextDecoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const secretOk=e=>typeof e.ADMIN_ACCESS_KEY==='string'&&e.ADMIN_ACCESS_KEY.length>=24;
const key=async e=>crypto.subtle.importKey('raw',enc.encode(e.ADMIN_ACCESS_KEY),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
const sign=async(e,s)=>hex(await crypto.subtle.sign('HMAC',await key(e),enc.encode(s)));
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const cookie=(req,n)=>(req.headers.get('Cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(n+'='))?.slice(n.length+1)||'';
const setCookie=(n,v,age)=>n+'='+v+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
const reply=(data,status=200,cookies=[])=>{const h=new Headers({'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'});for(const c of cookies)h.append('Set-Cookie',c);return new Response(JSON.stringify(data),{status,headers:h})};
const fail=(message,status=400)=>reply({error:message},status);
async function isAdmin(req,e){if(!secretOk(e))return false;const token=cookie(req,'feup_admin');const [exp,nonce,sig,...extra]=token.split('.');if(extra.length||!(/^\d{10}$/.test(exp||''))||!(/^[a-f0-9]{64}$/.test(nonce||''))||!(/^[a-f0-9]{64}$/.test(sig||''))||Number(exp)<Date.now()/1000)return false;return equal(sig,await sign(e,'admin-v1:'+exp+'.'+nonce))}
async function issueAdmin(e){const val=Math.floor(Date.now()/1000+43200)+'.'+random();return setCookie('feup_admin',val+'.'+await sign(e,'admin-v1:'+val),43200)}
const schema=[
'CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL, deadline TEXT NOT NULL)',
"INSERT OR IGNORE INTO settings (id,phase,deadline) VALUES (1,'preview','2026-12-17T21:59:00Z')",
'CREATE TABLE IF NOT EXISTS applications (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, payload TEXT NOT NULL, created TEXT NOT NULL, test INTEGER NOT NULL DEFAULT 0, assignment TEXT NOT NULL DEFAULT "", note TEXT NOT NULL DEFAULT "")',
'CREATE TABLE IF NOT EXISTS feedback (id TEXT PRIMARY KEY, payload TEXT NOT NULL, created TEXT NOT NULL, test INTEGER NOT NULL DEFAULT 0, reviewed INTEGER NOT NULL DEFAULT 0)'
];
async function init(db){await db.batch(schema.map(s=>db.prepare(s)))}
const setting=async db=>await db.prepare('SELECT phase, deadline FROM settings WHERE id=1').first();
function effective(s){return s.phase==='meeting'&&Date.now()>=Date.parse(s.deadline)?'closed':s.phase}
async function body(req){if(!req.headers.get('content-type')?.startsWith('application/json'))throw Error('invalid');const rd=req.body?.getReader();if(!rd)throw Error('invalid');let n=0,parts=[];while(true){const {done,value}=await rd.read();if(done)break;n+=value.byteLength;if(n>96000){await rd.cancel();throw Error('size')}parts.push(value)}const buf=new Uint8Array(n);let pos=0;for(const p of parts){buf.set(p,pos);pos+=p.length}const v=JSON.parse(dec.decode(buf));if(!v||typeof v!=='object'||Array.isArray(v))throw Error('invalid');return v}
const clean=(v,n=2000)=>typeof v==='string'?v.trim().slice(0,n):'';
const dirs=['deputy','secretary','smm','events','comms','active'];
const caseIds=['head',...dirs];
function application(b){const p={surname:clean(b.surname,100),name:clean(b.name,100),patronymic:clean(b.patronymic,100),group:clean(b.group,50),format:clean(b.format,25),main:clean(b.main,20),additional:Array.isArray(b.additional)?[...new Set(b.additional.filter(x=>dirs.includes(x)&&x!==b.main))]:[],motivation:clean(b.motivation),contribution:clean(b.contribution),development:clean(b.development),idea:clean(b.idea),availability:clean(b.availability,40),experience:clean(b.experience),cases:{}};if(!p.surname||!p.name||!p.patronymic||!p.group||!['council','active','undecided'].includes(p.format)||!p.motivation||b.privacy!==true)return null;if(p.format==='council'&&!dirs.filter(x=>x!=='active').includes(p.main))return null;if(p.main&&!dirs.includes(p.main))return null;if(b.shareCases===true&&b.cases&&typeof b.cases==='object')for(const id of caseIds)for(let i=0;i<3;i++){const k=id+'-'+i;const val=clean(b.cases[k],1200);if(val)p.cases[k]=val}return p}
async function student(req,db){const t=cookie(req,'feup_student');if(!/^[a-f0-9]{64}$/.test(t))return null;return await db.prepare('SELECT id,payload,created,test,assignment FROM applications WHERE token_hash=?').bind(await digest(t)).first()}
const publicApp=r=>r?{id:r.id,...JSON.parse(r.payload),created:r.created,test:!!r.test,assignment:r.assignment}:null;
export default {async fetch(req,env){const url=new URL(req.url),p=url.pathname;if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);
try{
const admin=await isAdmin(req,env);
if(req.method!=='GET'&&req.method!=='POST')return fail('Метод недоступний.',405);
if(req.method==='POST'&&req.headers.get('origin')!==url.origin)return fail('Запит з іншого сайту заборонено.',403);
let b={};if(req.method==='POST'){try{b=await body(req)}catch{return fail('Некоректний або завеликий запит.',400)}}
if(p==='/api/admin/login'&&req.method==='POST'){if(!secretOk(env))return fail('Адміністратор ще не налаштований.',503);const given=clean(b.key,512);if(!equal(await digest(given),await digest(env.ADMIN_ACCESS_KEY)))return fail('Неправильний ключ доступу.',401);return reply({ok:true,admin:true},200,[await issueAdmin(env)])}
if(p==='/api/admin/logout'&&req.method==='POST')return reply({ok:true},200,[setCookie('feup_admin','',0)]);
if(p==='/api/state'&&req.method==='GET'){if(!env.DB)return reply({phase:'preview',admin,ready:false,deadline:'2026-12-17T21:59:00Z'});await init(env.DB);const s=await setting(env.DB);return reply({phase:effective(s),admin,ready:secretOk(env),deadline:s.deadline})}
if(p.startsWith('/api/admin/')&&!admin)return fail('Потрібен адміністративний доступ.',401);
if(!env.DB||!secretOk(env))return fail('Серверне збереження ще не налаштоване.',503);
const db=env.DB;await init(db);const s=await setting(db),phase=effective(s),test=admin;
if(p==='/api/apply'&&req.method==='POST'){if(phase!=='meeting'&&!admin)return fail('Анкетування закрите.',403);const data=application(b);if(!data)return fail('Заповни обов’язкові поля та підтверди умови.',400);const token=random(),id=crypto.randomUUID();await db.prepare('INSERT INTO applications(id,token_hash,payload,created,test) VALUES(?,?,?,?,?)').bind(id,await digest(token),JSON.stringify(data),new Date().toISOString(),test?1:0).run();return reply({ok:true,code:token,test},201,[setCookie('feup_student',token,2592000)])}
if(p==='/api/profile/login'&&req.method==='POST'){const token=clean(b.code,64).toLowerCase();if(!/^[a-f0-9]{64}$/.test(token))return fail('Невірний код.',401);const r=await db.prepare('SELECT id FROM applications WHERE token_hash=?').bind(await digest(token)).first();if(!r)return fail('Невірний код.',401);return reply({ok:true},200,[setCookie('feup_student',token,2592000)])}
if(p==='/api/profile/logout'&&req.method==='POST')return reply({ok:true},200,[setCookie('feup_student','',0)]);
if(p==='/api/profile'&&req.method==='GET'){const r=await student(req,db);return r?reply({profile:publicApp(r)}):fail('Увійди за персональним кодом.',401)}
if(p==='/api/feedback'&&req.method==='POST'){if(phase==='preview'&&!admin)return fail('Зворотний зв’язок ще закрито.',403);const data={kind:clean(b.kind,30),clarity:clean(b.clarity,40),liked:clean(b.liked),concerns:clean(b.concerns),ideas:clean(b.ideas),contact:b.anonymous===false?clean(b.contact,200):''};if(!['meeting','voice'].includes(data.kind)||!data.liked&&!data.concerns&&!data.ideas&&!data.clarity||b.privacy!==true)return fail('Заповни відгук і підтверди умови.');await db.prepare('INSERT INTO feedback(id,payload,created,test) VALUES(?,?,?,?)').bind(crypto.randomUUID(),JSON.stringify(data),new Date().toISOString(),test?1:0).run();return reply({ok:true},201)}
if(p==='/api/admin/data'&&req.method==='GET'){const [a,f]=await Promise.all([db.prepare('SELECT id,payload,created,test,assignment,note FROM applications ORDER BY created DESC LIMIT 1000').all(),db.prepare('SELECT id,payload,created,test,reviewed FROM feedback ORDER BY created DESC LIMIT 1000').all()]);return reply({applications:a.results.map(r=>({...publicApp(r),note:r.note})),feedback:f.results.map(r=>({...JSON.parse(r.payload),id:r.id,created:r.created,test:!!r.test,reviewed:!!r.reviewed})),phase,deadline:s.deadline})}
if(p==='/api/admin/settings'&&req.method==='POST'){const deadline=clean(b.deadline,40);if(!['preview','meeting','closed'].includes(b.phase)||!Number.isFinite(Date.parse(deadline)))return fail('Некоректні налаштування.');await db.prepare('UPDATE settings SET phase=?,deadline=? WHERE id=1').bind(b.phase,new Date(deadline).toISOString()).run();return reply({ok:true})}
if(p==='/api/admin/assign'&&req.method==='POST'){const ass=clean(b.assignment,40);if(ass&&!['undecided',...dirs].includes(ass))return fail('Невідомий напрям.');await db.prepare('UPDATE applications SET assignment=?,note=? WHERE id=?').bind(ass,clean(b.note),clean(b.id,40)).run();return reply({ok:true})}
if(p==='/api/admin/review'&&req.method==='POST'){await db.prepare('UPDATE feedback SET reviewed=? WHERE id=?').bind(b.reviewed?1:0,clean(b.id,40)).run();return reply({ok:true})}
if(p==='/api/admin/clear-tests'&&req.method==='POST'){await db.batch([db.prepare('DELETE FROM applications WHERE test=1'),db.prepare('DELETE FROM feedback WHERE test=1')]);return reply({ok:true})}
return fail('Не знайдено.',404);
}catch{return fail('Серверна помилка. Перевір налаштування бази та повтори.',503)}
}};
