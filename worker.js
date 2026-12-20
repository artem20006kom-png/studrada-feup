import { experienceCases, localProblems } from './training-content.js';

const enc=new TextEncoder(), dec=new TextDecoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const accessKey=(e,r)=>r==='developer'?e.DEVELOPER_ACCESS_KEY:e.ADMIN_ACCESS_KEY;
const secretOk=(e,r='admin')=>typeof accessKey(e,r)==='string'&&accessKey(e,r).length>=32;
const distinct=e=>!(secretOk(e,'admin')&&secretOk(e,'developer')&&e.ADMIN_ACCESS_KEY===e.DEVELOPER_ACCESS_KEY);
const key=async(e,r)=>crypto.subtle.importKey('raw',enc.encode(accessKey(e,r)),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
const sign=async(e,r,s)=>hex(await crypto.subtle.sign('HMAC',await key(e,r),enc.encode(s)));
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const cookie=(req,n)=>(req.headers.get('Cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(n+'='))?.slice(n.length+1)||'';
const setCookie=(n,v,age)=>n+'='+v+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
const reply=(data,status=200,cookies=[])=>{const h=new Headers({'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'});for(const c of cookies)h.append('Set-Cookie',c);return new Response(JSON.stringify(data),{status,headers:h})};
const fail=(message,status=400)=>reply({error:message},status);
const STAFF_AGE=43200, DEVICE_AGE=34560000, STUDENT_AGE=2592000;
function normalizeGroup(v){return typeof v==='string'?v.normalize('NFKC').trim().replace(/[‐‑‒–—−]/g,'-'):''}
function validGroup(v){return /^\d{3}-[A-Za-zА-Яа-яІіЇїЄєҐґ]{1,46}$/.test(normalizeGroup(v))}
const identityFields=['surname','name','patronymic','group'];
function identity(b){if(!validGroup(b.group))return null;const vals=identityFields.map(k=>k==='group'?normalizeGroup(b.group).toLocaleLowerCase('uk-UA'):typeof b[k]==='string'?b[k].normalize('NFKC').trim().replace(/\s+/g,' ').replace(/[’ʼ‘]/g,"'").toLocaleLowerCase('uk-UA'):'');return vals.every((v,i)=>v.length>0&&v.length<=(i===3?50:100))?JSON.stringify(vals):null}
const validHex=s=>/^[a-f0-9]{64}$/.test(s||'');
const validRole=(e,r)=>['admin','developer'].includes(r)&&secretOk(e,r)&&distinct(e);
const validExp=s=>/^\d{10}$/.test(s||'')&&Number(s)>Math.floor(Date.now()/1000);
async function device(req,e){const [r,exp,nonce,person,sig,...extra]=cookie(req,'feup_device').split('.');if(extra.length||!validRole(e,r)||!validExp(exp)||![nonce,person,sig].every(validHex))return null;const value=[r,exp,nonce,person].join('.');return equal(sig,await sign(e,r,'device-v1:'+value))?{role:r,nonce,person}:null}
async function staffRole(req,e,d){if(!d)return null;const [r,exp,nonce,sig,...extra]=cookie(req,'feup_staff').split('.');if(extra.length||r!==d.role||nonce!==d.nonce||!validExp(exp)||!validHex(sig))return null;return equal(sig,await sign(e,r,'staff-v3:'+r+'.'+exp+'.'+nonce))?r:null}
async function issueDevice(e,r,person,nonce=random()){const val=[r,Math.floor(Date.now()/1000)+DEVICE_AGE,nonce,person].join('.');return {nonce,cookie:setCookie('feup_device',val+'.'+await sign(e,r,'device-v1:'+val),DEVICE_AGE)}}
async function issueStaff(e,r,nonce){const val=r+'.'+(Math.floor(Date.now()/1000)+STAFF_AGE)+'.'+nonce;return setCookie('feup_staff',val+'.'+await sign(e,r,'staff-v3:'+val),STAFF_AGE)}
const schema=[
'CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL, deadline TEXT NOT NULL)',
"INSERT OR IGNORE INTO settings (id,phase,deadline) VALUES (1,'preview','2026-12-17T21:59:00Z')",
'CREATE TABLE IF NOT EXISTS developer_settings (id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL, deadline TEXT NOT NULL)',
"INSERT OR IGNORE INTO developer_settings (id,phase,deadline) VALUES (1,'preview','2026-12-17T21:59:00Z')",
'CREATE TABLE IF NOT EXISTS applications (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, payload TEXT NOT NULL, created TEXT NOT NULL, test INTEGER NOT NULL DEFAULT 0, assignment TEXT NOT NULL DEFAULT "", note TEXT NOT NULL DEFAULT "")',
'CREATE TABLE IF NOT EXISTS feedback (id TEXT PRIMARY KEY, payload TEXT NOT NULL, created TEXT NOT NULL, test INTEGER NOT NULL DEFAULT 0, reviewed INTEGER NOT NULL DEFAULT 0)',
 'CREATE TABLE IF NOT EXISTS deputy_access (id INTEGER PRIMARY KEY CHECK(id=1), application_id TEXT NOT NULL UNIQUE)',
 'CREATE TABLE IF NOT EXISTS training_access (scope TEXT PRIMARY KEY, is_open INTEGER NOT NULL DEFAULT 0 CHECK(is_open IN (0,1)))',
 'CREATE TABLE IF NOT EXISTS training_stage (scope TEXT PRIMARY KEY, stage2_open INTEGER NOT NULL DEFAULT 0 CHECK(stage2_open IN (0,1)))',
 'CREATE TABLE IF NOT EXISTS training_reveal (scope TEXT NOT NULL, case_id TEXT NOT NULL, is_open INTEGER NOT NULL DEFAULT 0 CHECK(is_open IN (0,1)), PRIMARY KEY(scope,case_id))',
 'CREATE TABLE IF NOT EXISTS training_proposals (scope TEXT NOT NULL, problem_id TEXT NOT NULL, author_id TEXT NOT NULL, author_name TEXT NOT NULL, direction TEXT NOT NULL, text TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(scope,problem_id,author_id))',
 'CREATE TABLE IF NOT EXISTS training_summaries (scope TEXT NOT NULL, problem_id TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(scope,problem_id))',
 'CREATE TABLE IF NOT EXISTS training_publication (scope TEXT PRIMARY KEY, payload TEXT NOT NULL, published_at TEXT NOT NULL)'
];
async function init(db){await db.batch(schema.map(s=>db.prepare(s)))}
const readTrainingAccess=async(db,scope)=>Boolean((await db.prepare('SELECT is_open FROM training_access WHERE scope=?').bind(scope).first())?.is_open);
const readTrainingStage=async(db,scope)=>Boolean((await db.prepare('SELECT stage2_open FROM training_stage WHERE scope=?').bind(scope).first())?.stage2_open);
function trainingPrincipal({admin,developer,activeStudent}){
 if(admin)return {id:'staff:head',name:'Голова СР ФЕУП',direction:'head'};
 if(developer)return {id:'staff:developer',name:'Адміністратор платформи',direction:'administrator'};
 if(!activeStudent)return null;
 const p=JSON.parse(activeStudent.payload);
 return {id:'student:'+activeStudent.id,name:[p.surname,p.name,p.patronymic].filter(Boolean).join(' '),direction:activeStudent.assignment||'unassigned'};
}
const setting=async(db,dev=false)=>await db.prepare('SELECT phase FROM '+(dev?'developer_settings':'settings')+' WHERE id=1').first();
function effective(s){return 'closed'}
async function body(req){if(!req.headers.get('content-type')?.startsWith('application/json'))throw Error('invalid');const rd=req.body?.getReader();if(!rd)throw Error('invalid');let n=0,parts=[];while(true){const {done,value}=await rd.read();if(done)break;n+=value.byteLength;if(n>96000){await rd.cancel();throw Error('size')}parts.push(value)}const buf=new Uint8Array(n);let pos=0;for(const p of parts){buf.set(p,pos);pos+=p.length}const v=JSON.parse(dec.decode(buf));if(!v||typeof v!=='object'||Array.isArray(v))throw Error('invalid');return v}
const clean=(v,n=2000)=>typeof v==='string'?v.trim().slice(0,n):'';
const dirs=['deputy','secretary','smm','events','comms','active'];
const caseIds=['head',...dirs];
// Show each authenticated participant the card for their assigned role.
const responsibilityCardsReleased=true;
const responsibilityCards={"head":["Голова СР ФЕУП",false,"Об'єднувати команду навколо спільної мети та представляти інтереси студентів.","Завдяки тобі команда має спільний напрям розвитку, а студенти — можливість бути почутими.",["Розвиток студентської ради.","Інтереси та потреби студентів.","Атмосфера всередині команди.","Взаємодія з адміністрацією та студентським парламентом."],["Разом із командою визначаєш пріоритети.","Допомагаєш реалізовувати ініціативи.","Вирішуєш питання, які потребують представництва інтересів студентів.","Підтримуєш команду та допомагаєш вирішувати суперечності."],"Команда здатна самостійно працювати, розвиватися та створювати цінність для студентів."],"deputy":["Заступник СР ФЕУП",false,"Допомагати команді перетворювати ідеї та спільні рішення на реальні результати.","Завдяки тобі студентська рада працює злагоджено, а її учасники отримують необхідну підтримку.",["Взаємодія між напрямами роботи.","Розвиток внутрішніх процесів.","Підтримка учасників команди.","Реалізація спільних рішень."],["Допомагаєш командам координувати свою діяльність.","Виявляєш проблеми та допомагаєш їх вирішувати.","Розвиваєш нові можливості для студентської ради.","Представляєш інтереси студентів разом із головою."],"Ідеї не залишаються лише ідеями, а учасники команди мають усе необхідне для їх реалізації."],"secretary":["Секретар СР ФЕУП",false,"Забезпечувати інформаційну злагодженість та організованість команди.","Завдяки тобі важлива інформація не губиться, а кожен учасник розуміє, про що домовилася команда та що відбувається.",["Доступність важливої інформації.","Збереження спільних рішень.","Своєчасне інформування команди.","Порядок у внутрішніх матеріалах."],["Фіксуєш основні рішення зборів.","Інформуєш учасників про важливі зміни.","Допомагаєш систематизувати матеріали.","Стежиш, щоб важливі домовленості не залишалися забутими."],"Ніхто в команді не губиться в інформації та не залишається осторонь важливих рішень."],"smm":["SMM СР ФЕУП",true,"Робити життя студентської спільноти видимим, цікавим та зрозумілим.","Завдяки вам студенти знають про можливості, відчувають причетність до спільноти та хочуть бути її частиною.",["Актуальність інформації.","Якість і цікавість контенту.","Візуальний образ студентської ради.","Настрій студентської спільноти."],["Створюєте контент.","Висвітлюєте події.","Розповідаєте про можливості для студентів.","Пропонуєте власні ідеї та формати комунікації."],"Студенти читають, реагують, долучаються та відчувають, що студрада — це їхня спільнота."],"events":["Заходи та проєкти СР ФЕУП",true,"Створювати можливості, події та проєкти, які роблять студентське життя цікавішим і змістовнішим.","Завдяки вам студенти отримують новий досвід, знайомства, емоції та можливості для розвитку.",["Якість студентських заходів.","Реалізація творчих ініціатив.","Ефективне використання ресурсів.","Враження та досвід учасників."],["Розробляєте концепції заходів і проєктів.","Визначаєте необхідні ресурси.","Продумуєте формат та процес реалізації.","Залучаєте людей, які хочуть допомогти.","Аналізуєте результати та вдосконалюєте майбутні заходи."],"Студенти хочуть не лише відвідувати ваші заходи, а й самостійно долучатися до їх створення."],"comms":["Комунікації та дослідження СР ФЕУП",true,"Допомагати студентській раді розуміти студентів та будувати з ними справжній діалог.","Завдяки вам студентська рада приймає рішення на основі реальних потреб студентів, а не власних припущень.",["Потреби та інтереси студентів.","Зворотний зв'язок.","Залученість студентської спільноти.","Ефективність діяльності студентської ради."],["Спілкуєтеся зі студентами.","Проводите опитування та дослідження.","Аналізуєте потреби й проблеми.","Оцінюєте реакцію студентів на проєкти та заходи.","Пропонуєте ідеї на основі отриманих результатів."],"Студентська рада розуміє, чого потребують студенти, та створює те, що має для них справжню цінність."],"active":["Студентський актив ФЕУП",false,"Бути частиною студентської спільноти та долучатися до ініціатив, які тобі цікаві.","Завдяки тобі студентська рада отримує нові ідеї, таланти, погляди та підтримку.",["Власні ініціативи.","Підтримка спільних проєктів.","Розвиток студентської спільноти."],["Долучаєшся до цікавих тобі проєктів.","Пропонуєш власні ідеї.","Допомагаєш команді відповідно до своїх можливостей.","Пробуєш себе в різних напрямах діяльності."],"Твоя участь приносить користь спільноті, а сама діяльність приносить тобі задоволення та розвиток."]};
function application(b){const p={surname:clean(b.surname,100),name:clean(b.name,100),patronymic:clean(b.patronymic,100),group:normalizeGroup(b.group),format:clean(b.format,25),main:clean(b.main,20),additional:Array.isArray(b.additional)?[...new Set(b.additional.filter(x=>dirs.includes(x)&&x!==b.main))]:[],motivation:clean(b.motivation),contribution:clean(b.contribution),development:clean(b.development),idea:clean(b.idea),availability:clean(b.availability,40),experience:clean(b.experience),cases:{}};if(!p.surname||!p.name||!p.patronymic||!validGroup(p.group)||!['council','active','undecided'].includes(p.format)||!p.motivation||b.privacy!==true)return null;if(p.format==='council'&&!dirs.filter(x=>x!=='active').includes(p.main))return null;if(p.main&&!dirs.includes(p.main))return null;if(b.shareCases===true&&b.cases&&typeof b.cases==='object')for(const id of caseIds)for(let i=0;i<3;i++){const k=id+'-'+i;const val=clean(b.cases[k],1200);if(val)p.cases[k]=val}return p}
async function studentByToken(db,t){if(!validHex(t))return null;return await db.prepare('SELECT id,payload,created,test,assignment FROM applications WHERE token_hash=?').bind(await digest(t)).first()}
async function student(req,db){return studentByToken(db,cookie(req,'feup_student'))}
async function appointedDeputy(db){return (await db.prepare("SELECT d.application_id FROM deputy_access d JOIN applications a ON a.id=d.application_id WHERE d.id=1 AND a.test=0 AND a.assignment='deputy'").first())?.application_id||null}
const participantDeviceCookie=t=>setCookie('feup_participant_device',t,DEVICE_AGE);
const participantSessionCookie=t=>setCookie('feup_student',t,STUDENT_AGE);
const publicApp=r=>r?{id:r.id,...JSON.parse(r.payload),created:r.created,test:!!r.test,assignment:r.assignment}:null;
export default {async fetch(req,env){const url=new URL(req.url),p=url.pathname;if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);
try{
const trusted=await device(req,env);let role=await staffRole(req,env,trusted),activeStudent=null,rememberedStudent=null,appointed=null,rememberedToken='';
 // Appointment is authorization, not authentication: deputy powers require the original opaque application session token.
 if(!role&&env.DB&&(validHex(cookie(req,'feup_student'))||validHex(cookie(req,'feup_participant_device')))){await init(env.DB);activeStudent=await student(req,env.DB);if(activeStudent?.test)activeStudent=null;rememberedToken=cookie(req,'feup_participant_device');rememberedStudent=await studentByToken(env.DB,rememberedToken);if(rememberedStudent?.test)rememberedStudent=null;if(activeStudent){rememberedStudent=activeStudent;rememberedToken=cookie(req,'feup_student')}appointed=await appointedDeputy(env.DB);if(activeStudent&&activeStudent.id===appointed)role='deputy'}
 const admin=role==='admin',developer=role==='developer',deputy=role==='deputy',staff=admin||developer||deputy;
 // Only an authenticated developer can use the sandbox. An explicit live scope grants the same production rights as the head; old clients without a scope remain in the sandbox.
 const requestedScope=url.searchParams.get('scope');if(requestedScope!==null&&!['live','test'].includes(requestedScope))return fail('Невідоме середовище.');
 const test=developer&&requestedScope!=='live',scope=test?'test':'live',liveStaff=staff&&!test;
if(req.method!=='GET'&&req.method!=='POST')return fail('Метод недоступний.',405);
if(req.method==='POST'&&req.headers.get('origin')!==url.origin)return fail('Запит з іншого сайту заборонено.',403);
let b={};if(req.method==='POST'){try{b=await body(req)}catch{return fail('Некоректний або завеликий запит.',400)}}
if(p==='/api/login'&&req.method==='POST'){
const who=identity(b);if(!who)return fail('Вкажи ПІБ і навчальну групу у форматі 402-ЕР або 402-Fit.');
if(b.key!==undefined&&(typeof b.key!=='string'||b.key.length>512))return fail('Некоректний ключ доступу.');
const given=typeof b.key==='string'?b.key.trim():'';
if(given){
if(!distinct(env))return fail('Службові ключі налаштовані некоректно.',503);
const hash=await digest(given);
const matches=[];for(const r of ['admin','developer'])if(validRole(env,r)&&equal(hash,await digest(accessKey(env,r))))matches.push(r);
if(matches.length!==1)return fail('Неправильний ключ доступу. Для входу учасника залиш поле порожнім.',401);
const r=matches[0],d=await issueDevice(env,r,await sign(env,r,'identity-v1:'+who));
return reply({ok:true,role:r},200,[d.cookie,await issueStaff(env,r,d.nonce),setCookie('feup_admin','',0),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)]);
}
if(trusted){
if(!equal(trusted.person,await sign(env,trusted.role,'identity-v1:'+who)))return fail('Дані не збігаються з активованим службовим профілем. Для іншого учасника скористайся «Забути пристрій».',401);
const d=await issueDevice(env,trusted.role,trusted.person,trusted.nonce);
return reply({ok:true,role:trusted.role},200,[d.cookie,await issueStaff(env,trusted.role,d.nonce),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)]);
}
if(rememberedStudent){if(!equal(identity(JSON.parse(rememberedStudent.payload)),who))return fail('Дані не збігаються зі збереженим профілем. Перевір їх або скористайся «Забути пристрій».',401);return reply({ok:true,role:rememberedStudent.id===appointed?'deputy':'participant'},200,[setCookie('feup_staff','',0),setCookie('feup_admin','',0),participantSessionCookie(rememberedToken),participantDeviceCookie(rememberedToken)])}
 return reply({ok:true,role:'participant'},200,[setCookie('feup_staff','',0),setCookie('feup_admin','',0),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)]);
}
if((p==='/api/admin/login'||p==='/api/developer/login')&&req.method==='POST'){const r=p==='/api/admin/login'?'admin':'developer';if(!validRole(env,r))return fail('Цей доступ ще не налаштований або ключі збігаються.',503);const who=identity(b);if(!who)return fail('Вкажи ПІБ і навчальну групу у форматі 402-ЕР або 402-Fit.');const given=clean(b.key,512);if(!equal(await digest(given),await digest(accessKey(env,r))))return fail('Неправильний ключ доступу.',401);const d=await issueDevice(env,r,await sign(env,r,'identity-v1:'+who));return reply({ok:true,role:r},200,[d.cookie,await issueStaff(env,r,d.nonce),setCookie('feup_admin','',0),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)])}
if(p==='/api/staff/resume'&&req.method==='POST'){if(!trusted)return fail('На цьому пристрої службовий доступ не активований.',401);const who=identity(b);if(!who||!equal(trusted.person,await sign(env,trusted.role,'identity-v1:'+who)))return fail('Дані не збігаються з активованим профілем.',401);const d=await issueDevice(env,trusted.role,trusted.person,trusted.nonce);return reply({ok:true,role:trusted.role},200,[d.cookie,await issueStaff(env,trusted.role,d.nonce),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)])}
if(p==='/api/admin/logout'&&req.method==='POST')return reply({ok:true},200,[setCookie('feup_staff','',0),setCookie('feup_admin','',0),setCookie('feup_student','',0),...(deputy&&activeStudent?[participantDeviceCookie(cookie(req,'feup_student'))]:[])]);
if(p==='/api/staff/forget-device'&&req.method==='POST')return reply({ok:true},200,[setCookie('feup_device','',0),setCookie('feup_staff','',0),setCookie('feup_admin','',0),setCookie('feup_student','',0),setCookie('feup_participant_device','',0)]);
if(p==='/api/state'&&req.method==='GET'){const base={admin,developer,deputy,staff,role,scope,trustedRole:trusted?.role||(rememberedStudent?.id&&rememberedStudent.id===appointed?'deputy':null),participantDevice:!!rememberedStudent,ready:false,phase:'preview',trainingOpen:false};if(!env.DB)return reply(base);await init(env.DB);const s=await setting(env.DB,test);const cookies=activeStudent&&cookie(req,'feup_participant_device')!==rememberedToken?[participantDeviceCookie(rememberedToken)]:[];return reply({...base,phase:effective(s),trainingOpen:await readTrainingAccess(env.DB,scope),ready:distinct(env)&&(developer?secretOk(env,'developer'):secretOk(env))},200,cookies)}
if(p.startsWith('/api/admin/')&&!staff)return fail('Потрібен адміністративний доступ.',401);
 if(requestedScope==='test'&&!developer)return fail('Тестове середовище доступне лише авторизованому розробнику.',403);
if(!env.DB||!distinct(env)||!(developer?secretOk(env,'developer'):secretOk(env)))return fail('Серверне збереження ще не налаштоване.',503);
const db=env.DB;await init(db);const s=await setting(db,test),phase=effective(s);
if(p==='/api/apply'&&req.method==='POST'){if(!test)return fail('Набір завершено. Нові анкети не приймаються.',403);if(!validGroup(b.group))return fail('Навчальна група має формат 402-ЕР: три цифри, дефіс і одна або більше українських чи латинських літер.');const data=application(b);if(!data)return fail('Заповни обов’язкові поля та підтверди умови.',400);const token=random(),id=crypto.randomUUID();await db.prepare('INSERT INTO applications(id,token_hash,payload,created,test) VALUES(?,?,?,?,?)').bind(id,await digest(token),JSON.stringify(data),new Date().toISOString(),test?1:0).run();return reply({ok:true,test},201,[participantSessionCookie(token),...(!test?[participantDeviceCookie(token)]:[])])}
if(p==='/api/profile/logout'&&req.method==='POST')return reply({ok:true},200,[setCookie('feup_student','',0),...(activeStudent?[participantDeviceCookie(cookie(req,'feup_student'))]:[])]);
if(p==='/api/responsibilities'&&req.method==='GET'){
 if(admin||developer)return reply({preview:!responsibilityCardsReleased,cards:responsibilityCards,selected:'head'});
 if(!responsibilityCardsReleased)return reply({cards:{},selected:null});
 const r=await student(req,db);
 const id=deputy?'deputy':r&&Boolean(r.test)===test?r.assignment:null;
 return reply({cards:id&&Object.hasOwn(responsibilityCards,id)?{[id]:responsibilityCards[id]}:{},selected:id});
}
if(p==='/api/profile'&&req.method==='GET'){const r=await student(req,db);return r&&(!liveStaff||deputy)&&Boolean(r.test)===test?reply({profile:publicApp(r)}):fail('Приватний профіль доступний у сесії після надсилання анкети.',401)}
if(p==='/api/feedback'&&req.method==='POST'){const data={kind:clean(b.kind,30),clarity:clean(b.clarity,40),liked:clean(b.liked),concerns:clean(b.concerns),ideas:clean(b.ideas),contact:b.anonymous===false?clean(b.contact,200):''};if(!['meeting','voice'].includes(data.kind)||!data.liked&&!data.concerns&&!data.ideas&&!data.clarity||b.privacy!==true)return fail('Заповни відгук і підтверди умови.');await db.prepare('INSERT INTO feedback(id,payload,created,test) VALUES(?,?,?,?)').bind(crypto.randomUUID(),JSON.stringify(data),new Date().toISOString(),test?1:0).run();return reply({ok:true},201)}
if(p==='/api/admin/data'&&req.method==='GET'){const [a,f,depId]=await Promise.all([db.prepare('SELECT id,payload,created,test,assignment,note FROM applications WHERE test=? ORDER BY created DESC LIMIT 1000').bind(test?1:0).all(),db.prepare('SELECT id,payload,created,test,reviewed FROM feedback WHERE test=? ORDER BY created DESC LIMIT 1000').bind(test?1:0).all(),test?null:appointedDeputy(db)]);return reply({applications:a.results.map(r=>({...publicApp(r),note:r.note,deputyAccess:r.id===depId})),feedback:f.results.map(r=>({...JSON.parse(r.payload),id:r.id,created:r.created,test:!!r.test,reviewed:!!r.reviewed})),phase,scope})}
// The head and administrator moderate; the deputy contributes as a participant.
if(p==='/api/training'&&req.method==='GET'){
 const moderator=admin||developer,open=await readTrainingAccess(db,scope);
 if(!open&&!moderator)return fail('Доступ до тренінгу поки закрито.',403);
 const principal=trainingPrincipal({admin,developer,activeStudent});
 const stage2Open=await readTrainingStage(db,scope);
 const revealed=new Set((await db.prepare('SELECT case_id FROM training_reveal WHERE scope=? AND is_open=1').bind(scope).all()).results.map(x=>x.case_id));
 const cases=experienceCases.map(c=>revealed.has(c.id)?{...c,revealed:true}:{id:c.id,university:c.university,year:c.year,title:c.title,situation:c.situation,question:c.question,revealed:false});
 const own=principal?(await db.prepare('SELECT problem_id,text FROM training_proposals WHERE scope=? AND author_id=?').bind(scope,principal.id).all()).results:[];
 const publication=principal?(await db.prepare('SELECT payload,published_at FROM training_publication WHERE scope=?').bind(scope).first()):null;
 const response={open,moderator,stage2Open,cases,problems:moderator||stage2Open||publication?localProblems:[],direction:principal?.direction||null,canContribute:!!principal&&(moderator||stage2Open),own:Object.fromEntries(own.map(x=>[x.problem_id,x.text])),published:!!publication,results:publication?JSON.parse(publication.payload):null};
 if(moderator){
  const [proposals,summaries]=await Promise.all([db.prepare('SELECT problem_id,author_name,direction,text,updated FROM training_proposals WHERE scope=? ORDER BY direction,updated').bind(scope).all(),db.prepare('SELECT problem_id,text FROM training_summaries WHERE scope=?').bind(scope).all()]);
  response.proposals=proposals.results;response.summaries=Object.fromEntries(summaries.results.map(x=>[x.problem_id,x.text]));
 }
 return reply(response);
}
if(p==='/api/training/proposal'&&req.method==='POST'){
 const moderator=admin||developer,principal=trainingPrincipal({admin,developer,activeStudent});
 if(!principal)return fail('Увійди до свого профілю, щоб зберегти пропозицію.',401);
 if(!moderator&&(!await readTrainingAccess(db,scope)||!await readTrainingStage(db,scope)))return fail('Другий етап поки закрито.',403);
 const id=clean(b.problem,50),text=clean(b.text,3500);
 if(!localProblems.some(x=>x.id===id)||!text||typeof b.text!=='string'||b.text.trim().length>3500)return fail('Введи пропозицію (до 3500 символів).');
 await db.prepare('INSERT INTO training_proposals(scope,problem_id,author_id,author_name,direction,text,updated) VALUES(?,?,?,?,?,?,?) ON CONFLICT(scope,problem_id,author_id) DO UPDATE SET author_name=excluded.author_name,direction=excluded.direction,text=excluded.text,updated=excluded.updated').bind(scope,id,principal.id,principal.name,principal.direction,text,new Date().toISOString()).run();
 return reply({ok:true,text});
}
if(p==='/api/admin/training-access'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Керувати доступом до тренінгу можуть лише голова та адміністратор.',403);
 if(typeof b.open!=='boolean')return fail('Некоректне налаштування доступу.');
 await db.prepare('INSERT INTO training_access(scope,is_open) VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET is_open=excluded.is_open').bind(scope,b.open?1:0).run();
 return reply({ok:true,open:b.open});
}
if(p==='/api/admin/training-stage'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Керувати етапами можуть лише голова та адміністратор.',403);
 if(typeof b.open!=='boolean')return fail('Некоректне налаштування доступу.');
 await db.prepare('INSERT INTO training_stage(scope,stage2_open) VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET stage2_open=excluded.stage2_open').bind(scope,b.open?1:0).run();
 return reply({ok:true});
}
if(p==='/api/admin/training-reveal'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Відкривати рішення можуть лише голова та адміністратор.',403);
 if(typeof b.open!=='boolean'||!experienceCases.some(x=>x.id===b.case))return fail('Некоректний кейс.');
 await db.prepare('INSERT INTO training_reveal(scope,case_id,is_open) VALUES(?,?,?) ON CONFLICT(scope,case_id) DO UPDATE SET is_open=excluded.is_open').bind(scope,b.case,b.open?1:0).run();
 return reply({ok:true});
}
if(p==='/api/admin/training-summary'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Узгоджувати рішення можуть лише голова та адміністратор.',403);
 if(!localProblems.some(x=>x.id===b.problem)||typeof b.text!=='string'||b.text.trim().length>6000)return fail('Некоректне рішення (до 6000 символів).');
 await db.prepare('INSERT INTO training_summaries(scope,problem_id,text) VALUES(?,?,?) ON CONFLICT(scope,problem_id) DO UPDATE SET text=excluded.text').bind(scope,b.problem,b.text.trim()).run();
 return reply({ok:true,text:b.text.trim()});
}
if(p==='/api/admin/training-publish'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Публікувати результати можуть лише голова та адміністратор.',403);
 if(typeof b.publish!=='boolean')return fail('Некоректний запит.');
 if(!b.publish){await db.prepare('DELETE FROM training_publication WHERE scope=?').bind(scope).run();return reply({ok:true})}
 const summaries=(await db.prepare('SELECT problem_id,text FROM training_summaries WHERE scope=? AND length(trim(text))>0').bind(scope).all()).results;
 if(!summaries.length)return fail('Спочатку збережи хоча б одне узгоджене рішення.');
 // Publish an explicitly reviewed snapshot, not raw participant submissions or names.
 const proposals=(await db.prepare('SELECT problem_id,direction FROM training_proposals WHERE scope=? GROUP BY problem_id,direction ORDER BY direction').bind(scope).all()).results;
 const snapshot=summaries.map(x=>({problem:x.problem_id,text:x.text,directions:proposals.filter(y=>y.problem_id===x.problem_id).map(y=>y.direction)}));
 await db.prepare('INSERT INTO training_publication(scope,payload,published_at) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET payload=excluded.payload,published_at=excluded.published_at').bind(scope,JSON.stringify(snapshot),new Date().toISOString()).run();
 return reply({ok:true});
}
if(p==='/api/admin/settings'&&req.method==='POST')return fail('Керування старим режимом анкетування припинено.',410);
if(p==='/api/admin/assign'&&req.method==='POST'){
 const ass=clean(b.assignment,40),id=clean(b.id,40),note=clean(b.note);if(ass&&!['undecided',...dirs].includes(ass))return fail('Невідомий напрям.');
 const row=await db.prepare('SELECT id,assignment FROM applications WHERE id=? AND test=?').bind(id,test?1:0).first();if(!row)return fail('Анкету не знайдено.',404);
 if(test){await db.prepare('UPDATE applications SET assignment=?,note=? WHERE id=? AND test=1').bind(ass,note,id).run();return reply({ok:true,deputyAccess:false})}
 const existing=await appointedDeputy(db),isAppointed=existing===id,newGrant=ass==='deputy'&&!isAppointed,revoke=isAppointed&&ass!=='deputy';
 if(newGrant||revoke){if(!admin&&!developer)return fail('Призначити або відкликати повноваження заступника можуть голова студради або адміністратор.',403);if(b.confirmDeputy!==true)return fail('Підтвердь зміну адміністративного доступу заступника.',400)}
 if(newGrant){
  if(existing)return fail('Заступник уже призначений. Спочатку відклич його повноваження.',409);
  const result=await db.batch([
   db.prepare('INSERT INTO deputy_access(id,application_id) SELECT 1,id FROM applications WHERE id=? AND test=0 ON CONFLICT(id) DO NOTHING').bind(id),
   db.prepare("UPDATE applications SET assignment='deputy',note=? WHERE id=? AND test=0 AND EXISTS (SELECT 1 FROM deputy_access WHERE id=1 AND application_id=?)").bind(note,id,id)
  ]);if(result[1].meta.changes!==1)return fail('Заступник уже призначений. Онови список кандидатів.',409);
  return reply({ok:true,deputyAccess:true})
 }
 if(revoke){await db.batch([db.prepare('DELETE FROM deputy_access WHERE id=1 AND application_id=?').bind(id),db.prepare('UPDATE applications SET assignment=?,note=? WHERE id=? AND test=0').bind(ass,note,id)]);return reply({ok:true,deputyAccess:false})}
 const result=await db.prepare('UPDATE applications SET assignment=?,note=? WHERE id=? AND test=0 AND '+(isAppointed?'EXISTS':'NOT EXISTS')+' (SELECT 1 FROM deputy_access WHERE application_id=?)').bind(ass,note,id,id).run();if(result.meta.changes!==1)return fail('Повноваження змінилися. Онови список кандидатів.',409);
 return reply({ok:true,deputyAccess:isAppointed})
}
if(p==='/api/admin/review'&&req.method==='POST'){await db.prepare('UPDATE feedback SET reviewed=? WHERE id=? AND test=?').bind(b.reviewed?1:0,clean(b.id,40),test?1:0).run();return reply({ok:true})}
if(p==='/api/admin/delete-application'&&req.method==='POST'){
 if(!admin&&!developer)return fail('Видаляти анкети можуть лише голова та адміністратор.',403);
 const id=clean(b.id,40);
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)||b.confirm!==true)return fail('Підтвердь видалення конкретної анкети.',400);
 const result=test?await db.prepare('DELETE FROM applications WHERE id=? AND test=1').bind(id).run():await db.prepare('DELETE FROM applications WHERE id=? AND test=0 AND NOT EXISTS (SELECT 1 FROM deputy_access WHERE application_id=?)').bind(id,id).run();
 if(result.meta.changes!==1){
  if(!test&&await db.prepare('SELECT 1 FROM deputy_access WHERE application_id=?').bind(id).first())return fail('Спочатку відклич адміністративні повноваження заступника, змінивши його призначення.',409);
  return fail('Анкету не знайдено або її вже видалено.',404);
 }
 await db.prepare('DELETE FROM training_proposals WHERE scope=? AND author_id=?').bind(scope,'student:'+id).run();
 return reply({ok:true});
}
if(p==='/api/admin/clear-tests'&&req.method==='POST'){if(!test)return fail('Видалення доступне лише в тестовому середовищі розробника.',403);await db.batch([db.prepare('DELETE FROM applications WHERE test=1'),db.prepare('DELETE FROM feedback WHERE test=1'),...['training_proposals','training_summaries','training_publication','training_reveal','training_stage','training_access'].map(t=>db.prepare("DELETE FROM "+t+" WHERE scope='test'"))]);return reply({ok:true})}
return fail('Не знайдено.',404);
}catch{return fail('Серверна помилка. Перевір налаштування бази та повтори.',503)}
}};
