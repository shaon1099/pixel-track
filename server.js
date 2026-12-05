// Pixel Track Pro 2.1 — PostgreSQL, restricted extension access and encrypted metadata.
'use strict';
const express = require('express');
const { Pool, types } = require('pg');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const app = express();
const { DATABASE_URL, ADMIN_USER, ADMIN_PASSWORD, TRACKING_API_KEY, METADATA_KEY } = process.env;
const ORIGIN=process.env.APP_ORIGIN||'https://pixel-track-ne2a.onrender.com';
if(new URL(ORIGIN).origin!==ORIGIN||!ORIGIN.startsWith('https://'))throw Error('APP_ORIGIN must be an HTTPS origin without trailing slash');
if (![DATABASE_URL, ADMIN_USER, ADMIN_PASSWORD, TRACKING_API_KEY, METADATA_KEY].every(Boolean)) throw Error('Missing required environment variables');
if (ADMIN_PASSWORD.length<24 || !/^[a-f0-9]{64}$/i.test(TRACKING_API_KEY) || !/^[a-f0-9]{64}$/i.test(METADATA_KEY) || TRACKING_API_KEY.toLowerCase()===METADATA_KEY.toLowerCase() || ADMIN_PASSWORD===TRACKING_API_KEY || ADMIN_PASSWORD===METADATA_KEY) throw Error('Use distinct strong administrator password, API key and encryption key');
const encKey=Buffer.from(METADATA_KEY,'hex');
const retention=Number(process.env.RETENTION_DAYS||0);
if (!Number.isSafeInteger(retention)||retention<0||retention>3650) throw Error('RETENTION_DAYS must be 0–3650');
const fields=['label','campaign','sender','cc'];
function encrypt(id,meta){const iv=crypto.randomBytes(12), c=crypto.createCipheriv('aes-256-gcm',encKey,iv);c.setAAD(Buffer.from('pixel-track:metadata:v1:'+id));const data=Buffer.concat([c.update(JSON.stringify(Object.fromEntries(fields.map(k=>[k,String(meta[k]??'')]))),'utf8'),c.final()]);return ['v1',iv.toString('base64url'),c.getAuthTag().toString('base64url'),data.toString('base64url')].join('.');}
function decrypt(id,value){const [v,iv,tag,data]=value.split('.');if(v!=='v1'||!data)throw Error('Invalid metadata envelope');const d=crypto.createDecipheriv('aes-256-gcm',encKey,Buffer.from(iv,'base64url'));d.setAAD(Buffer.from('pixel-track:metadata:v1:'+id));d.setAuthTag(Buffer.from(tag,'base64url'));return JSON.parse(Buffer.concat([d.update(Buffer.from(data,'base64url')),d.final()]).toString('utf8'));}
function reveal(row){const {metadata_enc,...rest}=row;return {...rest,...decrypt(row.id,metadata_enc)};}
types.setTypeParser(20, Number);
const pool = new Pool({connectionString:DATABASE_URL,max:5,connectionTimeoutMillis:30000});
pool.on('error', e => console.error('Database pool error',e.code || e.name));
const wrap = fn => (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
const text = (v,n=2000)=>String(v??'').trim().slice(0,n);
const gif=Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7','base64');
async function init(){
 await pool.query(`
 CREATE TABLE IF NOT EXISTS pixels(id TEXT PRIMARY KEY,token TEXT NOT NULL UNIQUE,label TEXT NOT NULL DEFAULT '',campaign TEXT NOT NULL DEFAULT '',created_at BIGINT NOT NULL);
 CREATE TABLE IF NOT EXISTS events(id BIGSERIAL PRIMARY KEY,pixel_id TEXT NOT NULL REFERENCES pixels(id) ON DELETE CASCADE,opened_at BIGINT NOT NULL,ip TEXT,user_agent TEXT,referer TEXT);
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS sender TEXT NOT NULL DEFAULT '';
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS cc TEXT NOT NULL DEFAULT '';
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'legacy';
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS sent_at BIGINT;
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS activated_at BIGINT;
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS reset_at BIGINT;
 ALTER TABLE pixels ADD COLUMN IF NOT EXISTS metadata_enc TEXT;
 CREATE INDEX IF NOT EXISTS events_pixel_time_idx ON events(pixel_id,opened_at DESC);`);
 // All encryption changes are atomic. Never start with an invalid or lost key.
 const c=await pool.connect();try{await c.query('BEGIN');await c.query('LOCK TABLE pixels IN SHARE ROW EXCLUSIVE MODE');
 const rows=(await c.query('SELECT id,label,campaign,sender,cc,metadata_enc FROM pixels')).rows;
 for(const row of rows){if(row.metadata_enc){decrypt(row.id,row.metadata_enc);continue;}await c.query("UPDATE pixels SET metadata_enc=$2,label='',campaign='',sender='',cc='' WHERE id=$1",[row.id,encrypt(row.id,row)]);}
 await c.query('COMMIT');}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}
async function purge(){if(!retention)return;await pool.query('DELETE FROM pixels WHERE COALESCE(sent_at,created_at)<$1',[Date.now()-retention*86400000]);}

app.disable('x-powered-by');
// A bounded, process-local limiter. Global ceiling also covers proxy/IP rotation.
const sessions=new Map(),failures=new Map(),audit=[];
const limiterKey=crypto.randomBytes(32);
let globalFailures=[];
const WINDOW=15*60*1000, IDLE=30*60*1000, MAX_SESSION=12*60*60*1000;
const COOKIE='__Host-pixel_session';
const cookieFlags='; Path=/; Secure; HttpOnly; SameSite=Strict';
const digest=s=>crypto.createHash('sha256').update(String(s)).digest();
const equal=(a,b)=>crypto.timingSafeEqual(digest(a),digest(b));
const auditEvent=event=>{audit.unshift({event,time:Date.now()});if(audit.length>100)audit.pop();};
function clientKey(req){ // Last forwarded address only; no raw addresses retained or logged.
 const forwarded=String(req.get('x-forwarded-for')||'').split(',').pop().trim();
 return crypto.createHmac('sha256',limiterKey).update(forwarded||req.socket.remoteAddress||'unknown').digest('hex');
}
function limited(req){const now=Date.now(),k=clientKey(req);globalFailures=globalFailures.filter(t=>now-t<WINDOW);const recent=(failures.get(k)||[]).filter(t=>now-t<WINDOW);return globalFailures.length>=40||recent.length>=5;}
function failed(req,event){const k=clientKey(req),now=Date.now();globalFailures.push(now);if(!failures.has(k)&&failures.size>=2000)failures.delete(failures.keys().next().value);failures.set(k,[...(failures.get(k)||[]).filter(t=>now-t<WINDOW),now].slice(-5));auditEvent(event);}
function sessionId(req){return (String(req.headers.cookie||'').match(/(?:^|;\s*)__Host-pixel_session=([a-f0-9]{64})(?:;|$)/)||[])[1];}
function currentSession(req){const id=sessionId(req),entry=sessions.get(id),now=Date.now();if(!entry)return false;if(now-entry.last>IDLE||now-entry.created>MAX_SESSION){sessions.delete(id);return false;}entry.last=now;return true;}
function clearCookie(res){res.set('Set-Cookie',COOKIE+'=; Max-Age=0'+cookieFlags);}
const loginPage=(error='')=>`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Pixel Track Pro — Sign in</title><style>body{background:#0e1117;color:#e6edf3;font:16px system-ui;padding:24px}main{max-width:390px;margin:9vh auto;padding:28px;background:#161b22;border:1px solid #30363d;border-radius:12px}label{display:block;margin:18px 0}input,button{box-sizing:border-box;width:100%;padding:12px;border:1px solid #66717e;border-radius:6px;background:#0e1117;color:inherit;font:inherit}button{background:#1f633e;cursor:pointer}p{color:#a1adbb}.error{color:#ff8e86}</style></head><body><main><h1>Pixel Track Pro 2.1</h1><p>Private dashboard · administrator sign-in</p><p class="error">${error}</p><form method="post" action="/login"><label>Username<input name="username" autocomplete="username" required maxlength="128"></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="512"></label><button>Sign in</button></form><p>Sessions expire after 30 minutes of inactivity.</p></main></body></html>`;
const inlineScript=(fs.readFileSync(path.join(__dirname,'public','index.html'),'utf8').match(/<script>([\s\S]*?)<\/script>/)||[])[1];
if(!inlineScript)throw Error('Dashboard script missing');
const scriptHash=crypto.createHash('sha256').update(inlineScript.replace(/\r\n?/g,'\n')).digest('base64');
app.use((req,res,next)=>{res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+scriptHash+"'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"});next();});
app.get('/login',(req,res)=>{if(currentSession(req))return res.redirect('/');res.type('html').send(loginPage());});
app.post('/login',express.urlencoded({extended:false,limit:'4kb'}),(req,res)=>{
 if(req.get('origin')!==ORIGIN)return res.sendStatus(403);
 if(limited(req)){res.set('Retry-After','900');return res.status(429).type('html').send(loginPage('Too many attempts. Try again in 15 minutes.'));}
 const userOK=equal(req.body?.username,ADMIN_USER),passwordOK=equal(req.body?.password,ADMIN_PASSWORD);
 if(!(userOK&&passwordOK)){failed(req,'Administrator sign-in failed');return res.status(401).type('html').send(loginPage('Incorrect username or password.'));}
 const prior=sessionId(req);if(prior)sessions.delete(prior);if(sessions.size>=100)sessions.delete(sessions.keys().next().value);const id=crypto.randomBytes(32).toString('hex'),now=Date.now();sessions.set(id,{created:now,last:now});res.set('Set-Cookie',COOKIE+'='+id+cookieFlags);auditEvent('Administrator signed in');res.redirect(303,'/');
});
const extensionRoute=(req)=>req.method==='POST'&&(/^\/api\/v2\/pixels(?:\/[^/]+\/(?:activate|cancel))?$/.test(req.path)||req.path==='/api/v2/check');
app.use((req,res,next)=>{
 if((req.method==='GET'||req.method==='HEAD')&&/^\/t\/[^/]+$/.test(req.path))return next();
 if(extensionRoute(req)){
  if(limited(req)){res.set('Retry-After','900');return res.sendStatus(429);}
  if(!equal(req.headers.authorization||'','Bearer '+TRACKING_API_KEY)){failed(req,'Extension authentication failed');return res.sendStatus(401);}
  return next();
 }
 if(!currentSession(req)){if(req.path.startsWith('/api/')||req.method!=='GET')return res.sendStatus(401);return res.redirect('/login');}
 if(!['GET','HEAD'].includes(req.method)&&(req.get('origin')!==ORIGIN||req.get('x-pixel-admin')!=='1'))return res.sendStatus(403);
 next();
});
app.use(express.json({limit:'32kb'}));
app.post('/api/logout',(req,res)=>{sessions.delete(sessionId(req));clearCookie(res);auditEvent('Administrator signed out');res.json({success:true});});
app.get('/api/security',(req,res)=>res.json({metadata_encryption:'AES-256-GCM',extension_access:'Restricted write-only API key',session_idle_minutes:30,retention_days:retention,failed_attempts_window:globalFailures.filter(t=>Date.now()-t<WINDOW).length,events:audit,log_scope:'Current server process only; resets on restart'}));
app.post('/api/v2/check',jsonOnly,(req,res)=>res.json({ok:true,version:'2.1'}));
app.use(express.static(path.join(__dirname,'public')));
setInterval(()=>{const now=Date.now();for(const [k,v] of sessions)if(now-v.last>IDLE||now-v.created>MAX_SESSION)sessions.delete(k);for(const [k,v] of failures)if(!v.some(t=>now-t<WINDOW))failures.delete(k);},60000).unref();
app.head('/t/:token', (req,res)=>res.status(200).type('gif').end());
app.get('/t/:token',wrap(async(req,res)=>{
 res.set({'Cache-Control':'no-store, no-cache, must-revalidate','Pragma':'no-cache','Expires':'0'});
 const client=await pool.connect();
 let pending=false;
 try {
  await client.query('BEGIN');
  const p=(await client.query('SELECT id,state,activated_at,reset_at FROM pixels WHERE token=$1 FOR UPDATE',[req.params.token])).rows[0];
  if(p && ['sent','legacy'].includes(p.state)){
   const now=Date.now();
   const cutoff=Math.max(now-60000,p.reset_at||0,p.activated_at||0);
   const recent=await client.query('SELECT 1 FROM events WHERE pixel_id=$1 AND opened_at >= $2 LIMIT 1',[p.id,cutoff]);
   if(!recent.rowCount) await client.query('INSERT INTO events(pixel_id,opened_at) VALUES($1,$2)',[p.id,now]);
  } else pending=true;
  await client.query('COMMIT');
 } catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
 // Do not supply a cacheable image while a message has not been sent.
 if(pending) return res.status(404).end();
 res.type('gif').send(gif);
}));
function jsonOnly(req,res,next){if(!req.is('application/json'))return res.sendStatus(415);next();}
async function create(req,res){
 const id=crypto.randomUUID(),token=crypto.randomBytes(24).toString('base64url');
 const minimal=req.body?.privacy==='minimal';
 const meta=Object.fromEntries(fields.map(k=>[k,minimal?'':text(req.body?.[k])]));
 await pool.query("INSERT INTO pixels(id,token,created_at,state,metadata_enc) VALUES($1,$2,$3,'pending',$4)",[id,token,Date.now(),encrypt(id,meta)]);
 res.status(201).json({id,token,state:'pending'});
}
app.post('/api/pixels',(req,res)=>res.sendStatus(410));
app.post('/api/v2/pixels',jsonOnly,wrap(create));
app.post('/api/v2/pixels/:id/activate',jsonOnly,wrap(async(req,res)=>{
 const now=Date.now();const supplied=Number(req.body?.sent_at);const sentAt=Number.isSafeInteger(supplied)&&supplied>0&&supplied<=now+60000?Math.min(now,supplied):now;
 const result=await pool.query(`UPDATE pixels SET state='sent',sent_at=COALESCE(sent_at,$2),activated_at=COALESCE(activated_at,$3) WHERE id=$1 AND state IN ('pending','sent') RETURNING id,state,sent_at`,[req.params.id,sentAt,now]);
 if(!result.rowCount)return res.sendStatus(404);res.json(result.rows[0]);
}));
app.post('/api/v2/pixels/:id/cancel',jsonOnly,wrap(async(req,res)=>{
 await pool.query("UPDATE pixels SET state='cancelled' WHERE id=$1 AND state='pending'",[req.params.id]);res.json({success:true});
}));
const aggregate=`SELECT p.id,p.metadata_enc,p.state,p.created_at,p.sent_at,p.activated_at,p.reset_at,
 COUNT(e.id) AS open_count,MIN(e.opened_at) AS first_opened_at,MAX(e.opened_at) AS last_opened_at
 FROM pixels p LEFT JOIN events e ON e.pixel_id=p.id AND e.opened_at>=COALESCE(p.activated_at,0) AND e.opened_at>COALESCE(p.reset_at,-1)`;
app.get('/api/pixels',wrap(async(req,res)=>res.json((await pool.query(aggregate+' GROUP BY p.id ORDER BY COALESCE(p.sent_at,p.created_at) DESC')).rows.map(reveal))));
app.get('/api/pixels/:id',wrap(async(req,res)=>{
 const p=(await pool.query(aggregate+' WHERE p.id=$1 GROUP BY p.id',[req.params.id])).rows[0];if(!p)return res.sendStatus(404);
 p.events=(await pool.query('SELECT opened_at FROM events WHERE pixel_id=$1 AND opened_at >= $2 AND opened_at > $3 ORDER BY opened_at DESC LIMIT 200',[p.id,p.activated_at||0,p.reset_at||-1])).rows;res.json(reveal(p));
}));
app.patch('/api/pixels/:id',jsonOnly,wrap(async(req,res)=>{
 if(typeof req.body?.label!=='string'||typeof req.body?.campaign!=='string')return res.sendStatus(400);
 const c=await pool.connect();try{await c.query('BEGIN');const row=(await c.query('SELECT id,metadata_enc FROM pixels WHERE id=$1 FOR UPDATE',[req.params.id])).rows[0];if(!row){await c.query('ROLLBACK');return res.sendStatus(404);}const meta=decrypt(row.id,row.metadata_enc);meta.label=text(req.body.label);meta.campaign=text(req.body.campaign);await c.query('UPDATE pixels SET metadata_enc=$2 WHERE id=$1',[row.id,encrypt(row.id,meta)]);await c.query('COMMIT');res.json({success:true});}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}
}));
app.post('/api/pixels/:id/reset',jsonOnly,wrap(async(req,res)=>{
 const r=await pool.query('UPDATE pixels SET reset_at=$2 WHERE id=$1 RETURNING id',[req.params.id,Date.now()]);if(!r.rowCount)return res.sendStatus(404);res.json({success:true});
}));
app.delete('/api/pixels/:id',jsonOnly,wrap(async(req,res)=>{const r=await pool.query('DELETE FROM pixels WHERE id=$1',[req.params.id]);if(!r.rowCount)return res.sendStatus(404);res.json({success:true});}));
app.get('/api/stats',wrap(async(req,res)=>{const rows=(await pool.query(aggregate+' GROUP BY p.id')).rows.filter(p=>p.state==='sent');res.json({total_pixels:rows.length,total_opens:rows.reduce((s,p)=>s+p.open_count,0),pixels_with_opens:rows.filter(p=>p.open_count>0).length});}));
app.get('/api/webhooks',(req,res)=>res.json([]));
app.use((err,req,res,next)=>{console.error('Request failed',err.code||err.name);if(res.headersSent)return next(err);res.status(500).json({error:'Internal server error'});});
init().then(async()=>{await purge();if(retention)setInterval(()=>purge().catch(e=>console.error('Retention job failed',e.code||e.name)),3600000).unref();app.listen(process.env.PORT||3000,()=>console.log('Pixel Track Pro 2.1: encrypted metadata migration complete; server ready'));}).catch(e=>{console.error('Initialization failed',e.code||e.name);process.exit(1);});
