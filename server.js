// Pixel Track Pro v2 — PostgreSQL; non-destructive migration from v1.
'use strict';
const express = require('express');
const { Pool, types } = require('pg');
const crypto = require('crypto');
const path = require('path');
const app = express();
const { DATABASE_URL, ADMIN_USER, ADMIN_PASSWORD, TOKEN_SECRET } = process.env;
if (![DATABASE_URL, ADMIN_USER, ADMIN_PASSWORD, TOKEN_SECRET].every(Boolean)) throw Error('Missing required environment variables');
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
 CREATE INDEX IF NOT EXISTS events_pixel_time_idx ON events(pixel_id,opened_at DESC);`);
}
app.disable('x-powered-by');
app.use((req,res,next)=>{
 res.set('Cache-Control','no-store');
 if ((req.method==='GET'||req.method==='HEAD') && /^\/t\/[^/]+$/.test(req.path)) return next();
 const digest = s=>crypto.createHash('sha256').update(s).digest();
 const expected='Basic '+Buffer.from(ADMIN_USER+':'+ADMIN_PASSWORD).toString('base64');
 if(!crypto.timingSafeEqual(digest(req.headers.authorization||''),digest(expected))){res.set('WWW-Authenticate','Basic realm="Pixel Track"');return res.status(401).send('Authentication required');}
 // JSON-only write routes plus no CORS prevent ordinary cross-site form writes.
 // Extension API calls use explicit Basic credentials over HTTPS.
 next();
});
app.use(express.json({limit:'32kb'}));
app.use(express.static(path.join(__dirname,'public')));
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
async function create(req,res,modern){
 const id=crypto.randomUUID(); const token=crypto.randomBytes(24).toString('base64url');
 const label=text(req.body?.label), campaign=text(req.body?.campaign), sender=modern?text(req.body?.sender):'', cc=modern?text(req.body?.cc):'';
 const state=modern?'pending':'legacy';
 await pool.query('INSERT INTO pixels(id,token,label,campaign,created_at,sender,cc,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[id,token,label,campaign,Date.now(),sender,cc,state]);
 res.status(201).json({id,token,label,campaign,state});
}
app.post('/api/pixels',jsonOnly,wrap((req,res)=>create(req,res,false)));
app.post('/api/v2/pixels',jsonOnly,wrap((req,res)=>create(req,res,true)));
app.post('/api/v2/pixels/:id/activate',jsonOnly,wrap(async(req,res)=>{
 const now=Date.now();const supplied=Number(req.body?.sent_at);const sentAt=Number.isSafeInteger(supplied)&&supplied>0&&supplied<=now+60000?Math.min(now,supplied):now;
 const result=await pool.query(`UPDATE pixels SET state='sent',sent_at=COALESCE(sent_at,$2),activated_at=COALESCE(activated_at,$3) WHERE id=$1 AND state IN ('pending','sent') RETURNING id,state,sent_at`,[req.params.id,sentAt,now]);
 if(!result.rowCount)return res.sendStatus(404);res.json(result.rows[0]);
}));
app.post('/api/v2/pixels/:id/cancel',jsonOnly,wrap(async(req,res)=>{
 await pool.query("UPDATE pixels SET state='cancelled' WHERE id=$1 AND state='pending'",[req.params.id]);res.json({success:true});
}));
const aggregate=`SELECT p.id,p.label,p.campaign,p.sender,p.cc,p.state,p.created_at,p.sent_at,p.activated_at,p.reset_at,
 COUNT(e.id) AS open_count,MIN(e.opened_at) AS first_opened_at,MAX(e.opened_at) AS last_opened_at
 FROM pixels p LEFT JOIN events e ON e.pixel_id=p.id AND e.opened_at>=COALESCE(p.activated_at,0) AND e.opened_at>COALESCE(p.reset_at,-1)`;
app.get('/api/pixels',wrap(async(req,res)=>res.json((await pool.query(aggregate+' GROUP BY p.id ORDER BY COALESCE(p.sent_at,p.created_at) DESC')).rows)));
app.get('/api/pixels/:id',wrap(async(req,res)=>{
 const p=(await pool.query(aggregate+' WHERE p.id=$1 GROUP BY p.id',[req.params.id])).rows[0];if(!p)return res.sendStatus(404);
 p.events=(await pool.query('SELECT opened_at FROM events WHERE pixel_id=$1 AND opened_at >= $2 AND opened_at > $3 ORDER BY opened_at DESC LIMIT 200',[p.id,p.activated_at||0,p.reset_at||-1])).rows;res.json(p);
}));
app.patch('/api/pixels/:id',jsonOnly,wrap(async(req,res)=>{
 if(typeof req.body?.label!=='string'||typeof req.body?.campaign!=='string')return res.sendStatus(400);
 const result=await pool.query('UPDATE pixels SET label=$1,campaign=$2 WHERE id=$3 RETURNING id',[text(req.body.label),text(req.body.campaign),req.params.id]);if(!result.rowCount)return res.sendStatus(404);res.json({success:true});
}));
app.post('/api/pixels/:id/reset',jsonOnly,wrap(async(req,res)=>{
 const r=await pool.query('UPDATE pixels SET reset_at=$2 WHERE id=$1 RETURNING id',[req.params.id,Date.now()]);if(!r.rowCount)return res.sendStatus(404);res.json({success:true});
}));
app.delete('/api/pixels/:id',jsonOnly,wrap(async(req,res)=>{const r=await pool.query('DELETE FROM pixels WHERE id=$1',[req.params.id]);if(!r.rowCount)return res.sendStatus(404);res.json({success:true});}));
app.get('/api/stats',wrap(async(req,res)=>{const rows=(await pool.query(aggregate+' GROUP BY p.id')).rows.filter(p=>p.state==='sent');res.json({total_pixels:rows.length,total_opens:rows.reduce((s,p)=>s+p.open_count,0),pixels_with_opens:rows.filter(p=>p.open_count>0).length});}));
app.get('/api/webhooks',(req,res)=>res.json([]));
app.use((err,req,res,next)=>{console.error('Request failed',err.code||err.name);if(res.headersSent)return next(err);res.status(500).json({error:'Internal server error'});});
init().then(()=>app.listen(process.env.PORT||3000,()=>console.log('Pixel Track Pro v2: PostgreSQL connected; server ready'))).catch(e=>{console.error('Initialization failed',e.code||e.name);process.exit(1);});
