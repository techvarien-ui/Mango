import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import Database from 'better-sqlite3';
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();
const isProd = process.env.NODE_ENV === 'production';
const jwtSecret = process.env.JWT_SECRET;
if (isProd && (!jwtSecret || jwtSecret.length < 32 || jwtSecret.includes('replace-with'))) {
  throw new Error('Set JWT_SECRET to a unique random value of at least 32 characters before production.');
}
const secret = jwtSecret || 'local-development-only-secret-change-before-deploy-000';
const db = new Database(process.env.DB_FILE || 'mango.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'listener' CHECK(role IN ('listener','admin')),
    vip_until TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS tracks (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, artist TEXT NOT NULL,
    artist_verified INTEGER NOT NULL DEFAULT 0, monetization_active INTEGER NOT NULL DEFAULT 0,
    audio_url TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY, user_id TEXT, track_id TEXT NOT NULL, listened_seconds INTEGER NOT NULL,
    qualified INTEGER NOT NULL, points INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY(track_id) REFERENCES tracks(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS artist_subscriptions (
    id TEXT PRIMARY KEY, artist_id TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0,
    verified_at TEXT, provider_reference TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS recovery_tokens (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS engagements_user_idx ON engagements(user_id, created_at);
`);
const seed = db.prepare('SELECT count(*) AS n FROM tracks').get();
if (!seed.n) {
  const add = db.prepare('INSERT INTO tracks (id,title,artist,artist_verified,monetization_active,audio_url) VALUES (?,?,?,?,?,?)');
  for (const [id,title,artist] of [['1','Pink + White','Frank Ocean'],['2','After the Storm','Kali Uchis'],['3','Bags','Clairo'],['4','Good Days','SZA'],['5','Sunset Lover','Petit Biscuit'],['6','Show Me How','Men I Trust']]) add.run(id,title,artist,1,1,null);
}
app.disable('x-powered-by');
app.set('trust proxy', isProd ? 1 : false);
app.use(helmet({ contentSecurityPolicy: isProd ? undefined : false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '32kb' }));
app.use(cookieParser());
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Please try again later.' } });
const writeLimiter = rateLimit({ windowMs: 60 * 1000, limit: 40, standardHeaders: 'draft-7', legacyHeaders: false });
app.use('/api/auth', authLimiter);
app.use('/api', writeLimiter);

// Same-origin browser app; reject cross-origin unsafe requests. Configure trustedOrigin for a separate frontend host.
app.use('/api', (req, res, next) => {
  if (!['POST','PUT','PATCH','DELETE'].includes(req.method)) return next();
  const origin = req.get('origin');
  const trusted = process.env.TRUSTED_ORIGIN;
  if (origin && trusted && origin !== trusted) return res.status(403).json({ error: 'Request origin is not allowed.' });
  if (origin && !trusted && process.env.NODE_ENV === 'production' && origin !== `${req.protocol}://${req.get('host')}`) return res.status(403).json({ error: 'Request origin is not allowed.' });
  next();
});
const signupSchema = z.object({ name: z.string().trim().min(2).max(60), email: z.string().trim().email().max(254), password: z.string().min(10).max(128) });
const loginSchema = z.object({ email: z.string().trim().email().max(254), password: z.string().min(1).max(128) });
function issueSession(res, user) {
  const token = jwt.sign({ sub: user.id }, secret, { expiresIn: '2h', issuer: 'mango', audience: 'mango-web' });
  res.cookie('mango_session', token, { httpOnly: true, secure: process.env.COOKIE_SECURE === 'true' || isProd, sameSite: 'strict', path: '/', maxAge: 2 * 60 * 60 * 1000 });
}
function requireAuth(req,res,next) {
  try {
    const token = req.cookies.mango_session;
    if (!token) return res.status(401).json({ error: 'Please log in to continue.' });
    const payload = jwt.verify(token, secret, { issuer: 'mango', audience: 'mango-web' });
    req.user = db.prepare('SELECT id,name,email,role,vip_until FROM users WHERE id=?').get(payload.sub);
    if (!req.user) return res.status(401).json({ error: 'Session is no longer valid.' });
    next();
  } catch { res.clearCookie('mango_session', { path: '/' }); return res.status(401).json({ error: 'Session expired. Please log in again.' }); }
}
function requireAdmin(req,res,next) { if (req.user?.role !== 'admin') return res.status(404).json({ error: 'Not found.' }); next(); }
function validate(schema, body) { const result = schema.safeParse(body); return result.success ? [result.data, null] : [null, result.error.issues[0]?.message || 'Invalid request.']; }
app.get('/api/health', (_req,res) => res.json({ status: 'ok' }));
app.post('/api/auth/register', async (req,res) => {
  const [input,error] = validate(signupSchema,req.body); if (error) return res.status(400).json({ error });
  const email = input.email.toLowerCase();
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'An account with that email already exists.' });
  const id = randomUUID(); const hash = await bcrypt.hash(input.password, 12);
  db.prepare('INSERT INTO users (id,name,email,password_hash) VALUES (?,?,?,?)').run(id,input.name,email,hash);
  const user = { id,name:input.name,email,role:'listener' }; issueSession(res,user); res.status(201).json({ user });
});
app.post('/api/auth/login', async (req,res) => {
  const [input,error] = validate(loginSchema,req.body); if (error) return res.status(400).json({ error });
  const user = db.prepare('SELECT id,name,email,role,password_hash,vip_until FROM users WHERE email=?').get(input.email.toLowerCase());
  if (!user || !(await bcrypt.compare(input.password,user.password_hash))) return res.status(401).json({ error: 'Email or password is not correct.' });
  issueSession(res,user); res.json({ user: { id:user.id,name:user.name,email:user.email,role:user.role,vip_until:user.vip_until } });
});
app.post('/api/auth/logout', (_req,res) => { res.clearCookie('mango_session',{ path:'/', httpOnly:true, sameSite:'strict', secure:process.env.COOKIE_SECURE==='true'||isProd }); res.status(204).end(); });
app.get('/api/auth/me', requireAuth, (req,res) => res.json({ user:req.user }));
app.post('/api/auth/recovery', (req,res) => {
  const parsed=z.object({email:z.string().email().max(254)}).safeParse(req.body);
  if(!parsed.success) return res.status(400).json({error:'Enter a valid email address.'});
  // Deliberately do not reveal whether the account exists. Connect a vetted email provider before issuing recovery links.
  res.json({message:'If an account exists for that address, recovery instructions will be sent.'});
});
app.get('/api/tracks', (_req,res) => res.json({tracks:db.prepare('SELECT id,title,artist,artist_verified AS verified,monetization_active AS monetization_active,audio_url FROM tracks ORDER BY created_at DESC').all()}));
app.post('/api/engagements', requireAuth, (req,res) => {
  const parsed=z.object({trackId:z.string().min(1),listenedSeconds:z.number().int().min(0).max(86400)}).safeParse(req.body);
  if(!parsed.success) return res.status(400).json({error:'Invalid engagement.'});
  const track=db.prepare('SELECT id,artist_verified,monetization_active FROM tracks WHERE id=?').get(parsed.data.trackId);
  if(!track) return res.status(404).json({error:'Track not found.'});
  const qualified=parsed.data.listenedSeconds>=30 ? 1:0;
  const points=qualified ? 1:0;
  const id=randomUUID();
  db.prepare('INSERT INTO engagements (id,user_id,track_id,listened_seconds,qualified,points) VALUES (?,?,?,?,?,?)').run(id,req.user.id,track.id,parsed.data.listenedSeconds,qualified,points);
  res.status(201).json({engagementId:id,qualified:!!qualified,points,monetizable:!!(qualified&&track.artist_verified&&track.monetization_active),note:'Earnings require a configured royalty policy and verified payment provider.'});
});
app.get('/api/account/summary',requireAuth,(req,res)=>{
  const stats=db.prepare('SELECT COALESCE(SUM(points),0) AS points,COUNT(*) AS streams FROM engagements WHERE user_id=? AND qualified=1').get(req.user.id);
  res.json({points:stats.points,qualifiedStreams:stats.streams,vipActive:!!req.user.vip_until&&new Date(req.user.vip_until)>new Date()});
});
// Secret URL is obscurity only; authorization is enforced independently for every admin request.
const adminPath=(process.env.ADMIN_ROUTE_PATH||'/control-room').replace(/\/$/,'');
app.get(`${adminPath}/api/overview`,requireAuth,requireAdmin,(_req,res)=>{
  const users=db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  const tracks=db.prepare('SELECT COUNT(*) AS count FROM tracks').get().count;
  const streams=db.prepare('SELECT COUNT(*) AS count FROM engagements').get().count;
  res.json({users,tracks,streams});
});
app.get(`${adminPath}/api/users`,requireAuth,requireAdmin,(_req,res)=>res.json({users:db.prepare('SELECT id,name,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 200').all()}));
app.get(`${adminPath}/api/engagements`,requireAuth,requireAdmin,(_req,res)=>res.json({engagements:db.prepare('SELECT id,user_id,track_id,listened_seconds,qualified,points,created_at FROM engagements ORDER BY created_at DESC LIMIT 200').all()}));
if (isProd) {
  const root=path.dirname(fileURLToPath(import.meta.url));
  app.use(express.static(path.join(root,'..','dist'),{index:false,immutable:true,maxAge:'1y'}));
  app.get('*',(req,res,next)=>req.path.startsWith('/api/')||req.path.startsWith(adminPath)?next():res.sendFile(path.join(root,'..','dist','index.html')));
}
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'Something went wrong.'});});
const port=Number(process.env.PORT)||3001;
app.listen(port,()=>console.log(`Mango API listening on http://localhost:${port}`));
