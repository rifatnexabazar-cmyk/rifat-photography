const express = require('express');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 10000;
const isProduction = process.env.NODE_ENV === 'production';
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProduction ? { rejectUnauthorized: false } : false
});

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false }));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS bookings (
      id BIGSERIAL PRIMARY KEY,
      reference TEXT UNIQUE NOT NULL,
      customer_name VARCHAR(120) NOT NULL,
      phone VARCHAR(30) NOT NULL,
      event_date DATE NOT NULL,
      event_location VARCHAR(180) NOT NULL,
      package_name VARCHAR(120) NOT NULL,
      message TEXT,
      status VARCHAR(20) NOT NULL DEFAULT 'Pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD || !process.env.JWT_SECRET) {
    console.warn('ADMIN_EMAIL, ADMIN_PASSWORD and JWT_SECRET must be configured in Render environment variables.');
    return;
  }
  const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
  const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO admins(email,password_hash) VALUES($1,$2)
     ON CONFLICT(email) DO UPDATE SET password_hash = EXCLUDED.password_hash`, [email, hash]
  );
}

function requireAdmin(req, res, next) {
  const token = req.cookies?.admin_token;
  if (!token) return res.status(401).json({ error: 'Please log in.' });
  try {
    req.admin = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}
app.use((req,res,next)=>{
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|; )admin_token=([^;]+)/);
  req.cookies = req.cookies || {};
  if (match) req.cookies.admin_token = decodeURIComponent(match[1]);
  next();
});

app.post('/api/bookings', rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, message: {error:'Too many booking attempts. Please try again later.'} }), async (req,res)=>{
  try {
    const { customer_name, phone, event_date, event_location, package_name, message='' } = req.body || {};
    if (![customer_name,phone,event_date,event_location,package_name].every(v => typeof v === 'string' && v.trim())) {
      return res.status(400).json({error:'Please complete all required fields.'});
    }
    if (customer_name.length>120 || phone.length>30 || event_location.length>180 || package_name.length>120 || message.length>2000) {
      return res.status(400).json({error:'One or more fields are too long.'});
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(event_date) || new Date(event_date+'T00:00:00Z') < new Date(new Date().toISOString().slice(0,10)+'T00:00:00Z')) {
      return res.status(400).json({error:'Please choose a valid future event date.'});
    }
    const reference = 'RF' + Date.now().toString().slice(-8) + Math.floor(Math.random()*90+10);
    const result = await pool.query(
      `INSERT INTO bookings(reference,customer_name,phone,event_date,event_location,package_name,message)
       VALUES($1,$2,$3,$4,$5,$6,$7)
       RETURNING reference`, [reference,customer_name.trim(),phone.trim(),event_date,event_location.trim(),package_name.trim(),message.trim()]
    );
    res.status(201).json({ok:true,booking:{reference:result.rows[0].reference}});
  } catch(err) {
    console.error('Booking save failed:',err);
    res.status(500).json({error:'Booking could not be saved. Please contact us on WhatsApp.'});
  }
});

app.post('/api/admin/login', rateLimit({windowMs:15*60*1000,limit:8}), async(req,res)=>{
  try{
    const email=String(req.body.email||'').trim().toLowerCase();
    const password=String(req.body.password||'');
    const result=await pool.query('SELECT id,email,password_hash FROM admins WHERE email=$1',[email]);
    if(!result.rowCount || !(await bcrypt.compare(password,result.rows[0].password_hash))) return res.status(401).json({error:'Invalid email or password.'});
    const token=jwt.sign({id:result.rows[0].id,email:result.rows[0].email},process.env.JWT_SECRET,{expiresIn:'8h'});
    res.setHeader('Set-Cookie',`admin_token=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=28800`);
    res.json({ok:true});
  }catch(err){console.error(err);res.status(500).json({error:'Login failed.'});}
});
app.post('/api/admin/logout',(req,res)=>{res.setHeader('Set-Cookie','admin_token=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');res.json({ok:true});});
app.get('/api/admin/me',requireAdmin,(req,res)=>res.json({email:req.admin.email}));
app.get('/api/admin/bookings',requireAdmin,async(req,res)=>{
  const result=await pool.query('SELECT id,reference,customer_name,phone,event_date,event_location,package_name,message,status,created_at FROM bookings ORDER BY created_at DESC LIMIT 500');
  res.json({bookings:result.rows});
});
app.patch('/api/admin/bookings/:id',requireAdmin,async(req,res)=>{
  const allowed=['Pending','Confirmed','Completed','Cancelled'];
  const status=String(req.body.status||'');
  if(!allowed.includes(status)) return res.status(400).json({error:'Invalid status.'});
  const result=await pool.query('UPDATE bookings SET status=$1 WHERE id=$2 RETURNING id,status',[status,req.params.id]);
  if(!result.rowCount) return res.status(404).json({error:'Booking not found.'});
  res.json({ok:true,booking:result.rows[0]});
});

app.use(express.static(path.join(__dirname,'public')));
app.get('/admin',(req,res)=>res.sendFile(path.join(__dirname,'public','admin.html')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
initDb().then(()=>app.listen(PORT,'0.0.0.0',()=>console.log(`Rifat Photography listening on ${PORT}`))).catch(err=>{console.error('Database initialization failed:',err);process.exit(1);});
