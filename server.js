'use strict';
require('dotenv').config();
const express = require('express');
const session = require('express-session');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn, execFile } = require('child_process');
const { promisify } = require('util');
const { WebSocketServer } = require('ws');
const cookie = require('cookie');
const AdmZip = require('adm-zip');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const USERNAME = process.env.PANEL_USERNAME || 'kyamzdevs@roxy.id';
const PASSWORD_HASH = process.env.PANEL_PASSWORD_HASH || 'scrypt$3fc273cf4c1896a0f6c0f45d358a61c1$92f3f6bfd89ddd0c16cb2e1add5bfa176becfdc3030c283b527258fefae949a865cb36e265034eadd461f65c3072a8a8d2273cea6246fedc825488a93d893f39';
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, '.data'));
const SERVERS_DIR = path.join(DATA_DIR, 'servers');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const KEYS_FILE = path.join(DATA_DIR, 'api-keys.json');
const execFileAsync = promisify(execFile);
async function verifyPassword(password, encoded) {
  try {
    const parts = String(encoded).split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const salt = Buffer.from(parts[1], 'hex'), expected = Buffer.from(parts[2], 'hex');
    const actual = await new Promise((resolve, reject) => crypto.scrypt(password, salt, expected.length, (err, key) => err ? reject(err) : resolve(key)));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('Set SESSION_SECRET (32+ chars) in Railway Variables.');
  process.exit(1);
}
fs.mkdirSync(SERVERS_DIR, { recursive: true });
for (const [file, initial] of [[USERS_FILE, []], [KEYS_FILE, []]]) { if (!fs.existsSync(file)) fs.writeFileSync(file, JSON.stringify(initial, null, 2), { mode: 0o600 }); }
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const writeJson = (file, data) => fs.writeFileSync(file, JSON.stringify(data, null, 2), { mode: 0o600 });
const hashSecret = value => crypto.createHash('sha256').update(String(value)).digest('hex');

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
const sessionMiddleware = session({
  name: 'roxylabs.ptero.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 12 * 60 * 60 * 1000 }
});
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));

const running = new Map();
// Satu proses restart per server agar klik berulang tidak meluncurkan instance ganda.
const restartJobs = new Map();
const sockets = new Map();
const logHistory = new Map();
const MAX_LOG_HISTORY = 200;
const MAX_UPLOAD = 10 * 1024 * 1024;
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_UPLOAD, files: 1 } });

function auth(req, res, next) {
  if (req.session && req.session.authenticated) return next();
  return res.status(401).json({ error: 'Sesi tidak valid. Silakan login kembali.' });
}
function safeId(id) {
  return typeof id === 'string' && /^[a-zA-Z0-9_-]{1,48}$/.test(id);
}
function serverDir(id) { if (!safeId(id)) throw new Error('ID server tidak valid'); return path.join(SERVERS_DIR, id); }
function metaPath(id) { return path.join(serverDir(id), 'panel.json'); }
function readMeta(id) { return JSON.parse(fs.readFileSync(metaPath(id), 'utf8')); }
function writeMeta(meta) { fs.writeFileSync(metaPath(meta.id), JSON.stringify(meta, null, 2)); }
function resolveFile(id, rel = '') {
  const root = serverDir(id);
  const normalized = String(rel).replace(/\\/g, '/');
  if (normalized.includes('\0') || normalized.split('/').some(p => p === '..')) throw new Error('Path tidak diizinkan');
  const target = path.resolve(root, normalized);
  if (target !== root && !target.startsWith(root + path.sep)) throw new Error('Path tidak diizinkan');
  return target;
}
function listServers() {
  return fs.readdirSync(SERVERS_DIR, { withFileTypes: true }).filter(x => x.isDirectory()).map(x => {
    try {
      const m = readMeta(x.name), proc = running.get(m.id);
      const record = proc ? null : readProcessRecord(m.id);
      const pid = Number(proc?.groupPid || proc?.child?.pid || (recordIsCurrent(record) ? record.pid : 0)) || null;
      return { ...m, status: pid ? 'running' : 'stopped', pid };
    } catch { return null; }
  }).filter(Boolean);
}
function sendLog(id, text) {
  const chunk = String(text).slice(0, 5000);
  let history = logHistory.get(id); if (!history) logHistory.set(id, history = []);
  history.push(chunk); if (history.length > MAX_LOG_HISTORY) history.splice(0, history.length - MAX_LOG_HISTORY);
  const set = sockets.get(id); if (!set) return;
  const msg = JSON.stringify({ type: 'log', text: chunk });
  for (const ws of set) if (ws.readyState === 1) ws.send(msg);
}
function getStats(id) {
  const proc = running.get(id);
  let memoryMB = 0;
  if (proc?.child?.pid) {
    try {
      const stat = fs.readFileSync(`/proc/${proc.child.pid}/status`, 'utf8');
      const m = stat.match(/VmRSS:\s+(\d+)\s+kB/); if (m) memoryMB = Math.round(Number(m[1]) / 1024 * 10) / 10;
    } catch {}
  }
  const record = proc ? null : readProcessRecord(id);
  const startedAt = proc?.startedAt || (recordIsCurrent(record) ? record.startedAt : 0);
  return { memoryMB, uptime: startedAt ? Math.floor((Date.now() - startedAt) / 1000) : 0 };
}

function processRecordPath(id) { return path.join(serverDir(id), '.panel-process.json'); }
function readProcessRecord(id) {
  try { return JSON.parse(fs.readFileSync(processRecordPath(id), 'utf8')); } catch { return null; }
}
function writeProcessRecord(id, pid) {
  let startTicks = null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const tail = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/);
    startTicks = tail[19] || null; // Linux stat field 22 (starttime)
  } catch {}
  const record = { pid: Number(pid), startTicks, serverId: id, startedAt: Date.now() };
  try { fs.writeFileSync(processRecordPath(id), JSON.stringify(record), { mode: 0o600 }); } catch {}
  return record;
}
function removeProcessRecord(id, pid) {
  const record = readProcessRecord(id);
  if (!record || !pid || Number(record.pid) === Number(pid)) {
    try { fs.unlinkSync(processRecordPath(id)); } catch {}
  }
}
function groupIsAlive(pid) {
  if (!pid || !Number.isInteger(Number(pid)) || Number(pid) <= 1) return false;
  try { process.kill(-Number(pid), 0); return true; }
  catch (e) { return e.code === 'EPERM'; }
}
function groupBelongsToServer(groupPid, id) {
  // If the shell leader exited but descendants remain in its process group,
  // identify them through inherited PANEL_SERVER_ID/cwd before signaling.
  try {
    const expectedDir = serverDir(id);
    for (const entry of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(entry)) continue;
      let stat;
      try { stat = fs.readFileSync(`/proc/${entry}/stat`, 'utf8'); } catch { continue; }
      const tail = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/);
      if (Number(tail[2]) !== Number(groupPid)) continue; // pgrp = stat field 5
      try {
        const env = fs.readFileSync(`/proc/${entry}/environ`, 'utf8');
        if (env.split('\0').includes(`PANEL_SERVER_ID=${id}`)) return true;
      } catch {}
      try {
        const cwd = fs.realpathSync(`/proc/${entry}/cwd`);
        if (cwd === expectedDir || cwd.startsWith(expectedDir + path.sep)) return true;
      } catch {}
    }
  } catch {}
  return false;
}
function recordIsCurrent(record) {
  if (!record || !groupIsAlive(Number(record.pid))) return false;
  if (record.startTicks) {
    try {
      const stat = fs.readFileSync(`/proc/${record.pid}/stat`, 'utf8');
      const tail = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/);
      if (tail[19] && tail[19] !== String(record.startTicks)) return false;
    } catch {
      return groupBelongsToServer(Number(record.pid), record.serverId);
    }
  }
  return true;
}
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
async function waitForGroupExit(pid, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!groupIsAlive(pid)) return true;
    await sleep(200);
  }
  return !groupIsAlive(pid);
}
async function terminateGroup(pid, child = null, graceMs = 5000, killWaitMs = 5000, id = null) {
  if (!pid || !groupIsAlive(pid)) {
    if (child && child.exitCode === null) {
      try { child.kill('SIGTERM'); } catch {}
    }
    return true;
  }
  try { process.kill(-Number(pid), 'SIGTERM'); } catch (e) {
    if (e.code !== 'ESRCH') { try { child?.kill('SIGTERM'); } catch {} }
  }
  let gone = await waitForGroupExit(Number(pid), graceMs);
  if (!gone) {
    if (id) sendLog(id, '[panel] Process group masih aktif; mengirim SIGKILL ke seluruh grup...\n');
    try { process.kill(-Number(pid), 'SIGKILL'); } catch (e) {
      if (e.code !== 'ESRCH') { try { child?.kill('SIGKILL'); } catch {} }
    }
    gone = await waitForGroupExit(Number(pid), killWaitMs);
  }
  return gone;
}

function signalProcessGroup(proc, signal) {
  const pid = Number(proc?.groupPid || proc?.child?.pid);
  if (!pid) return false;
  try { process.kill(-pid, signal); return true; }
  catch (error) {
    if (error.code !== 'ESRCH') {
      try { proc.child?.kill(signal); return true; } catch {}
    }
    return false;
  }
}
function stopServer(id, force = false) {
  const p = running.get(id);
  const record = p ? null : readProcessRecord(id);
  const pid = Number(p?.groupPid || p?.child?.pid || (recordIsCurrent(record) ? record.pid : 0));
  if (!pid) { removeProcessRecord(id); return false; }
  if (p) { p.autoStopping = true; p.stopping = true; }
  if (force) {
    // Kill is intentionally synchronous at request level; the caller waits via the async route.
    signalProcessGroup(p || { groupPid: pid }, 'SIGKILL');
  } else {
    signalProcessGroup(p || { groupPid: pid }, 'SIGTERM');
    if (p) {
      clearTimeout(p.forceKillTimer);
      p.forceKillTimer = setTimeout(() => {
        if (groupIsAlive(pid)) {
          sendLog(id, '[panel] Proses belum berhenti; mengirim SIGKILL ke seluruh process group.\n');
          signalProcessGroup(p, 'SIGKILL');
        }
      }, 5000);
      p.forceKillTimer.unref();
    }
  }
  return true;
}
function stopServer(id, force = false) {
  const p = running.get(id); if (!p || !p.child) return false;
  p.autoStopping = true;
  p.stopping = true;
  signalProcessGroup(p, force ? 'SIGKILL' : 'SIGTERM');
  if (!force) {
    clearTimeout(p.forceKillTimer);
    p.forceKillTimer = setTimeout(() => {
      if (p.child && p.child.exitCode === null) {
        sendLog(id, '[panel] Proses belum berhenti; mengirim SIGKILL ke seluruh process group.\n');
        signalProcessGroup(p, 'SIGKILL');
      }
    }, 5000);
    p.forceKillTimer.unref();
  }
  return true;
}
function startServer(id) {
  const meta = readMeta(id);
  const existing = running.get(id);
  if (existing?.child && existing.child.exitCode === null) throw new Error('Server sedang berjalan');
  const persisted = readProcessRecord(id);
  if (recordIsCurrent(persisted)) throw new Error(`Process group lama masih aktif (PID ${persisted.pid}). Hentikan dulu sebelum start agar session tidak dipakai ganda.`);
  removeProcessRecord(id);
  const cwd = serverDir(id);
  // Upgrade only the exact built-in demo file from older panel versions. Never overwrite user code.
  if (meta.runtime === 'node') {
    const entry = path.join(cwd, 'index.js');
    if (fs.existsSync(entry)) {
      const source = fs.readFileSync(entry, 'utf8').trim();
      if (/^console\.log\([\"']Bot berjalan[\"']\);?$/.test(source)) {
        fs.writeFileSync(entry, `console.log('Demo server aktif. Proses tetap berjalan.');\nconst keepAlive = setInterval(() => {}, 60_000);\nfor (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => { clearInterval(keepAlive); process.exit(0); });\n`);
        sendLog(id, '[panel] Template demo lama diperbarui agar proses tetap aktif.\n');
      }
    }
  } else if (meta.runtime === 'python') {
    const entry = path.join(cwd, 'main.py');
    if (fs.existsSync(entry)) {
      const source = fs.readFileSync(entry, 'utf8').trim();
      if (/^print\([\"']Bot berjalan[\"']\)$/.test(source)) {
        fs.writeFileSync(entry, `import signal\nimport time\n\nprint('Demo server aktif. Proses tetap berjalan.', flush=True)\nsignal.signal(signal.SIGTERM, lambda *_: exit(0))\nsignal.signal(signal.SIGINT, lambda *_: exit(0))\nwhile True:\n    time.sleep(60)\n`);
        sendLog(id, '[panel] Template demo lama diperbarui agar proses tetap aktif.\n');
      }
    }
  }
  const cmd = String(meta.startup || '').trim();
  if (!cmd) throw new Error('Perintah startup belum diatur');
  const proc = { child: null, groupPid: null, processRecord: null, startedAt: Date.now(), autoStopping: false, stopping: false, restartCount: 0, forceKillTimer: null, closed: false };
  // This command is intentionally owner-configurable: only the authenticated personal panel can call it.
  const child = spawn('/bin/sh', ['-lc', cmd], {
    cwd, shell: false, env: { ...process.env, PORT: String(meta.port || process.env.PORT || 3000), PANEL_SERVER_ID: id },
    stdio: ['pipe', 'pipe', 'pipe'], detached: true
  });
  proc.child = child;
  proc.groupPid = child.pid;
  proc.processRecord = writeProcessRecord(id, child.pid);
  running.set(id, proc);
  sendLog(id, `[panel] Menjalankan: ${cmd} (PID ${child.pid})\n`);
  child.stdout.on('data', b => sendLog(id, b.toString()));
  child.stderr.on('data', b => sendLog(id, b.toString()));
  child.on('error', e => sendLog(id, `[error] ${e.message}\n`));
  child.on('close', () => { proc.closed = true; });
  child.on('exit', (code, signal) => {
    clearTimeout(proc.forceKillTimer);
    sendLog(id, `\n[panel] Proses berhenti (code=${code}, signal=${signal || '-'})\n`);
    if (!groupIsAlive(proc.groupPid)) removeProcessRecord(id, proc.groupPid);
    else sendLog(id, `[panel] Shell PID ${proc.groupPid} berhenti tetapi process group masih aktif; record dipertahankan agar tidak start duplikat.\n`);
    const latest = running.get(id);
    if (latest === proc) {
      running.delete(id);
      let current; try { current = readMeta(id); } catch { return; }
      if (current.autoRestart && !proc.autoStopping && !groupIsAlive(proc.groupPid)) {
        setTimeout(() => { try { sendLog(id, '[panel] Auto-restart...\n'); startServer(id); } catch (e) { sendLog(id, `[panel] Restart gagal: ${e.message}\n`); } }, 2500).unref();
      }
    }
  });
  return child.pid;
}

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(401).json({ error: 'Email atau password salah.' });
  const email = username.trim().toLowerCase();
  const isAdmin = email === USERNAME.toLowerCase() && await verifyPassword(password, PASSWORD_HASH);
  const user = readJson(USERS_FILE).find(u => u.email === email && !u.disabled && u.passwordHash === hashSecret(password));
  if (!isAdmin && !user) return res.status(401).json({ error: 'Email atau password salah.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Gagal membuat sesi.' });
    req.session.authenticated = true; req.session.role = isAdmin ? 'admin' : 'user'; req.session.userId = isAdmin ? 'admin' : user.id; req.session.email = email;
    req.session.save(() => res.json({ ok: true, username: email, role: req.session.role }));
  });
});
app.post('/api/logout', auth, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/me', (req, res) => res.json({ authenticated: !!req.session?.authenticated, username: req.session?.email || USERNAME, role: req.session?.role || null }));
app.use('/api', auth);
function requireAdmin(req, res, next) { if (req.session?.role === 'admin') return next(); return res.status(403).json({ error: 'Khusus admin.' }); }
app.get('/api/admin/users', requireAdmin, (req, res) => { const users = readJson(USERS_FILE).map(({passwordHash, ...u}) => u); res.json({ total: users.length, users }); });
app.post('/api/admin/users', requireAdmin, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), password = String(req.body.password || '');
  if (!/^[a-z0-9._%+-]+@roxy\.id$/.test(email)) return res.status(400).json({error:'Email harus menggunakan domain @roxy.id.'});
  if (password.length < 12) return res.status(400).json({error:'Password minimal 12 karakter.'});
  const users = readJson(USERS_FILE); if (users.some(u => u.email === email) || email === USERNAME.toLowerCase()) return res.status(409).json({error:'Email sudah digunakan.'});
  const user = {id:crypto.randomUUID(), email, passwordHash:hashSecret(password), createdAt:new Date().toISOString(), disabled:false}; users.push(user); writeJson(USERS_FILE, users); res.status(201).json({ok:true,user:{id:user.id,email:user.email,createdAt:user.createdAt,disabled:false}});
});
app.patch('/api/admin/users/:id', requireAdmin, (req,res) => { const users=readJson(USERS_FILE), user=users.find(u=>u.id===req.params.id); if(!user)return res.status(404).json({error:'User tidak ditemukan.'}); user.disabled=!!req.body.disabled; writeJson(USERS_FILE,users); res.json({ok:true}); });
app.get('/api/admin/keys', requireAdmin, (req,res)=>res.json(readJson(KEYS_FILE).map(({hash,...k})=>k)));
app.post('/api/admin/keys', requireAdmin, (req,res)=>{ const label=String(req.body.label||'Bot CAPI').slice(0,60); const secret='roxy_capi_'+crypto.randomBytes(32).toString('hex'); const keys=readJson(KEYS_FILE); keys.push({id:crypto.randomUUID(),label,hash:hashSecret(secret),createdAt:new Date().toISOString(),last4:secret.slice(-4)}); writeJson(KEYS_FILE,keys); res.status(201).json({ok:true,key:secret,message:'Simpan sekarang. Kunci lengkap tidak akan ditampilkan lagi.'}); });
app.delete('/api/admin/keys/:id', requireAdmin, (req,res)=>{writeJson(KEYS_FILE,readJson(KEYS_FILE).filter(k=>k.id!==req.params.id));res.json({ok:true});});
app.post('/api/bot/users', (req,res)=>{ const token=String(req.get('x-capi-key')||''); const keys=readJson(KEYS_FILE); if(!token || !keys.some(k=>k.hash===hashSecret(token))) return res.status(401).json({error:'CAPI key tidak valid.'}); const email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||''); if(!/^[a-z0-9._%+-]+@roxy\.id$/.test(email)||password.length<12)return res.status(400).json({error:'Email @roxy.id dan password minimal 12 karakter diperlukan.'}); const users=readJson(USERS_FILE); if(users.some(u=>u.email===email)||email===USERNAME.toLowerCase())return res.status(409).json({error:'Email sudah digunakan.'}); const user={id:crypto.randomUUID(),email,passwordHash:hashSecret(password),createdAt:new Date().toISOString(),disabled:false};users.push(user);writeJson(USERS_FILE,users);res.status(201).json({ok:true,user:{id:user.id,email:user.email}}); });

function readContainerMemoryMB() {
  // Prefer the container's cgroup memory limits/usage (Railway), not the
  // underlying host's RAM. Fall back to Node's host memory values.
  try {
    const limitRaw = fs.readFileSync('/sys/fs/cgroup/memory.max', 'utf8').trim();
    const usedRaw = fs.readFileSync('/sys/fs/cgroup/memory.current', 'utf8').trim();
    if (limitRaw !== 'max') {
      const limit = Number(limitRaw), used = Number(usedRaw);
      if (Number.isFinite(limit) && limit > 0 && Number.isFinite(used)) {
        const totalMemoryMB = Math.max(1, Math.round(limit / 1024 / 1024));
        const usedMemoryMB = Math.max(0, Math.round(used / 1024 / 1024));
        return { totalMemoryMB, freeMemoryMB: Math.max(0, totalMemoryMB - usedMemoryMB) };
      }
    }
  } catch {}
  try {
    const limitRaw = fs.readFileSync('/sys/fs/cgroup/memory/memory.limit_in_bytes', 'utf8').trim();
    const usedRaw = fs.readFileSync('/sys/fs/cgroup/memory/memory.usage_in_bytes', 'utf8').trim();
    const limit = Number(limitRaw), used = Number(usedRaw);
    if (Number.isFinite(limit) && limit > 0 && limit < 1e15 && Number.isFinite(used)) {
      const totalMemoryMB = Math.max(1, Math.round(limit / 1024 / 1024));
      const usedMemoryMB = Math.max(0, Math.round(used / 1024 / 1024));
      return { totalMemoryMB, freeMemoryMB: Math.max(0, totalMemoryMB - usedMemoryMB) };
    }
  } catch {}
  return { totalMemoryMB: Math.round(os.totalmem()/1024/1024), freeMemoryMB: Math.round(os.freemem()/1024/1024) };
}
app.get('/api/overview', (req, res) => {
  const servers = listServers();
  const memory = readContainerMemoryMB();
  res.json({ servers, host: { hostname: os.hostname(), cpuCount: os.cpus().length, load: os.loadavg()[0], ...memory, node: process.version, python: 'Python 3 (available if installed)' } });
});
app.post('/api/servers', (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    const runtime = req.body.runtime === 'python' ? 'python' : 'node';
    if (!name) return res.status(400).json({ error: 'Nama server wajib diisi.' });
    const id = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    const dir = serverDir(id); fs.mkdirSync(dir, { recursive: true });
    const meta = { id, ownerId: req.session.userId || 'admin', name, runtime, startup: String(req.body.startup || (runtime === 'python' ? 'python3 main.py' : 'node index.js')).slice(0, 300), note: String(req.body.note || '').slice(0, 180), memoryMB: Number(req.body.memoryMB || 512), cpuPercent: Number(req.body.cpuPercent || 10), port: 0, autoRestart: !!req.body.autoRestart, createdAt: new Date().toISOString() };
    writeMeta(meta);
    fs.writeFileSync(path.join(dir, runtime === 'python' ? 'main.py' : 'index.js'), runtime === 'python' ? 'import time\nprint("Demo server aktif. Proses tetap berjalan.", flush=True)\nwhile True: time.sleep(60)\n' : 'console.log("Demo server aktif. Proses tetap berjalan.");\nsetInterval(() => {}, 60_000);\n');
    res.json({ ok: true, server: meta });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/servers/:id', (req, res) => {
  try {
    const m = readMeta(req.params.id), proc = running.get(m.id), record = proc ? null : readProcessRecord(m.id);
    const pid = Number(proc?.groupPid || proc?.child?.pid || (recordIsCurrent(record) ? record.pid : 0)) || null;
    res.json({ ...m, status: pid ? 'running' : 'stopped', pid, stats: getStats(m.id) });
  } catch (e) { res.status(404).json({ error: 'Server tidak ditemukan.' }); }
});
app.patch('/api/servers/:id', (req, res) => {
  try {
    const m = readMeta(req.params.id);
    const persisted = readProcessRecord(m.id);
    if (running.has(m.id) || recordIsCurrent(persisted)) return res.status(409).json({ error: 'Stop server sebelum mengubah pengaturan.' });
    if (req.body.name !== undefined) m.name = String(req.body.name).trim().slice(0, 60) || m.name;
    if (req.body.startup !== undefined) m.startup = String(req.body.startup).slice(0, 300);
    if (req.body.note !== undefined) m.note = String(req.body.note).slice(0, 180);
    if (req.body.memoryMB !== undefined) m.memoryMB = Math.max(128, Math.min(4096, Number(req.body.memoryMB) || 512));
    if (req.body.cpuPercent !== undefined) m.cpuPercent = Math.max(5, Math.min(100, Number(req.body.cpuPercent) || 10));
    if (req.body.autoRestart !== undefined) m.autoRestart = !!req.body.autoRestart;
    writeMeta(m); res.json({ ok: true, server: m });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
async function runServerAction(id, action) {
  if (restartJobs.has(id)) throw Object.assign(new Error('Aksi server sedang berlangsung. Tunggu hingga selesai.'), { status: 409 });
  const job = (async () => {
    if (action === 'start') {
      const old = running.get(id);
      const record = old ? null : readProcessRecord(id);
      const pid = Number(old?.groupPid || old?.child?.pid || (recordIsCurrent(record) ? record.pid : 0));
      if (pid && groupIsAlive(pid)) {
        const stopped = await terminateGroup(pid, old?.child || null, 5000, 5000, id);
        if (!stopped) throw Object.assign(new Error(`Process group PID ${pid} belum berhenti; start dibatalkan agar tidak terjadi session lock ganda.`), { status: 504 });
        if (old) {
          clearTimeout(old.forceKillTimer);
          if (running.get(id) === old) running.delete(id);
        }
        removeProcessRecord(id, pid);
      }
      return startServer(id);
    }
    if (action === 'stop' || action === 'kill') {
      const old = running.get(id);
      const record = old ? null : readProcessRecord(id);
      const pid = Number(old?.groupPid || old?.child?.pid || (recordIsCurrent(record) ? record.pid : 0));
      if (!pid) { removeProcessRecord(id); return { ok: true, stopped: false }; }
      if (old) { old.autoStopping = true; old.stopping = true; }
      const stopped = await terminateGroup(pid, old?.child || null, action === 'kill' ? 0 : 5000, 5000, id);
      if (!stopped) throw Object.assign(new Error(`Process group PID ${pid} masih aktif setelah dihentikan.`), { status: 504 });
      if (old) {
        clearTimeout(old.forceKillTimer);
        if (running.get(id) === old) running.delete(id);
      }
      removeProcessRecord(id, pid);
      return { ok: true, stopped: true };
    }
    if (action === 'restart') {
      const old = running.get(id);
      const record = old ? null : readProcessRecord(id);
      const pid = Number(old?.groupPid || old?.child?.pid || (recordIsCurrent(record) ? record.pid : 0));
      if (pid) {
        if (old) { old.autoStopping = true; old.stopping = true; }
        const stopped = await terminateGroup(pid, old?.child || null, 6000, 6000, id);
        if (!stopped) throw Object.assign(new Error(`Process group PID ${pid} belum berhenti setelah SIGTERM/SIGKILL. Restart dibatalkan agar session tidak dipakai ganda.`), { status: 504 });
        if (old) {
          clearTimeout(old.forceKillTimer);
          if (running.get(id) === old) running.delete(id);
        }
        removeProcessRecord(id, pid);
      }
      const lingering = readProcessRecord(id);
      if (recordIsCurrent(lingering)) throw Object.assign(new Error(`Process group PID ${lingering.pid} masih aktif. Restart dibatalkan.`), { status: 409 });
      removeProcessRecord(id);
      return startServer(id);
    }
    throw new Error('Aksi tidak dikenal.');
  })();
  restartJobs.set(id, job);
  try { return await job; }
  finally { if (restartJobs.get(id) === job) restartJobs.delete(id); }
}
app.post('/api/servers/:id/start', async (req, res) => {
  try { res.json({ ok: true, pid: await runServerAction(req.params.id, 'start') }); }
  catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.post('/api/servers/:id/stop', async (req, res) => {
  try { res.json(await runServerAction(req.params.id, 'stop')); }
  catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.post('/api/servers/:id/kill', async (req, res) => {
  try { res.json(await runServerAction(req.params.id, 'kill')); }
  catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.post('/api/servers/:id/restart', async (req, res) => {
  try {
    const pid = await runServerAction(req.params.id, 'restart');
    res.json({ ok: true, pid, status: 'restarted' });
  } catch (e) { res.status(e.status || 400).json({ error: e.message }); }
});
app.delete('/api/servers/:id', (req, res) => {
  try { const id = req.params.id; stopServer(id, true); fs.rmSync(serverDir(id), { recursive: true, force: true }); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/servers/:id/files', (req, res) => {
  try {
    const dir = resolveFile(req.params.id, req.query.path || '');
    const entries = fs.readdirSync(dir, { withFileTypes: true }).map(d => {
      const full = path.join(dir, d.name); let size = 0; try { size = d.isFile() ? fs.statSync(full).size : 0; } catch {}
      return { name: d.name, type: d.isDirectory() ? 'directory' : 'file', size };
    }).filter(x => x.name !== 'panel.json' && x.name !== '.panel-process.json').sort((a,b) => a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'directory' ? -1 : 1);
    res.json({ path: String(req.query.path || ''), entries });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/servers/:id/file', (req, res) => {
  try {
    const file = resolveFile(req.params.id, req.query.path || '');
    if (!fs.statSync(file).isFile()) return res.status(400).json({ error: 'Bukan file.' });
    if (fs.statSync(file).size > 2 * 1024 * 1024) return res.status(413).json({ error: 'File terlalu besar untuk editor (maks 2 MB).' });
    res.json({ content: fs.readFileSync(file, 'utf8') });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.put('/api/servers/:id/file', (req, res) => {
  try { const file = resolveFile(req.params.id, req.body.path || ''); if (!req.body.path || path.basename(file) === 'panel.json') return res.status(400).json({ error: 'Path file tidak valid.' }); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, String(req.body.content ?? ''), 'utf8'); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/upload', upload.single('file'), (req, res) => {
  try { if (!req.file) return res.status(400).json({ error: 'Pilih file.' }); const dir = resolveFile(req.params.id, req.body.path || ''); const name = path.basename(req.file.originalname); if (name === 'panel.json') return res.status(400).json({ error: 'Nama file tidak diizinkan.' }); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, name), req.file.buffer); res.json({ ok: true, name }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

// Extract ZIP archives safely inside the selected server directory.
app.post('/api/servers/:id/extract', (req, res) => {
  try {
    const archivePath = resolveFile(req.params.id, req.body.path || '');
    const stat = fs.statSync(archivePath);
    if (!stat.isFile() || path.extname(archivePath).toLowerCase() !== '.zip') {
      return res.status(400).json({ error: 'Pilih file ZIP yang valid.' });
    }
    if (stat.size > 10 * 1024 * 1024) {
      return res.status(413).json({ error: 'File ZIP melebihi batas 10 MB.' });
    }
    const parent = path.dirname(archivePath);
    const requested = String(req.body.destination || path.basename(archivePath, '.zip')).trim();
    if (!requested || requested.includes('/') || requested.includes('\\') || requested === '.' || requested === '..') {
      return res.status(400).json({ error: 'Nama folder tujuan tidak valid.' });
    }
    const destination = resolveFile(req.params.id, path.relative(serverDir(req.params.id), path.join(parent, requested)));
    if (fs.existsSync(destination)) return res.status(409).json({ error: 'Folder tujuan sudah ada. Ganti nama folder tujuan.' });

    const zip = new AdmZip(archivePath);
    const entries = zip.getEntries();
    if (!entries.length || entries.length > 3000) return res.status(400).json({ error: 'Jumlah isi ZIP tidak valid (maksimal 3000 item).' });
    let expandedBytes = 0;
    const root = path.resolve(destination);
    for (const entry of entries) {
      const entryName = String(entry.entryName || '').replace(/\\/g, '/');
      if (!entryName || entryName.startsWith('/') || /^[a-zA-Z]:/.test(entryName) ||
          entryName.split('/').some(part => part === '..' || part === '')) {
        // Empty segments are tolerated only for a trailing directory slash.
        if (!(entryName.endsWith('/') && entryName.split('/').slice(0, -1).every(part => part && part !== '..'))) {
          return res.status(400).json({ error: 'ZIP berisi path yang tidak aman.' });
        }
      }
      const target = path.resolve(root, entryName);
      if (target !== root && !target.startsWith(root + path.sep)) return res.status(400).json({ error: 'ZIP berisi path di luar folder tujuan.' });
      expandedBytes += Number(entry.header?.size || 0);
      if (expandedBytes > 200 * 1024 * 1024) return res.status(413).json({ error: 'Ukuran hasil ekstrak melebihi batas 200 MB.' });
    }
    fs.mkdirSync(destination, { recursive: false });
    try {
      for (const entry of entries) {
        const entryName = String(entry.entryName || '').replace(/\\/g, '/');
        const target = path.resolve(root, entryName);
        if (entry.isDirectory) fs.mkdirSync(target, { recursive: true });
        else {
          fs.mkdirSync(path.dirname(target), { recursive: true });
          fs.writeFileSync(target, entry.getData());
        }
      }
    } catch (err) {
      fs.rmSync(destination, { recursive: true, force: true });
      throw err;
    }
    res.json({ ok: true, destination: path.relative(serverDir(req.params.id), destination).replace(/\\/g, '/') });
  } catch (e) { res.status(400).json({ error: e.message || 'Gagal mengekstrak ZIP.' }); }
});

// Move multiple selected files/folders. Destination "../" is a shortcut to this server's root.
app.post('/api/servers/:id/move', (req, res) => {
  try {
    const id = req.params.id;
    const root = serverDir(id);
    const items = Array.isArray(req.body.paths) ? req.body.paths : [];
    const destinationInput = String(req.body.destination || '').trim();
    if (!items.length || items.length > 500) return res.status(400).json({ error: 'Pilih 1 sampai 500 item.' });
    if (!destinationInput) return res.status(400).json({ error: 'Masukkan folder tujuan.' });
    const destination = destinationInput === '../' || destinationInput === '..' ? root : resolveFile(id, destinationInput.replace(/^\.\//, ''));
    if (!fs.existsSync(destination) || !fs.statSync(destination).isDirectory()) return res.status(400).json({ error: 'Folder tujuan tidak ditemukan.' });

    const sources = [...new Set(items.map(v => String(v)))].map(rel => {
      const source = resolveFile(id, rel);
      if (source === root || path.basename(source) === 'panel.json' || !fs.existsSync(source)) throw new Error(`Item tidak valid: ${rel}`);
      const st = fs.lstatSync(source);
      if (st.isSymbolicLink()) throw new Error('Symbolic link tidak dapat dipindahkan.');
      if (st.isDirectory() && (destination === source || destination.startsWith(source + path.sep))) throw new Error('Folder tidak bisa dipindahkan ke dalam dirinya sendiri.');
      const target = path.join(destination, path.basename(source));
      if (fs.existsSync(target)) throw new Error(`Tujuan sudah memiliki item bernama ${path.basename(source)}.`);
      return { source, target };
    });
    for (const item of sources) fs.renameSync(item.source, item.target);
    res.json({ ok: true, moved: sources.length, destination: path.relative(root, destination).replace(/\\/g, '/') || '/' });
  } catch (e) { res.status(400).json({ error: e.message || 'Gagal memindahkan item.' }); }
});

app.post('/api/servers/:id/mkdir', (req, res) => {
  try { const name = String(req.body.name || '').trim(); if (!name || name.includes('/') || name.includes('\\')) return res.status(400).json({ error: 'Nama folder tidak valid.' }); fs.mkdirSync(resolveFile(req.params.id, path.join(req.body.path || '', name)), { recursive: false }); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/touch', (req, res) => {
  try { const name = String(req.body.name || '').trim(); if (!name || name.includes('/') || name.includes('\\') || name === 'panel.json') return res.status(400).json({ error: 'Nama file tidak valid.' }); fs.writeFileSync(resolveFile(req.params.id, path.join(req.body.path || '', name)), ''); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.delete('/api/servers/:id/file', (req, res) => {
  try { const file = resolveFile(req.params.id, req.body.path || ''); if (!req.body.path || path.basename(file) === 'panel.json') return res.status(400).json({ error: 'Path tidak valid.' }); fs.rmSync(file, { recursive: true, force: false }); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/servers/:id/files/bulk-delete', (req, res) => {
  try {
    const paths = Array.isArray(req.body.paths) ? req.body.paths : [];
    if (!paths.length) return res.status(400).json({ error: 'Pilih minimal satu file atau folder.' });
    if (paths.length > 1000) return res.status(413).json({ error: 'Maksimal 1.000 item sekali hapus.' });
    const root = serverDir(req.params.id);
    const targets = [...new Set(paths.map(value => String(value || ''))) ].map(rel => {
      if (!rel || path.basename(rel.replace(/\\/g, '/')) === 'panel.json') throw new Error('Path kosong atau file sistem tidak boleh dihapus.');
      const target = resolveFile(req.params.id, rel);
      if (target === root) throw new Error('Root server tidak boleh dihapus.');
      if (!fs.existsSync(target)) throw new Error(`Item tidak ditemukan: ${rel}`);
      return { rel, target };
    });
    // Cegah pengiriman path induk dan anak sekaligus agar hitungan hasil tetap jelas.
    for (let i = 0; i < targets.length; i++) for (let j = i + 1; j < targets.length; j++) {
      if (targets[i].target.startsWith(targets[j].target + path.sep) || targets[j].target.startsWith(targets[i].target + path.sep)) {
        throw new Error('Jangan pilih folder dan isi folder tersebut secara bersamaan.');
      }
    }
    for (const item of targets) fs.rmSync(item.target, { recursive: true, force: false });
    res.json({ ok: true, deleted: targets.length });
  } catch (e) { res.status(400).json({ error: e.message || 'Gagal menghapus item.' }); }
});

app.post('/api/servers/:id/command', (req, res) => {
  const p = running.get(req.params.id); const command = String(req.body.command || '').slice(0, 2000);
  if (!p?.child || p.child.exitCode !== null) return res.status(409).json({ error: 'Server sedang offline.' });
  try { p.child.stdin.write(command + '\n'); res.json({ ok: true }); } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/servers/:id/stats', (req, res) => { try { res.json(getStats(req.params.id)); } catch { res.status(404).json({ error: 'Tidak ditemukan.' }); } });

const server = app.listen(PORT, '0.0.0.0', () => console.log(`KYAMZ Panel listening on ${PORT}`));
const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', (request, socket, head) => {
  const pathname = new URL(request.url, 'http://localhost').pathname;
  const match = pathname.match(/^\/ws\/servers\/([a-zA-Z0-9_-]{1,48})$/);
  if (!match) return socket.destroy();
  const cookies = cookie.parse(request.headers.cookie || '');
  const sid = cookies['roxylabs.ptero.sid'];
  if (!sid) return socket.destroy();
  sessionMiddleware(request, { headersSent: false, statusCode: 200, getHeader: () => undefined, setHeader: () => {}, end: () => {}, writeHead: () => {} }, () => {
    // express-session attaches the loaded session; cookie parser/session middleware validates it.
    if (!request.session?.authenticated) return socket.destroy();
    wss.handleUpgrade(request, socket, head, ws => {
      const id = match[1]; let set = sockets.get(id); if (!set) sockets.set(id, set = new Set()); set.add(ws);
      ws.send(JSON.stringify({ type: 'log', text: `[panel] Console tersambung.\n${(logHistory.get(id) || []).join('')}` }));
      ws.on('close', () => { set.delete(ws); if (!set.size) sockets.delete(id); });
    });
  });
});
