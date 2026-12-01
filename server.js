/* =============================================================================
   Maricopa Concrete and Allied Company — Unified Support Backend
   Node.js + Express + MongoDB (Mongoose) + native WebSocket

   Serves BOTH the admin console (admin.html) and the customer widget (user.html).

   Admin API (JWT role=admin):
     POST   /api/admin/login
     POST   /api/admin/logout
     GET    /api/admin/me
     POST   /api/admin/presence
     GET    /api/admin/canned-replies
     GET    /api/admin/sessions
     GET    /api/admin/sessions/:id
     PATCH  /api/admin/sessions/:id
     POST   /api/admin/sessions/:id/assign
     POST   /api/admin/sessions/:id/close
     POST   /api/admin/sessions/:id/reopen
     GET    /api/admin/sessions/:id/messages
     POST   /api/admin/sessions/:id/messages
     POST   /api/admin/sessions/:id/attachments   (multipart, field "file")
     POST   /api/admin/sessions/:id/typing
     POST   /api/admin/sessions/:id/read

   Customer API (JWT role=user, sid claim):
     GET    /api/chat/status
     POST   /api/chat/sessions
     GET    /api/chat/sessions/:id/messages?after=<seq>
     POST   /api/chat/sessions/:id/messages
     POST   /api/chat/sessions/:id/attachments
     POST   /api/chat/sessions/:id/typing
     POST   /api/chat/sessions/:id/read
     POST   /api/chat/sessions/:id/close

   Legacy aliases (so either user.html variant keeps working):
     POST   /api/support/start
     POST   /api/support/:id/messages
     GET    /api/support/:id/messages

   WebSockets:
     WS     /ws/admin?token=<admin-jwt>
     WS     /ws/chat?sessionId=<sid>&token=<user-jwt>
   ============================================================================= */

'use strict';

require('dotenv').config();

const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { WebSocketServer, WebSocket } = require('ws');

/* ---------------------------------------------------------------------------
   Config
   --------------------------------------------------------------------------- */
const IS_PROD = process.env.NODE_ENV === 'production';

const CONFIG = {
  PORT: parseInt(process.env.PORT || '3000', 10),
  MONGO_URI: process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/mcac_support',
  JWT_SECRET: process.env.JWT_SECRET || 'dev-only-insecure-secret-change-me',
  JWT_EXPIRES_IN: process.env.JWT_EXPIRES_IN || '12h',
  ADMIN_EMAIL: (process.env.ADMIN_EMAIL || 'admin@maricopaconcrete.com').toLowerCase(),
  ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || 'admin123',
  UPLOAD_DIR: path.resolve(process.env.UPLOAD_DIR || 'uploads'),
  PUBLIC_BASE_URL: (process.env.PUBLIC_BASE_URL || '').replace(/\/$/, ''),
  CORS_ORIGIN: process.env.CORS_ORIGIN || (IS_PROD ? '' : '*'),
  MAX_FILE_MB: parseInt(process.env.MAX_FILE_MB || '10', 10),
  MAX_FILES: 5,
  MAX_MESSAGE_LENGTH: 4000,
  WS_MAX_BUFFERED: 1 * 1024 * 1024,     // FIX: backpressure cap (1 MB)
  WS_HEARTBEAT_MS: 30_000,               // FIX: heartbeat interval
  ALLOWED_FILE_TYPES: [
    'image/jpeg', 'image/png', 'image/webp', 'image/gif',
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text/plain'
  ],
  DEFAULT_CANNED: [
    { title: 'Greeting', text: 'Hi {{name}}, thanks for contacting Maricopa Concrete and Allied Company. This is {{agent}}. How can I help today?' },
    { title: 'Request project details', text: 'Could you tell me a bit more about the project: the location, approximate size or volume, and the date you need it?' },
    { title: 'Delivery details', text: 'To schedule a delivery I\'ll need the site address, your preferred date and time window, and a contact number for the driver.' },
    { title: 'Order lookup', text: 'Happy to check that for you. Could you share your order or invoice number?' },
    { title: 'Please hold', text: 'Thanks {{name}}, give me a moment while I look into that for you.' },
    { title: 'Follow up by email', text: 'I\'ll send the details to {{email}} shortly. Is there anything else I can help with?' },
    { title: 'Closing', text: 'Thanks for chatting with us, {{name}}. If you need anything else, just start a new chat any time.' }
  ]
};

// FIX: refuse to boot in production with the dev JWT secret.
if (IS_PROD && CONFIG.JWT_SECRET === 'dev-only-insecure-secret-change-me') {
  console.error('[fatal] JWT_SECRET must be set in production.');
  process.exit(1);
}

/* ---------------------------------------------------------------------------
   Mongo models
   --------------------------------------------------------------------------- */
const { Schema, model, Types } = mongoose;

const AdminSchema = new Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, index: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['admin', 'agent'], default: 'admin' },
  online: { type: Boolean, default: false },
  lastSeenAt: { type: Date, default: null },
  // FIX: token revocation — bump on logout; requireAuth rejects older tokens.
  tokenVersion: { type: Number, default: 0 }
}, { timestamps: true });

AdminSchema.methods.verifyPassword = function (plain) {
  return bcrypt.compare(plain, this.passwordHash);
};

const AttachmentSchema = new Schema({
  id: { type: String, required: true },
  url: { type: String, required: true },
  name: { type: String, required: true },
  size: { type: Number, default: 0 },
  type: { type: String, default: 'application/octet-stream' }
}, { _id: false });

const MessageSchema = new Schema({
  sessionId: { type: Schema.Types.ObjectId, ref: 'Session', required: true, index: true },
  seq: { type: Number, required: true },                       // monotonic per-session id (wire `id`)
  clientId: { type: String, default: null, index: true },
  sender: { type: String, enum: ['user', 'admin', 'system'], required: true },
  internal: { type: Boolean, default: false },                 // admin-only note
  text: { type: String, default: '', maxlength: CONFIG.MAX_MESSAGE_LENGTH },
  attachments: { type: [AttachmentSchema], default: [] },
  status: { type: String, enum: ['sending', 'sent', 'delivered', 'read', 'failed'], default: 'sent' },
  createdAt: { type: Date, default: Date.now, index: true }
}, { versionKey: false });

MessageSchema.index({ sessionId: 1, seq: 1 }, { unique: true });
MessageSchema.index({ sessionId: 1, sender: 1, seq: 1 });      // for unread counts

const SessionSchema = new Schema({
  user: {
    name: { type: String, required: true, trim: true, maxlength: 120 },
    email: { type: String, default: '', lowercase: true, trim: true, maxlength: 200 },
    phone: { type: String, default: '', trim: true, maxlength: 40 }
  },
  topic: { type: String, default: 'Something else', maxlength: 120 },
  status: { type: String, enum: ['open', 'closed'], default: 'open', index: true },
  assignedTo: { type: Schema.Types.ObjectId, ref: 'Admin', default: null },
  priority: { type: String, enum: ['normal', 'high'], default: 'normal' },
  tags: { type: [String], default: [] },
  online: { type: Boolean, default: false },
  typing: { type: Boolean, default: false },                   // admin typing (customer sees)
  adminTyping: { type: Boolean, default: false },              // alias kept for file-2 contract
  userTyping: { type: Boolean, default: false },               // customer typing (admin sees)
  adminReadUpTo: { type: Number, default: 0 },
  userReadUpTo: { type: Number, default: 0 },
  seq: { type: Number, default: 0 },                           // last allocated message seq
  lastMessage: {
    text: { type: String, default: '' },
    sender: { type: String, enum: ['user', 'admin', 'system'], default: 'system' },
    internal: { type: Boolean, default: false },
    hasAttachment: { type: Boolean, default: false },
    createdAt: { type: Date, default: null }
  },
  meta: {
    page: { type: String, default: '' },
    referrer: { type: String, default: '' },
    userAgent: { type: String, default: '' },
    language: { type: String, default: '' },
    timezone: { type: String, default: '' }
  },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now, index: true }
}, { versionKey: false });

SessionSchema.index({ status: 1, updatedAt: -1 });
SessionSchema.index({ 'user.email': 1 });
SessionSchema.index({ 'user.name': 'text', 'user.email': 'text', topic: 'text' });

const CannedReplySchema = new Schema({
  title: { type: String, required: true },
  text: { type: String, required: true },
  order: { type: Number, default: 0 }
}, { timestamps: true });

const Admin = model('Admin', AdminSchema);
const Session = model('Session', SessionSchema);
const Message = model('Message', MessageSchema);
const CannedReply = model('CannedReply', CannedReplySchema);

/* ---------------------------------------------------------------------------
   Auth helpers
   --------------------------------------------------------------------------- */
function signAdminToken(admin, remember) {
  return jwt.sign(
    { sub: admin._id.toString(), email: admin.email, role: admin.role, tv: admin.tokenVersion || 0, kind: 'admin' },
    CONFIG.JWT_SECRET,
    { expiresIn: remember ? '30d' : CONFIG.JWT_EXPIRES_IN }
  );
}

function signUserToken(sessionId) {
  return jwt.sign(
    { sid: sessionId.toString(), role: 'user', kind: 'user' },
    CONFIG.JWT_SECRET,
    { expiresIn: '30d' }
  );
}

function verifyToken(token) {
  return jwt.verify(token, CONFIG.JWT_SECRET);
}

function extractBearer(req) {
  const header = req.headers.authorization || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : null;
}

/** HTTP middleware: admin only. */
async function requireAuth(req, res, next) {
  try {
    const token = extractBearer(req);
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    const payload = verifyToken(token);
    if (payload.kind !== 'admin' || !payload.sub) {
      return res.status(401).json({ error: 'Invalid session' });
    }
    const admin = await Admin.findById(payload.sub).lean();
    if (!admin) return res.status(401).json({ error: 'Invalid session' });
    // FIX: token revocation — reject tokens issued before the last logout.
    if ((payload.tv || 0) !== (admin.tokenVersion || 0)) {
      return res.status(401).json({ error: 'Token revoked, please log in again' });
    }
    req.admin = admin;
    req.token = token;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * HTTP middleware: customer session owner.
 * Sets req.session. Session id must match the JWT's `sid`.
 */
async function requireUser(req, res, next) {
  try {
    const token = extractBearer(req);
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    const payload = verifyToken(token);
    if (payload.kind !== 'user' || !payload.sid) {
      return res.status(401).json({ error: 'Invalid session' });
    }
    const sid = req.params.id;
    if (sid !== payload.sid) return res.status(403).json({ error: 'Forbidden' });
    const s = await Session.findById(sid);
    if (!s) return res.status(404).json({ error: 'Session not found' });
    req.session = s;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/* ---------------------------------------------------------------------------
   Serialization — one wire format for both admin and customer
   --------------------------------------------------------------------------- */
function serializeAttachment(a) {
  return { id: a.id, url: a.url, name: a.name, size: a.size, type: a.type };
}

function serializeAdminRef(admin) {
  if (!admin) return null;
  if (typeof admin === 'object' && admin.name) return { id: admin._id.toString(), name: admin.name };
  return { id: admin.toString(), name: 'Agent' };
}

function serializeMessage(m) {
  return {
    id: m.seq,
    clientId: m.clientId || undefined,
    sender: m.sender,
    internal: !!m.internal,
    text: m.text || '',
    attachments: (m.attachments || []).map(serializeAttachment),
    createdAt: m.createdAt,
    status: m.status
  };
}

/** Customer-safe view: drops internal notes and admin-only fields. */
function serializeMessageForCustomer(m) {
  if (m.internal) return null;
  return serializeMessage(m);
}

function serializeSession(s, extra = {}) {
  const unread = extra.unread != null ? extra.unread : 0;
  return {
    id: s._id.toString(),
    user: { name: s.user.name, email: s.user.email, phone: s.user.phone },
    topic: s.topic,
    status: s.status,
    createdAt: s.createdAt,
    updatedAt: s.lastMessage && s.lastMessage.createdAt ? s.lastMessage.createdAt : s.updatedAt,
    lastMessage: s.lastMessage && s.lastMessage.createdAt ? {
      text: s.lastMessage.text,
      sender: s.lastMessage.sender,
      internal: s.lastMessage.internal,
      hasAttachment: s.lastMessage.hasAttachment,
      createdAt: s.lastMessage.createdAt
    } : null,
    unread,
    online: !!s.online,
    typing: !!s.typing,
    assignedTo: serializeAdminRef(s.assignedTo),
    priority: s.priority || 'normal',
    tags: s.tags || [],
    meta: s.meta || {}
  };
}

/* ---------------------------------------------------------------------------
   Realtime hub (two namespaces)
   --------------------------------------------------------------------------- */
const Hub = {
  /** Map<adminId, Set<WebSocket>> */
  adminClients: new Map(),
  /** Map<sessionId, Set<WebSocket>> */
  chatClients: new Map(),

  addAdmin(adminId, ws) {
    if (!this.adminClients.has(adminId)) this.adminClients.set(adminId, new Set());
    this.adminClients.get(adminId).add(ws);
  },
  removeAdmin(adminId, ws) {
    const set = this.adminClients.get(adminId);
    if (!set) return;
    set.delete(ws);
    if (set.size === 0) this.adminClients.delete(adminId);
  },
  addChat(sessionId, ws) {
    if (!this.chatClients.has(sessionId)) this.chatClients.set(sessionId, new Set());
    this.chatClients.get(sessionId).add(ws);
  },
  removeChat(sessionId, ws) {
    const set = this.chatClients.get(sessionId);
    if (!set) return;
    set.delete(ws);
    if (set.size === 0) this.chatClients.delete(sessionId);
  },

  /** FIX: safe send with backpressure check. */
  _send(ws, data) {
    if (ws.readyState !== WebSocket.OPEN) return;
    if (ws.bufferedAmount > CONFIG.WS_MAX_BUFFERED) return; // drop — client too slow
    try { ws.send(data); } catch { /* ignore dead socket */ }
  },

  broadcastAdmin(event) {
    const data = JSON.stringify(event);
    for (const set of this.adminClients.values()) {
      for (const ws of set) this._send(ws, data);
    }
  },
  sendToAdmin(adminId, event) {
    const set = this.adminClients.get(adminId);
    if (!set) return;
    const data = JSON.stringify(event);
    for (const ws of set) this._send(ws, data);
  },
  broadcastChat(sessionId, event) {
    const set = this.chatClients.get(sessionId);
    if (!set) return;
    const data = JSON.stringify(event);
    for (const ws of set) this._send(ws, data);
  },

  _statsTimer: null,
  scheduleStats() {
    if (this._statsTimer) return;
    this._statsTimer = setTimeout(async () => {
      this._statsTimer = null;
      try {
        const stats = await computeStats();
        this.broadcastAdmin({ type: 'stats', stats });
      } catch { /* ignore */ }
    }, 400);
  }
};

async function computeStats() {
  const [open, onlineCustomers] = await Promise.all([
    Session.countDocuments({ status: 'open' }),
    Session.countDocuments({ status: 'open', online: true })
  ]);
  return { open, unread: 0, onlineCustomers };
}

/* ---------------------------------------------------------------------------
   App setup
   --------------------------------------------------------------------------- */
const app = express();
app.set('trust proxy', 1);

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));

// FIX: in production, CORS_ORIGIN must be set — refuse wildcard there.
if (IS_PROD && (!CONFIG.CORS_ORIGIN || CONFIG.CORS_ORIGIN === '*')) {
  console.error('[fatal] CORS_ORIGIN must be set to an explicit origin list in production.');
  process.exit(1);
}
app.use(cors({
  origin: CONFIG.CORS_ORIGIN === '*' ? true : CONFIG.CORS_ORIGIN.split(',').map(s => s.trim()),
  credentials: true
}));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

fs.mkdirSync(CONFIG.UPLOAD_DIR, { recursive: true });
app.use('/uploads', express.static(CONFIG.UPLOAD_DIR, {
  maxAge: '7d',
  setHeaders(res) { res.setHeader('X-Content-Type-Options', 'nosniff'); }
}));

app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'] }));

/* ---------------------------------------------------------------------------
   Rate limiters
   --------------------------------------------------------------------------- */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again later.' }
});

// FIX: per-IP cap on customer session creation.
const sessionCreateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please slow down.' }
});

// FIX: per-IP cap on message sends (separate from login).
const messageLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Slow down a bit.' }
});

/* ---------------------------------------------------------------------------
   Upload middleware
   --------------------------------------------------------------------------- */
const storage = multer.diskStorage({
  destination(_req, _file, cb) { cb(null, CONFIG.UPLOAD_DIR); },
  filename(_req, file, cb) {
    const ext = path.extname(file.originalname).slice(0, 12).replace(/[^.a-z0-9]/gi, '');
    cb(null, `${Date.now()}-${crypto.randomBytes(8).toString('hex')}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: CONFIG.MAX_FILE_MB * 1024 * 1024, files: 1 },
  fileFilter(_req, file, cb) {
    if (CONFIG.ALLOWED_FILE_TYPES.includes(file.mimetype)) return cb(null, true);
    cb(new Error('Unsupported file type'));
  }
});

/* ---------------------------------------------------------------------------
   Auth routes
   --------------------------------------------------------------------------- */
app.post('/api/admin/login', loginLimiter, async (req, res, next) => {
  try {
    const { email, password, remember } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'Email and password are required' });

    const admin = await Admin.findOne({ email: String(email).toLowerCase().trim() });
    if (!admin) return res.status(401).json({ error: 'Invalid email or password' });

    const ok = await admin.verifyPassword(String(password));
    if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

    const token = signAdminToken(admin, !!remember);
    admin.online = true;
    admin.lastSeenAt = new Date();
    await admin.save();

    res.json({
      token,
      admin: { id: admin._id.toString(), name: admin.name, email: admin.email }
    });
  } catch (err) { next(err); }
});

// FIX: logout now bumps tokenVersion so the JWT stops working immediately.
app.post('/api/admin/logout', requireAuth, async (req, res, next) => {
  try {
    await Admin.updateOne(
      { _id: req.admin._id },
      { $set: { online: false, lastSeenAt: new Date() }, $inc: { tokenVersion: 1 } }
    );
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.get('/api/admin/me', requireAuth, async (req, res) => {
  res.json({
    admin: { id: req.admin._id.toString(), name: req.admin.name, email: req.admin.email, role: req.admin.role }
  });
});

app.post('/api/admin/presence', requireAuth, async (req, res, next) => {
  try {
    const online = !!req.body?.online;
    await Admin.updateOne({ _id: req.admin._id }, { $set: { online, lastSeenAt: new Date() } });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Canned replies
   --------------------------------------------------------------------------- */
app.get('/api/admin/canned-replies', requireAuth, async (_req, res, next) => {
  try {
    let replies = await CannedReply.find().sort({ order: 1, createdAt: 1 }).lean();
    // FIX: seed defaults on first read if empty — but only if the collection is empty.
    if (!replies.length) {
      replies = await CannedReply.insertMany(CONFIG.DEFAULT_CANNED.map((r, i) => ({ ...r, order: i })));
      replies = replies.map(r => r.toObject());
    }
    res.json({ replies: replies.map(r => ({ id: r._id.toString(), title: r.title, text: r.text })) });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Sessions — list
   --------------------------------------------------------------------------- */
app.get('/api/admin/sessions', requireAuth, async (req, res, next) => {
  try {
    const status = String(req.query.status || 'all');
    const q = String(req.query.q || '').trim();
    const limit = Math.min(parseInt(req.query.limit || '50', 10) || 50, 200);
    const cursor = req.query.cursor ? new Date(req.query.cursor) : null;

    const filter = {};
    if (status === 'open' || status === 'closed') filter.status = status;
    if (cursor && !isNaN(cursor.getTime())) filter.updatedAt = { $lt: cursor };
    if (q) {
      const rx = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
      filter.$or = [
        { 'user.name': rx }, { 'user.email': rx }, { 'user.phone': rx },
        { topic: rx }, { tags: rx }, { 'lastMessage.text': rx }
      ];
    }

    const docs = await Session.find(filter)
      .sort({ updatedAt: -1, _id: -1 })
      .limit(limit + 1)
      .populate('assignedTo', 'name')
      .lean();

    const hasMore = docs.length > limit;
    const page = hasMore ? docs.slice(0, limit) : docs;

    // FIX: single aggregation for unread counts (replaces the broken pipeline + N+1 loop).
    const sessionIds = page.map(d => d._id);
    const unreadAgg = await Message.aggregate([
      { $match: { sessionId: { $in: sessionIds }, sender: 'user' } },
      { $group: { _id: '$sessionId', maxSeq: { $max: '$seq' } } }
    ]);
    const maxBySession = new Map(unreadAgg.map(r => [r._id.toString(), r.maxSeq]));

    const unreadMap = new Map();
    for (const d of page) {
      const maxSeq = maxBySession.get(d._id.toString()) || 0;
      unreadMap.set(d._id.toString(), Math.max(0, maxSeq - (d.adminReadUpTo || 0)));
    }

    const sessions = page.map(d => serializeSession(d, { unread: unreadMap.get(d._id.toString()) || 0 }));
    const nextCursor = hasMore ? page[page.length - 1].updatedAt.toISOString() : null;
    const stats = await computeStats();

    res.json({ sessions, nextCursor, stats });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Sessions — single / patch / actions
   --------------------------------------------------------------------------- */
async function loadSessionOrReject(id, res) {
  if (!Types.ObjectId.isValid(id)) {
    res.status(404).json({ error: 'Conversation not found' });
    return null;
  }
  const s = await Session.findById(id).populate('assignedTo', 'name');
  if (!s) { res.status(404).json({ error: 'Conversation not found' }); return null; }
  return s;
}

app.get('/api/admin/sessions/:id', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;
    const unread = await Message.countDocuments({ sessionId: s._id, sender: 'user', seq: { $gt: s.adminReadUpTo || 0 } });
    res.json({ session: serializeSession(s, { unread }) });
  } catch (err) { next(err); }
});

app.patch('/api/admin/sessions/:id', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;

    if (req.body.priority && ['normal', 'high'].includes(req.body.priority)) s.priority = req.body.priority;
    if (Array.isArray(req.body.tags)) {
      s.tags = req.body.tags.map(t => String(t).trim()).filter(Boolean).slice(0, 12);
    }
    await s.save();
    await s.populate('assignedTo', 'name');

    Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
    Hub.scheduleStats();
    res.json({ session: serializeSession(s) });
  } catch (err) { next(err); }
});

app.post('/api/admin/sessions/:id/assign', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;

    const target = req.body?.adminId;
    if (target === null || target === undefined || target === '') {
      s.assignedTo = null;
    } else if (String(target) === 'me' || String(target) === req.admin._id.toString()) {
      s.assignedTo = req.admin._id;
    } else if (Types.ObjectId.isValid(target)) {
      s.assignedTo = target;
    } else {
      return res.status(400).json({ error: 'Invalid adminId' });
    }

    s.updatedAt = new Date();
    await s.save();
    await s.populate('assignedTo', 'name');

    Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
    Hub.scheduleStats();
    res.json({ session: serializeSession(s) });
  } catch (err) { next(err); }
});

app.post('/api/admin/sessions/:id/close', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;

    s.status = 'closed';
    s.typing = false;
    s.adminTyping = false;
    s.updatedAt = new Date();
    await s.save();

    const sys = await pushMessage(s, { sender: 'system', text: 'Conversation closed by ' + req.admin.name });
    // FIX: re-read so serializeSession sees the post-pushMessage lastMessage.
    const fresh = await Session.findById(s._id).populate('assignedTo', 'name');

    Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: serializeMessage(sys) });
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(fresh) });
    Hub.broadcastAdmin({ type: 'closed', sessionId: s._id.toString() });
    Hub.broadcastChat(s._id.toString(), { type: 'closed' });
    Hub.scheduleStats();
    res.json({ session: serializeSession(fresh) });
  } catch (err) { next(err); }
});

app.post('/api/admin/sessions/:id/reopen', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;

    s.status = 'open';
    s.updatedAt = new Date();
    await s.save();

    const sys = await pushMessage(s, { sender: 'system', text: 'Conversation reopened by ' + req.admin.name });
    const fresh = await Session.findById(s._id).populate('assignedTo', 'name');

    Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: serializeMessage(sys) });
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(fresh) });
    Hub.scheduleStats();
    res.json({ session: serializeSession(fresh) });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Messages — admin
   --------------------------------------------------------------------------- */
app.get('/api/admin/sessions/:id/messages', requireAuth, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;

    const after = Number(req.query.after || 0) || 0;
    const filter = { sessionId: s._id };
    if (after > 0) filter.seq = { $gt: after };

    const [messages, updates] = await Promise.all([
      Message.find(filter).sort({ seq: 1 }).lean(),
      after > 0
        ? Message.find({ sessionId: s._id, seq: { $lte: after }, sender: 'admin', status: { $ne: 'sent' } })
            .select('seq status').lean()
        : Promise.resolve([])
    ]);

    res.json({
      messages: messages.map(serializeMessage),
      updates: updates.map(u => ({ id: u.seq, status: u.status })),
      customer: { online: !!s.online, typing: !!s.userTyping },
      closed: s.status === 'closed'
    });
  } catch (err) { next(err); }
});

/**
 * FIX: atomic seq allocation + message insert + lastMessage update.
 * Returns the fresh session doc so callers can serialize immediately.
 */
async function pushMessage(session, data) {
  // 1) Atomically allocate the next seq.
  const updated = await Session.findOneAndUpdate(
    { _id: session._id },
    { $inc: { seq: 1 }, $set: { updatedAt: new Date() } },
    { new: true, projection: { seq: 1 } }
  );
  if (!updated) throw new Error('Session vanished');
  const seq = updated.seq;

  // 2) Insert the message.
  const doc = await Message.create({
    sessionId: session._id,
    seq,
    clientId: data.clientId || null,
    sender: data.sender,
    internal: !!data.internal,
    text: data.text || '',
    attachments: data.attachments || [],
    status: data.sender === 'admin' ? (data.status || 'sent') : 'sent',
    createdAt: new Date()
  });

  // 3) Update lastMessage snapshot (single $set; atomic per field, race window tiny).
  const lastMessage = {
    text: data.internal ? '[Internal note]' + (data.text ? ' ' + data.text : '') : (data.text || ''),
    sender: data.sender,
    internal: !!data.internal,
    hasAttachment: (data.attachments || []).length > 0,
    createdAt: doc.createdAt
  };
  await Session.updateOne(
    { _id: session._id },
    { $set: { lastMessage, updatedAt: doc.createdAt } }
  );

  // 4) Keep the in-memory copy in sync so callers that serialize `session` see fresh data.
  session.lastMessage = lastMessage;
  session.updatedAt = doc.createdAt;
  session.seq = seq;

  return doc;
}

app.post('/api/admin/sessions/:id/messages', requireAuth, messageLimiter, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;
    if (s.status === 'closed') return res.status(409).json({ error: 'Conversation is closed' });

    const { clientId, text, attachments, internal } = req.body || {};
    const cleanText = String(text || '').slice(0, CONFIG.MAX_MESSAGE_LENGTH);
    if (!cleanText.trim() && (!Array.isArray(attachments) || !attachments.length)) {
      return res.status(400).json({ error: 'Message cannot be empty' });
    }

    if (clientId) {
      const existing = await Message.findOne({ sessionId: s._id, clientId }).lean();
      if (existing) return res.json({ message: serializeMessage(existing) });
    }

    const doc = await pushMessage(s, {
      clientId: clientId || null,
      sender: 'admin',
      internal: !!internal,
      text: cleanText,
      attachments: Array.isArray(attachments) ? attachments.map(a => ({
        id: String(a.id || crypto.randomUUID()),
        url: String(a.url || ''),
        name: String(a.name || 'file'),
        size: Number(a.size) || 0,
        type: String(a.type || 'application/octet-stream')
      })) : [],
      status: 'sent'
    });

    const payload = serializeMessage(doc);

    // Admin sees everything including internal notes.
    Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: payload });
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
    // Customer only sees non-internal messages.
    if (!doc.internal) {
      Hub.broadcastChat(s._id.toString(), { type: 'message', message: payload });
    }

    // Simulated delivered/read transitions for the customer.
    if (!doc.internal) {
      setTimeout(() => transitionStatus(s._id, doc.seq, 'delivered').catch(() => {}), 700);
      if (s.online) setTimeout(() => transitionStatus(s._id, doc.seq, 'read').catch(() => {}), 2600);
    }

    Hub.scheduleStats();
    res.json({ message: payload });
  } catch (err) { next(err); }
});

const STATUS_ORDER = { sending: 0, sent: 1, delivered: 2, read: 3, failed: 0 };

/**
 * FIX: atomic status transition — refuses to downgrade.
 * Uses findOneAndUpdate with an $or of lower-status conditions.
 */
async function transitionStatus(sessionId, seq, status) {
  const target = STATUS_ORDER[status] ?? 0;
  // Build a filter that only matches if current status has a strictly lower order.
  const lower = Object.entries(STATUS_ORDER).filter(([, o]) => o < target).map(([k]) => k);
  if (!lower.length) return; // nothing to downgrade from

  const res = await Message.findOneAndUpdate(
    { sessionId, seq, status: { $in: lower } },
    { $set: { status } },
    { new: true, projection: { status: 1 } }
  );
  if (!res) return; // already at or above target
  Hub.broadcastAdmin({ type: 'status', sessionId: sessionId.toString(), id: seq, status });
  Hub.broadcastChat(sessionId.toString(), { type: 'status', id: seq, status });
}

/* ---------------------------------------------------------------------------
   Attachments — shared handler for admin + customer
   --------------------------------------------------------------------------- */
function uploadSingle(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err) {
      if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File too large (max ' + CONFIG.MAX_FILE_MB + ' MB)' });
      return res.status(400).json({ error: err.message || 'Upload failed' });
    }
    next();
  });
}

function buildAttachment(req) {
  const base = CONFIG.PUBLIC_BASE_URL || `${req.protocol}://${req.get('host')}`;
  return {
    id: crypto.randomUUID(),
    url: `${base}/uploads/${encodeURIComponent(req.file.filename)}`,
    name: req.file.originalname,
    size: req.file.size,
    type: req.file.mimetype
  };
}

app.post('/api/admin/sessions/:id/attachments', requireAuth, uploadSingle, async (req, res, next) => {
  try {
    const s = await loadSessionOrReject(req.params.id, res);
    if (!s) return;
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    res.json({ attachment: buildAttachment(req) });
  } catch (e) { next(e); }
});

/* ---------------------------------------------------------------------------
   Typing / read receipts — admin
   --------------------------------------------------------------------------- */
app.post('/api/admin/sessions/:id/typing', requireAuth, async (req, res, next) => {
  try {
    if (!Types.ObjectId.isValid(req.params.id)) return res.json({ ok: true });
    const typing = !!req.body?.typing;
    await Session.updateOne({ _id: req.params.id }, { $set: { typing, adminTyping: typing } });
    Hub.broadcastChat(req.params.id, { type: 'typing', typing });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

app.post('/api/admin/sessions/:id/read', requireAuth, async (req, res, next) => {
  try {
    if (!Types.ObjectId.isValid(req.params.id)) return res.json({ ok: true });
    const upTo = Number(req.body?.upToId) || 0;
    if (upTo > 0) {
      await Session.updateOne(
        { _id: req.params.id, $or: [{ adminReadUpTo: { $lt: upTo } }, { adminReadUpTo: { $exists: false } }] },
        { $set: { adminReadUpTo: upTo } }
      );
    }
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Customer API — /api/chat/*
   --------------------------------------------------------------------------- */

/* Status — matches GET /api/chat/status */
app.get('/api/chat/status', async (_req, res) => {
  res.json({
    online: true,
    avgReplyMinutes: 5,
    hours: process.env.BUSINESS_HOURS || ''
  });
});

/* Start — POST /api/chat/sessions */
app.post('/api/chat/sessions', sessionCreateLimiter, async (req, res, next) => {
  try {
    const { name, email, phone = '', topic = 'Something else', message = '', meta = {} } = req.body || {};
    if (typeof name !== 'string' || name.trim().length < 2) {
      return res.status(400).json({ error: 'Name is required' });
    }
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim())) {
      return res.status(400).json({ error: 'Valid email is required' });
    }

    const session = await Session.create({
      user: {
        name: name.trim().slice(0, 120),
        email: email.trim().toLowerCase().slice(0, 200),
        phone: String(phone).slice(0, 40)
      },
      topic: String(topic).slice(0, 120) || 'Something else',
      meta: sanitizeMeta(meta, req.get('user-agent') || ''),
      online: true
    });

    const out = [];
    if (message && String(message).trim()) {
      const userMsg = await pushMessage(session, {
        sender: 'user',
        text: String(message).trim().slice(0, CONFIG.MAX_MESSAGE_LENGTH),
        status: 'delivered'
      });
      out.push(userMsg);
    }
    // Welcome from the team.
    const first = session.user.name.split(' ')[0];
    const welcomeText = `Hi ${first}, thanks for reaching out to Maricopa Concrete and Allied Company. ` +
      (session.topic && session.topic !== 'Something else' ? `I've noted your request: "${session.topic}". ` : '') +
      `How can I help you today?`;
    const welcome = await pushMessage(session, { sender: 'admin', text: welcomeText, status: 'sent' });
    out.push(welcome);

    const token = signUserToken(session._id);

    // Broadcast to admins + chat subscribers.
    const fresh = await Session.findById(session._id).populate('assignedTo', 'name');
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(fresh) });
    Hub.broadcastAdmin({ type: 'message', sessionId: session._id.toString(), message: serializeMessage(welcome) });
    Hub.scheduleStats();

    res.status(201).json({
      sessionId: session._id.toString(),
      token,
      admin: { name: 'Support Team', online: true },
      messages: out.map(serializeMessage)
    });
  } catch (err) { next(err); }
});

/* Fetch — GET /api/chat/sessions/:id/messages?after=<seq> */
app.get('/api/chat/sessions/:id/messages', requireUser, async (req, res, next) => {
  try {
    const s = req.session;
    const after = Number(req.query.after) || 0;

    const filter = { sessionId: s._id, internal: { $ne: true } };
    if (after > 0) filter.seq = { $gt: after };
    const messages = await Message.find(filter).sort({ seq: 1 }).lean();

    const updates = after > 0
      ? await Message.find({ sessionId: s._id, seq: { $lte: after }, sender: 'user', status: { $ne: 'sent' } })
          .select('seq status').lean()
      : [];

    res.json({
      messages: messages.map(serializeMessage),
      updates: updates.map(u => ({ id: u.seq, status: u.status })),
      admin: { online: true, typing: !!s.adminTyping || !!s.typing },
      closed: s.status === 'closed'
    });
  } catch (err) { next(err); }
});

/* Send — POST /api/chat/sessions/:id/messages */
app.post('/api/chat/sessions/:id/messages', requireUser, messageLimiter, async (req, res, next) => {
  try {
    const s = req.session;
    if (s.status === 'closed') return res.status(410).json({ error: 'Session closed' });

    const { clientId, text = '', attachments = [] } = req.body || {};
    if (!text && (!Array.isArray(attachments) || attachments.length === 0)) {
      return res.status(400).json({ error: 'Message cannot be empty' });
    }

    if (clientId) {
      const dup = await Message.findOne({ sessionId: s._id, clientId: String(clientId) }).lean();
      if (dup) return res.json({ message: serializeMessage(dup) });
    }

    const cleanAtts = Array.isArray(attachments)
      ? attachments
          .filter(a => a && typeof a.url === 'string' && typeof a.name === 'string')
          .slice(0, CONFIG.MAX_FILES)
          .map(a => ({
            id: String(a.id || crypto.randomUUID()),
            url: String(a.url).slice(0, 2000),
            name: String(a.name).slice(0, 200),
            size: Number(a.size) || 0,
            type: String(a.type || 'application/octet-stream').slice(0, 120)
          }))
      : [];

    const doc = await pushMessage(s, {
      clientId: clientId ? String(clientId).slice(0, 80) : undefined,
      sender: 'user',
      text: String(text || '').slice(0, CONFIG.MAX_MESSAGE_LENGTH),
      attachments: cleanAtts,
      status: 'sent'
    });

    const payload = serializeMessage(doc);
    Hub.broadcastChat(s._id.toString(), { type: 'message', message: payload });
    Hub.broadcastChat(s._id.toString(), { type: 'status', id: doc.seq, status: 'sent' });
    Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: payload });
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
    Hub.scheduleStats();

    res.json({ message: payload });
  } catch (err) { next(err); }
});

/* Attachments — POST /api/chat/sessions/:id/attachments */
app.post('/api/chat/sessions/:id/attachments', requireUser, uploadSingle, async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    res.json({ attachment: buildAttachment(req) });
  } catch (err) { next(err); }
});

/* Typing — POST /api/chat/sessions/:id/typing */
app.post('/api/chat/sessions/:id/typing', requireUser, async (req, res, next) => {
  try {
    const typing = !!req.body?.typing;
    await Session.updateOne({ _id: req.session._id }, { $set: { userTyping: typing } });
    Hub.broadcastAdmin({ type: 'user_typing', sessionId: req.session._id.toString(), typing });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* Read — POST /api/chat/sessions/:id/read */
app.post('/api/chat/sessions/:id/read', requireUser, async (req, res, next) => {
  try {
    const s = req.session;
    const upTo = Number(req.body?.upToId) || 0;
    if (upTo > 0 && upTo > (s.userReadUpTo || 0)) {
      await Session.updateOne({ _id: s._id }, { $set: { userReadUpTo: upTo } });
      // Mark admin messages as read.
      await Message.updateMany(
        { sessionId: s._id, sender: 'admin', seq: { $lte: upTo }, status: { $ne: 'read' } },
        { $set: { status: 'read' } }
      );
      Hub.broadcastAdmin({ type: 'read_by_user', sessionId: s._id.toString(), upToId: upTo });
    }
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* Close — POST /api/chat/sessions/:id/close */
app.post('/api/chat/sessions/:id/close', requireUser, async (req, res, next) => {
  try {
    const s = req.session;
    if (s.status !== 'closed') {
      s.status = 'closed';
      s.updatedAt = new Date();
      await s.save();
      const sys = await pushMessage(s, { sender: 'system', text: 'Conversation closed by user.' });
      Hub.broadcastChat(s._id.toString(), { type: 'closed' });
      Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: serializeMessage(sys) });
      Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
      Hub.scheduleStats();
    }
    res.json({ ok: true });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Legacy aliases — /api/support/*  (file 1 contract)
   These map to the same underlying session store; the "token" returned is a JWT.
   --------------------------------------------------------------------------- */
app.post('/api/support/start', sessionCreateLimiter, async (req, res, next) => {
  // Delegate to the same handler logic.
  req.url = '/api/chat/sessions';
  return app._router.handle(req, res, next);
});

app.post('/api/support/:id/messages', async (req, res, next) => {
  // Legacy customer endpoint had no auth; only allow if the session is very new (< 5 min).
  try {
    if (!Types.ObjectId.isValid(req.params.id)) return res.status(404).json({ error: 'Not found' });
    const s = await Session.findById(req.params.id);
    if (!s) return res.status(404).json({ error: 'Not found' });
    if (s.status === 'closed') return res.status(409).json({ error: 'Conversation is closed' });
    if (Date.now() - new Date(s.createdAt).getTime() > 5 * 60 * 1000) {
      return res.status(401).json({ error: 'Session token required for this conversation' });
    }
    const text = String(req.body?.text || '').slice(0, CONFIG.MAX_MESSAGE_LENGTH);
    if (!text.trim()) return res.status(400).json({ error: 'Message required' });
    const doc = await pushMessage(s, { sender: 'user', text });
    Hub.broadcastChat(s._id.toString(), { type: 'message', message: serializeMessage(doc) });
    Hub.broadcastAdmin({ type: 'message', sessionId: s._id.toString(), message: serializeMessage(doc) });
    Hub.broadcastAdmin({ type: 'session', session: serializeSession(s) });
    res.json({ message: serializeMessage(doc) });
  } catch (err) { next(err); }
});

app.get('/api/support/:id/messages', async (req, res, next) => {
  try {
    if (!Types.ObjectId.isValid(req.params.id)) return res.status(404).json({ error: 'Not found' });
    const s = await Session.findById(req.params.id);
    if (!s) return res.status(404).json({ error: 'Not found' });
    const after = Number(req.query.after || 0) || 0;
    const filter = { sessionId: s._id, internal: { $ne: true } };
    if (after > 0) filter.seq = { $gt: after };
    const messages = await Message.find(filter).sort({ seq: 1 }).lean();
    res.json({
      messages: messages.map(serializeMessage),
      closed: s.status === 'closed'
    });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------------------
   Health check
   --------------------------------------------------------------------------- */
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    uptime: process.uptime(),
    mongo: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
    timestamp: new Date().toISOString()
  });
});

/* ---------------------------------------------------------------------------
   404 + SPA fallback
   FIX: explicit routes; works on Express 4 and 5. Never shadows /api or /uploads.
   --------------------------------------------------------------------------- */
app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));

const PUBLIC_DIR = path.join(__dirname, 'public');
const ADMIN_HTML = path.join(PUBLIC_DIR, 'admin.html');
const USER_HTML = path.join(PUBLIC_DIR, 'user.html');

function sendIfExists(file, res) {
  if (fs.existsSync(file)) return res.sendFile(file);
  return res.status(404).send('Not found');
}

app.get(['/', '/admin', '/admin/*'], (_req, res) => sendIfExists(ADMIN_HTML, res));
app.get(['/chat', '/chat/*', '/support', '/support/*'], (_req, res) => sendIfExists(USER_HTML, res));

/* ---------------------------------------------------------------------------
   Error handling
   --------------------------------------------------------------------------- */
app.use((err, _req, res, _next) => {
  console.error('[error]', err);
  if (err && err.code === 11000) return res.status(409).json({ error: 'Duplicate record' });
  if (err && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: `File too large (max ${CONFIG.MAX_FILE_MB} MB)` });
  }
  if (err && err.name === 'MulterError') {
    return res.status(400).json({ error: err.message });
  }
  const status = err.status || 500;
  res.status(status).json({ error: status === 500 ? 'Internal server error' : err.message });
});

/* ---------------------------------------------------------------------------
   HTTP + WebSocket server
   --------------------------------------------------------------------------- */
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

/* Heartbeat: prune dead sockets. */
const heartbeat = setInterval(() => {
  for (const set of Hub.adminClients.values()) {
    for (const ws of set) { if (!ws.isAlive) { try { ws.terminate(); } catch {} } else { ws.isAlive = false; try { ws.ping(); } catch {} } }
  }
  for (const set of Hub.chatClients.values()) {
    for (const ws of set) { if (!ws.isAlive) { try { ws.terminate(); } catch {} } else { ws.isAlive = false; try { ws.ping(); } catch {} } }
  }
}, CONFIG.WS_HEARTBEAT_MS);
heartbeat.unref();

server.on('upgrade', (req, socket, head) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { socket.destroy(); return; }

  const isAdmin = url.pathname === '/ws/admin';
  const isChat = url.pathname === '/ws/chat';
  if (!isAdmin && !isChat) { socket.destroy(); return; }

  const token = url.searchParams.get('token');
  if (!token) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); socket.destroy(); return; }

  let payload;
  try { payload = verifyToken(token); } catch {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); socket.destroy(); return;
  }

  if (isAdmin) {
    if (payload.kind !== 'admin' || !payload.sub) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); socket.destroy(); return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.adminId = payload.sub;
      ws.isAdmin = true;
      ws.isAlive = true;
      wss.emit('connection', ws, req);
    });
  } else {
    if (payload.kind !== 'user' || !payload.sid) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); socket.destroy(); return;
    }
    const sessionId = url.searchParams.get('sessionId');
    if (!sessionId || sessionId !== payload.sid) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); socket.destroy(); return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.sessionId = sessionId;
      ws.isAdmin = false;
      ws.isAlive = true;
      wss.emit('connection', ws, req);
    });
  }
});

wss.on('connection', async (ws) => {
  ws.on('pong', () => { ws.isAlive = true; });

  if (ws.isAdmin) {
    Hub.addAdmin(ws.adminId, ws);
    await Admin.updateOne({ _id: ws.adminId }, { $set: { online: true, lastSeenAt: new Date() } }).catch(() => {});
    try {
      const stats = await computeStats();
      Hub._send(ws, JSON.stringify({ type: 'stats', stats }));
    } catch { /* ignore */ }
  } else {
    Hub.addChat(ws.sessionId, ws);
    Hub._send(ws, JSON.stringify({ type: 'presence', online: true }));
  }

  ws.on('message', (raw) => {
    try {
      const evt = JSON.parse(raw.toString());
      if (evt && evt.type === 'ping') {
        Hub._send(ws, JSON.stringify({ type: 'pong', t: Date.now() }));
      }
    } catch { /* ignore malformed */ }
  });

  ws.on('close', () => {
    if (ws.isAdmin) {
      Hub.removeAdmin(ws.adminId, ws);
      if (!Hub.adminClients.has(ws.adminId)) {
        Admin.updateOne({ _id: ws.adminId }, { $set: { online: false, lastSeenAt: new Date() } }).catch(() => {});
      }
    } else {
      Hub.removeChat(ws.sessionId, ws);
    }
  });

  ws.on('error', () => { try { ws.close(); } catch {} });
});

/* ---------------------------------------------------------------------------
   Bootstrap
   --------------------------------------------------------------------------- */
async function ensureAdminSeed() {
  const existing = await Admin.findOne({ email: CONFIG.ADMIN_EMAIL });
  if (existing) return;
  const passwordHash = await bcrypt.hash(CONFIG.ADMIN_PASSWORD, 12);
  await Admin.create({ name: 'Admin', email: CONFIG.ADMIN_EMAIL, passwordHash, role: 'admin' });
  console.log(`[seed] Admin created: ${CONFIG.ADMIN_EMAIL}`);
}

async function ensureCannedSeed() {
  const count = await CannedReply.estimatedDocumentCount();
  if (count > 0) return;
  await CannedReply.insertMany(CONFIG.DEFAULT_CANNED.map((r, i) => ({ ...r, order: i })));
  console.log('[seed] Canned replies seeded');
}

async function bootstrap() {
  try {
    await mongoose.connect(CONFIG.MONGO_URI, {
      serverSelectionTimeoutMS: 10000,
      maxPoolSize: 20
    });
    console.log('[mongo] connected to', CONFIG.MONGO_URI);

    await ensureAdminSeed();
    await ensureCannedSeed();

    server.listen(CONFIG.PORT, () => {
      console.log(`[http] listening on http://localhost:${CONFIG.PORT}`);
      console.log(`[ws]   admin: ws://localhost:${CONFIG.PORT}/ws/admin`);
      console.log(`[ws]   chat:  ws://localhost:${CONFIG.PORT}/ws/chat`);
    });
  } catch (err) {
    console.error('[fatal] failed to start:', err);
    process.exit(1);
  }
}

/* ---------------------------------------------------------------------------
   Helpers
   --------------------------------------------------------------------------- */
function sanitizeMeta(m, fallbackUA) {
  const allowed = ['page', 'referrer', 'userAgent', 'language', 'timezone'];
  const out = {};
  if (m && typeof m === 'object') {
    for (const k of allowed) if (typeof m[k] === 'string') out[k] = m[k].slice(0, 500);
  }
  if (!out.userAgent && fallbackUA) out.userAgent = String(fallbackUA).slice(0, 500);
  return out;
}

/* ---------------------------------------------------------------------------
   Graceful shutdown — registered ONCE.
   --------------------------------------------------------------------------- */
let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[shutdown] ${signal} received`);
  clearInterval(heartbeat);
  try {
    for (const set of Hub.adminClients.values()) for (const ws of set) { try { ws.close(1001, 'Server shutting down'); } catch {} }
    for (const set of Hub.chatClients.values()) for (const ws of set) { try { ws.close(1001, 'Server shutting down'); } catch {} }
    await new Promise(resolve => server.close(resolve));
    await mongoose.connection.close();
  } catch { /* ignore */ }
  setTimeout(() => process.exit(0), 500).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

bootstrap();
