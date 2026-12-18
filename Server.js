require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error('Set JWT_SECRET to a random string of at least 32 characters in .env');
  process.exit(1);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({
  limit: '30kb',
  verify: (req, res, buf) => {
    req.rawBody = Buffer.from(buf);
  }
}));
app.use(express.static(path.join(__dirname, 'public')));

const db = new Database(path.join(__dirname, 'aawap.db'));
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS whatsapp_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 wa_message_id TEXT UNIQUE,
 from_number TEXT NOT NULL,
 message_text TEXT NOT NULL,
 received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS app_settings (
 key TEXT PRIMARY KEY,
 value TEXT NOT NULL,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 agent TEXT NOT NULL CHECK(agent IN ('Neha','Arya')),
 role TEXT NOT NULL CHECK(role IN ('user','assistant')),
 content TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

db.pragma('foreign_keys = ON');

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

const chatLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});

const signToken = user => jwt.sign(
  { sub: user.id, email: user.email },
  JWT_SECRET,
  { expiresIn: '7d' }
);

function encryptSecret(value) {
  const key = crypto.createHash('sha256').update(JWT_SECRET).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(String(value), 'utf8'),
    cipher.final()
  ]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
}

function decryptSecret(value) {
  if (!value) return '';
  const raw = Buffer.from(value, 'base64');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    crypto.createHash('sha256').update(JWT_SECRET).digest(),
    raw.subarray(0, 12)
  );
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([
    decipher.update(raw.subarray(28)),
    decipher.final()
  ]).toString('utf8');
}

function getSetting(key) {
  const row = db.prepare(
    'SELECT value FROM app_settings WHERE key=?'
  ).get(key);
  return row ? decryptSecret(row.value) : (process.env[key] || '');
}

function isAdmin(req) {
  return Boolean(process.env.ADMIN_EMAIL) &&
    req.user.email.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase();
}

function requireAdmin(req, res, next) {
  if (!isAdmin(req)) {
    return res.status(403).json({
      error: 'Settings केवल ADMIN_EMAIL वाले admin account से बदली जा सकती हैं।'
    });
  }
  next();
}

function requireAuth(req, res, next) {
  const value = req.headers.authorization || '';
  const token = value.startsWith('Bearer ') ? value.slice(7) : '';

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = db.prepare(
      'SELECT id,email FROM users WHERE id=?'
    ).get(payload.sub);

    if (!user) {
      return res.status(401).json({
        error: 'Session नहीं मिली। दोबारा login करें।'
      });
    }

    req.user = user;
    next();
  } catch {
    return res.status(401).json({
      error: 'Login की अवधि समाप्त हो गई। दोबारा login करें।'
    });
  }
}

app.post('/api/register', authLimiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ error: 'सही email डालें।' });
  }

  if (password.length < 10) {
    return res.status(400).json({
      error: 'Password कम से कम 10 अक्षर का होना चाहिए।'
    });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      'INSERT INTO users(email,password_hash) VALUES(?,?)'
    ).run(email, hash);

    const user = {
      id: Number(result.lastInsertRowid),
      email
    };

    return res.status(201).json({
      token: signToken(user),
      user
    });
  } catch (e) {
    if (String(e.code).includes('SQLITE_CONSTRAINT')) {
      return res.status(409).json({
        error: 'इस email से account पहले से मौजूद है।'
      });
    }
    console.error(e);
    return res.status(500).json({
      error: 'Account नहीं बन पाया।'
    });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  const user = db.prepare(
    'SELECT * FROM users WHERE email=?'
  ).get(email);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({
      error: 'Email या password सही नहीं है।'
    });
  }

  res.json({
    token: signToken(user),
    user: { id: user.id, email: user.email }
  });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.get('/api/history/:agent', requireAuth, (req, res) => {
  const agent = req.params.agent;

  if (!['Neha', 'Arya'].includes(agent)) {
    return res.status(400).json({ error: 'Unknown assistant' });
  }

  const rows = db.prepare(
    'SELECT role,content,created_at FROM messages WHERE user_id=? AND agent=? ORDER BY id DESC LIMIT 40'
  ).all(req.user.id, agent).reverse();

  res.json({ messages: rows });
});

app.post('/api/chat', requireAuth, chatLimiter, async (req, res) => {
  const agent = String(req.body.agent || 'Arya');
  const message = String(req.body.message || '').trim();

  if (!['Neha', 'Arya'].includes(agent)) {
    return res.status(400).json({
      error: 'Assistant का नाम सही नहीं है।'
    });
  }

  if (!message || message.length > 4000) {
    return res.status(400).json({
      error: 'Message 1 से 4000 अक्षरों के बीच रखें।'
    });
  }

  db.prepare(
    'INSERT INTO messages(user_id,agent,role,content) VALUES(?,?,?,?)'
  ).run(req.user.id, agent, 'user', message);

  let reply, demo = false;
  const openaiKey = getSetting('OPENAI_API_KEY');

  if (openaiKey) {
    try {
      const prior = db.prepare(
        'SELECT role,content FROM messages WHERE user_id=? AND agent=? ORDER BY id DESC LIMIT 12'
      ).all(req.user.id, agent).reverse();

      const system = agent === 'Neha'
        ? 'You are Neha, a helpful Hindi-English business marketing assistant. Help with content, campaigns, branding and growth. Be practical and honest.'
        : 'You are Arya, a helpful Hindi-English business sales and customer-support assistant. Help with customer replies, sales and operations. Be practical and honest.';

      const response = await fetch(
        'https://api.openai.com/v1/chat/completions',
        {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${openaiKey}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            model: getSetting('OPENAI_MODEL') ||
              process.env.OPENAI_MODEL || 'gpt-4.1-mini',
            messages: [
              { role: 'system', content: system },
              ...prior.map(x => ({
                role: x.role,
                content: x.content
              }))
            ],
            temperature: 0.7
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error?.message || 'AI provider request failed');
      }

      reply = data.choices?.[0]?.message?.content?.trim();

      if (!reply) {
        throw new Error('AI returned an empty response');
      }
    } catch (e) {
      console.error('AI request failed:', e.message);
      return res.status(502).json({
        error: 'AI से जवाब नहीं मिला। API key/model और server logs जाँचें।'
      });
    }
  } else {
    demo = true;
    reply = agent === 'Neha'
      ? 'मैं Neha हूँ। अभी Demo Mode चालू है। असली marketing जवाब पाने के लिए server की .env फाइल में OPENAI_API_KEY जोड़नी होगी।'
      : 'मैं Arya हूँ। अभी Demo Mode चालू है। असली sales और support जवाब पाने के लिए server की .env फाइल में OPENAI_API_KEY जोड़नी होगी।';
  }

  db.prepare(
    'INSERT INTO messages(user_id,agent,role,content) VALUES(?,?,?,?)'
  ).run(req.user.id, agent, 'assistant', reply);

  res.json({ reply, demo });
});

// WhatsApp webhook verification
app.get('/api/whatsapp/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];

  if (
    mode === 'subscribe' &&
    getSetting('WHATSAPP_VERIFY_TOKEN') &&
    token === getSetting('WHATSAPP_VERIFY_TOKEN')
  ) {
    return res.status(200).send(String(challenge || ''));
  }

  return res.sendStatus(403);
});

// Receive WhatsApp messages
app.post('/api/whatsapp/webhook', (req, res) => {
  const appSecret = getSetting('META_APP_SECRET');
  const signature = req.get('x-hub-signature-256') || '';

  if (appSecret) {
    const expected = 'sha256=' + crypto.createHmac(
      'sha256',
      appSecret
    ).update(req.rawBody || Buffer.from(JSON.stringify(req.body))).digest('hex');

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.sendStatus(401);
    }
  } else {
    return res.status(503).json({
      error: 'Webhook signature verification के लिए META_APP_SECRET सेट करें।'
    });
  }

  try {
    for (const entry of (req.body.entry || [])) {
      for (const change of (entry.changes || [])) {
        for (const msg of (change.value?.messages || [])) {
          const text = msg.text?.body ||
            msg.button?.text ||
            msg.interactive?.button_reply?.title ||
            '[Non-text WhatsApp message]';

          db.prepare(
            'INSERT OR IGNORE INTO whatsapp_events(wa_message_id,from_number,message_text) VALUES(?,?,?)'
          ).run(
            msg.id || null,
            msg.from || 'unknown',
            String(text).slice(0, 4000)
          );
        }
      }
    }

    return res.sendStatus(200);
  } catch (e) {
    console.error('WhatsApp webhook error:', e.message);
    return res.sendStatus(500);
  }
});

// Send WhatsApp message
app.post('/api/whatsapp/send', requireAuth, chatLimiter, async (req, res) => {
  const to = String(req.body.to || '').replace(/\D/g, '');
  const message = String(req.body.message || '').trim();

  if (!/^\d{8,15}$/.test(to)) {
    return res.status(400).json({
      error: 'देश कोड सहित सही WhatsApp नंबर डालें।'
    });
  }

  if (!message || message.length > 4000) {
    return res.status(400).json({
      error: 'Message 1 से 4000 अक्षरों के बीच रखें।'
    });
  }

  const phoneId = getSetting('WHATSAPP_PHONE_NUMBER_ID');
  const accessToken = getSetting('WHATSAPP_ACCESS_TOKEN');

  if (!phoneId || !accessToken) {
    return res.status(503).json({
      error: 'WhatsApp अभी configured नहीं है। Meta credentials server की .env में जोड़ें।'
    });
  }

  try {
    const response = await fetch(
      `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneId)}/messages`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          recipient_type: 'individual',
          to,
          type: 'text',
          text: { body: message }
        })
      }
    );

    const data = await response.json();

    if (!response.ok) {
      return res.status(502).json({
        error: data.error?.message ||
          'Meta WhatsApp API ने संदेश स्वीकार नहीं किया।'
      });
    }

    return res.json({
      sent: true,
      message_id: data.messages?.[0]?.id || null
    });
  } catch (e) {
    console.error('WhatsApp send error:', e.message);
    return res.status(502).json({
      error: 'WhatsApp API से संपर्क नहीं हो पाया।'
    });
  }
});

app.get('/api/whatsapp/inbox', requireAuth, (req, res) => {
  const rows = db.prepare(
    'SELECT from_number,message_text,received_at FROM whatsapp_events ORDER BY id DESC LIMIT 50'
  ).all();

  res.json({ messages: rows });
});

// Test OpenAI connection
app.post('/api/settings/test/openai', requireAuth, requireAdmin, async (req, res) => {
  const key = getSetting('OPENAI_API_KEY');

  if (!key) {
    return res.status(400).json({
      ok: false,
      error: 'पहले OpenAI API key सेव करें।'
    });
  }

  try {
    const response = await fetch(
      'https://api.openai.com/v1/models',
      {
        headers: { Authorization: `Bearer ${key}` }
      }
    );

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(502).json({
        ok: false,
        error: data.error?.message || 'OpenAI ने key स्वीकार नहीं की।'
      });
    }

    return res.json({
      ok: true,
      message: 'OpenAI API key स्वीकार हुई।'
    });
  } catch (e) {
    return res.status(502).json({
      ok: false,
      error: 'OpenAI तक नेटवर्क कनेक्शन नहीं हुआ।'
    });
  }
});

// Test Meta connection
app.post('/api/settings/test/whatsapp', requireAuth, requireAdmin, async (req, res) => {
  const phoneId = getSetting('WHATSAPP_PHONE_NUMBER_ID');
  const accessToken = getSetting('WHATSAPP_ACCESS_TOKEN');

  if (!phoneId || !accessToken) {
    return res.status(400).json({
      ok: false,
      error: 'Phone Number ID और Access Token पहले सेव करें।'
    });
  }

  try {
    const response = await fetch(
      `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneId)}?fields=id,display_phone_number,verified_name`,
      {
        headers: { Authorization: `Bearer ${accessToken}` }
      }
    );

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(502).json({
        ok: false,
        error: data.error?.message || 'Meta credentials सत्यापित नहीं हुए।'
      });
    }

    return res.json({
      ok: true,
      message: 'Meta credentials मान्य हैं।',
      displayPhoneNumber: data.display_phone_number || '',
      verifiedName: data.verified_name || ''
    });
  } catch (e) {
    return res.status(502).json({
      ok: false,
      error: 'Meta तक नेटवर्क कनेक्शन नहीं हुआ।'
    });
  }
});

app.get('/api/settings/status', requireAuth, requireAdmin, (req, res) => {
  res.json({
    openai: Boolean(getSetting('OPENAI_API_KEY')),
    whatsapp: Boolean(
      getSetting('WHATSAPP_PHONE_NUMBER_ID') &&
      getSetting('WHATSAPP_ACCESS_TOKEN') &&
      getSetting('WHATSAPP_VERIFY_TOKEN') &&
      getSetting('META_APP_SECRET')
    ),
    phoneNumberId: Boolean(getSetting('WHATSAPP_PHONE_NUMBER_ID')),
    metaAppId: Boolean(getSetting('META_APP_ID'))
  });
});

app.post('/api/settings', requireAuth, requireAdmin, (req, res) => {
  const allowed = [
    'OPENAI_API_KEY',
    'OPENAI_MODEL',
    'META_APP_ID',
    'META_APP_SECRET',
    'WHATSAPP_PHONE_NUMBER_ID',
    'WHATSAPP_ACCESS_TOKEN',
    'WHATSAPP_VERIFY_TOKEN'
  ];

  const upsert = db.prepare(
    'INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=CURRENT_TIMESTAMP'
  );

  const tx = db.transaction(() => {
    for (const key of allowed) {
      if (typeof req.body[key] === 'string') {
        upsert.run(key, encryptSecret(req.body[key].trim()));
      }
    }
  });

  try {
    tx();
    res.json({ saved: true });
  } catch (e) {
    console.error('Settings save failed:', e.message);
    res.status(500).json({
      error: 'Settings सेव नहीं हुईं।'
    });
  }
});

app.get('/api/status', (req, res) => {
  res.json({
    app: 'AAWAP',
    database: 'connected',
    ai: Boolean(getSetting('OPENAI_API_KEY')),
    whatsapp: Boolean(
      getSetting('WHATSAPP_PHONE_NUMBER_ID') &&
      getSetting('WHATSAPP_ACCESS_TOKEN') &&
      getSetting('META_APP_SECRET')
    )
  });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`AAWAP running on http://localhost:${PORT}`);
});
