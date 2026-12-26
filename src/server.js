require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const { sessionLocals, verifyCsrf } = require('./middleware');
const apiRouter = require('./routes/api');
const panelRouter = require('./routes/panel');

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '..', 'views'));
app.set('trust proxy', 1);

app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(express.json({ limit: '2mb' }));
app.use('/static', express.static(path.join(__dirname, '..', 'public')));

app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      maxAge: 8 * 3600 * 1000,
    },
  })
);

// Public app API uses x-api-key (no session CSRF)
app.use('/api', apiRouter);

// Panel routes use session locals + CSRF protection
app.use(sessionLocals);
app.use(verifyCsrf);
app.use('/', panelRouter);

// 404 handler
app.use((req, res) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/panel-api/')) {
    return res.status(404).json({ success: false, error: 'Not found' });
  }
  if (req.session && req.session.admin) {
    return res.status(404).redirect('/');
  }
  return res.status(404).redirect('/login');
});

// Error handler
app.use((err, req, res, next) => {
  console.error(err);
  if (req.path.startsWith('/api/') || req.path.startsWith('/panel-api/')) {
    return res.status(500).json({ success: false, error: err.message || 'Internal server error' });
  }
  res.status(500).send(`
    <!doctype html>
    <html lang="es">
    <head><meta charset="utf-8"><title>Error</title>
    <style>body{font-family:system-ui,sans-serif;background:#020617;color:#f1f5f9;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px;}
    .box{max-width:560px;background:#0f172a;border:1px solid rgba(248,113,113,.35);border-radius:18px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.5);}
    h1{margin:0 0 10px;color:#fca5a5;font-size:1.3rem;}p{color:#cbd5e1;line-height:1.6;}code{color:#38bdf8;}
    a{display:inline-block;margin-top:14px;color:#38bdf8;text-decoration:none;font-weight:700;}</style></head>
    <body><div class="box"><h1>Error del servidor</h1><p>${String(err.message || 'Error interno').replace(/</g, '&lt;')}</p>
    <a href="/">Volver al inicio</a></div></body></html>
  `);
});

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => {
    console.log(`NovaIPTV Panel en http://localhost:${port}`);
  });
}

module.exports = app;
