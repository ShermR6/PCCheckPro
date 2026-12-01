import { checkPassword, isAuthed, sessionCookie } from '../lib/auth.js';
import { page } from '../lib/html.js';

const fails = new Map();

function form(error = '') {
  return page('PC Check reports - sign in', `
<form class="login" method="post" action="/login">
  <h1>PC Check reports</h1>
  <p class="muted">Staff only.</p>
  ${error ? `<p class="err">${error}</p>` : ''}
  <input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
  <button type="submit" style="width:100%">Sign in</button>
</form>`);
}

export default function handler(req, res) {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (req.method === 'GET') {
    if (isAuthed(req)) { res.statusCode = 302; res.setHeader('Location', '/'); return res.end(); }
    return res.end(form());
  }
  if (req.method !== 'POST') { res.statusCode = 405; return res.end('POST only'); }

  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  const now = Date.now();
  const recent = (fails.get(ip) || []).filter((t) => now - t < 15 * 60_000);
  if (recent.length >= 10) { res.statusCode = 429; return res.end(form('Too many attempts. Wait 15 minutes.')); }

  if (!checkPassword(req.body?.password)) {
    recent.push(now);
    fails.set(ip, recent);
    res.statusCode = 401;
    return res.end(form('Wrong password.'));
  }
  fails.delete(ip);
  res.statusCode = 302;
  res.setHeader('Set-Cookie', sessionCookie());
  res.setHeader('Location', '/');
  res.end();
}
