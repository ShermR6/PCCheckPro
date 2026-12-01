import crypto from 'node:crypto';

const COOKIE = 'pcc_session';
const MAX_AGE = 60 * 60 * 24 * 14; // 14 days

function password() {
  const pw = process.env.ADMIN_PASSWORD || '';
  if (pw.length < 8) throw new Error('ADMIN_PASSWORD is not set (or shorter than 8 characters).');
  return pw;
}

// Derived from the password, so changing ADMIN_PASSWORD signs everyone out.
function sign(value) {
  const key = crypto.createHash('sha256').update('pcc-session:' + password()).digest();
  return crypto.createHmac('sha256', key).update(value).digest('base64url');
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function checkPassword(input) {
  return safeEqual(input || '', password());
}

export function sessionCookie() {
  const exp = String(Math.floor(Date.now() / 1000) + MAX_AGE);
  return `${COOKIE}=${exp}.${sign(exp)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${MAX_AGE}`;
}

export function clearCookie() {
  return `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

export function isAuthed(req) {
  const raw = req.headers.cookie || '';
  const part = raw.split(/;\s*/).find((c) => c.startsWith(COOKIE + '='));
  if (!part) return false;
  const [exp, sig] = part.slice(COOKIE.length + 1).split('.');
  if (!exp || !sig) return false;
  if (!safeEqual(sig, sign(exp))) return false;
  return Number(exp) > Date.now() / 1000;
}

export function requireAuth(req, res) {
  if (isAuthed(req)) return true;
  res.statusCode = 302;
  res.setHeader('Location', '/login');
  res.end();
  return false;
}
