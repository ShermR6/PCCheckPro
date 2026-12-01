import { requireAuth } from '../lib/auth.js';
import { SHA1_RE, addHash, removeHash } from '../lib/store.js';

// Mark / unmark a file hash as a known cheat. Called by forms on report pages
// and on /hashes. SameSite=Strict on the session cookie blocks cross-site posts.
export default async function handler(req, res) {
  if (!requireAuth(req, res)) return;
  if (req.method !== 'POST') { res.statusCode = 405; return res.end('POST only'); }
  const sha = String(req.body?.sha1 || '').toLowerCase().trim();
  const back = String(req.body?.back || '/hashes');
  const safeBack = /^\/(r\/[A-Z0-9]{6}|hashes)$/.test(back) ? back : '/hashes';
  if (SHA1_RE.test(sha)) {
    if (req.body?.action === 'remove') await removeHash(sha);
    else await addHash(sha, String(req.body?.label || '').slice(0, 80));
  }
  res.statusCode = 302;
  res.setHeader('Location', safeBack);
  res.end();
}
