import { requireAuth } from '../lib/auth.js';
import { esc, page } from '../lib/html.js';
import { CODE_RE, deleteReport } from '../lib/store.js';

export default async function handler(req, res) {
  if (!requireAuth(req, res)) return;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  const code = String(req.query?.code || '').toUpperCase();
  if (!CODE_RE.test(code)) { res.statusCode = 400; return res.end(page('Bad code', '<p class="err">Bad report code.</p>')); }

  if (req.method === 'POST') {
    await deleteReport(code);
    res.statusCode = 302;
    res.setHeader('Location', '/');
    return res.end();
  }
  res.end(page('Delete report', `
<p><a href="/">&larr; All reports</a></p>
<h1>Delete report <span class="code">${esc(code)}</span>?</h1>
<p class="muted">This can't be undone.</p>
<form method="post" action="/r/${esc(code)}/delete"><button class="danger" type="submit">Delete</button> <a href="/r/${esc(code)}" style="margin-left:10px">Cancel</a></form>`));
}
