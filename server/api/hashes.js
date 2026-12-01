import { requireAuth } from '../lib/auth.js';
import { esc, fmtDate, page } from '../lib/html.js';
import { listHashes } from '../lib/store.js';

export default async function handler(req, res) {
  if (!requireAuth(req, res)) return;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  const known = [...(await listHashes()).entries()].sort((a, b) => (a[1].date < b[1].date ? 1 : -1));
  const rows = known.map(([sha, k]) => `<tr>
<td class="code">${esc(sha)}</td><td>${esc(k.label)}</td><td class="nw">${esc(fmtDate(new Date(k.date)))}</td>
<td><form method="post" action="/api/hash" class="inline"><input type="hidden" name="sha1" value="${esc(sha)}"><input type="hidden" name="action" value="remove"><input type="hidden" name="back" value="/hashes"><button class="mini ghost" type="submit">Remove</button></form></td>
</tr>`).join('');
  res.end(page('Known cheat hashes', `
<div class="bar"><a href="/">&larr; All reports</a></div>
<h1>Known cheat hashes <span class="muted" style="font-size:14px;font-weight:400">${known.length}</span></h1>
<p class="muted">Every report is checked against this list. A file with one of these SHA1 hashes is flagged as a known cheat, even if it was renamed or deleted. Mark files from a report's Amcache or Executables section, or add a hash here.</p>
<form method="post" action="/api/hash" class="panel" style="padding:14px 16px;margin:14px 0">
  <input type="hidden" name="back" value="/hashes"><input type="hidden" name="action" value="add">
  <input name="sha1" placeholder="SHA1 (40 hex characters)" required pattern="[0-9a-fA-F]{40}" style="width:360px">
  <input name="label" placeholder="Name, e.g. 'R6 loader v3'" maxlength="80" style="width:260px">
  <button type="submit">Add</button>
</form>
${known.length ? `<div class="panel tw"><table><thead><tr><th>SHA1</th><th>Label</th><th>Added</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : '<p class="empty">No hashes yet.</p>'}`));
}
