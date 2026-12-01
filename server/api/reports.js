import { requireAuth } from '../lib/auth.js';
import { esc, fmtDate, page } from '../lib/html.js';
import { listReports } from '../lib/store.js';

export default async function handler(req, res) {
  if (!requireAuth(req, res)) return;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');

  const q = String(req.query?.q || '').trim().toLowerCase().slice(0, 60);
  let rows;
  try {
    rows = await listReports();
  } catch (e) {
    console.error(e);
    res.statusCode = 500;
    return res.end(page('Error', '<p class="err">Could not load reports. Check the Blob store is connected to this project.</p>'));
  }
  const total = rows.length;
  if (q) rows = rows.filter((m) => [m.code, m.name, m.pc, m.verdict].some((v) => String(v).toLowerCase().includes(q)));

  const body = rows.map((m) => {
    const [c, h, md, l] = m.counts;
    return `<tr>
<td>${esc(fmtDate(m.date))}</td>
<td><a class="code" href="/r/${esc(m.code)}">${esc(m.code)}</a></td>
<td>${esc(m.name) || '<span class="muted">-</span>'}</td>
<td>${esc(m.pc)}</td>
<td><span class="sev s-${esc(m.verdict)}">${esc(m.verdict)}</span>${m.admin ? '' : ' <span class="muted" title="Not run as administrator">limited</span>'}</td>
<td>${c ? `<span class="sev s-Critical">${c}</span> ` : ''}${h ? `<span class="sev s-High">${h}</span> ` : ''}${md ? `<span class="sev s-Medium">${md}</span> ` : ''}${l ? `<span class="sev s-Low">${l}</span>` : ''}${c + h + md + l ? '' : '<span class="muted">none</span>'}</td>
<td><a href="/r/${esc(m.code)}/delete" class="muted">delete</a></td>
</tr>`;
  }).join('');

  const tableHtml = rows.length
    ? `<div class="panel tw"><table><thead><tr><th>Uploaded</th><th>Code</th><th>Name</th><th>PC</th><th>Verdict</th><th>Findings</th><th></th></tr></thead><tbody>${body}</tbody></table></div>`
    : `<p class="empty">${total ? 'No reports match.' : 'No reports yet. They appear here when a player runs the check.'}</p>`;

  res.end(page('PC Check reports', `
<div class="bar"><h1>PC Check reports <span class="muted" style="font-size:14px;font-weight:400">${total} total</span></h1>
<div><form class="inline" method="get" action="/"><input name="q" value="${esc(q)}" placeholder="Code, name or PC"> <button class="ghost" type="submit">Search</button></form>
<a href="/hashes" style="margin-left:12px">Known cheat hashes</a><a href="/logout" class="muted" style="margin-left:12px">Sign out</a></div></div>
${tableHtml}`));
}
