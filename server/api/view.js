import { requireAuth } from '../lib/auth.js';
import { page, renderReport } from '../lib/html.js';
import { CODE_RE, listHashes, listReports, loadReport } from '../lib/store.js';

export default async function handler(req, res) {
  if (!requireAuth(req, res)) return;
  const code = String(req.query?.code || '').toUpperCase();
  const notFound = () => {
    res.statusCode = 404;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(page('Not found', '<p><a href="/">&larr; All reports</a></p><p class="err">No report with that code.</p>'));
  };
  if (!CODE_RE.test(code)) return notFound();

  const report = await loadReport(code).catch(() => null);
  if (!report) return notFound();

  if (req.query?.format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="PCCheck_${code}.json"`);
    return res.end(JSON.stringify(report, null, 2));
  }

  const meta = (await listReports()).find((m) => m.code === code) || { code, name: '', date: null };
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
  const known = await listHashes().catch(() => new Map());
  res.end(renderReport(meta, report, known));
}
