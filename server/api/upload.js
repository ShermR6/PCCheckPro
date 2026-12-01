import { newCode, saveReport, stamp } from '../lib/store.js';

const VERDICTS = new Set(['FLAGGED', 'SUSPICIOUS', 'REVIEW', 'CLEAN']);
const MAX_BYTES = 3_500_000;

// Best effort only: serverless instances don't share memory. It still stops a
// single script hammering one warm instance.
const recent = new Map();
function limited(ip) {
  const now = Date.now();
  const hits = (recent.get(ip) || []).filter((t) => now - t < 10 * 60_000);
  hits.push(now);
  recent.set(ip, hits);
  if (recent.size > 5000) recent.clear();
  return hits.length > 5;
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
}

const clip = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, n);
const num = (v) => Math.max(0, Math.min(9999, parseInt(v, 10) || 0));

export default async function handler(req, res) {
  if (req.method !== 'POST') return send(res, 405, { error: 'POST only.' });
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  if (limited(ip)) return send(res, 429, { error: 'Too many uploads from this network. Try again in 10 minutes.' });

  const body = req.body;
  if (!body || typeof body !== 'object') return send(res, 400, { error: 'Expected a JSON body.' });
  const report = body.report;
  const s = report?.Summary;
  if (!s || typeof s !== 'object' || !VERDICTS.has(s.Verdict) || !String(s.Tool || '').startsWith('PC Check Pro')) {
    return send(res, 400, { error: 'This does not look like a PC Check Pro report.' });
  }
  const json = JSON.stringify(report);
  if (json.length > MAX_BYTES) return send(res, 413, { error: 'Report is too large to upload.' });

  const meta = {
    ts: stamp(),
    code: newCode(),
    verdict: s.Verdict,
    counts: ['Critical', 'High', 'Medium', 'Low'].map((k) => num(s.Counts?.[k])),
    admin: s.Admin === true,
    name: clip(body.name, 40),
    pc: clip(report.Evidence?.System?.Computer, 40),
  };

  try {
    await saveReport(meta, json);
  } catch (e) {
    console.error('upload failed', e);
    return send(res, 500, { error: 'Could not store the report. Try again.' });
  }
  return send(res, 200, { code: meta.code });
}
