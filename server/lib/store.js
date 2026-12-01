import crypto from 'node:crypto';
import { get, list, put, del } from '@vercel/blob';

// Codes skip look-alike characters (0/O, 1/I/L) so they're easy to read out.
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
export const CODE_RE = /^[A-HJKMNP-Z2-9]{6}$/;

export function newCode() {
  let s = '';
  for (let i = 0; i < 6; i++) s += ALPHABET[crypto.randomInt(ALPHABET.length)];
  return s;
}

export const stamp = (d = new Date()) => d.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
const tsToDate = (ts) => new Date(String(ts).replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z'));

const b64 = (s) => Buffer.from(String(s || ''), 'utf8').toString('base64url');
const unb64 = (s) => Buffer.from(String(s || ''), 'base64url').toString('utf8');

// The listing is one `list` call: each report's summary lives in the name of a
// tiny marker blob, so the index page never has to open the reports themselves.
function indexPath(m) {
  return [
    'index/' + m.ts, m.code, m.verdict, m.counts.join('-'), m.admin ? '1' : '0', b64(m.name), b64(m.pc),
  ].join('~');
}

function parseIndex(pathname) {
  const parts = pathname.slice('index/'.length).split('~');
  if (parts.length !== 7) return null;
  const [ts, code, verdict, counts, admin, name, pc] = parts;
  return {
    pathname, ts, code, date: tsToDate(ts), verdict, admin: admin === '1', name: unb64(name), pc: unb64(pc),
    counts: counts.split('-').map((n) => parseInt(n, 10) || 0),
  };
}

export async function saveReport(meta, reportJson) {
  await put(`reports/${meta.code}/report.json`, reportJson, {
    access: 'private', contentType: 'application/json', addRandomSuffix: false,
  });
  await put(indexPath(meta), '1', { access: 'private', contentType: 'text/plain', addRandomSuffix: false });
}

export async function listReports() {
  const out = [];
  let cursor;
  for (let page = 0; page < 10; page++) {
    const r = await list({ prefix: 'index/', limit: 1000, cursor });
    for (const b of r.blobs) {
      const m = parseIndex(b.pathname);
      if (m) out.push(m);
    }
    if (!r.hasMore) break;
    cursor = r.cursor;
  }
  return out.sort((a, b) => (a.ts < b.ts ? 1 : -1));
}

export async function loadReport(code) {
  const r = await get(`reports/${code}/report.json`, { access: 'private', useCache: false });
  if (!r || r.statusCode !== 200) return null;
  const text = await new Response(r.stream).text();
  return JSON.parse(text);
}

export async function deleteReport(code) {
  const idx = (await listReports()).filter((m) => m.code === code).map((m) => m.pathname);
  await del([`reports/${code}/report.json`, ...idx]);
}

// Known cheat hashes: one marker blob per SHA1, label in the name.
export const SHA1_RE = /^[0-9a-f]{40}$/;

export async function listHashes() {
  const out = new Map();
  let cursor;
  for (let page = 0; page < 10; page++) {
    const r = await list({ prefix: 'hashes/', limit: 1000, cursor });
    for (const b of r.blobs) {
      const [sha, label] = b.pathname.slice('hashes/'.length).split('~');
      if (SHA1_RE.test(sha)) out.set(sha, { label: unb64(label), pathname: b.pathname, date: b.uploadedAt });
    }
    if (!r.hasMore) break;
    cursor = r.cursor;
  }
  return out;
}

export async function addHash(sha, label) {
  await removeHash(sha);
  await put(`hashes/${sha}~${b64(label || 'cheat')}`, '1', {
    access: 'private', contentType: 'text/plain', addRandomSuffix: false, allowOverwrite: true,
  });
}

export async function removeHash(sha) {
  const old = [];
  const r = await list({ prefix: `hashes/${sha}~`, limit: 100 });
  for (const b of r.blobs) old.push(b.pathname);
  if (old.length) await del(old);
}
