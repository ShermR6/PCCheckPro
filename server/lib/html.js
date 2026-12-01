// Every value that came from an uploaded report goes through esc(). Uploaded
// HTML is never stored or served: reports are rendered here from their JSON.

export const esc = (v) =>
  String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const TZ = process.env.DISPLAY_TZ || 'America/Chicago';
const fmt = new Intl.DateTimeFormat('en-CA', {
  timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
});

export function fmtDate(d) {
  if (!(d instanceof Date) || isNaN(d)) return '';
  return fmt.format(d).replace(',', '');
}

// Windows PowerShell 5.1 writes dates as "/Date(1764555060000)/".
export function fmtValue(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') {
    const m = /^\/Date\((-?\d+)\)\/$/.exec(v);
    return m ? fmtDate(new Date(Number(m[1]))) : v;
  }
  if (typeof v === 'boolean') return v ? 'yes' : 'no';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export function page(title, body, { wide = false } = {}) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>${esc(title)}</title>
<style>
:root{--bg:#0d0f12;--panel:#15181d;--line:#262b33;--text:#e6e8eb;--muted:#8b929c;--crit:#ff4d5e;--high:#ff8a3d;--med:#f2c94c;--low:#7aa2f7;--ok:#4cd480}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:${wide ? 1200 : 1100}px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}h4{margin:16px 0 6px;color:var(--muted);font-weight:600}
a{color:var(--low)}.muted,.empty{color:var(--muted)}
.bar{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:18px}
.note{background:#2a2410;border:1px solid #5a4a14;color:#f2d27a;padding:10px 12px;border-radius:8px}
.err{background:#2d1216;border:1px solid #6b2630;color:#ffb3bc;padding:10px 12px;border-radius:8px}
.top{display:flex;flex-wrap:wrap;gap:16px;align-items:stretch;margin:20px 0}
.verdict{flex:1 1 280px;padding:18px 20px;border-radius:12px;border:1px solid var(--line);background:var(--panel)}
.verdict b{display:block;font-size:30px;letter-spacing:.04em}
.v-CLEAN{color:var(--ok)}.v-REVIEW{color:var(--low)}.v-SUSPICIOUS{color:var(--high)}.v-FLAGGED{color:var(--crit)}
.counts{display:flex;gap:10px;flex-wrap:wrap}.cnt{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;min-width:110px}
.cnt b{display:block;font-size:26px;margin-top:6px}
details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:12px 0;padding:0 16px}
summary{cursor:pointer;padding:14px 0;font-weight:600;font-size:15px}details[open]>summary{border-bottom:1px solid var(--line);margin-bottom:12px}
details>*:last-child{margin-bottom:16px}.tw{overflow-x:auto}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:6px 16px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}th{color:var(--muted);font-weight:600;white-space:nowrap}td{word-break:break-word}.nw{white-space:nowrap}
.sev{display:inline-block;white-space:nowrap;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.s-Critical,.s-FLAGGED{background:var(--crit);color:#fff}.s-High,.s-SUSPICIOUS{background:var(--high);color:#1a0d00}
.s-Medium{background:var(--med);color:#1d1600}.s-REVIEW,.s-Low{background:#22304d;color:var(--low)}.s-CLEAN{background:#123322;color:var(--ok)}
.s-Info{background:#2a2e35;color:var(--muted)}.warn{color:var(--high);font-weight:600}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:0}.kv dt{color:var(--muted)}.kv dd{margin:0}
h1 .code{font-size:20px}
.code{font:600 13px ui-monospace,Consolas,monospace;letter-spacing:.08em}
input,button{font:inherit;color:var(--text);background:#0f1216;border:1px solid var(--line);border-radius:8px;padding:8px 12px}
button{cursor:pointer;background:#e6e8eb;color:#0d0f12;border-color:#e6e8eb;font-weight:600}
button.danger{background:var(--crit);border-color:var(--crit);color:#fff}button.ghost{background:transparent;color:var(--text);border-color:var(--line)}
form.inline{display:inline}.login{max-width:360px;margin:12vh auto}.login input{width:100%;margin:10px 0}
footer{margin-top:28px;color:var(--muted);font-size:12px}
</style></head><body><main>${body}</main></body></html>`;
}

export function table(rows, columns, empty = 'Nothing found.') {
  rows = Array.isArray(rows) ? rows : rows ? [rows] : [];
  if (rows.length === 0) return `<p class="empty">${esc(empty)}</p>`;
  const head = columns.map((c) => `<th>${esc(c)}</th>`).join('');
  const body = rows.map((r) => '<tr>' + columns.map((c) => cell(c, r?.[c])).join('') + '</tr>').join('');
  return `<div class="tw"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

const SEVS = new Set(['Critical', 'High', 'Medium', 'Low', 'Info']);

function cell(col, v) {
  const s = fmtValue(v);
  if ((col === 'Severity' || col === 'Flag') && SEVS.has(s)) return `<td><span class="sev s-${s}">${s}</span></td>`;
  if (col === 'Link' && /^https:\/\/(stats\.cc|steamcommunity\.com)\//.test(s)) {
    return `<td><a href="${esc(s)}" target="_blank" rel="noopener noreferrer">${esc(s)}</a></td>`;
  }
  if (col === 'OnDisk' && s === 'DELETED') return '<td class="warn">DELETED</td>';
  if (/^\d{4}-\d\d-\d\d \d\d:\d\d$/.test(s)) return `<td class="nw">${esc(s)}</td>`;
  return `<td>${esc(s)}</td>`;
}

export function keyValue(obj) {
  if (!obj || typeof obj !== 'object') return '<p class="empty">Not collected.</p>';
  return '<dl class="kv">' + Object.entries(obj).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(fmtValue(v))}</dd>`).join('') + '</dl>';
}

export function section(title, body, open = false) {
  return `<details${open ? ' open' : ''}><summary>${esc(title)}</summary>${body}</details>`;
}

const count = (x) => (Array.isArray(x) ? x.length : x ? 1 : 0);

export function renderReport(meta, r) {
  const s = r.Summary || {};
  const d = r.Evidence || {};
  const sys = d.System || {};
  const findings = Array.isArray(r.Findings) ? r.Findings : r.Findings ? [r.Findings] : [];
  const verdict = ['FLAGGED', 'SUSPICIOUS', 'REVIEW', 'CLEAN'].includes(s.Verdict) ? s.Verdict : 'REVIEW';
  const counts = ['Critical', 'High', 'Medium', 'Low']
    .map((k) => `<div class="cnt"><span class="sev s-${k}">${k}</span><b>${esc(parseInt(s.Counts?.[k], 10) || 0)}</b></div>`).join('');
  const defender = keyValue(d.Defender) + '<h4>Exclusions</h4>' + table(d.DefenderExclusions, ['Type', 'Value'], 'None.') +
    '<h4>Detections</h4>' + table(d.DefenderDetections, ['When', 'Threat', 'Path'], 'None.');
  const prefetch = d.PrefetchCount ? `<p class="muted">Prefetch: ${esc(d.PrefetchCount)} files, oldest ${esc(d.PrefetchOldest)}.</p>` : '';

  const body = `
<div class="bar"><a href="/">&larr; All reports</a><a href="/r/${esc(meta.code)}?format=json">Download JSON</a></div>
<h1>Report <span class="code">${esc(meta.code)}</span>${meta.name ? ' &middot; ' + esc(meta.name) : ''}</h1>
<div class="muted">${esc(sys.Computer)} &middot; ${esc(sys.User)} &middot; scanned ${esc(s.Generated)} (player's clock) &middot; uploaded ${esc(fmtDate(meta.date))} &middot; ${esc(s.Tool)} &middot; ${esc(s.Seconds)}s</div>
${s.Admin ? '' : '<p class="note">Ran without administrator rights. BAM, Prefetch, boot settings, Security log and Defender exclusions were skipped, so this report is incomplete.</p>'}
<div class="top"><div class="verdict"><span class="muted">Verdict</span><b class="v-${verdict}">${verdict}</b><span class="muted">${esc(s.VerdictText)}</span></div><div class="counts">${counts}</div></div>
${section(`Findings (${findings.length})`, table(findings, ['Severity', 'Category', 'Title', 'Evidence', 'When', 'Why'], 'No findings.'), true)}
${section(`Programs run (${count(d.Timeline)})`, prefetch + table(d.Timeline, ['LastRun', 'Program', 'Sources', 'OnDisk', 'Signer', 'Flag']))}
${section('Flagged files on disk', table(d.Files, ['Modified', 'Path', 'SizeKB']))}
${section(`Recycle Bin (${count(d.RecycleBin)})`, table(d.RecycleBin, ['Deleted', 'Name', 'From'], 'Empty.'))}
${section(`Downloads and opened files (${count(d.Downloads)})`, table(d.Downloads, ['When', 'File', 'Source', 'Origin', 'OnDisk', 'Flag']))}
${section(`Registry history: Run box, Explorer paths, dialogs (${count(d.RegistryHistory)})`, table(d.RegistryHistory, ['Source', 'Entry', 'Detail', 'Flag']))}
${section('DMA protection (BIOS / firmware)', keyValue(d.DmaProtection))}
${section(`Hardware connected before, unplugged now (${count(d.DeviceHistory)})`, table(d.DeviceHistory, ['Name', 'Type', 'FirstSeen', 'LastConnected', 'Removed', 'Note', 'ID']))}
${section('Boot and trace settings', keyValue(d.BootSecurity))}
${section('Defender', defender)}
${section(`Non-Microsoft kernel drivers running (${count(d.Drivers)})`, table(d.Drivers, ['Name', 'DisplayName', 'Signer', 'Signature', 'Path']))}
${section(`PCIe devices (${count(d.Pci)})`, table(d.Pci, ['Name', 'Vendor', 'Device', 'Driver', 'Problem', 'ID']))}
${section(`USB devices (${count(d.Usb)}, ${esc(d.MouseCount ?? '?')} mice)`, table(d.Usb, ['Name', 'VID', 'PID', 'Note', 'ID']))}
${section('Monitors', table(d.Monitors, ['Name', 'Maker', 'ID']))}
${section('Game accounts on this PC', table(d.Accounts, ['Game', 'Account', 'Detail', 'Link'], 'None found.'))}
${section('System', keyValue(sys))}
${section('Checks that could not run', table(r.SkippedChecks, ['Check', 'Error'], 'All checks ran.'))}
<footer>Findings are leads, not proof. The player's PC produced this data, so a determined player could have altered the script that made it.</footer>`;
  return page(`PC Check ${meta.code}`, body, { wide: true });
}
