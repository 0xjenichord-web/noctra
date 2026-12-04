import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createExecutionRequest } from '../../../tools/nea/core/contracts.mjs';

const ROOT = join(fileURLToPath(import.meta.url), '../../../..');
const C = { reset:'\x1b[0m', bold:'\x1b[1m', red:'\x1b[31m', green:'\x1b[32m', yellow:'\x1b[33m', cyan:'\x1b[36m', gray:'\x1b[90m' };

const ENGINE_SPECS = [
  ['CPI Spoofing',         'cpi-spoofing-scanner.mjs'],
  ['Zero-Amount',          'zero-amount-check.mjs'],
  ['Account Init',         'account-initialization-check.mjs'],
  ['IDL Constraints',      'idl-parser.mjs'],
  ['Privilege Escalation', 'privilege-escalation-check.mjs'],
];

const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
const NOISE_THRESHOLD = 50; // Jika temuan > ini, auto-flag sebagai calibration issue

function git(args) {
  return execFileSync('git', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 240000,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: '/bin/echo', GCM_INTERACTIVE: 'never' }
  });
}

async function loadEngines() {
  const loaded = [];
  for (const [name, file] of ENGINE_SPECS) {
    try {
      const mod = await import(`../../../tools/nea/engines/${file}`);
      if (mod?.descriptor?.id && typeof mod.execute === 'function') {
        loaded.push({ name, descriptor: mod.descriptor, execute: mod.execute });
      } else {
        console.warn(`${C.yellow}⚠️  Skip ${name}: kontrak modul tidak valid.${C.reset}`);
      }
    } catch (e) {
      console.warn(`${C.yellow}⚠️  Skip ${name}: ${e.code || e.message}${C.reset}`);
    }
  }
  return loaded;
}

function resolveTarget(input) {
  if (!/^https?:\/\//.test(input)) return { path: input, isTemp: false };
  const dir = join(tmpdir(), `noctra-audit-${randomUUID()}`);
  console.log(`${C.cyan}🌐 Cloning (shallow, non-interactive)...${C.reset}`);
  try {
    git(['clone', '--depth', '1', '--single-branch', '--recurse-submodules', '--shallow-submodules', input, dir]);
  } catch (e) {
    const err = (e.stderr || '').toString().trim();
    throw new Error(`Clone gagal (repo salah/privat/offline). ${err.split('\n').slice(-2).join(' ')}`);
  }
  console.log(`${C.green}✅ Clone OK — dipakai bersama oleh semua engine.${C.reset}`);
  return { path: dir, isTemp: true };
}

export async function runMasterAudit(rawTarget, flags = []) {
  if (!rawTarget) {
    console.error(`${C.red}❌ Usage: noctra audit <path|github-url> [--json]${C.reset}`);
    process.exit(1);
  }
  const asJson = flags.includes('--json');

  console.log(`\n${C.bold}${C.red}🚀 NOCTRA MASTER AUDIT${C.reset}`);
  console.log(`${C.gray}Target: ${rawTarget}${C.reset}\n`);

  const engines = await loadEngines();
  if (engines.length === 0) throw new Error('Tidak ada engine yang bisa dimuat.');
  console.log(`${C.gray}Engines aktif: ${engines.map(e => e.name).join(', ')}${C.reset}\n`);

  const target = resolveTarget(rawTarget);
  const all = [];
  const stats = [];

  try {
    for (const eng of engines) {
      process.stdout.write(`${C.cyan}▶️  ${eng.name}...${C.reset} `);
      const t0 = Date.now();
      try {
        const req = createExecutionRequest({
          requestId: `audit-${randomUUID()}`,
          engineId: eng.descriptor.id,
          operation: 'scan',
          input: { targetPath: target.path }
        });
        const res = await eng.execute(req);
        const finds = (res?.output?.findings || []).filter(f => f.severity in RANK);
        for (const f of finds) all.push({ ...f, engine: eng.name });
        stats.push({ engine: eng.name, files: res?.output?.scannedFiles ?? 0, found: finds.length, ms: Date.now() - t0, ok: true });
        console.log(`${finds.length ? C.yellow + finds.length + ' finding(s)' : C.green + 'clean'}${C.reset} ${C.gray}(${Date.now() - t0}ms)${C.reset}`);
      } catch (e) {
        stats.push({ engine: eng.name, files: 0, found: 0, ms: Date.now() - t0, ok: false, error: e.message });
        console.log(`${C.red}ERROR: ${e.message}${C.reset}`);
      }
    }
  } finally {
    if (target.isTemp && existsSync(target.path)) rmSync(target.path, { recursive: true, force: true });
  }

  // Dedupe
  const seen = new Set();
  const uniq = all.filter(f => {
    const k = `${f.file}|${f.line}|${f.rule}`;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  }).sort((a, b) => RANK[a.severity] - RANK[b.severity]);

  // Markdown report
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const slug = basename(rawTarget.replace(/\/$/, '')).replace(/[^a-zA-Z0-9_-]/g, '_');
  const outDir = join(ROOT, 'reports');
  if (!existsSync(outDir)) mkdirSync(outDir, { recursive: true });
  const outFile = join(outDir, `audit-${slug}-${stamp}.md`);

  const md = [
    `# Noctra Master Audit Report`, ``,
    `- **Target:** ${rawTarget}`,
    `- **Tanggal:** ${new Date().toISOString()}`,
    `- **Engine dijalankan:** ${stats.filter(s => s.ok).length}/${stats.length}`,
    `- **Total temuan (HIGH/MEDIUM):** ${uniq.length}`, ``,
    `## Ringkasan Engine`, ``,
    `| Engine | File Dipindai | Temuan | Durasi | Status |`,
    `|---|---|---|---|---|`,
    ...stats.map(s => `| ${s.engine} | ${s.files} | ${s.found} | ${s.ms}ms | ${s.ok ? 'OK' : 'ERROR: ' + s.error} |`), ``,
    `## Temuan`, ``,
    ...(uniq.length === 0 ? ['_Tidak ada temuan HIGH/MEDIUM._'] : uniq.map((f, i) => [
      `### ${i + 1}. [${f.severity}] ${f.rule}`,
      `- **Engine:** ${f.engine}`,
      `- **Lokasi:** \`${f.file}:${f.line}\``,
      `- **Detail:** ${f.message}`,
      `- **Snippet:** \`${(f.snippet || '').replace(/\n/g, ' ').trim()}\``,
      `- **Status triase:** ⬜ Belum diverifikasi manual`, ``
    ].join('\n'))), ``,
    `> ⚠️ Semua temuan adalah hasil analisis statis (lead), bukan bukti eksploit. Wajib triase manual sebelum dilaporkan.`
  ].join('\n');

  writeFileSync(outFile, md);

  if (asJson) {
    console.log(JSON.stringify({ target: rawTarget, stats, findings: uniq, report: outFile }, null, 2));
    return;
  }

  if (uniq.length > NOISE_THRESHOLD) {
      console.log(`\n${C.yellow}⚠️  NOISE ALERT: ${uniq.length} temuan melebihi threshold ${NOISE_THRESHOLD}.${C.reset}`);
      console.log(`${C.yellow}   Kemungkinan precision collapse. Review filter path engine.${C.reset}\n`);
    }
    console.log(`\n${C.bold}================ RINGKASAN ================${C.reset}`);
  for (const s of stats) {
    console.log(`  ${s.ok ? '✅' : '❌'} ${s.engine.padEnd(22)} files=${String(s.files).padEnd(4)} findings=${s.found}`);
  }
  console.log(`${C.bold}===========================================${C.reset}`);

  if (uniq.length === 0) {
    console.log(`\n${C.green}✅ Tidak ada temuan HIGH/MEDIUM.${C.reset}`);
  } else {
    console.log(`\n${C.bold}🚨 ${uniq.length} TEMUAN (perlu triase manual):${C.reset}\n`);
    for (const f of uniq) {
      const col = f.severity === 'HIGH' ? C.red : C.yellow;
      console.log(`${col}[${f.severity}]${C.reset} ${C.cyan}[${f.engine}]${C.reset} ${basename(f.file)}:${f.line} — ${f.rule}`);
      console.log(`   ${C.gray}${f.message}${C.reset}\n`);
    }
  }
  console.log(`${C.green}📄 Laporan Markdown:${C.reset} ${outFile}\n`);
}
