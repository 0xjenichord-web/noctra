import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.account-initialization-check';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Account Initialization Scanner',
  version: '1.0.8',
  domain: 'solana',
  capabilities: ['scan', 'anchor-aware', 'spl-aware', 'state-validation'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: [] }
});

const SKIP = ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules',
  '/target/', '/deps/', '/vendor/', '/3rdparty/', '/thirdparty/', '/third_party/',
  '/third-party/', '/external/', '/ts/', '/js/', '/client/', '/sdk/',
  'idl', 'generated', 'examples'];

const isNonProgramFile = (p) => SKIP.some(x => p.toLowerCase().includes(x));

function maskComments(src) {
  const out = src.split('');
  const n = src.length;
  let i = 0, inStr = false;
  while (i < n) {
    const c = src[i], two = src.slice(i, i + 2);
    if (inStr) {
      if (c === '\\') { i += 2; continue; }
      if (c === '"') inStr = false;
      i++; continue;
    }
    if (c === '"') { inStr = true; i++; continue; }
    if (two === '//') {
      let j = i;
      while (j < n && src[j] !== '\n') { out[j] = ' '; j++; }
      i = j; continue;
    }
    if (two === '/*') {
      let j = i + 2, depth = 1;
      out[i] = ' '; out[i + 1] = ' ';
      while (j < n && depth > 0) {
        const t = src.slice(j, j + 2);
        if (t === '/*') { depth++; out[j] = ' '; out[j + 1] = ' '; j += 2; continue; }
        if (t === '*/') { depth--; out[j] = ' '; out[j + 1] = ' '; j += 2; continue; }
        if (src[j] !== '\n') out[j] = ' ';
        j++;
      }
      i = j; continue;
    }
    i++;
  }
  return out.join('');
}

// PERBAIKAN: Whitelist penuh untuk pola SPL standar (kembali ke v1.0.6)
const SAFE_UNPACK_PATTERNS = [
  /SplTokenAccount::unpack/,
  /TokenAccount::unpack/,
  /Mint::unpack/,
  /unpack_from_slice/,
  /Account::try_from/,
  /AccountDeserialize::try_deserialize/,
  /try_from_slice/,  // ← Tambahan untuk custom struct
  /deserialize/
];

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    errors.push({ file: 'account-init-scanner', error: 'Invalid target path' });
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🛡️ Scanning for Missing Account Initialization (v1.0.8: SPL Full Whitelist)...`);

  const files = [];
  const walk = (dir) => {
    try {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        const st = statSync(full);
        if (st.isDirectory()) {
          if (!['target', '.git', 'node_modules', 'fuzz', 'tests', 'benches', 'deps', 'vendor', '3rdparty', 'thirdparty', 'third_party', 'external'].includes(name)) walk(full);
        } else if (full.endsWith('.rs') && !isNonProgramFile(full)) files.push(full);
      }
    } catch {}
  };
  walk(targetPath);
  console.log(`Found ${files.length} production Rust files.`);

  for (const filePath of files) {
    try {
      const masked = maskComments(readFileSync(filePath, 'utf-8'));
      const lines = masked.split('\n');

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (trimmed.startsWith('//')) continue;

        // Deteksi manual data access
        if (/\.(data\.borrow\(\)|data\(\))/.test(line)) {
          
          // PERBAIKAN: Whitelist penuh untuk pola SPL standar
          const isSafeUnpack = SAFE_UNPACK_PATTERNS.some(p => p.test(line));
          if (isSafeUnpack) continue; // Aman, skip sepenuhnya

          // Untuk pola lain, cek validasi state
          const ctxStart = Math.max(0, i - 5);
          const ctxEnd = Math.min(lines.length, i + 5);
          const context = lines.slice(ctxStart, ctxEnd).join('\n');

          const hasStateCheck = /is_initialized|state\s*==|\.is_empty\(\)|load_mut|load\(/.test(context);
          if (hasStateCheck) continue;

          findings.push({
            rule: 'MANUAL_DATA_ACCESS_WITHOUT_STATE_CHECK',
            severity: 'MEDIUM',
            message: `Manual account data access without state/initialization check. Consider using Anchor's Account<> type or SPL unpack functions.`,
            file: filePath,
            line: i + 1,
            snippet: trimmed
          });
        }
      }
    } catch (error) {
      errors.push({ file: filePath, error: error.message });
    }
  }

  return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'SUCCEEDED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: files.length, findings, errors } });
}
