import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.cpi-spoofing';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra CPI Spoofing Scanner',
  version: '1.6.2',
  domain: 'solana',
  capabilities: ['scan', 'cpi-validation', 'function-scoped', 'struct-scoped-accounts', 'direct-account-tracing'],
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

function matchFrom(s, open, oc, cc) {
  let d = 0;
  for (let k = open; k < s.length; k++) {
    if (s[k] === oc) d++;
    else if (s[k] === cc) { d--; if (d === 0) return k; }
  }
  return -1;
}

function extractFunctions(s) {
  const fns = [];
  const re = /\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    const paren = s.indexOf('(', m.index);
    if (paren === -1) continue;
    const close = matchFrom(s, paren, '(', ')');
    if (close === -1) continue;
    const sig = s.slice(m.index, close + 1);
    const brace = s.indexOf('{', close);
    const semi = s.indexOf(';', close);
    if (brace === -1 || (semi !== -1 && semi < brace)) continue;
    const end = matchFrom(s, brace, '{', '}');
    if (end === -1) continue;
    fns.push({ name: m[1], sig, start: brace, body: s.slice(brace, end + 1) });
  }
  return fns;
}

function contextStruct(sig) {
  const i = sig.indexOf('Context');
  if (i === -1) return null;
  const lt = sig.indexOf('<', i);
  if (lt === -1) return null;
  const cleaned = sig.slice(lt + 1).replace(/'\w+\s*,?\s*/g, '');
  const m = cleaned.match(/^\s*([A-Za-z_]\w*)/);
  return m ? m[1] : null;
}

function collectStructs(s, structMap) {
  const re = /\bstruct\s+(\w+)[^{]*\{/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    const before = s.slice(Math.max(0, m.index - 250), m.index);
    if (!/derive\([^)]*Accounts/.test(before)) continue;
    const brace = s.indexOf('{', m.index);
    const end = matchFrom(s, brace, '{', '}');
    if (end === -1) continue;
    const body = s.slice(brace + 1, end);
    const accs = new Map();
    const fre = /((?:#\[[^\]]*\]\s*)*)(?:pub\s+)?(\w+)\s*:\s*([^\n]+)/g;
    let f;
    while ((f = fre.exec(body)) !== null) {
      const attrs = f[1] || '';
      const type = f[3].trim().replace(/,\s*$/, '');
      accs.set(f[2], {
        type,
        typedProgram: /Program\s*</.test(type),
        constrained: /owner\s*=|address\s*=|constraint\s*=/.test(attrs)
      });
    }
    if (!structMap.has(m[1])) structMap.set(m[1], accs);
  }
}

const CONST_ID = /spl_token::id\(\)|spl_token::ID|system_program::id\(\)|system_program::ID|Token::id\(\)|anchor_spl::\w+::ID|sysvar::\w+::ID|::ID\b/;

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    errors.push({ file: 'cpi-scanner', error: 'Invalid target path' });
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🛰️ Scanning for CPI Spoofing (v1.6.2: Direct Account Tracing)...`);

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

  const structMap = new Map();
  const prepared = [];
  for (const fp of files) {
    try {
      const masked = maskComments(readFileSync(fp, 'utf-8'));
      collectStructs(masked, structMap);
      prepared.push({ fp, masked });
    } catch (e) { errors.push({ file: fp, error: e.message }); }
  }

  let resolvedSafe = 0;
  for (const { fp, masked } of prepared) {
    if (!/\b(invoke|invoke_signed)\s*\(/.test(masked)) continue;
    const lineOf = (idx) => masked.slice(0, idx).split('\n').length;

    for (const fn of extractFunctions(masked)) {
      const ire = /\b(invoke|invoke_signed)\s*\(/g;
      let im;
      while ((im = ire.exec(fn.body)) !== null) {
        const absIdx = fn.start + im.index;
        
        // Ekstrak argumen invoke()
        const invokeParen = fn.body.indexOf('(', im.index);
        const invokeClose = matchFrom(fn.body, invokeParen, '(', ')');
        if (invokeClose === -1) continue;
        const invokeArgs = fn.body.slice(invokeParen + 1, invokeClose);

        // Cek validasi eksplisit sebelum invoke
        const beforeInvoke = fn.body.slice(0, im.index);
        const hasValidation = /if\s+&spl_token::ID\s*!=\s*ctx\.accounts\.\w+\.key|require_keys_eq!/.test(beforeInvoke);
        if (hasValidation) { resolvedSafe++; continue; }

        // Cari semua ctx.accounts.X.key di argumen invoke
        const accKeyRegex = /ctx\.accounts\.(\w+)\.key/g;
        let accMatch;
        const structName = contextStruct(fn.sig);
        const structAccounts = structName ? structMap.get(structName) : null;
        
        let foundVulnerable = false;
        while ((accMatch = accKeyRegex.exec(invokeArgs)) !== null) {
          const accName = accMatch[1];
          if (!structAccounts) continue;
          
          const acc = structAccounts.get(accName);
          if (!acc) continue;
          
          // Jika akun tidak punya Program<> type atau constraint, dan tidak ada validasi runtime → RENTAN
          if (!acc.typedProgram && !acc.constrained) {
            findings.push({
              rule: 'RAW_CPI_UNVALIDATED_PROGRAM_ACCOUNT',
              severity: 'HIGH',
              message: `invoke() in '${fn.name}' uses '${accName}' (${acc.type}) as program_id without validation. Account lacks Program<> type and owner/address/constraint.`,
              file: fp,
              line: lineOf(absIdx),
              snippet: `fn ${fn.name} [${structName}] → ctx.accounts.${accName}.key`
            });
            foundVulnerable = true;
            break; // Satu temuan cukup per invoke
          }
        }
        
        if (foundVulnerable) continue;
        
        // Jika tidak ada akun yang rentan, cek apakah ada constant ID
        if (CONST_ID.test(invokeArgs)) { resolvedSafe++; continue; }
        
        // Fallback: tidak bisa dilacak
        findings.push({
          rule: 'RAW_CPI_PROGRAM_ID_UNRESOLVED',
          severity: 'MEDIUM',
          message: `invoke() in '${fn.name}' — program_id source unclear. Manual review needed.`,
          file: fp,
          line: lineOf(absIdx),
          snippet: `fn ${fn.name} [${structName}]`
        });
      }
    }
  }

  if (resolvedSafe > 0) console.log(`💡 ${resolvedSafe} invoke call(s) resolved safe (explicit validation / constant ID).`);

  return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'SUCCEEDED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: files.length, findings, errors } });
}
