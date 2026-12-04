import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.privilege-escalation-check';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Privilege Escalation Scanner',
  version: '1.0.3',
  domain: 'solana',
  capabilities: ['scan', 'anchor-aware', 'authority-validation', 'function-scoped', 'struct-scoped-accounts', 'cpi-context-aware'],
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
        isSignerType: /Signer/.test(type),
        isMut: /mut/.test(attrs) || /mut/.test(type),
        // PERBAIKAN: Tambah has_one ke daftar constraint
        constrained: /owner\s*=|address\s*=|constraint\s*=|has_one\s*=/.test(attrs)
      });
    }
    if (!structMap.has(m[1])) structMap.set(m[1], accs);
  }
}

const AUTHORITY_NAMES = /^(authority|owner|admin|user|payer|signer|creator|minter|operator|manager)$/i;

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    errors.push({ file: 'priv-esc-scanner', error: 'Invalid target path' });
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🛡️ Scanning for Privilege Escalation (v1.0.3: CPI-Context-Aware)...`);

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

  for (const { fp, masked } of prepared) {
    const fns = extractFunctions(masked);
    const lineOf = (idx) => masked.slice(0, idx).split('\n').length;

    for (const fn of fns) {
      const structName = contextStruct(fn.sig);
      if (!structName) continue;
      const accounts = structMap.get(structName);
      if (!accounts) continue;

      // PERBAIKAN: Cek apakah fungsi menggunakan CpiContext::new dengan authority Signer
      const hasSafeCpiContext = /CpiContext::new\s*\(/.test(fn.body) && /authority:\s*ctx\.accounts\.\w+\.to_account_info\(\)/.test(fn.body);
      
      // Cek apakah ada Signer di struct yang dipakai sebagai authority di CPI
      let cpiAuthoritySigner = null;
      if (hasSafeCpiContext) {
        const authMatch = fn.body.match(/authority:\s*ctx\.accounts\.(\w+)\.to_account_info\(\)/);
        if (authMatch) {
          const authAcc = accounts.get(authMatch[1]);
          if (authAcc?.isSignerType) {
            cpiAuthoritySigner = authMatch[1];
          }
        }
      }

      for (const [accName, acc] of accounts.entries()) {
        // ATURAN 1: Field berbau otoritas digunakan tapi bukan Signer dan tidak dicek is_signer
        if (AUTHORITY_NAMES.test(accName) && !acc.isSignerType) {
          const usageRegex = new RegExp(`ctx\\.accounts\\.${accName}\\b`);
          if (usageRegex.test(fn.body)) {
            const signerCheckRegex = new RegExp(`ctx\\.accounts\\.${accName}\\.is_signer`);
            if (!signerCheckRegex.test(fn.body)) {
              findings.push({
                rule: 'MISSING_SIGNER_AUTHORIZATION',
                severity: 'HIGH',
                message: `Function '${fn.name}' uses '${accName}' (type: ${acc.type}) which implies authority, but it is not declared as Signer and there is no runtime is_signer check.`,
                file: fp,
                line: lineOf(fn.start),
                snippet: `fn ${fn.name} [${structName}] → ${accName}: ${acc.type}`
              });
            }
          }
        }

        // ATURAN 2: Akun mutable tanpa Signer dan tanpa constraint
        // PERBAIKAN: Skip jika akun dipakai di CpiContext::new dengan authority Signer
        if (acc.isMut && !acc.isSignerType && !AUTHORITY_NAMES.test(accName) && !acc.constrained) {
          // Jika ada CPI context aman dan akun ini dipakai di dalamnya, skip
          if (cpiAuthoritySigner) {
            const usedInCpi = new RegExp(`ctx\\.accounts\\.${accName}\\.to_account_info\\(\\)`).test(fn.body);
            if (usedInCpi) continue; // Aman, dipakai di CPI dengan authority valid
          }

          const usageRegex = new RegExp(`ctx\\.accounts\\.${accName}\\b`);
          if (usageRegex.test(fn.body)) {
            findings.push({
              rule: 'MUTABLE_ACCOUNT_WITHOUT_AUTHORITY',
              severity: 'HIGH',
              message: `Function '${fn.name}' uses mutable account '${accName}' (type: ${acc.type}) without Signer type or constraints.`,
              file: fp,
              line: lineOf(fn.start),
              snippet: `fn ${fn.name} [${structName}] → ${accName}: ${acc.type}`
            });
          }
        }
      }
    }
  }

  return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'SUCCEEDED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: files.length, findings, errors } });
}
