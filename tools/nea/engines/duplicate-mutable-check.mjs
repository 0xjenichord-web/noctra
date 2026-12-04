import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.duplicate-mutable-check';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Duplicate Mutable Accounts Scanner',
  version: '1.0.3',
  domain: 'solana',
  capabilities: ['scan', 'anchor-aware', 'duplicate-detection', 'type-matching', 'mutation-detection'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: [] }
});

const SKIP = ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules', '/target/', '/deps/', '/vendor/'];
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
    if (two === '//') { let j = i; while (j < n && src[j] !== '\n') { out[j] = ' '; j++; } i = j; continue; }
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

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🛡️ Scanning for Duplicate Mutable Accounts (v1.0.3: Strict Type+Mutation Check)...`);

  const files = [];
  const walk = (dir) => {
    try {
      for (const name of readdirSync(dir)) {
        const full = join(dir, name);
        const st = statSync(full);
        if (st.isDirectory()) {
          if (!['target', '.git', 'node_modules', 'tests', 'benches'].includes(name)) walk(full);
        } else if (full.endsWith('.rs') && !isNonProgramFile(full)) files.push(full);
      }
    } catch {}
  };
  walk(targetPath);
  console.log(`Found ${files.length} production Rust files.`);

  for (const filePath of files) {
    try {
      const masked = maskComments(readFileSync(filePath, 'utf-8'));
      
      // Cari struct dengan derive Accounts
      const structRegex = /#\[derive\([^)]*Accounts[^)]*\)\]\s*pub\s+struct\s+(\w+)[^{]*\{([^}]+)\}/g;
      let structMatch;
      
      while ((structMatch = structRegex.exec(masked)) !== null) {
        const structName = structMatch[1];
        const body = structMatch[2];
        
        // EKSTRAK SEMUA FIELD DENGAN TIPE-nya
        const fieldsWithType = [];
        const fieldRegex = /(?:#\[[^\]]*\]\s*)*(?:pub\s+)?(\w+)\s*:\s*([^\n,]+)/g;
        let fieldMatch;
        while ((fieldMatch = fieldRegex.exec(body)) !== null) {
          const fieldName = fieldMatch[1];
          const fieldType = fieldMatch[2].trim();
          fieldsWithType.push({ name: fieldName, type: fieldType });
        }

        // KELOMPOKKAN FIELD BERDASARKAN TIPE YANG SAMA
        const typeGroups = new Map();
        for (const field of fieldsWithType) {
          if (!typeGroups.has(field.type)) {
            typeGroups.set(field.type, []);
          }
          typeGroups.get(field.type).push(field.name);
        }

        // CARI KELOMPOK DENGAN ≥2 FIELD (potensial duplicate)
        for (const [type, fieldNames] of typeGroups.entries()) {
          if (fieldNames.length < 2) continue;

          // Cari fungsi yang menggunakan struct ini
          const fnRegex = new RegExp(`fn\\s+(\\w+)\\s*\\([^)]*Context\\s*<\\s*${structName}`, 'g');
          let fnMatch;
          
          while ((fnMatch = fnRegex.exec(masked)) !== null) {
            const fnName = fnMatch[1];
            const fnStart = fnMatch.index;
            
            // Ambil body fungsi
            let braceCount = 0;
            let fnEnd = fnStart;
            let started = false;
            for (let i = fnStart; i < masked.length; i++) {
              if (masked[i] === '{') { braceCount++; started = true; }
              else if (masked[i] === '}') { braceCount--; }
              if (started && braceCount === 0) { fnEnd = i + 1; break; }
            }
            const fnBody = masked.slice(fnStart, fnEnd);

            // CEK 1: Apakah field-field ini DIMUTASI di body fungsi?
            let mutatedFields = [];
            for (const fieldName of fieldNames) {
              // Deteksi: &mut ctx.accounts.X atau X.field = atau X.load_mut()
              const mutRegex = new RegExp(`&mut\\s+ctx\\.accounts\\.${fieldName}|ctx\\.accounts\\.${fieldName}\\.\\w+\\s*=|ctx\\.accounts\\.${fieldName}\\.load_mut\\(\\)`, 'i');
              if (mutRegex.test(fnBody)) {
                mutatedFields.push(fieldName);
              }
            }

            // Jika <2 field dimutasi, skip (tidak berbahaya)
            if (mutatedFields.length < 2) continue;

            // CEK 2: Apakah ada inequality check?
            let hasValidation = false;
            for (let i = 0; i < mutatedFields.length; i++) {
              for (let j = i + 1; j < mutatedFields.length; j++) {
                const fieldA = mutatedFields[i];
                const fieldB = mutatedFields[j];
                
                const eqRegex = new RegExp(`${fieldA}\\.key\\(\\)\\s*==\\s*.*?${fieldB}\\.key\\(\\)|${fieldB}\\.key\\(\\)\\s*==\\s*.*?${fieldA}\\.key\\(\\)`, 'i');
                const neqRegex = new RegExp(`${fieldA}\\.key\\(\\)\\s*!=\\s*.*?${fieldB}\\.key\\(\\)|${fieldB}\\.key\\(\\)\\s*!=\\s*.*?${fieldA}\\.key\\(\\)`, 'i');
                const requireNeqRegex = new RegExp(`require_keys_neq!\\s*\\([^)]*${fieldA}[^)]*${fieldB}[^)]*\\)|require_keys_neq!\\s*\\([^)]*${fieldB}[^)]*${fieldA}[^)]*\\)`, 'i');
                
                if (eqRegex.test(fnBody) || neqRegex.test(fnBody) || requireNeqRegex.test(fnBody)) {
                  hasValidation = true;
                }
              }
            }

            // Jika TIDAK ada validasi, laporkan
            if (!hasValidation) {
              findings.push({
                rule: 'DUPLICATE_MUTABLE_ACCOUNTS',
                severity: 'HIGH',
                message: `Function '${fnName}' uses struct '${structName}' with multiple accounts of the same type (${mutatedFields.join(', ')}: ${type}) that are mutated but lack an explicit key inequality check. An attacker could pass the same account twice.`,
                file: filePath,
                line: masked.slice(0, fnStart).split('\n').length,
                snippet: `fn ${fnName} [${structName}] → mutated: ${mutatedFields.join(', ')}`
              });
            }
          }
        }
      }
    } catch (error) {
      errors.push({ file: filePath, error: error.message });
    }
  }

  return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'SUCCEEDED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: files.length, findings, errors } });
}
