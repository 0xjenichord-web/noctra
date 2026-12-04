import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.idl-parser';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Source-Level IDL & Constraint Extractor',
  version: '1.1.1',
  domain: 'solana',
  capabilities: ['scan', 'source-idl-extraction', 'anchor-macro-parsing', 'scope-aligned'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: [] }
});

function isNonProgramFile(filePath) {
  const p = filePath.toLowerCase();
  return ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules', '/target/',
    '/deps/', '/vendor/', '/3rdparty/', '/thirdparty/', '/third_party/', '/third-party/',
    '/external/', '/ts/', '/js/', '/client/', '/sdk/', 'idl', 'generated', 'examples'
  ].some(pat => p.includes(pat));
}

function extractAccountsStructs(content) {
  const structs = {};
  const structRegex = /#\[derive\(Accounts\)\][\s\S]*?pub\s+struct\s+(\w+)[^}]*\{([^}]*)\}/g;
  let match;
  while ((match = structRegex.exec(content)) !== null) {
    const accounts = [];
    const fieldRegex = /(#\[[\s\S]*?\])?\s*pub\s+(\w+)\s*:\s*([a-zA-Z0-9_<'">]+),?/g;
    let fm;
    while ((fm = fieldRegex.exec(match[2])) !== null) {
      const attributes = fm[1] || '';
      accounts.push({
        name: fm[2],
        type: fm[3],
        isMut: attributes.includes('mut'),
        isSigner: attributes.includes('signer') || fm[3].includes('Signer'),
        isUnchecked: fm[3].includes('UncheckedAccount'),
        hasOwnerConstraint: attributes.includes('owner')
      });
    }
    structs[match[1]] = accounts;
  }
  return structs;
}

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    errors.push({ file: 'idl-parser', error: 'Invalid target path' });
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🧬 Extracting Source-Level IDL & Verifying Constraints (v1.1.1: Scope-Aligned)...`);

  const rsFiles = [];
  const walk = (dir) => {
    try {
      for (const file of readdirSync(dir)) {
        const fullPath = join(dir, file);
        const stat = statSync(fullPath);
        if (stat.isDirectory()) {
          if (!['target', '.git', 'node_modules', 'fuzz', 'tests', 'benches', 'deps', 'vendor', '3rdparty', 'thirdparty', 'third_party', 'external'].includes(file)) walk(fullPath);
        } else if (fullPath.endsWith('.rs') && !isNonProgramFile(fullPath)) {
          rsFiles.push(fullPath);
        }
      }
    } catch {}
  };
  walk(targetPath);
  console.log(`Found ${rsFiles.length} production Rust files.`);

  for (const filePath of rsFiles) {
    try {
      const content = readFileSync(filePath, 'utf-8');
      const structs = extractAccountsStructs(content);
      const programRegex = /#\[program\][\s\S]*?pub\s+fn\s+(\w+)\s*\(\s*ctx\s*:\s*Context<(\w+)>/g;
      let pm;
      while ((pm = programRegex.exec(content)) !== null) {
        const funcName = pm[1];
        const accounts = structs[pm[2]];
        if (!accounts) continue;
        const funcStart = pm.index + pm[0].length;
        const funcBody = content.substring(funcStart, funcStart + 1000);
        for (const acc of accounts) {
          if (acc.isMut && acc.isUnchecked && !acc.hasOwnerConstraint) {
            const hasManual = new RegExp(`require.*${acc.name}.*owner|assert.*${acc.name}.*owner|${acc.name}\\.owner\\s*==`, 'i').test(funcBody);
            if (!hasManual) {
              findings.push({
                rule: 'IDL_UNCHECKED_MUTABLE_NO_OWNER',
                severity: 'HIGH',
                message: `Instruction '${funcName}' uses mutable UncheckedAccount '${acc.name}' without Anchor owner constraint or manual owner validation.`,
                file: filePath,
                line: content.substring(0, pm.index).split('\n').length,
                snippet: `Context: ${pm[2]} | Account: ${acc.name} (Mutable, Unchecked)`
              });
            }
          }
        }
      }
    } catch (error) {
      errors.push({ file: filePath, error: error.message });
    }
  }

  return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'SUCCEEDED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: rsFiles.length, findings, errors } });
}
