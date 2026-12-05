import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import Parser from 'tree-sitter';
import Rust from 'tree-sitter-rust';

const ENGINE_ID = 'noctra.pda-bump-check-ast';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra PDA Bump Validation Scanner (AST)',
  version: '1.0.0',
  domain: 'solana',
  capabilities: ['scan', 'ast-based', 'pda-aware', 'canonicalization-check'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: ['tree-sitter', 'tree-sitter-rust'] }
});

const SKIP = ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules', '/target/', '/deps/', '/vendor/'];
const isNonProgramFile = (p) => SKIP.some(x => p.toLowerCase().includes(x));

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🌳 Scanning for PDA Bump Canonicalization Issues (v1.0.0: AST-Based)...`);

  const parser = new Parser();
  parser.setLanguage(Rust);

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
      const sourceCode = readFileSync(filePath, 'utf-8');
      const tree = parser.parse(sourceCode);
      const rootNode = tree.rootNode;

      // Cari semua pemanggilan fungsi (call_expression)
      const callExpressions = rootNode.descendantsOfType('call_expression');
      
      for (const callNode of callExpressions) {
        const funcNameNode = callNode.childForFieldName('function');
        if (!funcNameNode) continue;
        const funcName = funcNameNode.text;

        // DETEKSI POLA INSECURE: create_program_address
        if (funcName.includes('create_program_address')) {
          // Cek apakah ini dalam fungsi yang sama dengan try_find_program_address (fallback aman)
          // Atau cek apakah ada validasi bump eksplisit
          const parentFn = callNode.parent;
          let fnNode = parentFn;
          while (fnNode && fnNode.type !== 'function_item') {
            fnNode = fnNode.parent;
          }

          if (fnNode) {
            const fnBody = fnNode.text;
            const hasTryFind = fnBody.includes('try_find_program_address');
            const hasBumpCheck = /bump\s*==\s*255|bump\s*!=\s*255|\.bump\s*==/.test(fnBody);
            const hasAnchorBump = /#\[account\([^)]*bump[^)]*\]\]/.test(fnBody);

            if (!hasTryFind && !hasBumpCheck && !hasAnchorBump) {
              findings.push({
                rule: 'PDA_BUMP_NOT_CANONICALIZED',
                severity: 'HIGH',
                message: `Use of 'create_program_address' without canonical bump validation. Consider using 'try_find_program_address' or Anchor's 'bump' constraint to prevent PDA spoofing.`,
                file: filePath,
                line: callNode.startPosition.row + 1,
                snippet: funcNameNode.parent.text // Ambil seluruh call expression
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
