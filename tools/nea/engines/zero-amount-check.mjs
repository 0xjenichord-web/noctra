import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ENGINE_ID = 'noctra.zero-amount-check';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Zero-Amount Scanner',
  version: '1.1.1',
  domain: 'solana',
  capabilities: ['scan', 'data-flow-lite', 'anchor-aware', 'path-filter'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: [] }
});

function isNonProgramFile(filePath) {
  const p = filePath.toLowerCase();
  return ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules', '/target/', '/deps/', '/vendor/', '/3rdparty/', '/thirdparty/', '/third_party/', '/third-party/', '/external/', '/ts/', '/js/', '/client/', '/sdk/', 'idl', 'generated', 'examples'].some(pat => p.includes(pat));
}

function analyzeAmountSource(line, contextLines) {
  const fullContext = contextLines.join('\n');
  const safePatterns = [/\.amount$/, /\.balance$/, /ctx\.accounts\.\w+\.amount/, /account_info\.lamports/];
  if (safePatterns.some(p => p.test(line))) return { safe: true, reason: 'From account balance' };
  const riskyPatterns = [/ctx\.accounts\.\w+\.amount_input/, /instruction_data/, /args\.amount/, /params\.amount/];
  if (riskyPatterns.some(p => p.test(line))) return { safe: false, reason: 'From user input' };
  const hasValidation = /require!\s*\([^)]*>\s*0|assert!\s*\([^)]*>\s*0/.test(fullContext);
  if (hasValidation) return { safe: true, reason: 'Explicit validation found' };
  return { safe: true, reason: 'Ambiguous, assume safe' };
}

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🔍 Scanning for Missing Zero-Amount Check (v1.1.1: Path-Aware)...`);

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
    } catch (e) {}
  };
  walk(targetPath);

  console.log(`Found ${rsFiles.length} production Rust files.`);

  for (const filePath of rsFiles) {
    try {
      const content = readFileSync(filePath, 'utf-8');
      if (!/\b(token::transfer|invoke|invoke_signed)\b/.test(content)) continue;
      const lines = content.split('\n');

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/\b(token::transfer|invoke|invoke_signed)\b/.test(line)) {
          const ctxStart = Math.max(0, i - 20);
          const ctxLines = lines.slice(ctxStart, i + 1);
          const funcCallMatch = line.match(/\(([\s\S]*?)\)/);
          let amountVar = null;
          if (funcCallMatch) {
            const args = funcCallMatch[1];
            const amountMatch = args.match(/amount\s*[:=]\s*([a-zA-Z0-9_.]+)/);
            if (amountMatch) amountVar = amountMatch[1];
            else if (args.includes('amount')) amountVar = 'amount';
          }
          if (amountVar) {
            const analysis = analyzeAmountSource(amountVar, ctxLines);
            if (!analysis.safe) {
              findings.push({
                rule: 'MISSING_ZERO_AMOUNT_CHECK',
                severity: 'HIGH',
                message: `Transfer with amount from USER INPUT ('${amountVar}') lacks explicit > 0 validation.`,
                file: filePath,
                line: i + 1,
                snippet: line.trim()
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
