import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import Parser from 'tree-sitter';
import Rust from 'tree-sitter-rust';

const ENGINE_ID = 'noctra.duplicate-mutable-check-ast';

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra Duplicate Mutable Accounts Scanner (AST)',
  version: '2.0.1',
  domain: 'solana',
  capabilities: ['scan', 'ast-based', 'anchor-aware', 'duplicate-detection'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read'], dependencies: ['tree-sitter', 'tree-sitter-rust'] }
});

const SKIP = ['/test', '/tests', '/fuzz', '/benches', '/spec', '/node_modules', '/target/', '/deps/', '/vendor/'];
const isNonProgramFile = (p) => SKIP.some(x => p.toLowerCase().includes(x));

// Helper: cek apakah struct memiliki atribut #[derive(Accounts)]
function hasAccountsAttribute(structNode) {
  // Pendekatan 1: Cek previousNamedSibling (atribut biasanya menempel sebagai sibling sebelumnya)
  let prev = structNode.previousNamedSibling;
  while (prev && prev.type === 'attribute_item') {
    if (prev.text.includes('derive') && prev.text.includes('Accounts')) {
      return true;
    }
    prev = prev.previousNamedSibling;
  }
  
  // Pendekatan 2: Fallback - cek text dari structNode.parent atau scope yang lebih luas
  // Ini aman karena kita sudah tahu ini adalah struct_item yang valid
  const parent = structNode.parent;
  if (parent) {
    const startLine = Math.max(0, structNode.startPosition.row - 3);
    const endLine = structNode.startPosition.row;
    const parentText = parent.text.split('\n').slice(startLine, endLine + 1).join('\n');
    if (parentText.includes('#[derive') && parentText.includes('Accounts')) {
      return true;
    }
  }
  
  return false;
}

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { targetPath } = request.input || {};
  const findings = [];
  const errors = [];

  if (!targetPath || !existsSync(targetPath)) {
    return createExecutionResult({ requestId: request.requestId, engineId: ENGINE_ID, status: 'FAILED', startedAt, finishedAt: new Date().toISOString(), output: { scannedFiles: 0, findings, errors } });
  }

  console.log(`\n🌳 Scanning for Duplicate Mutable Accounts (v2.0.1: AST-Based)...`);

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

      const structItems = rootNode.descendantsOfType('struct_item');
      
      for (const structNode of structItems) {
        // PERBAIKAN: Gunakan helper function untuk deteksi atribut
        if (!hasAccountsAttribute(structNode)) continue;

        const structNameNode = structNode.childForFieldName('name');
        if (!structNameNode) continue;
        const structName = structNameNode.text;

        // Ekstrak field dan tipe data menggunakan AST (100% akurat)
        const fieldDeclarations = structNode.descendantsOfType('field_declaration');
        const fieldsWithType = [];
        for (const field of fieldDeclarations) {
          const nameNode = field.childForFieldName('name');
          const typeNode = field.childForFieldName('type');
          if (nameNode && typeNode) {
            fieldsWithType.push({ name: nameNode.text, type: typeNode.text });
          }
        }

        // Kelompokkan berdasarkan tipe data yang identik
        const typeGroups = new Map();
        for (const field of fieldsWithType) {
          if (!typeGroups.has(field.type)) typeGroups.set(field.type, []);
          typeGroups.get(field.type).push(field.name);
        }

        // Cari fungsi yang menggunakan Context<StructName>
        const functionItems = rootNode.descendantsOfType('function_item');
        for (const fnNode of functionItems) {
          const fnNameNode = fnNode.childForFieldName('name');
          if (!fnNameNode) continue;
          const fnName = fnNameNode.text;

          const params = fnNode.childForFieldName('parameters');
          if (params && params.text.includes(`Context<${structName}`)) {
            const body = fnNode.childForFieldName('body');
            if (!body) continue;
            const bodyText = body.text;

            // Cek field dengan tipe sama yang dimutasi
            for (const [type, fieldNames] of typeGroups.entries()) {
              if (fieldNames.length < 2) continue;

              const mutatedFields = fieldNames.filter(fieldName => {
                const mutPattern1 = new RegExp(`&mut\\s+ctx\\.accounts\\.${fieldName}\\b`);
                const mutPattern2 = new RegExp(`ctx\\.accounts\\.${fieldName}\\b\\.\\w+\\s*=`);
                return mutPattern1.test(bodyText) || mutPattern2.test(bodyText);
              });

              if (mutatedFields.length >= 2) {
                // Cek validasi inequality
                let hasValidation = false;
                for (let i = 0; i < mutatedFields.length; i++) {
                  for (let j = i + 1; j < mutatedFields.length; j++) {
                    const a = mutatedFields[i];
                    const b = mutatedFields[j];
                    const valPattern = new RegExp(`${a}\\.key\\(\\)\\s*(==|!=)\\s*.*?${b}\\.key\\(\\)|${b}\\.key\\(\\)\\s*(==|!=)\\s*.*?${a}\\.key\\(\\)|require_keys_neq!\\s*\\([^)]*${a}[^)]*${b}[^)]*\\)`, 'i');
                    if (valPattern.test(bodyText)) {
                      hasValidation = true;
                    }
                  }
                }

                if (!hasValidation) {
                  findings.push({
                    rule: 'DUPLICATE_MUTABLE_ACCOUNTS_AST',
                    severity: 'HIGH',
                    message: `Function '${fnName}' uses struct '${structName}' with multiple accounts of the same type (${mutatedFields.join(', ')}) that are mutated but lack an explicit key inequality check.`,
                    file: filePath,
                    line: fnNameNode.startPosition.row + 1,
                    snippet: `fn ${fnName} [${structName}] → mutated: ${mutatedFields.join(', ')}`
                  });
                }
              }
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
