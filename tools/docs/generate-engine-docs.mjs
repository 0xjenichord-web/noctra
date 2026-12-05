import { readdirSync, readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ENGINES_DIR = join(__dirname, '..', 'nea', 'engines');
const OUTPUT_FILE = join(__dirname, '..', '..', 'docs', 'ENGINES.md');

async function generateDocs() {
  console.log('📝 Generating engine documentation...\n');
  
  if (!existsSync(ENGINES_DIR)) {
    console.log('⚠️  Engines directory not found.');
    return;
  }

  const engineFiles = readdirSync(ENGINES_DIR).filter(f => f.endsWith('.mjs'));
  let docsContent = '# 🛡️ Noctra Engine Registry\n\n';
  docsContent += 'This document is auto-generated. Do not edit manually.\n\n';
  docsContent += '| Engine ID | Name | Version | Domain | Capabilities |\n';
  docsContent += '| :--- | :--- | :--- | :--- | :--- |\n';

  let successCount = 0;

  for (const engineFile of engineFiles) {
    const enginePath = join(ENGINES_DIR, engineFile);
    
    try {
      // ROBUST: Tangkap error jika engine gagal dimuat (misal: missing native binding)
      const engine = await import(enginePath);
      
      if (engine.descriptor) {
        const d = engine.descriptor;
        const caps = d.capabilities ? d.capabilities.join(', ') : 'None';
        docsContent += `| \`${d.id}\` | ${d.name} | ${d.version} | ${d.domain} | ${caps} |\n`;
        successCount++;
      }
    } catch (error) {
      // Graceful degradation: Skip engine yang error, tapi lanjut ke engine berikutnya
      console.warn(`⚠️  Skip ${engineFile}: Failed to load (likely missing native bindings). Reason: ${error.message}`);
    }
  }

  // Pastikan folder docs ada
  const docsDir = dirname(OUTPUT_FILE);
  if (!existsSync(docsDir)) mkdirSync(docsDir, { recursive: true });

  writeFileSync(OUTPUT_FILE, docsContent);
  console.log(`\n✅ Generated docs/ENGINES.md with ${successCount} successfully loaded engines.`);
}

generateDocs().catch(console.error);
