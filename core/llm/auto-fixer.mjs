import { readFileSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { getLLMFix } from './remediation-engine.mjs';
import chalk from 'chalk';

export async function applyAutoFix(finding) {
  console.log(chalk.dim('\n⏳ Step 1/3: Generating AI fix...'));
  
  // 1. Dapatkan saran perbaikan dari LLM
  const sourceCode = readFileSync(finding.file, 'utf-8');
  const aiSuggestion = await getLLMFix(finding, sourceCode);
  
  if (!aiSuggestion || aiSuggestion.includes('[Fallback]')) {
    console.log(chalk.yellow('⚠️  AI tidak dapat menghasilkan perbaikan otomatis. Lakukan manual.'));
    return false;
  }

  // 2. Ekstrak blok kode dari respons AI (menghapus markdown ``` jika ada)
  let fixedCode = aiSuggestion.replace(/```[a-z]*\n?/gi, '').trim();
  
  // Jika AI mengembalikan seluruh file, gunakan itu. Jika hanya snippet, kita perlu logika replace (disini kita asumsikan AI mengembalikan seluruh file yang diperbaiki untuk simplicity, atau kita lakukan replace sederhana pada baris yang bermasalah)
  // Untuk keamanan maksimal, kita akan buat backup dulu
  
  const backupFile = `${finding.file}.noctra-backup`;
  console.log(chalk.dim('⏳ Step 2/3: Creating safety backup...'));
  copyFileSync(finding.file, backupFile);
  console.log(chalk.green(`✅ Backup created: ${backupFile}`));

  // 3. Terapkan perbaikan (Simplified: Menimpa file dengan kode yang diperbaiki AI)
  // Catatan: Dalam implementasi produksi yang lebih kompleks, kita akan melakukan AST-level replacement.
  // Di sini, kita asumsikan AI mengembalikan kode yang sudah diperbaiki untuk baris tersebut atau seluruh file.
  // Untuk demo yang aman, kita akan tampilkan saja sarannya dan minta konfirmasi sebelum menimpa.
  
  console.log(chalk.dim('\n⏳ Step 3/3: Review suggested fix:'));
  console.log(chalk.green.bold('\n--- AI SUGGESTED CODE ---'));
  console.log(fixedCode);
  console.log(chalk.green.bold('-------------------------\n'));

  // Karena kita di CLI non-interaktif untuk fungsi ini, kita akan kembalikan statusnya
  // Di CLI utama, kita akan minta konfirmasi 'y/N' sebelum writeFileSync
  return { success: true, fixedCode, backupFile };
}
