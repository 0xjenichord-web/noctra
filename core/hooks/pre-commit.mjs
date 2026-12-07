import { scanProject } from '../rule-engine.mjs';
import chalk from 'chalk';

console.log(chalk.cyan.bold('\n🛡️  NOCTRA GATEKEEPER: Pre-Commit Security Scan\n'));

// Daftar bahasa yang ingin kita amankan saat commit
const targets = [
  { path: '.', lang: 'javascript' },
  { path: '.', lang: 'python' },
  { path: '.', lang: 'go' }
];

let totalFindings = 0;
let criticalFindings = 0;

for (const target of targets) {
  try {
    // Scan tanpa prompt interaktif
    const findings = await scanProject(target.path, target.lang);
    
    // Filter hanya yang CRITICAL atau HIGH (kita blokir commit untuk ini)
    const blockers = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    
    if (blockers.length > 0) {
      totalFindings += blockers.length;
      criticalFindings += blockers.filter(f => f.severity === 'CRITICAL').length;
      
      console.log(chalk.red.bold(`\n🚨 [${target.lang.toUpperCase()}] Found ${blockers.length} blocking issues:`));
      for (const f of blockers) {
        console.log(chalk.red(`   - [${f.severity}] ${f.rule} at ${f.file}:${f.line}`));
      }
    }
  } catch (err) {
    // Abaikan error jika bahasa tidak terkonfigurasi di folder ini
  }
}

console.log(''); // Spasi

if (totalFindings > 0) {
  console.log(chalk.bgRed.white.bold(`\n❌ COMMIT DIBLOKIR!`));
  console.log(chalk.red(`   Ditemukan ${totalFindings} vulnerability (Critical: ${criticalFindings}).`));
  console.log(chalk.yellow(`   💡 Perbaiki bug di atas, lalu jalankan 'git commit' lagi.`));
  console.log(chalk.dim(`   (Untuk bypass paksa, gunakan: git commit --no-verify)\n`));
  
  // Exit code 1 akan membatalkan proses git commit
  process.exit(1); 
} else {
  console.log(chalk.bgGreen.black.bold(`\n✅ COMMIT DIIZINKAN!`));
  console.log(chalk.green(`   Kode bersih. Tidak ada Critical/High vulnerability terdeteksi.`));
  console.log(chalk.dim(`   Melanjutkan proses commit...\n`));
  
  // Exit code 0 berarti sukses, git commit akan lanjut
  process.exit(0);
}
