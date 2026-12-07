import chalk from 'chalk';

// 1. Definisi Sumber Data Berbahaya (Sources)
const SOURCES = {
  python: ['request.GET', 'request.POST', 'request.body', 'sys.argv', 'input('],
  javascript: ['req.query', 'req.body', 'req.params', 'process.env', 'req.headers']
};

// 2. Definisi Tujuan Berbahaya (Sinks)
const SINKS = {
  python: ['cursor.execute', 'cursor.executemany', 'eval(', 'exec(', 'os.system'],
  javascript: ['db.query', 'db.execute', 'eval(', 'child_process.exec', 'res.send']
};

export function analyzeTaintFlow(codeLines, lang) {
  const sources = SOURCES[lang] || [];
  const sinks = SINKS[lang] || [];
  const findings = [];

  // Kamus untuk melacak variabel yang terkontaminasi
  // Contoh: { "user_id": true, "query": true }
  const taintedVariables = new Set();

  for (let i = 0; i < codeLines.length; i++) {
    const line = codeLines[i].trim();
    const lineNumber = i + 1;

    // A. CEK SOURCE: Apakah baris ini menerima input dari user?
    for (const source of sources) {
      if (line.includes(source)) {
        // Ekstrak nama variabel di sebelah kiri '='
        const varMatch = line.match(/^[a-zA-Z_][a-zA-Z0-9_]*\s*=/);
        if (varMatch) {
          const varName = varMatch[0].replace('=', '').trim();
          taintedVariables.add(varName);
          console.log(chalk.dim(`   📥 [Line ${lineNumber}] Tainted Source: ${varName} from ${source}`));
        }
      }
    }

    // B. CEK PROPAGATION: Apakah variabel tainted dipakai di variabel baru?
    for (const taintedVar of taintedVariables) {
      if (line.includes(taintedVar) && line.includes('=')) {
        const newVarMatch = line.match(/^[a-zA-Z_][a-zA-Z0-9_]*\s*=/);
        if (newVarMatch) {
          const newVar = newVarMatch[0].replace('=', '').trim();
          taintedVariables.add(newVar);
        }
      }
    }

    // C. CEK SINK: Apakah variabel tainted masuk ke fungsi berbahaya?
    for (const sink of sinks) {
      if (line.includes(sink)) {
        for (const taintedVar of taintedVariables) {
          if (line.includes(taintedVar)) {
            findings.push({
              line: lineNumber,
              rule: `taint-flow-${sink.split('(')[0]}`,
              severity: 'CRITICAL',
              message: `User input (${taintedVar}) flows into dangerous sink (${sink})`,
              snippet: line
            });
            console.log(chalk.red.bold(`   🚨 [Line ${lineNumber}] Taint Flow Detected: ${taintedVar} ➡️ ${sink}`));
          }
        }
      }
    }
  }

  return findings;
}
