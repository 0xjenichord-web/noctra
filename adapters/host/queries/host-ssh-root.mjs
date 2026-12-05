export async function queryRule(tree, rule, sourceCode, filePath) {
  const findings = [];
  const lines = sourceCode.split('\n');
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    // Cek apakah baris tidak dikomentari dan mengandung setting berbahaya
    if (!line.startsWith('#') && /PermitRootLogin\s+yes/i.test(line)) {
      findings.push({ line: i + 1, snippet: line, confidence: 'HIGH' });
    }
  }
  return findings;
}
