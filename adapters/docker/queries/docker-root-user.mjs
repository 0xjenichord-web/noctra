export async function queryRule(tree, rule, sourceCode, filePath) {
  const findings = [];
  const lines = sourceCode.split('\n');
  let hasUserDirective = false;
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('USER ')) {
      hasUserDirective = true;
      if (line.toLowerCase().includes('root')) {
        findings.push({ line: i + 1, snippet: line, confidence: 'HIGH' });
      }
    }
  }
  
  // Jika ada FROM tapi tidak ada USER sama sekali, itu juga rentan (default root)
  if (!hasUserDirective && sourceCode.includes('FROM ')) {
    findings.push({ line: 1, snippet: 'No USER directive found (Defaults to root)', confidence: 'MEDIUM' });
  }
  return findings;
}
