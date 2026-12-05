export async function queryRule(tree, rule, sourceCode, filePath) {
  const findings = [];
  const lines = sourceCode.split('\n');
  
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes('android:usesCleartextTraffic="true"')) {
      findings.push({ line: i + 1, snippet: lines[i].trim(), confidence: 'HIGH' });
    }
  }
  return findings;
}
