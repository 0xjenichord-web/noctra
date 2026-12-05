export async function queryRule(tree, rule) {
  const findings = [];
  const lines = tree.rootNode.text.split('\n');
  let hasNonRootUser = false;
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.startsWith('USER ')) {
      if (line.toLowerCase() === 'user root') {
        findings.push({ line: i + 1, snippet: line, confidence: 'HIGH' });
      } else {
        hasNonRootUser = true;
      }
    }
  }
  
  // Jika tidak ada USER sama sekali, default Docker adalah root
  if (!hasNonRootUser && findings.length === 0) {
    findings.push({ line: 1, snippet: "No 'USER' instruction found (defaults to root)", confidence: 'MEDIUM' });
  }
  
  return findings;
}
