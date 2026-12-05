export async function queryRule(tree, rule) {
  const findings = [];
  const lines = tree.rootNode.text.split('\n');
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.toLowerCase().includes(rule.pattern.target.toLowerCase())) {
      findings.push({ 
        line: i + 1, 
        snippet: line.trim(), 
        confidence: 'HIGH' 
      });
    }
  }
  return findings;
}
