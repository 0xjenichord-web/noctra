export async function queryRule(tree, rule) {
  const findings = [];
  const lines = tree.rootNode.text.split('\n');
  
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    // Abaikan komentar
    if (line.startsWith('#') || line === '') continue;
    
    const parts = line.split(/\s+/);
    if (parts[0].toLowerCase() === rule.pattern.key.toLowerCase()) {
      const value = parts[1]?.toLowerCase();
      if (rule.pattern.forbidden_values.includes(value)) {
        findings.push({ 
          line: i + 1, 
          snippet: line, 
          confidence: 'HIGH' 
        });
      }
    }
  }
  return findings;
}
