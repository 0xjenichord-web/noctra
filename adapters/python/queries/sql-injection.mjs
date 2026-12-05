/**
 * Python Query: SQL Injection
 * Mendeteksi pemanggilan fungsi (execute/query) yang menggunakan f-string atau format string
 */
export async function queryRule(tree, rule) {
  const findings = [];
  
  // Cari semua pemanggilan fungsi (call nodes)
  const calls = tree.rootNode.descendantsOfType('call');
  
  for (const call of calls) {
    const funcNode = call.childForFieldName('function');
    const argsNode = call.childForFieldName('arguments');
    
    if (!funcNode || !argsNode) continue;
    
    const funcName = funcNode.text.toLowerCase();
    
    // Cek apakah ini fungsi database (execute, query, raw)
    const isDbFunc = rule.pattern.function_contains.some(keyword => 
      funcName.includes(keyword)
    );
    
    if (!isDbFunc) continue;
    
    // Cek apakah argumen menggunakan f-string, format, atau % formatting
    const argsText = argsNode.text;
    const isFormatted = 
      argsText.startsWith('f"') || argsText.startsWith("f'") ||
      argsText.includes('.format(') ||
      /%\s*\(/.test(argsText) || /%\s*[a-zA-Z_]/.test(argsText);
    
    if (isFormatted) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 120),
        confidence: 'HIGH'
      });
    }
  }
  
  return findings;
}
