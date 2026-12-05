/**
 * JavaScript Query: Hardcoded Secrets
 * Mendeteksi variabel dengan nama sensitif yang di-assign ke string literal (bukan process.env)
 */
export async function queryRule(tree, rule) {
  const findings = [];
  
  // Cari semua deklarasi variabel (const x = ..., let y = ...)
  const declarators = tree.rootNode.descendantsOfType('variable_declarator');
  
  for (const decl of declarators) {
    const nameNode = decl.childForFieldName('name');
    const valueNode = decl.childForFieldName('value');
    
    if (!nameNode || !valueNode) continue;
    
    const varName = nameNode.text.toLowerCase();
    
    // Cek apakah nama variabel mengandung kata kunci sensitif
    const isSensitive = rule.pattern.name_contains.some(keyword => 
      varName.includes(keyword.toLowerCase())
    );
    
    if (!isSensitive) continue;
    
    // Cek apakah nilainya adalah string literal atau template string
    const isString = valueNode.type === 'string' || valueNode.type === 'template_string';
    
    // Cek apakah BUKAN process.env
    const isProcessEnv = valueNode.text.includes('process.env');
    
    if (isString && !isProcessEnv) {
      findings.push({
        line: decl.startPosition.row + 1,
        snippet: decl.text.substring(0, 120),
        confidence: 'HIGH'
      });
    }
  }
  
  return findings;
}
