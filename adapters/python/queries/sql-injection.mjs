/**
 * Python Query: Taint-Aware SQL Injection
 * Melacak variabel dari Source (parameter fungsi) ke Sink (cursor.execute)
 * DENGAN Pengecualian untuk Parameterized Queries yang aman.
 */
export async function queryRule(tree, rule) {
  const findings = [];
  
  // 1. Kumpulkan semua "Source" (nama variabel yang merupakan parameter fungsi)
  const taintedVars = new Set();
  const funcDefs = tree.rootNode.descendantsOfType('function_definition');
  for (const func of funcDefs) {
    const params = func.childForFieldName('parameters');
    if (params) {
      const identifiers = params.descendantsOfType('identifier');
      for (const id of identifiers) {
        taintedVars.add(id.text);
      }
    }
  }

  // 2. Cari "Sink" (pemanggilan execute/query/raw)
  const calls = tree.rootNode.descendantsOfType('call');
  for (const call of calls) {
    const funcNode = call.childForFieldName('function');
    const argsNode = call.childForFieldName('arguments');
    
    if (!funcNode || !argsNode) continue;
    
    const funcText = funcNode.text.toLowerCase();
    if (!funcText.includes('execute') && !funcText.includes('query') && !funcText.includes('raw')) continue;
    
    // 3. Heuristik Keamanan: Cek apakah ini parameterized query yang aman
    // Jika argumen pertama adalah string literal (misal: "SELECT ... ?") 
    // dan ada argumen kedua (tuple/list), maka ini kemungkinan besar AMAN.
    const argsChildren = argsNode.children.filter(c => c.type !== ',' && c.type !== '(' && c.type !== ')');
    const isFirstArgString = argsChildren.length > 0 && (argsChildren[0].type === 'string' || argsChildren[0].type === 'concatenated_string');
    const hasSecondArg = argsChildren.length > 1;
    
    if (isFirstArgString && hasSecondArg) {
      // Ini adalah parameterized query (contoh: execute("...", (var,)))
      // Kita skip, karena ini adalah praktik yang aman.
      continue;
    }

    // 4. Jika bukan parameterized query yang aman, cek apakah ada variabel tainted
    const argIdentifiers = argsNode.descendantsOfType('identifier');
    let isTainted = false;
    
    for (const id of argIdentifiers) {
      if (taintedVars.has(id.text)) {
        isTainted = true;
        break;
      }
    }
    
    // Tambahan: Cek juga jika entire query string adalah f-string atau .format()
    const argsText = argsNode.text;
    const isFormatted = argsText.startsWith('f"') || argsText.startsWith("f'") || argsText.includes('.format(') || /%\s*[a-zA-Z_]/.test(argsText);

    if (isTainted || isFormatted) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 120),
        confidence: 'HIGH'
      });
    }
  }
  
  return findings;
}
