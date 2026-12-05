/**
 * Node.js/JS Query: Missing Authentication Middleware
 * Deteksi route Express yang tidak punya auth middleware
 */
export async function queryRule(tree, rule) {
  const findings = [];
  const callExpressions = tree.rootNode.descendantsOfType('call_expression');
  
  for (const call of callExpressions) {
    const func = call.childForFieldName('function');
    if (!func) continue;
    
    // Cek apakah ini route definition (app.get, router.post, dll)
    if (!/(?:app|router)\.(get|post|put|delete|patch|all)/.test(func.text)) continue;
    
    const args = call.childForFieldName('arguments');
    if (!args) continue;
    
    // Ekstrak path dari argument pertama (string)
    const pathMatch = args.text.match(/['"`]([^'"`]+)['"`]/);
    if (!pathMatch) continue;
    
    const path = pathMatch[1];
    
    // Cek apakah path mengandung keyword sensitif
    const isSensitive = rule.pattern.path_contains.some(keyword => 
      path.toLowerCase().includes(keyword.toLowerCase())
    );
    if (!isSensitive) continue;
    
    // Cek apakah ada auth middleware di args
    const authPatterns = [/auth/i, /verify/i, /guard/i, /isAuthenticated/i, /requireAuth/i, /passport/i, /jwt/i, /session/i];
    const hasAuth = authPatterns.some(pattern => pattern.test(args.text));
    
    if (!hasAuth) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 120),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
