/**
 * Go Query: Command Injection
 * Mendeteksi os/exec.Command yang argumennya bukan string literal murni
 */
export async function queryRule(tree, rule) {
  const findings = [];
  const calls = tree.rootNode.descendantsOfType('call_expression');
  
  for (const call of calls) {
    const func = call.childForFieldName('function');
    const args = call.childForFieldName('arguments');
    
    if (!func || !args) continue;
    
    // Cek apakah ini Command atau CommandContext
    const funcText = func.text;
    if (!funcText.includes('Command') && !funcText.includes('CommandContext')) continue;
    
    // Cek apakah ada argumen yang berupa identifier (variabel), bukan string literal
    const argList = args.children.filter(c => c.type === 'argument_list' || c.type === '_expression');
    let hasVariableArg = false;
    
    for (const arg of args.children) {
      if (arg.type === 'identifier' || arg.type === 'selector_expression') {
        hasVariableArg = true;
        break;
      }
    }
    
    if (hasVariableArg) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 120),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
