export async function queryRule(tree, rule) {
  const findings = [];
  // Di C/C++, pemanggilan fungsi adalah 'call_expression'
  const calls = tree.rootNode.descendantsOfType('call_expression');
  
  for (const call of calls) {
    const funcNode = call.childForFieldName('function');
    if (!funcNode) continue;
    
    const funcName = funcNode.text;
    
    if (rule.pattern.function_name.includes(funcName)) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 100),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
