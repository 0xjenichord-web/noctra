export async function queryRule(tree, rule) {
  const findings = [];
  const calls = tree.rootNode.descendantsOfType('call_expression');
  for (const call of calls) {
    const func = call.childForFieldName('function');
    if (func && rule.pattern.function_name.some(name => func.text === name)) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 100),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
