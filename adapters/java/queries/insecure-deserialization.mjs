export async function queryRule(tree, rule) {
  const findings = [];
  const calls = tree.rootNode.descendantsOfType('method_invocation');
  for (const call of calls) {
    const nameNode = call.childForFieldName('name');
    if (nameNode && rule.pattern.name_contains.some(k => nameNode.text.toLowerCase().includes(k))) {
      findings.push({
        line: call.startPosition.row + 1,
        snippet: call.text.substring(0, 100),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
