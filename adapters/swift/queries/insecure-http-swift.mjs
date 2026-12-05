export async function queryRule(tree, rule) {
  const findings = [];
  const strings = tree.rootNode.descendantsOfType('string_literal');
  for (const str of strings) {
    if (rule.pattern.starts_with.some(prefix => str.text.startsWith(`"${prefix}`) || str.text.startsWith(`'${prefix}`))) {
      findings.push({
        line: str.startPosition.row + 1,
        snippet: str.text.substring(0, 100),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
