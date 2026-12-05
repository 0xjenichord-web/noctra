export async function queryRule(tree, rule) {
  const findings = [];
  const strings = tree.rootNode.descendantsOfType('string_literal');
  for (const str of strings) {
    const text = str.text.toLowerCase();
    if (rule.pattern.contains.some(keyword => text.includes(keyword.toLowerCase()))) {
      findings.push({
        line: str.startPosition.row + 1,
        snippet: str.text.substring(0, 100),
        confidence: 'HIGH'
      });
    }
  }
  return findings;
}
