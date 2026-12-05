export async function queryRule(tree, rule) {
  const findings = [];
  const blocks = tree.rootNode.descendantsOfType('unsafe_block');
  for (const block of blocks) {
    findings.push({
      line: block.startPosition.row + 1,
      snippet: block.text.substring(0, 100),
      confidence: 'HIGH'
    });
  }
  return findings;
}
