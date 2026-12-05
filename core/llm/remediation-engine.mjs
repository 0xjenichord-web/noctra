/**
 * LLM Remediation Engine
 * Menyiapkan prompt terstruktur untuk LLM untuk memperbaiki vulnerability
 */
export function buildRemediationPrompt(finding, sourceCode) {
  const lines = sourceCode.split('\n');
  const start = Math.max(0, finding.line - 3);
  const end = Math.min(lines.length, finding.line + 2);
  const context = lines.slice(start, end).map((l, i) => `${start + i + 1}: ${l}`).join('\n');

  return `You are an expert secure code reviewer. 
Fix the following security vulnerability:
- Rule: ${finding.rule}
- Severity: ${finding.severity}
- CWE: ${finding.cwe}
- Description: ${finding.message}

Vulnerable Code Context:
\`\`\`
${context}
\`\`\`

Provide ONLY the corrected code block in the same language, with a brief 1-sentence explanation of the fix. Do not include markdown backticks in your explanation, just the code.`;
}

// Mock function untuk simulasi (nanti bisa diganti dengan fetch ke Ollama API: http://localhost:11434/api/generate)
export async function mockLLMFix(finding, sourceCode) {
  const prompt = buildRemediationPrompt(finding, sourceCode);
  console.log("\n🧠 [LLM MOCK] Sending prompt to local Ollama (qwen2.5-coder)...");
  console.log("---------------------------------------------------------");
  console.log(prompt);
  console.log("---------------------------------------------------------");
  
  // Simulasi respons LLM
  return "[SIMULATED LLM FIX]: Gunakan parameterized query atau escape input untuk mencegah injection.";
}
