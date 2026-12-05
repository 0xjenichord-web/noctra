import { readFileSync } from 'node:fs';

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

Provide ONLY the corrected code block in the same language, with a brief 1-sentence explanation of the fix.`;
}

export async function getLLMFix(finding, sourceCode, model = 'qwen2.5-coder:7b') {
  const prompt = buildRemediationPrompt(finding, sourceCode);
  console.log(`\n🧠 Connecting to local Ollama (${model})...`);
  
  try {
    const response = await fetch('http://localhost:11434/api/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: model, prompt: prompt, stream: false })
    });

    if (!response.ok) {
      throw new Error(`Ollama API error: ${response.status}`);
    }

    const data = await response.json();
    return data.response.trim();
  } catch (error) {
    console.error(`\n⚠️  Failed to connect to Ollama: ${error.message}`);
    console.log("💡 Tip: Install Ollama (https://ollama.com) and run: ollama pull qwen2.5-coder:7b");
    return "[Fallback] Please manually review and fix the vulnerability using secure coding practices (e.g., use snprintf instead of strcpy).";
  }
}
