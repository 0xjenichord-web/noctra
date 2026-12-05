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

export async function getLLMFix(finding, sourceCode) {
  // Server-ready configuration via Environment Variables
  const ollamaHost = process.env.OLLAMA_HOST || 'http://localhost:11434';
  const modelName = process.env.OLLAMA_MODEL || 'qwen2.5-coder:7b';
  const endpoint = `${ollamaHost}/api/generate`;
  
  const prompt = buildRemediationPrompt(finding, sourceCode);
  console.log(`\n🧠 Connecting to Ollama Server: ${endpoint} (Model: ${modelName})...`);
  
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: modelName, prompt: prompt, stream: false })
    });

    if (!response.ok) {
      throw new Error(`Ollama API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return data.response.trim();
  } catch (error) {
    console.error(`\n⚠️  Failed to connect to Ollama Server: ${error.message}`);
    console.log(`💡 Tip: Ensure Ollama is running at ${ollamaHost} and model '${modelName}' is pulled.`);
    console.log(`💡 Env Override: Set OLLAMA_HOST=http://your-server:11434 and OLLAMA_MODEL=llama3`);
    return "[Fallback] Please manually review and fix the vulnerability using secure coding best practices.";
  }
}
