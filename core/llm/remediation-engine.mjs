import { readFileSync } from 'node:fs';

export function buildRemediationPrompt(finding, sourceCode) {
  const lines = sourceCode.split('\n');
  const start = Math.max(0, finding.line - 4);
  const end = Math.min(lines.length, finding.line + 3);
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

Provide ONLY the corrected code block in the same language, followed by a brief 1-sentence explanation of the fix. Do not include markdown backticks in your explanation.`;
}

export async function getLLMFix(finding, sourceCode) {
  const ollamaHost = process.env.OLLAMA_HOST || 'http://localhost:11434';
  const modelName = process.env.OLLAMA_MODEL || 'qwen2.5-coder:7b';
  const endpoint = `${ollamaHost}/api/generate`;
  
  const prompt = buildRemediationPrompt(finding, sourceCode);
  console.log(`\n🧠 Connecting to Ollama Server: ${endpoint} (Model: ${modelName})...`);
  
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000); // 15 detik timeout

    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: modelName, prompt: prompt, stream: false }),
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Ollama API error: ${response.status} ${response.statusText}`);
    }

    const data = await response.json();
    return data.response.trim();
  } catch (error) {
    console.error(`\n⚠️  Failed to connect to Ollama Server: ${error.message}`);
    console.log(`💡 Tip: Pastikan Ollama berjalan di ${ollamaHost}`);
    console.log(`💡 Install Ollama: https://ollama.com`);
    console.log(`💡 Pull model: ollama pull ${modelName}`);
    console.log(`💡 Env Override: OLLAMA_HOST=http://your-server:11434 OLLAMA_MODEL=llama3.2`);
    return "[Fallback] Gunakan parameterized query, validasi input ketat, atau hapus hardcoded secrets. Tinjau dokumentasi CWE-" + finding.cwe.replace('CWE-', '') + " untuk panduan perbaikan.";
  }
}
