import chalk from 'chalk';

// Konfigurasi dari Environment Variables (Fleksibel)
const OLLAMA_HOST = process.env.OLLAMA_HOST || 'http://localhost:11434';
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || 'qwen2.5-coder:3b';

export async function getLLMFix(finding, sourceCode) {
  console.log(chalk.dim(`\n🧠 Connecting to Ollama: ${OLLAMA_HOST} (Model: ${OLLAMA_MODEL})`));

  // 1. Siapkan Prompt yang Ketat
  // Kita minta AI untuk HANYA mengembalikan kode yang diperbaiki, tanpa basa-basi
  const prompt = `
You are a Senior Security Engineer. 
Fix the following vulnerability in the code.
Vulnerability: ${finding.rule} (${finding.severity})
Description: ${finding.message}
CWE: ${finding.cwe}

Original Code:
\`\`\`
${sourceCode}
\`\`\`

INSTRUCTIONS:
1. Fix the vulnerability securely.
2. Return ONLY the fixed code block.
3. Do NOT include explanations, markdown formatting, or conversational text.
4. Keep the rest of the code structure intact.
`;

  try {
    // 2. Panggil API Ollama
    const response = await fetch(`${OLLAMA_HOST}/api/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: OLLAMA_MODEL,
        prompt: prompt,
        stream: false, // Kita minta respons utuh, bukan streaming
        options: { temperature: 0.2 } // Suhu rendah = lebih deterministik/konsisten
      })
    });

    if (!response.ok) {
      throw new Error(`Ollama API Error: ${response.status}`);
    }

    const data = await response.json();
    
    // 3. Bersihkan Output (Hapus markdown ``` jika ada)
    let fixedCode = data.response;
    if (fixedCode.includes('```')) {
      // Ekstrak kode di antara ```
      const match = fixedCode.match(/```[a-z]*\n?([\s\S]*?)```/);
      if (match) fixedCode = match[1].trim();
    }

    return fixedCode;

  } catch (error) {
    console.error(chalk.red(`\n⚠️  Failed to connect to Ollama: ${error.message}`));
    console.log(chalk.yellow(`💡 Tip: Pastikan Ollama berjalan di ${OLLAMA_HOST}`));
    console.log(chalk.yellow(`💡 Install: curl -fsSL https://ollama.com/install.sh | sh`));
    return null; // Kembalikan null jika gagal
  }
}
