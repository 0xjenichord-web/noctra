import { writeFileSync } from 'node:fs';

export function generateHTMLReport(findings, outputPath = 'noctra-report.html') {
  const stats = {
    total: findings.length,
    critical: findings.filter(f => f.severity === 'CRITICAL').length,
    high: findings.filter(f => f.severity === 'HIGH').length,
    medium: findings.filter(f => f.severity === 'MEDIUM').length,
    low: findings.filter(f => f.severity === 'LOW').length
  };

  const html = `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Noctra Security Report</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; padding: 20px; }
    .container { max-width: 1000px; margin: 0 auto; background: #1e293b; border-radius: 16px; box-shadow: 0 25px 50px -12px rgba(0,0,0,0.5); overflow: hidden; }
    .header { background: linear-gradient(135deg, #3b82f6 0%, #8b5cf6 100%); padding: 40px 20px; text-align: center; }
    .header h1 { font-size: 2em; margin-bottom: 8px; color: white; }
    .header p { opacity: 0.9; color: #e0e7ff; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; padding: 30px 20px; background: #0f172a; }
    .stat-card { background: #1e293b; padding: 20px; border-radius: 12px; text-align: center; border: 1px solid #334155; }
    .stat-number { font-size: 2.5em; font-weight: 800; margin-bottom: 5px; }
    .stat-label { color: #94a3b8; font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; }
    .critical { color: #ef4444; } .high { color: #f97316; } .medium { color: #eab308; } .low { color: #22c55e; }
    .content { padding: 30px 20px; }
    .finding-card { background: #0f172a; border-left: 4px solid; padding: 20px; margin-bottom: 20px; border-radius: 8px; }
    .finding-card.critical { border-left-color: #ef4444; }
    .finding-card.high { border-left-color: #f97316; }
    .finding-card.medium { border-left-color: #eab308; }
    .finding-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 10px; }
    .finding-title { font-size: 1.2em; font-weight: 700; color: #f8fafc; }
    .badge { padding: 6px 12px; border-radius: 20px; color: white; font-weight: 700; font-size: 0.8em; }
    .badge.critical { background: #ef4444; } .badge.high { background: #f97316; } .badge.medium { background: #eab308; color: #000; }
    .meta { color: #94a3b8; font-size: 0.9em; margin-bottom: 15px; line-height: 1.6; }
    .code-block { background: #020617; color: #cbd5e1; padding: 15px; border-radius: 8px; overflow-x: auto; font-family: 'Courier New', monospace; font-size: 0.85em; line-height: 1.5; border: 1px solid #1e293b; }
    .code-line.highlight { background: rgba(239, 68, 68, 0.15); border-left: 3px solid #ef4444; padding-left: 10px; margin-left: -13px; color: #fca5a5; }
    .line-num { color: #475569; display: inline-block; width: 30px; text-align: right; margin-right: 15px; user-select: none; }
    .footer { background: #0f172a; padding: 20px; text-align: center; color: #64748b; font-size: 0.85em; border-top: 1px solid #1e293b; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Noctra Security Report</h1>
      <p>Generated: ${new Date().toLocaleString('id-ID')}</p>
    </div>

    <div class="stats-grid">
      <div class="stat-card"><div class="stat-number">${stats.total}</div><div class="stat-label">Total Issues</div></div>
      <div class="stat-card"><div class="stat-number critical">${stats.critical}</div><div class="stat-label">Critical</div></div>
      <div class="stat-card"><div class="stat-number high">${stats.high}</div><div class="stat-label">High</div></div>
      <div class="stat-card"><div class="stat-number medium">${stats.medium}</div><div class="stat-label">Medium</div></div>
    </div>

    <div class="content">
      ${findings.length === 0 ? '<p style="text-align:center; color:#22c55e; font-size:1.2em;">✅ No vulnerabilities found. Great job!</p>' : ''}
      ${findings.map(f => {
        const lines = f.snippet.split('\\n');
        const codeHtml = lines.map((line, i) => {
          const lineNum = f.line + i;
          const isHighlight = i === 0;
          return `<div class="code-line${isHighlight ? ' highlight' : ''}"><span class="line-num">${lineNum}</span>${escapeHtml(line)}</div>`;
        }).join('');

        return `
          <div class="finding-card ${f.severity.toLowerCase()}">
            <div class="finding-header">
              <div class="finding-title">${f.rule}</div>
              <span class="badge ${f.severity.toLowerCase()}">${f.severity}</span>
            </div>
            <div class="meta">
              <strong>📁 File:</strong> ${f.file}:${f.line} <br>
              <strong>🔖 CWE:</strong> ${f.cwe} <br>
              <strong>📝 Desc:</strong> ${f.message}
            </div>
            <div class="code-block">${codeHtml}</div>
          </div>
        `;
      }).join('')}
    </div>

    <div class="footer">
      Generated by <strong>Noctra SAST Platform</strong> | github.com/0xjenichard-web/noctra
   
</div>
  </div>
</body>
</html>`;

  writeFileSync(outputPath, html, 'utf8');
  return outputPath;
}

function escapeHtml(text) {
  if (!text) return '';
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
