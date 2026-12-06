import express from 'express';
import { scanProject, scanProjectParallel } from '../rule-engine.mjs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import chalk from 'chalk';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(join(__dirname, '../..'));

const app = express();
let scanHistory = [];

app.use(express.json());

// 🔑 FIX: Route '/' HARUS sebelum express.static agar tidak di-override oleh index.html
app.get('/', (req, res) => {
  res.sendFile(join(PROJECT_ROOT, 'public', 'dashboard.html'));
});

app.use(express.static(join(PROJECT_ROOT, 'public')));

app.post('/api/scan', async (req, res) => {
  const { target, lang, parallel = false } = req.body;
  try {
    console.log(chalk.blue(`\n🌐 Web scan request: ${target} (${lang})`));
    const findings = parallel
      ? await scanProjectParallel(target, lang)
      : await scanProject(target, lang);
    const scanResult = {
      id: Date.now(),
      timestamp: new Date().toISOString(),
      target, lang, parallel, findings,
      summary: {
        total: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      }
    };
    scanHistory.unshift(scanResult);
    if (scanHistory.length > 50) scanHistory.pop();
    res.json({ success: true, data: scanResult });
  } catch (error) {
    console.error(chalk.red(`❌ Scan error: ${error.message}`));
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get('/api/history', (req, res) => res.json({ success: true, data: scanHistory }));
app.get('/api/version', (req, res) => res.json({ success: true, version: '5.5.0', name: 'Noctra Mission Control' }));

export function startServer() {
  const port = parseInt(process.env.PORT, 10) || 4000;
  const host = '127.0.0.1';

  const server = app.listen(port, host, () => {
    console.log(chalk.green.bold(`\n🌐 Noctra Mission Control v5.5.0 running at:`));
    console.log(chalk.cyan.bold(`   http://${host}:${port}`));
    console.log(chalk.dim(`   Press Ctrl+C to stop\n`));
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(chalk.red.bold(`\n❌ Port ${port} dipakai! Bunuh dengan: kill -9 <PID>`));
      process.exit(1);
    }
  });
}
