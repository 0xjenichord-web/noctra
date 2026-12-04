// server.js - Noctra Web Dashboard Backend (Stable JSON Mode)
import express from 'express';
import cors from 'cors';
import { exec } from 'child_process';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import os from 'os';
import net from 'net';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// Smart Port Finder
function findAvailablePort(startPort = 8080) {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.unref();
        server.on('error', (err) => {
            if (err.code === 'EADDRINUSE') resolve(findAvailablePort(startPort + 1));
            else reject(err);
        });
        server.listen(startPort, () => {
            server.close(() => resolve(startPort));
        });
    });
}

app.use(cors());
app.use(express.json());
app.use(express.static('public'));
app.use('/reports', express.static(path.join(__dirname, 'reports')));

app.post('/api/audit', (req, res) => {
    const { targetUrl } = req.body;
    if (!targetUrl) return res.status(400).json({ error: 'URL target wajib diisi' });

    console.log(`\n🚀 [${new Date().toLocaleTimeString()}] Memulai audit: ${targetUrl}`);
    const command = `node bin/noctra.mjs audit ${targetUrl}`;
    const startTime = Date.now();

    const proc = exec(command, { timeout: 600000, cwd: __dirname });
    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', (data) => { stdout += data; });
    proc.stderr.on('data', (data) => { stderr += data; });

    proc.on('close', (code) => {
        const duration = ((Date.now() - startTime) / 1000).toFixed(1);
        console.log(`✅ Selesai dalam ${duration}s (exit code: ${code})`);

        const reportDir = path.join(__dirname, 'reports');
        let latestReport = null;
        if (fs.existsSync(reportDir)) {
            const files = fs.readdirSync(reportDir)
                .filter(f => f.endsWith('.md'))
                .map(f => ({ name: f, time: fs.statSync(path.join(reportDir, f)).mtime }))
                .sort((a, b) => b.time - a.time);
            if (files.length > 0) latestReport = fs.readFileSync(path.join(reportDir, files[0].name), 'utf-8');
        }

        // KEMBALI KE JSON STANDAR
        res.json({ success: code === 0, duration: duration + 's', output: stdout, errors: stderr, markdownReport: latestReport });
    });

    proc.on('error', (err) => { res.status(500).json({ error: err.message }); });
});

app.get('/api/reports', (req, res) => {
    const reportDir = path.join(__dirname, 'reports');
    if (!fs.existsSync(reportDir)) return res.json([]);
    
    const files = fs.readdirSync(reportDir)
        .filter(f => f.endsWith('.md'))
        .map(f => ({ name: f, path: `/reports/${f}`, time: fs.statSync(path.join(reportDir, f)).mtime }))
        .sort((a, b) => b.time - a.time);
    res.json(files);
});

function getLocalIP() {
    const nets = os.networkInterfaces();
    for (const name of Object.keys(nets)) {
        for (const net of nets[name]) {
            if (net.family === 'IPv4' && !net.internal) return net.address;
        }
    }
    return 'localhost';
}

findAvailablePort(8080).then(PORT => {
    app.listen(PORT, '0.0.0.0', () => {
        console.log(`\n${'='.repeat(65)}`);
        console.log(`🛡️  NOCTRA WEB DASHBOARD (Stable JSON Mode)`);
        console.log(`${'='.repeat(65)}`);
        console.log(`✅ Server berjalan di:`);
        console.log(`   🌐 Lokal:    http://localhost:${PORT}`);
        console.log(`   📱 Network:  http://${getLocalIP()}:${PORT}`);
        console.log(`${'='.repeat(65)}`);
        console.log(`⏹️  Tekan Ctrl+C untuk menghentikan server\n`);
    });
}).catch(err => {
    console.error(`❌ Gagal menemukan port: ${err.message}`);
    process.exit(1);
});
