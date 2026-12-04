import { createEngineDescriptor, createExecutionResult } from '../core/contracts.mjs';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { execSync } from 'node:child_process';

const ENGINE_ID = 'noctra.new-project-finder';
const CACHE_PATH = './data/cache/defillama.json'; // Path relatif ke root project

export const descriptor = createEngineDescriptor({
  id: ENGINE_ID,
  name: 'Noctra New Project Finder',
  version: '1.2.1',
  domain: 'solana',
  capabilities: ['scan', 'defillama-integration', 'cache-aware'],
  inputContract: 'solana.scan.v1',
  outputContract: 'solana.results.v1',
  metadata: { permissions: ['fs:read', 'fs:write', 'net:fetch'], dependencies: [] }
});

async function fetchDefiLlamaData() {
  const url = 'https://api.llama.fi/protocols';
  
  // Coba pakai curl dulu (lebih stabil di Node.js versi lama/termux)
  try {
    console.log('📡 Fetching data via curl...');
    const rawData = execSync(`curl -s --connect-timeout 15 "${url}"`, { encoding: 'utf-8', maxBuffer: 50 * 1024 * 1024 }); // 50MB buffer
    
    // Validasi JSON sederhana
    if (!rawData.trim().startsWith('[')) throw new Error('Invalid JSON response start');
    
    // Simpan ke cache
    if (!existsSync('./data/cache')) mkdirSync('./data/cache', { recursive: true });
    writeFileSync(CACHE_PATH, rawData);
    console.log('✅ Data fetched and cached successfully.');
    return JSON.parse(rawData);
  } catch (curlError) {
    console.warn('⚠️ Curl failed, trying fallback...');
    
    // Fallback: Baca dari cache jika ada (meski mungkin lama)
    if (existsSync(CACHE_PATH)) {
      try {
        console.log('📂 Reading from local cache...');
        const cachedData = readFileSync(CACHE_PATH, 'utf-8');
        return JSON.parse(cachedData);
      } catch (parseError) {
        throw new Error(`Cache corrupted: ${parseError.message}. Please delete ${CACHE_PATH} and retry.`);
      }
    }
    throw new Error(`Fetch failed: ${curlError.message}`);
  }
}

export async function execute(request) {
  const startedAt = new Date().toISOString();
  const { chain = 'Solana', minTvl = 500000, maxTvl = 10000000 } = request.input || {};
  const findings = [];
  const errors = [];

  console.log(`\n🔍 Scanning DefiLlama for ${chain} projects...`);
  console.log(`   Criteria: TVL $${(minTvl/1e6).toFixed(1)}M - $${(maxTvl/1e6).toFixed(1)}M | Has GitHub`);
  console.log(`   ⚠️  NOTE: "Unaudited" flag is UNRELIABLE. Verify manually!\n`);

  let protocols = [];

  try {
    protocols = await fetchDefiLlamaData();
  } catch (error) {
    errors.push({ file: 'defillama-api', error: error.message });
    return createExecutionResult({ 
      requestId: request.requestId, 
      engineId: ENGINE_ID, 
      status: 'FAILED', // Explicit FAILED status
      startedAt, 
      finishedAt: new Date().toISOString(), 
      output: { scannedFiles: 0, findings, errors } 
    });
  }

  console.log(`Found ${protocols.length} total protocols. Filtering...\n`);

  const filtered = protocols.filter(p => {
    if (p.chain !== chain && p.chains?.[0] !== chain) return false;
    if (!p.github) return false;
    if (!p.tvl || typeof p.tvl !== 'number') return false;
    return p.tvl >= minTvl && p.tvl <= maxTvl;
  });

  console.log(`Found ${filtered.length} matching targets.\n`);

  if (filtered.length === 0) {
    findings.push({
      severity: 'INFO',
      rule: 'NO_TARGETS_FOUND',
      message: `No projects found on ${chain} with TVL between $${minTvl/1e6}M and $${maxTvl/1e6}M. Try adjusting criteria.`,
      file: 'N/A',
      line: 0,
      snippet: ''
    });
  } else {
    // Sort by TVL descending (higher TVL usually means more mature, but we want mid-tier)
    filtered.sort((a, b) => b.tvl - a.tvl);

    for (const p of filtered) {
      const tvlFormatted = `$${(p.tvl / 1e6).toFixed(2)}M`;
      const auditStatus = p.audits ? 'Audited' : 'Unaudited (Check!)';
      
      findings.push({
        severity: 'INFO', // Info karena ini daftar target, bukan bug
        rule: 'POTENTIAL_TARGET',
        message: `${p.name} (${tvlFormatted}) - ${auditStatus}`,
        file: p.github, // GitHub URL di kolom file
        line: 0,
        snippet: `Chain: ${p.chain} | Category: ${p.category || 'N/A'} | Audits: ${p.audits || 'None'}`
      });
    }
  }

  return createExecutionResult({
    requestId: request.requestId,
    engineId: ENGINE_ID,
    status: 'SUCCEEDED',
    startedAt,
    finishedAt: new Date().toISOString(),
    output: { scannedFiles: filtered.length, findings, errors }
  });
}
