#!/usr/bin/env node
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { execSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';

import { scanCommand } from '../lib/cli/commands/scan.mjs';
import { createExecutionRequest } from '../tools/nea/core/contracts.mjs';
import { descriptor as solanaDescriptor, execute as solanaExecute } from '../tools/nea/engines/solana-scanner.mjs';
import { descriptor as cpiDescriptor, execute as cpiExecute } from '../tools/nea/engines/cpi-spoofing-scanner.mjs';
import { descriptor as bountyDescriptor, execute as bountyExecute } from '../tools/nea/engines/bounty-hunter.mjs';
import { descriptor as trackerDescriptor, execute as trackerExecute } from '../tools/nea/engines/contract-tracker.mjs';
import { descriptor as finderDescriptor, execute as finderExecute } from '../tools/nea/engines/new-project-finder.mjs';
import { descriptor as zeroAmountDescriptor, execute as zeroAmountExecute } from '../tools/nea/engines/zero-amount-check.mjs';
import { descriptor as accountInitDescriptor, execute as accountInitExecute } from '../tools/nea/engines/account-initialization-check.mjs';
import { descriptor as idlDescriptor, execute as idlExecute } from '../tools/nea/engines/idl-parser.mjs';
import { descriptor as privescDescriptor, execute as privescExecute } from '../tools/nea/engines/privilege-escalation-check.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const VERSION = "2.7.0 (Project Hunter)";

const C = {
  reset: '\x1b[0m', bold: '\x1b[1m', red: '\x1b[31m', green: '\x1b[32m',
  yellow: '\x1b[33m', blue: '\x1b[34m', cyan: '\x1b[36m', gray: '\x1b[90m'
};

const WATCHLIST_DIR = join(homedir(), '.noctra');
const WATCHLIST_FILE = join(WATCHLIST_DIR, 'watchlist.json');
if (!existsSync(WATCHLIST_DIR)) mkdirSync(WATCHLIST_DIR, { recursive: true });
if (!existsSync(WATCHLIST_FILE)) writeFileSync(WATCHLIST_FILE, '[]');

const getWatchlist = () => JSON.parse(readFileSync(WATCHLIST_FILE, 'utf-8'));
const saveWatchlist = (list) => writeFileSync(WATCHLIST_FILE, JSON.stringify(list, null, 2));

async function resolveTarget(input) {
  if (input.startsWith('http://') || input.startsWith('https://')) {
    console.log(`\n${C.cyan}🌐 Detecting remote repository...${C.reset}`);
    const tempDir = join(tmpdir(), `noctra-${randomUUID()}`);
    console.log(`${C.gray}⏳ Cloning to secure temporary directory (shallow clone)...${C.reset}`);
    try {
      execSync(`git clone --depth 1 --filter=blob:none --sparse ${input} ${tempDir}`, { stdio: 'pipe' });
      try { execSync(`git -C ${tempDir} sparse-checkout set packages contracts src programs`, { stdio: 'pipe' }); } catch(e) {}
      console.log(`${C.green}✅ Clone successful. Scanning...${C.reset}\n`);
      return { path: tempDir, isTemp: true };
    } catch (error) {
      console.error(`${C.red}❌ Failed to clone: ${error.message}${C.reset}`);
      process.exit(1);
    }
  }
  return { path: input, isTemp: false };
}

function cleanup(targetInfo) {
  if (targetInfo?.isTemp && existsSync(targetInfo.path)) {
    console.log(`\n${C.gray}🧹 Cleaning up temporary directory...${C.reset}`);
    rmSync(targetInfo.path, { recursive: true, force: true });
  }
}

function printSmartResults(findings, engineName) {
  const uniqueMap = new Map();
  for (const f of findings) {
    if (f.severity === 'HIGH' || f.severity === 'CRITICAL' || f.severity === 'MEDIUM') {
      const key = `${f.file}|${f.rule}`;
      if (!uniqueMap.has(key)) uniqueMap.set(key, { ...f, count: 1 });
      else uniqueMap.get(key).count++;
    }
  }
  const smartFindings = Array.from(uniqueMap.values());
  console.log(`\n${C.bold}🎯 ${engineName} Smart Results (${smartFindings.length} Unique Findings):${C.reset}\n`);
  
  if (smartFindings.length === 0) {
    console.log(`${C.green}✅ No significant issues found. Code looks clean!${C.reset}`);
  } else {
    for (const f of smartFindings) {
      const shortFile = f.file.split('/').pop();
      const color = f.severity === 'CRITICAL' ? C.red : (f.severity === 'HIGH' ? C.yellow : C.blue);
      console.log(`${color}🚨 [${f.severity}]${C.reset} ${shortFile}:${f.line} | ${f.rule}`);
      console.log(`   ${C.cyan}💡${C.reset} ${f.message}`);
      if (f.count > 1) console.log(`   ${C.gray}🔁 Repeats ${f.count}x in this file.${C.reset}`);
      const cleanSnippet = f.snippet.split('\n').map(l => l.trim()).filter(l => l).slice(-2).join(' ');
      console.log(`   ${C.gray}💻 ${cleanSnippet}${C.reset}\n`);
    }
  }
}

function printHelp() {
  console.log(`
${C.bold}${C.cyan}NOCTRA v${VERSION}${C.reset} - Web3/Smart Contract Static Analyzer
${C.gray}─────────────────────────────────────────────────────────────${C.reset}
${C.bold}USAGE:${C.reset}
  noctra <command> [target] [options]

${C.bold}COMMANDS:${C.reset}
  ${C.green}scan${C.reset} <path|url>         Scan JS/TS/Solidity project
  ${C.green}solana${C.reset} <path|url>       Scan Solana/Anchor Rust project
  ${C.green}cpi${C.reset} <path|url>          Scan Solana for CPI Spoofing
  ${C.green}zero-amount${C.reset} <path|url>  Scan for missing zero-amount checks
  ${C.green}account-init${C.reset} <path|url>  Scan for missing account initialization
  ${C.green}idl${C.reset} <path|url>         Parse Anchor IDL & verify constraints
  ${C.green}privesc${C.reset} <path|url>       Scan for missing admin/authority checks
  ${C.green}audit${C.reset} <path|url>         Run FULL Master Audit (All Engines)
  ${C.green}find${C.reset} [ecosystem] [min]  List bounty targets from local DB
  ${C.green}new-projects${C.reset} [chain]    Discover unaudited projects via DefiLlama
  ${C.green}hunt${C.reset} <keyword> [min]    Search public bug bounty programs
  ${C.green}track${C.reset} <0x...>           Track a contract address
  ${C.green}watchlist${C.reset} <action>      Manage watchlist (add|list|track|remove)

${C.bold}OPTIONS:${C.reset}
  --json                  Output results in JSON format
  --verbose               Show detailed execution logs
  --help, -h              Show this help message
  --version, -v           Show version number
`);
}

// NOCTRA_AUDIT_DISPATCH
if (process.argv[2] === 'audit') {
  const { runMasterAudit } = await import('../lib/cli/commands/audit.mjs');
  await runMasterAudit(process.argv[3], process.argv.slice(4));
  process.exit(0);
}

const rawArgs = process.argv.slice(2);
const flags = rawArgs.filter(a => a.startsWith('--'));
const args = rawArgs.filter(a => !a.startsWith('--'));
const command = args[0];

if (!command || command === '--help' || command === '-h') { printHelp(); process.exit(0); }
if (command === '--version' || command === '-v') { console.log(`Noctra v${VERSION}`); process.exit(0); }

const isJson = flags.includes('--json');
const isVerbose = flags.includes('--verbose');

(async () => {
  try {
    if (['scan', 'solana', 'cpi', 'zero-amount', 'account-init', 'idl', 'privesc'].includes(command)) {
      const rawInput = args[1];
      if (!rawInput) { console.error(`${C.red}❌ Error: Please provide a path or GitHub URL.${C.reset}`); process.exit(1); }
      
      const target = await resolveTarget(rawInput);
      try {
        if (command === 'scan') {
          console.log(`${C.cyan}🔍 Scanning:${C.reset} ${target.path}\n${C.gray}================================${C.reset}`);
          await scanCommand(target.path, { format: isJson ? 'json' : 'text' });
        } else {
          let engineName = 'Scanner';
          let descriptor = null;
          let executor = null;
          
          if (command === 'solana') { engineName = 'Solana Scanner'; descriptor = solanaDescriptor; executor = solanaExecute; }
          else if (command === 'cpi') { engineName = 'CPI Spoofing Scanner'; descriptor = cpiDescriptor; executor = cpiExecute; }
          else if (command === 'zero-amount') { engineName = 'Zero-Amount Scanner'; descriptor = zeroAmountDescriptor; executor = zeroAmountExecute; }
          else if (command === 'account-init') { engineName = 'Account Init Scanner'; descriptor = accountInitDescriptor; executor = accountInitExecute; }
          else if (command === 'idl') { engineName = 'IDL Parser'; descriptor = idlDescriptor; executor = idlExecute; }
          else if (command === 'privesc') { engineName = 'Privilege Escalation Scanner'; descriptor = privescDescriptor; executor = privescExecute; }
          if (!descriptor || !executor) { throw new Error('NOCTRA_GUARD: tidak ada engine untuk command: ' + command); }
          
          console.log(`${C.cyan}🚀 Noctra ${engineName} v${VERSION}${C.reset}\n${C.gray}================================${C.reset}`);
          const req = createExecutionRequest({ 
            requestId: `${command}-${Date.now()}`, 
            engineId: descriptor.id, 
            operation: 'scan', 
            input: { targetPath: target.path, verbose: isVerbose } 
          });
          const result = await executor(req);
          if (isJson) console.log(JSON.stringify(result.output, null, 2));
          else printSmartResults(result.output.findings, engineName);
        }
      } finally { cleanup(target); }

    } else if (command === 'find') {
      const ecosystem = args[1] || 'solana';
      const minBounty = parseInt(args[2]) || 0;
      console.log(`\n${C.cyan}🎯 Noctra Bounty Target Finder v${VERSION}${C.reset}\n${C.gray}================================${C.reset}`);
      console.log(`Ecosystem: ${ecosystem} | Min Bounty: $${minBounty.toLocaleString()}\n`);
      
      const BOUNTY_DB_PATH = join(__dirname, '../data/solana-bounties.json');
      if (!existsSync(BOUNTY_DB_PATH)) throw new Error('Bounty database not found.');
      
      const db = JSON.parse(readFileSync(BOUNTY_DB_PATH, 'utf-8'));
      const filtered = db.programs.filter(p => p.max_bounty_usd >= minBounty);
      console.log(`Found ${filtered.length} active programs:\n`);
      
      filtered.forEach((p, i) => {
        console.log(`${C.bold}${i + 1}. ${p.name}${C.reset}`);
        console.log(`   ${C.green}💰 Max Bounty:${C.reset} $${p.max_bounty_usd.toLocaleString()}`);
        console.log(`   ${C.cyan}📂 Category:${C.reset} ${p.category} | ${C.cyan}🏛️ Platform:${C.reset} ${p.platform}`);
        console.log(`   ${C.gray}🔗 GitHub:${C.reset} ${p.github}\n`);
      });
      console.log(`${C.yellow}💡 Tip:${C.reset} Scan a target using: ${C.bold}noctra solana <github_url>${C.reset}\n`);

    } else if (command === 'new-projects') {
      const chain = args[1] || 'Solana';
      console.log(`\n${C.cyan}🔍 Noctra New Project Finder v${VERSION}${C.reset}\n${C.gray}================================${C.reset}`);
      
      const req = createExecutionRequest({ requestId: `finder-${Date.now()}`, engineId: finderDescriptor.id, operation: 'scan', input: { chain } });
      const result = await finderExecute(req);
      const findings = result.output.findings || [];
      
      console.log(`\n🎯 Found ${findings.length} Unaudited Targets on ${chain}:\n`);
      if (findings.length === 0) {
        console.log(`${C.gray}😴 No unaudited projects found in the $500k-$10M TVL range right now.${C.reset}`);
      } else {
        findings.forEach((f, i) => {
          console.log(`${C.bold}${i + 1}. ${f.message}${C.reset}`);
          console.log(`   ${C.gray}🔗 GitHub:${C.reset} ${f.file}`);
          console.log(`   ${C.cyan}📊 Stats:${C.reset} ${f.snippet}\n`);
        });
      }

    } else if (command === 'hunt') {
      const keyword = args[1] || ''; const minBounty = parseInt(args[2]) || 0;
      console.log(`\n${C.cyan}🛡️ Noctra Bounty Hunter v${VERSION}${C.reset}\n${C.gray}================================${C.reset}`);
      const req = createExecutionRequest({ requestId: `hunt-${Date.now()}`, engineId: bountyDescriptor.id, operation: 'search', input: { keyword, minBounty, limit: 10 } });
      const result = await bountyExecute(req);
      const findings = result.output.findings || [];
      console.log(`\n🎯 Found ${findings.length} targets:\n`);
      findings.forEach(f => console.log(`${C.green}✅${C.reset} ${f.message}\n   ${C.gray}🔗${C.reset} ${f.file}\n`));

    } else if (command === 'track') {
      const address = args[1];
      if (!address || !address.startsWith('0x')) throw new Error('Provide valid 0x address.');
      console.log(`\n${C.cyan}🛰️ Noctra Tracker v${VERSION}${C.reset}\n${C.gray}================================${C.reset}`);
      const req = createExecutionRequest({ requestId: `track-${Date.now()}`, engineId: trackerDescriptor.id, operation: 'track', input: { address } });
      const result = await trackerExecute(req);
      result.output.findings.forEach(f => console.log(`${f.severity === 'HIGH' ? '💰' : '✅'} ${f.message}`));

    } else if (command === 'watchlist') {
      const subCommand = args[1];
      let list = getWatchlist();
      
      if (subCommand === 'add') {
        const address = args[2]; const name = args[3] || 'Unnamed';
        if (!address || !address.startsWith('0x')) throw new Error('Invalid address.');
        if (list.find(i => i.address.toLowerCase() === address.toLowerCase())) throw new Error('Already in watchlist.');
        list.push({ address, name, addedAt: new Date().toISOString() }); 
        saveWatchlist(list);
        console.log(`${C.green}✅ Added ${name} (${address}) to watchlist.${C.reset}`);
      } else if (subCommand === 'list') {
        console.log(`\n${C.bold}📋 Your Watchlist (${list.length} items):${C.reset}\n`);
        list.forEach((item, i) => console.log(`${C.cyan}${i+1}.${C.reset} ${item.name} - ${item.address}`));
      } else if (subCommand === 'track') {
        if (list.length === 0) { console.log('Watchlist is empty.'); process.exit(0); }
        for (const item of list) {
          console.log(`\n${C.cyan}🔍 Tracking:${C.reset} ${item.name} (${item.address})`);
          const req = createExecutionRequest({ requestId: `track-${Date.now()}`, engineId: trackerDescriptor.id, operation: 'track', input: { address: item.address } });
          const result = await trackerExecute(req);
          result.output.findings.forEach(f => console.log(`  ${f.severity === 'HIGH' ? '💰' : '✅'} ${f.message}`));
        }
      } else if (subCommand === 'remove') {
        const address = args[2]; 
        const newList = list.filter(i => i.address.toLowerCase() !== address.toLowerCase());
        if (newList.length === list.length) throw new Error('Address not found.');
        saveWatchlist(newList); 
        console.log(`${C.green}✅ Removed ${address} from watchlist.${C.reset}`);
      } else { 
        console.error(`${C.red}Usage: watchlist [add|list|track|remove]${C.reset}`); 
        process.exit(1); 
      }
    } else {
      console.error(`${C.red}❌ Unknown command: ${command}${C.reset}`);
      console.log(`${C.gray}Run 'noctra --help' for available commands.${C.reset}`);
      process.exit(1);
    }
    
    process.exit(0);
  } catch (error) {
    console.error(`\n${C.red}❌ Fatal Error: ${error.message}${C.reset}`);
    if (isVerbose) console.error(error.stack);
    process.exit(1);
  }
})();
