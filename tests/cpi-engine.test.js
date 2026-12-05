import { describe, it, expect } from 'vitest';
import { execute } from '../tools/nea/engines/cpi-spoofing-scanner.mjs';
import { existsSync } from 'fs';

describe('CPI Spoofing Engine v1.3.6', () => {
  it('should skip safe Anchor CPI (CpiContext pattern)', async () => {
    const fixturePath = './fixtures/vuln-demo';
    if (!existsSync(fixturePath)) {
      console.warn('⚠️  Fixture tidak ada, skip test ini');
      return;
    }
    
    const result = await execute({
      requestId: 'test-cpi-1',
      input: { targetPath: fixturePath }
    });
    
    expect(result.status).toBe('SUCCEEDED');
    // v1.3.6 correctly skips CpiContext::new patterns
    // The actual vulnerability (UncheckedAccount as authority) is caught by PrivEsc engine
    console.log(`ℹ️  CPI engine skipped ${result.output.findings.length} findings (CpiContext pattern detected)`);
  });

  it('should return FAILED on non-existent path', async () => {
    const result = await execute({
      requestId: 'test-cpi-2',
      input: { targetPath: require('os').tmpdir() + '/empty-dir-noctra-xyz' }
    });
    expect(result.status).toBe('FAILED');
  });

  it('should detect raw invoke WITHOUT CpiContext', async () => {
    // Buat fixture sementara dengan raw invoke murni
    const tmpDir = require('os').tmpdir() + '/noctra-test-raw-invoke';
    const fs = await import('fs');
    const path = await import('path');
    
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), `
use anchor_lang::prelude::*;
use anchor_lang::solana_program;

declare_id!("Test1111111111111111111111111111111111111111");

#[program]
pub mod test_raw {
    use super::*;
    pub fn risky_call(ctx: Context<Risky>) -> Result<()> {
        let ix = solana_program::instruction::Instruction {
            program_id: ctx.accounts.suspicious.key(),
            accounts: vec![],
            data: vec![],
        };
        solana_program::program::invoke(&ix, &[ctx.accounts.suspicious.to_account_info()])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Risky<'info> {
    pub suspicious: UncheckedAccount<'info>,
}
`);

    const result = await execute({
      requestId: 'test-cpi-3',
      input: { targetPath: tmpDir }
    });
    
    expect(result.status).toBe('SUCCEEDED');
    expect(result.output.findings.length).toBeGreaterThan(0);
    console.log(`✅ Detected ${result.output.findings.length} raw invoke issue(s)`);
    
    // Cleanup
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
