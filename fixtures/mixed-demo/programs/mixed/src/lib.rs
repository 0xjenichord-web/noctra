use anchor_lang::prelude::*;
use anchor_lang::solana_program;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("MixedDemo111111111111111111111111111111111111");

#[program]
pub mod mixed {
    use super::*;

    // SAFE: Anchor-wrapped CPI, typed program, signer, amount validated
    pub fn safe_transfer(ctx: Context<Mixed>, amount: u64) -> Result<()> {
        require!(amount > 0, MixedError::ZeroAmount);
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.dest.to_account_info(),
                    authority: ctx.accounts.authority.to_account_info(),
                },
            ),
            amount,
        )?;
        Ok(())
    }

    // UNSAFE: raw invoke, program_id dari UncheckedAccount tanpa validasi apa pun
    pub fn unsafe_call(ctx: Context<Mixed>) -> Result<()> {
        let ix = solana_program::instruction::Instruction {
            program_id: ctx.accounts.any_program.key(),
            accounts: vec![],
            data: vec![],
        };
        solana_program::program::invoke(
            &ix,
            &[ctx.accounts.any_program.to_account_info()],
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Mixed<'info> {
    #[account(mut)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut)]
    pub dest: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
    /// CHECK: sengaja tidak divalidasi — ini yang seharusnya dilaporkan
    pub any_program: UncheckedAccount<'info>,
}

#[error_code]
pub enum MixedError {
    #[msg("Amount must be greater than zero")]
    ZeroAmount,
}
