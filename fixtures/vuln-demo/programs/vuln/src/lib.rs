use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount};

declare_id!("VuLnDemo1111111111111111111111111111111111111");

#[program]
pub mod vuln_demo {
    use super::*;

    // FLAW 1: state mutable, tidak ada Signer sama sekali -> privilege escalation
    pub fn set_fee(ctx: Context<SetFee>, new_fee: u64) -> Result<()> {
        ctx.accounts.config.fee = new_fee;
        Ok(())
    }

    // FLAW 2: vault mutable + UncheckedAccount tanpa constraint owner -> spoofing
    pub fn drain(ctx: Context<Drain>, amount: u64) -> Result<()> {
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                token::Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.vault.to_account_info(),
                },
            ),
            amount,
        )?;
        Ok(())
    }

    // FLAW 3: raw invoke, program_id diambil dari akun yang tidak divalidasi
    pub fn rescue(ctx: Context<Drain>) -> Result<()> {
        let ix = anchor_lang::solana_program::instruction::Instruction {
            program_id: ctx.accounts.token_program.key(),
            accounts: vec![],
            data: vec![],
        };
        anchor_lang::solana_program::program::invoke(&ix, &[ctx.accounts.vault.to_account_info()])?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetFee<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
}

#[derive(Accounts)]
pub struct Drain<'info> {
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
    #[account(mut)]
    pub destination: Account<'info, TokenAccount>,
    pub token_program: Program<'info, Token>,
}

#[account]
pub struct Config {
    pub fee: u64,
}
