use anchor_lang::prelude::*;
use anchor_lang::solana_program;

#[derive(Accounts)]
pub struct UnsafeCtx<'info> {
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
    /// CHECK: nama sama dengan SafeCtx, tapi tipe BERBEDA dan tanpa validasi
    pub token_program: UncheckedAccount<'info>,
}

pub fn drain(ctx: Context<UnsafeCtx>) -> Result<()> {
    let ix = solana_program::instruction::Instruction {
        program_id: ctx.accounts.token_program.key(),
        accounts: vec![],
        data: vec![],
    };
    solana_program::program::invoke(
        &ix,
        &[ctx.accounts.token_program.to_account_info()],
    )?;
    Ok(())
}
