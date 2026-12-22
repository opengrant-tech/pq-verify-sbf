//! Measure the compute-unit cost of ML-DSA-44 verification inside SBF.
use ml_dsa::signature::Verifier;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use solana_program::{
    account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, msg,
    program_error::ProgramError, pubkey::Pubkey,
};

pub const PK_LEN: usize = 1312;
pub const SIG_LEN: usize = 2420;
pub const MSG_LEN: usize = 200;
pub const BLOB_LEN: usize = PK_LEN + SIG_LEN + MSG_LEN;

entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let blob_ai = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let blob = blob_ai.data.borrow();
    if blob.len() < BLOB_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    match data.first().copied().unwrap_or(0) {
        0 => Ok(()),
        1 => do_verify(&blob),
        2 => do_decode_vk(&blob),
        3 => do_decode_both(&blob),
        4 => do_try_from_only(&blob),
        5 => do_decode_sig_only(&blob),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[inline(never)]
fn do_verify(blob: &[u8]) -> ProgramResult {
    let before = solana_program::compute_units::sol_remaining_compute_units();
    let ok = verify_blob(blob);
    let after = solana_program::compute_units::sol_remaining_compute_units();
    msg!("ml-dsa-44 verify={} cu_used={}", ok, before.saturating_sub(after));
    if ok { Ok(()) } else { Err(ProgramError::InvalidInstructionData) }
}

#[inline(never)]
fn do_try_from_only(blob: &[u8]) -> ProgramResult {
    let before = solana_program::compute_units::sol_remaining_compute_units();
    let enc_vk = EncodedVerifyingKey::<MlDsa44>::try_from(&blob[..PK_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let after = solana_program::compute_units::sol_remaining_compute_units();
    msg!("try_from vk cu_used={}", before.saturating_sub(after));
    core::hint::black_box(&enc_vk);
    Ok(())
}

#[inline(never)]
fn do_decode_sig_only(blob: &[u8]) -> ProgramResult {
    let before = solana_program::compute_units::sol_remaining_compute_units();
    let enc_sig = EncodedSignature::<MlDsa44>::try_from(&blob[PK_LEN..PK_LEN + SIG_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let s = Signature::<MlDsa44>::decode(&enc_sig).ok_or(ProgramError::InvalidAccountData)?;
    let after = solana_program::compute_units::sol_remaining_compute_units();
    msg!("sig decode cu_used={}", before.saturating_sub(after));
    core::hint::black_box(&s);
    Ok(())
}

#[inline(never)]
fn do_decode_vk(blob: &[u8]) -> ProgramResult {
    let before = solana_program::compute_units::sol_remaining_compute_units();
    let enc_vk = EncodedVerifyingKey::<MlDsa44>::try_from(&blob[..PK_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let after = solana_program::compute_units::sol_remaining_compute_units();
    msg!("vk decode cu_used={}", before.saturating_sub(after));
    core::hint::black_box(&vk);
    Ok(())
}

#[inline(never)]
fn do_decode_both(blob: &[u8]) -> ProgramResult {
    let before = solana_program::compute_units::sol_remaining_compute_units();
    let enc_vk = EncodedVerifyingKey::<MlDsa44>::try_from(&blob[..PK_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<MlDsa44>::try_from(&blob[PK_LEN..PK_LEN + SIG_LEN])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let s = Signature::<MlDsa44>::decode(&enc_sig).ok_or(ProgramError::InvalidAccountData)?;
    let after = solana_program::compute_units::sol_remaining_compute_units();
    msg!("vk+sig decode cu_used={}", before.saturating_sub(after));
    core::hint::black_box((&vk, &s));
    Ok(())
}

#[inline(never)]
fn verify_blob(blob: &[u8]) -> bool {
    let pk = &blob[..PK_LEN];
    let sig = &blob[PK_LEN..PK_LEN + SIG_LEN];
    let msg = &blob[PK_LEN + SIG_LEN..BLOB_LEN];
    let enc_vk = match EncodedVerifyingKey::<MlDsa44>::try_from(pk) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let enc_sig = match EncodedSignature::<MlDsa44>::try_from(sig) {
        Ok(x) => x,
        Err(_) => return false,
    };
    let s = match Signature::<MlDsa44>::decode(&enc_sig) {
        Some(x) => x,
        None => return false,
    };
    vk.verify(msg, &s).is_ok()
}
