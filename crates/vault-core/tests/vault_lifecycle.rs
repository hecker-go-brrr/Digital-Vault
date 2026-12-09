mod common;
use common::*;
use vault_core::*;

#[test]
fn full_happy_path() {
    let mut v = fresh();
    assert_eq!(v.status, Status::Active);
    v.check_in(&OWNER, T0 + 10).unwrap();
    assert_eq!(v.last_check_in, T0 + 10);

    let t_init = T0 + 10 + TIMEOUT;
    v.initiate_release(&R1, t_init).unwrap();
    assert_eq!(v.status, Status::PendingRelease);
    assert_eq!(v.pending_since, Some(t_init));

    v.finalize_release(&R2, t_init + WARNING).unwrap();
    assert_eq!(v.status, Status::Released);
    v.check_recovery_access(&R1).unwrap();
    v.check_recovery_access(&R2).unwrap();
}

#[test]
fn check_in_resets_clock_and_blocks_release() {
    let mut v = fresh();
    v.check_in(&OWNER, T0 + 100).unwrap();
    // Original deadline (T0+120) is now irrelevant.
    assert_eq!(
        v.initiate_release(&R1, T0 + TIMEOUT),
        Err(VaultError::InactivityPeriodNotElapsed)
    );
}

#[test]
fn check_in_during_warning_aborts_release() {
    let mut v = pending();
    v.check_in(&OWNER, T0 + TIMEOUT + 5).unwrap();
    assert_eq!(v.status, Status::Active);
    assert_eq!(v.pending_since, None);
    assert_eq!(
        v.finalize_release(&R1, T0 + 10_000),
        Err(VaultError::NotPendingRelease)
    );
}

#[test]
fn cancel_returns_to_active_and_resets_clock() {
    let mut v = pending();
    let t = T0 + TIMEOUT + 5;
    v.cancel_release(&OWNER, t).unwrap();
    assert_eq!(v.status, Status::Active);
    assert_eq!(v.pending_since, None);
    assert_eq!(v.last_check_in, t);
    // Cancel counts as proof of life: recipients cannot immediately re-initiate.
    assert_eq!(
        v.initiate_release(&R1, t),
        Err(VaultError::InactivityPeriodNotElapsed)
    );
    v.initiate_release(&R1, t + TIMEOUT).unwrap();
}

#[test]
fn cancel_only_while_pending() {
    let mut v = fresh();
    assert_eq!(v.cancel_release(&OWNER, T0 + 1), Err(VaultError::NotPendingRelease));
}

#[test]
fn released_is_terminal() {
    let mut v = pending();
    v.finalize_release(&R1, T0 + TIMEOUT + WARNING).unwrap();
    let t = T0 + 10_000;
    assert_eq!(v.check_in(&OWNER, t), Err(VaultError::AlreadyReleased));
    assert_eq!(v.cancel_release(&OWNER, t), Err(VaultError::AlreadyReleased));
    assert_eq!(v.initiate_release(&R1, t), Err(VaultError::AlreadyReleased));
    assert_eq!(v.finalize_release(&R1, t), Err(VaultError::AlreadyReleased));
    assert_eq!(v.add_recipient(&OWNER, [4; 32]), Err(VaultError::AlreadyReleased));
    assert_eq!(v.set_data_hash(&OWNER, [0; 32]), Err(VaultError::AlreadyReleased));
}

#[test]
fn cannot_initiate_twice() {
    let mut v = pending();
    assert_eq!(
        v.initiate_release(&R2, T0 + TIMEOUT + 1),
        Err(VaultError::VaultNotActive)
    );
}

#[test]
fn cannot_finalize_from_active() {
    let mut v = fresh();
    assert_eq!(v.finalize_release(&R1, T0 + 10_000), Err(VaultError::NotPendingRelease));
}

#[test]
fn management_blocked_while_pending() {
    let mut v = pending();
    assert_eq!(v.add_recipient(&OWNER, [4; 32]), Err(VaultError::VaultNotActive));
    assert_eq!(v.set_data_hash(&OWNER, [1; 32]), Err(VaultError::VaultNotActive));
}

#[test]
fn add_recipient_and_set_hash() {
    let mut v = VaultState::new(OWNER, TIMEOUT, WARNING, vec![], [0; 32], T0).unwrap();
    assert_eq!(v.initiate_release(&R1, T0 + 10_000), Err(VaultError::NotRecipient));
    v.add_recipient(&OWNER, R1).unwrap();
    v.set_data_hash(&OWNER, [5; 32]).unwrap();
    assert_eq!(v.recipients, vec![R1]);
    assert_eq!(v.encrypted_data_hash, [5; 32]);
}

#[test]
fn recipient_cap_enforced() {
    let mut v = VaultState::new(OWNER, TIMEOUT, WARNING, vec![], [0; 32], T0).unwrap();
    for i in 0..MAX_RECIPIENTS as u8 {
        v.add_recipient(&OWNER, [10 + i; 32]).unwrap();
    }
    assert_eq!(v.add_recipient(&OWNER, [99; 32]), Err(VaultError::TooManyRecipients));
    assert_eq!(v.recipients.len(), MAX_RECIPIENTS);
}

#[test]
fn constructor_validation() {
    let n = |i, w, r: Vec<PubkeyBytes>| VaultState::new(OWNER, i, w, r, [0; 32], T0);
    assert_eq!(n(0, 0, vec![]).unwrap_err(), VaultError::InvalidInactivityPeriod);
    assert_eq!(n(-5, 0, vec![]).unwrap_err(), VaultError::InvalidInactivityPeriod);
    assert_eq!(n(1, -1, vec![]).unwrap_err(), VaultError::InvalidWarningPeriod);
    assert_eq!(n(1, 0, vec![R1, R1]).unwrap_err(), VaultError::DuplicateRecipient);
    assert_eq!(n(1, 0, vec![OWNER]).unwrap_err(), VaultError::InvalidRecipient);
    assert_eq!(n(1, 0, vec![[0; 32]]).unwrap_err(), VaultError::InvalidRecipient);
    assert_eq!(n(1, 0, vec![[2; 32], [3; 32], [4; 32], [5; 32], [6; 32], [7; 32]]).unwrap_err(),
        VaultError::TooManyRecipients);
    assert!(n(1, 0, vec![R1, R2]).is_ok());
}

#[test]
fn duplicate_recipient_rejected_on_add() {
    let mut v = fresh();
    assert_eq!(v.add_recipient(&OWNER, R1), Err(VaultError::DuplicateRecipient));
    // failed add must not mutate
    assert_eq!(v.recipients, vec![R1, R2]);
}
