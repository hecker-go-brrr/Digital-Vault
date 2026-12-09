mod common;
use common::*;
use vault_core::*;

#[test]
fn initiate_exactly_at_deadline_ok_one_second_before_fails() {
    let deadline = T0 + TIMEOUT;
    let mut v = fresh();
    assert_eq!(v.inactivity_deadline(), Ok(deadline));
    assert_eq!(v.initiate_release(&R1, deadline - 1), Err(VaultError::InactivityPeriodNotElapsed));
    assert_eq!(v.status, Status::Active, "failed initiate must not mutate");
    v.initiate_release(&R1, deadline).unwrap();
}

#[test]
fn finalize_exactly_at_warning_end_ok_one_second_before_fails() {
    let mut v = pending();
    let end = T0 + TIMEOUT + WARNING;
    assert_eq!(v.release_deadline(), Ok(Some(end)));
    assert_eq!(v.finalize_release(&R1, end - 1), Err(VaultError::WarningPeriodNotElapsed));
    assert_eq!(v.status, Status::PendingRelease);
    v.finalize_release(&R1, end).unwrap();
}

#[test]
fn zero_warning_period_allows_same_timestamp_finalize() {
    let mut v = VaultState::new(OWNER, TIMEOUT, 0, vec![R1], [0; 32], T0).unwrap();
    v.initiate_release(&R1, T0 + TIMEOUT).unwrap();
    v.finalize_release(&R1, T0 + TIMEOUT).unwrap();
}

#[test]
fn owner_can_cancel_late_until_someone_finalizes() {
    // Warning period has elapsed but nobody has finalized yet: the owner can
    // still win the race. Whoever's transaction executes first wins.
    let mut v = pending();
    let late = T0 + TIMEOUT + WARNING + 1000;
    v.cancel_release(&OWNER, late).unwrap();
    assert_eq!(v.status, Status::Active);
    assert_eq!(v.finalize_release(&R1, late), Err(VaultError::NotPendingRelease));
}

#[test]
fn recipient_wins_race_if_finalize_lands_first() {
    let mut v = pending();
    let t = T0 + TIMEOUT + WARNING;
    v.finalize_release(&R1, t).unwrap();
    assert_eq!(v.cancel_release(&OWNER, t), Err(VaultError::AlreadyReleased));
}

#[test]
fn overflow_is_an_error_not_a_wrap() {
    let mut v = VaultState::new(OWNER, i64::MAX, 0, vec![R1], [0; 32], 10).unwrap();
    assert_eq!(v.inactivity_deadline(), Err(VaultError::MathOverflow));
    assert_eq!(v.initiate_release(&R1, i64::MAX), Err(VaultError::MathOverflow));

    let mut p = VaultState::new(OWNER, 1, i64::MAX, vec![R1], [0; 32], 0).unwrap();
    p.initiate_release(&R1, 5).unwrap();
    assert_eq!(p.finalize_release(&R1, i64::MAX), Err(VaultError::MathOverflow));
}

#[test]
fn repeated_check_ins_keep_pushing_deadline() {
    let mut v = fresh();
    let mut t = T0;
    for _ in 0..10 {
        t += TIMEOUT - 1;
        v.check_in(&OWNER, t).unwrap();
        assert_eq!(v.initiate_release(&R1, t + TIMEOUT - 1), Err(VaultError::InactivityPeriodNotElapsed));
    }
}
