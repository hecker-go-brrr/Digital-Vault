mod common;
use common::*;
use vault_core::*;

#[test]
fn password_check_in_happy_path() {
    let salt = [42u8; 16];
    let password = b"SuperSecretPassword123";
    let mut v = VaultState::new_with_password(
        OWNER,
        TIMEOUT,
        30,
        30,
        vec![R1, R2],
        [7; 32],
        password,
        salt,
        T0,
    )
    .unwrap();

    // Check-in without password fails
    assert_eq!(v.check_in(&OWNER, T0 + 10), Err(VaultError::InvalidPassword));

    // Check-in with wrong password fails
    assert_eq!(
        v.check_in_with_password(&OWNER, b"WrongPassword", T0 + 10),
        Err(VaultError::InvalidPassword)
    );

    // Check-in with correct password succeeds and resets the timer
    v.check_in_with_password(&OWNER, password, T0 + 10).unwrap();
    assert_eq!(v.last_check_in, T0 + 10);
    assert_eq!(v.status, Status::Active);
}

#[test]
fn two_warnings_lifecycle_escalation_to_release() {
    let salt = [1u8; 16];
    let password = b"owner-pass";
    let w1_duration = 20;
    let w2_duration = 15;

    let mut v = VaultState::new_with_password(
        OWNER,
        TIMEOUT,
        w1_duration,
        w2_duration,
        vec![R1, R2],
        [7; 32],
        password,
        salt,
        T0,
    )
    .unwrap();

    assert_eq!(v.warning_level(), 0);

    // Inactivity deadline = T0 + TIMEOUT
    let t_w1 = T0 + TIMEOUT;
    assert_eq!(
        v.initiate_release(&R1, t_w1 - 1),
        Err(VaultError::InactivityPeriodNotElapsed)
    );

    // 1. Trigger Warning 1 (PendingRelease)
    v.initiate_release(&R1, t_w1).unwrap();
    assert_eq!(v.status, Status::PendingRelease);
    assert_eq!(v.warning_level(), 1);
    assert_eq!(v.pending_since, Some(t_w1));

    // Cannot jump straight to Warning 2 before Warning 1 duration has elapsed
    let t_w2 = t_w1 + w1_duration;
    assert_eq!(
        v.trigger_warning_2(&R1, t_w2 - 1),
        Err(VaultError::Warning1NotElapsed)
    );

    // 2. Trigger Warning 2 (Final Notice)
    v.trigger_warning_2(&R1, t_w2).unwrap();
    assert_eq!(v.status, Status::Warning2);
    assert_eq!(v.warning_level(), 2);
    assert_eq!(v.warning_2_since, Some(t_w2));

    // Cannot finalize release before Warning 2 duration has elapsed
    let t_final = t_w2 + w2_duration;
    assert_eq!(
        v.finalize_release(&R1, t_final - 1),
        Err(VaultError::WarningPeriodNotElapsed)
    );

    // 3. Finalize release after Warning 2 duration
    v.finalize_release(&R1, t_final).unwrap();
    assert_eq!(v.status, Status::Released);
    assert_eq!(v.warning_level(), 3);

    // Recipient can access recovery
    assert!(v.check_recovery_access(&R1).is_ok());
    assert!(v.check_recovery_access(&R2).is_ok());
    assert_eq!(v.check_recovery_access(&STRANGER), Err(VaultError::NotRecipient));
}

#[test]
fn owner_check_in_aborts_during_warning_1_and_warning_2() {
    let salt = [2u8; 16];
    let password = b"mySecretKey";
    let mut v = VaultState::new_with_password(
        OWNER,
        TIMEOUT,
        20,
        20,
        vec![R1],
        [7; 32],
        password,
        salt,
        T0,
    )
    .unwrap();

    // Trigger Warning 1
    v.initiate_release(&R1, T0 + TIMEOUT).unwrap();
    assert_eq!(v.status, Status::PendingRelease);

    // Owner checks in with password during Warning 1
    v.check_in_with_password(&OWNER, password, T0 + TIMEOUT + 5).unwrap();
    assert_eq!(v.status, Status::Active);
    assert_eq!(v.warning_level(), 0);
    assert_eq!(v.pending_since, None);

    // Fast forward to Warning 1 again
    let t2 = T0 + TIMEOUT + 5 + TIMEOUT;
    v.initiate_release(&R1, t2).unwrap();

    // Advance to Warning 2
    v.trigger_warning_2(&R1, t2 + 20).unwrap();
    assert_eq!(v.status, Status::Warning2);
    assert_eq!(v.warning_level(), 2);

    // Owner cancels release during Warning 2
    v.cancel_release(&OWNER, t2 + 25).unwrap();
    assert_eq!(v.status, Status::Active);
    assert_eq!(v.warning_level(), 0);
    assert_eq!(v.pending_since, None);
    assert_eq!(v.warning_2_since, None);
    assert_eq!(v.last_check_in, t2 + 25);
}
