mod common;
use common::*;
use vault_core::*;

#[test]
fn only_owner_can_check_in() {
    let mut v = fresh();
    for who in [R1, R2, STRANGER] {
        assert_eq!(v.check_in(&who, T0 + 1), Err(VaultError::NotOwner));
    }
    assert_eq!(v.last_check_in, T0, "failed check-in must not mutate state");
}

#[test]
fn only_owner_can_cancel() {
    let mut v = pending();
    for who in [R1, R2, STRANGER] {
        assert_eq!(v.cancel_release(&who, T0 + TIMEOUT + 1), Err(VaultError::NotOwner));
    }
    assert_eq!(v.status, Status::PendingRelease);
}

#[test]
fn only_owner_can_manage() {
    let mut v = fresh();
    assert_eq!(v.add_recipient(&R1, [4; 32]), Err(VaultError::NotOwner));
    assert_eq!(v.add_recipient(&STRANGER, [4; 32]), Err(VaultError::NotOwner));
    assert_eq!(v.set_data_hash(&R1, [0; 32]), Err(VaultError::NotOwner));
}

#[test]
fn only_recipients_can_initiate() {
    let mut v = fresh();
    let late = T0 + 10_000;
    assert_eq!(v.initiate_release(&STRANGER, late), Err(VaultError::NotRecipient));
    // The owner is not a recipient either.
    assert_eq!(v.initiate_release(&OWNER, late), Err(VaultError::NotRecipient));
    assert_eq!(v.status, Status::Active);
}

#[test]
fn only_recipients_can_finalize() {
    let mut v = pending();
    let late = T0 + 10_000;
    assert_eq!(v.finalize_release(&STRANGER, late), Err(VaultError::NotRecipient));
    assert_eq!(v.finalize_release(&OWNER, late), Err(VaultError::NotRecipient));
    assert_eq!(v.status, Status::PendingRelease);
}

#[test]
fn recovery_requires_recipient_and_finalized_release() {
    let mut v = fresh();
    // Not released yet
    assert_eq!(v.check_recovery_access(&R1), Err(VaultError::NotReleased));
    v.initiate_release(&R1, T0 + TIMEOUT).unwrap();
    assert_eq!(v.check_recovery_access(&R1), Err(VaultError::NotReleased));
    v.finalize_release(&R1, T0 + TIMEOUT + WARNING).unwrap();
    // Released: recipients yes, everyone else no.
    assert!(v.check_recovery_access(&R1).is_ok());
    assert_eq!(v.check_recovery_access(&STRANGER), Err(VaultError::NotRecipient));
    assert_eq!(v.check_recovery_access(&OWNER), Err(VaultError::NotRecipient));
}

#[test]
fn recipient_added_after_creation_is_authorized() {
    let mut v = fresh();
    v.add_recipient(&OWNER, [4; 32]).unwrap();
    v.initiate_release(&[4; 32], T0 + TIMEOUT).unwrap();
}
