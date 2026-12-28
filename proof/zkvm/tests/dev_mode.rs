//! `RISC0_DEV_MODE` makes RISC Zero write receipts that prove nothing, and take them. A checker's machine may have it set: a fake must fail
//! there too. In a file of its own, since it sets the environment.

use count_prover::{check, Program};
use risc0_zkvm::{sha::Digest, FakeReceipt, InnerReceipt, MaybePruned, Receipt, ReceiptClaim};

#[test]
fn a_fake_receipt_never_passes() {
    let journal = b"{}".to_vec();
    let id = <Digest as hex::FromHex>::from_hex(Program::named("publish").unwrap().image_id()).unwrap();
    let fake = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(MaybePruned::Value(ReceiptClaim::ok(id, journal.clone())))), journal);
    let file = borsh::to_vec(&fake).unwrap();
    assert!(check("publish", &file).is_err());
    std::env::set_var("RISC0_DEV_MODE", "1");
    let checked = std::panic::catch_unwind(|| check("publish", &file)); // it stops rather than run with that set
    assert!(!matches!(checked, Ok(Ok(_))));
}
