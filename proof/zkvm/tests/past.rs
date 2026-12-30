//! One real proof, held to programs of now and of before. A minute on a laptop.

#[path = "../../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;

use common::{publishing, vectors};
use count_prover::{accepted, file, held, Program};

/// When the programs change, this one becomes an entry of `programs/PAST_IMAGE_IDS`: what it proved must still check, and as its own.
#[test]
fn a_receipt_is_held_to_the_programs_named_and_no_others() {
    let program = Program::named("publish").unwrap();
    let input = postcard::to_stdvec(&publishing(&vectors(), 0)).unwrap();
    let receipt = program.prove(&input).unwrap();
    let Ok(file) = file(&receipt) else { panic!("no file") };
    let (own, newer) = (accepted("publish").unwrap()[0], accepted("selection").unwrap()[0]);
    for ids in [vec![own], vec![newer, own]] {
        assert_eq!(held(&ids, &file).unwrap(), (program.image_id(), receipt.journal.bytes.clone()));
    }
    for ids in [vec![], vec![newer]] {
        assert!(held(&ids, &file).unwrap_err().contains("doesn't hold"));
    }
}
