//! A proof that is broken off goes on where it was, on another machine too. It proves for real, in small pieces: minutes on a laptop, and
//! only with the prover in the process (`--features here`).
#![cfg(feature = "here")]

#[path = "../../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;

use common::{publishing, vectors};
use count_prover::Program;
use std::time::Duration;

/// Three pieces. At 15 most of a piece is overhead, and this run has 4,423 of them.
const SIZE: u32 = 17;

/// Proves, and returns the journal with what was kept on the way.
fn prove(program: &Program, input: &[u8], size: u32, kept: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut all = vec![];
    let receipt = program.prove_on(input, Some(size), kept, Duration::ZERO, &mut |k| all.push(k)).unwrap();
    println!("{} kept, the last {} bytes", all.len(), all.last().map_or(0, Vec::len));
    (receipt.journal.bytes, all)
}

#[test]
fn a_proof_goes_on_from_what_was_kept_of_it() {
    let v = vectors();
    let program = Program::named("publish").unwrap();
    let input = postcard::to_stdvec(&publishing(&v, 0)).unwrap();
    let (journal, steps) = program.run(&input).unwrap();
    println!("{steps} steps");
    let (said, kept) = prove(&program, &input, SIZE, &[]);
    assert_eq!(said, journal);
    let n = kept.len();
    assert!(n >= 3, "too few pieces to break off between");
    // from the last but one, and from all of them: only the rest is proven
    for at in [n - 1, n] {
        let (said, rest) = prove(&program, &input, SIZE, &kept[at - 1]);
        assert_eq!((said, rest.len()), (journal.clone(), n - at));
    }
    // what isn't of this run, or isn't whole, isn't used
    let other = postcard::to_stdvec(&publishing(&v, 1)).unwrap();
    let mut changed = kept[0].clone();
    let at = changed.len() / 2;
    changed[at] ^= 1;
    assert!(program.goes_on_from(&kept[0], &input));
    for (bytes, input) in [(&kept[0][..], &other), (&kept[0][..1000], &input), (&changed[..], &input), (&[][..], &input)] {
        assert!(!program.goes_on_from(bytes, input));
    }
    assert!(!Program::named("selection").unwrap().goes_on_from(&kept[0], &input));
    // whole and of this run, but it says it covers a piece more than it does, or the pieces are cut elsewhere now: the proof starts again
    let ahead = |k: &Vec<u8>| {
        let mut k = k.clone();
        k[64] += 1;
        k
    };
    for (size, kept) in [(SIZE, ahead(&kept[0])), (SIZE, ahead(&kept[n - 2])), (SIZE + 1, kept[0].clone())] {
        assert!(program.goes_on_from(&kept, &input));
        let (said, all) = prove(&program, &input, size, &kept);
        assert_eq!((said, all.len() >= if size == SIZE { n } else { 1 }), (journal.clone(), true));
    }
}
