//! `selection` inside the prover's machine says what it says outside it.
#[path = "../../tests/common/selection.rs"]
mod common;

use count_proof::selection::selection;
use count_prover::Program;

#[test]
fn the_program_commits_the_same_journals() {
    let f = common::file();
    let program = Program::named("selection").unwrap();
    // the second takes standing instructions, some of them from before it opened
    let hist = &f.histories[11];
    let first = hist.stages.iter().find(|s| s.stage == 1).unwrap();
    let second = hist.stages.iter().find(|s| s.stage == 2 && s.bill == first.bill).unwrap();
    let one = hist.input(first, None);
    let done = selection(&one).unwrap();
    let two = hist.input(second, Some((first.closed, &done)));
    // and one from a log whose first entries it can't read
    let hist = &f.histories[19];
    let three = hist.input(hist.stages.iter().find(|s| s.stage == 1 && s.standing.is_some()).unwrap(), None);
    assert!(three.restated.is_some());
    for (name, i) in [("first", &one), ("second", &two), ("restated", &three)] {
        let (journal, steps) = program.run(&postcard::to_stdvec(i).unwrap()).unwrap();
        let sets = i.delegation.as_ref().map_or(0, |d| d.sets.len());
        println!("{name}: {} entries, {} ballots, {sets} sets of parts, {steps} steps", i.log.len(), i.ballots.len());
        assert_eq!(journal, selection(i).unwrap().journal);
    }
    let mut i = one;
    i.ballots[0].sig[40] ^= 1;
    assert!(program.run(&postcard::to_stdvec(&i).unwrap()).unwrap_err().contains("didn't sign"));
}
