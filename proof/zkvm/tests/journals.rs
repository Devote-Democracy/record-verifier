//! Inside the prover's machine the statements say exactly what the reference says, and refuse what they should. Nothing is proved
//! here, so it is quick: a proof covers exactly this run.

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{input, part, publishing, text, vectors};
use count_proof::aggregation::Role;
use count_prover::Program;

fn run(name: &str, input: &impl serde::Serialize) -> Result<String, String> {
    let (journal, _) = Program::named(name).unwrap().run(&postcard::to_stdvec(input).unwrap())?;
    Ok(String::from_utf8(journal).unwrap())
}

#[test]
fn each_program_commits_the_references_journal() {
    let v = vectors();
    for (role, key) in [(Role::A, "a"), (Role::B, "b")] {
        assert_eq!(run("aggregation", &input(&v, role)).unwrap(), text(&v["aggregation"][key]));
        assert_eq!(run("aggregation", &part(&v, role)).unwrap(), text(&v["part"][key]));
    }
    for i in 0..v["publish"].as_array().unwrap().len() {
        assert_eq!(run("publish", &publishing(&v, i)).unwrap(), text(&v["publish"][i]["journal"]));
    }
}

#[test]
fn what_a_statement_refuses_has_no_run_to_prove() {
    let v = vectors();
    let mut i = input(&v, Role::A);
    i.ballots.remove(0);
    assert!(run("aggregation", &i).unwrap_err().contains("too long"));
    let mut i = part(&v, Role::B);
    i.own.as_mut().unwrap()[5] ^= 1;
    assert!(run("aggregation", &i).unwrap_err().contains("isn't what its shares come to"));
    let mut i = publishing(&v, 0);
    i.valid += 1;
    assert!(run("publish", &i).unwrap_err().contains("doesn't sum"));
}

#[test]
#[cfg(not(feature = "local"))]
fn the_ids_are_the_published_ones() {
    let ids = ["selection", "aggregation", "publish"].map(|n| format!("{n} {}\n", Program::named(n).unwrap().image_id())).concat();
    assert_eq!(ids, include_str!("../../programs/IMAGE_IDS"));
}
