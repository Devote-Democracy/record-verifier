//! `count_statement <selection|aggregation|publish> < input > answer`: runs a statement as it is, with no proof. For tests, and for
//! seeing why an input is refused (exit code 2): nobody can check the answer.

use count_proof::answer::{framed, run};
use std::io::{Read, Write};

fn main() -> Result<(), String> {
    let name = std::env::args().nth(1).ok_or("which statement?")?;
    let mut input = vec![];
    std::io::stdin().read_to_end(&mut input).map_err(|e| e.to_string())?;
    let answer = match run(&name, &input) {
        Ok(a) => framed(&a, &"0".repeat(64), &[])?,
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(2);
        }
    };
    std::io::stdout().write_all(&answer).map_err(|e| e.to_string())
}
