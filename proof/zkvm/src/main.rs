//! - `count_prover check <statement> <receipt>`: checks a stage's receipt file and prints its journal. For anyone.
//! - `count_prover ids`: the programs' image ids.
//! - `count_prover answer <statement> < input > answer`: proves a job. Exit code 2 if the statement refuses the input.
//! - `count_prover steps|prove <statement> <input.bin>`: counts a proof's steps, or times it.
//!
//! A statement is `selection`, `aggregation` or `publish`, and an input is postcard's bytes of its `Input`. It holds one aggregator's
//! shares, or which label sent which ballot: prove only where those may be.

use count_prover::{answer, check, Failed, Program};
use std::io::{Read, Write};
use std::time::Instant;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["ids"] => {
            for name in ["selection", "aggregation", "publish"] {
                println!("{name} {}", Program::named(name).expect("a program").image_id());
            }
        }
        ["check", name, file] => {
            let journal = check(name, &std::fs::read(file).map_err(|e| e.to_string())?)?;
            println!("{}", String::from_utf8_lossy(&journal));
        }
        ["answer", name] => {
            let mut input = vec![];
            std::io::stdin().read_to_end(&mut input).map_err(|e| e.to_string())?;
            match answer(name, &input) {
                Ok(a) => std::io::stdout().write_all(&a).map_err(|e| e.to_string())?,
                Err(Failed::Refused(why)) => {
                    eprintln!("{why}");
                    std::process::exit(2);
                }
                Err(Failed::Prover(why)) => return Err(why),
            }
        }
        [what @ ("steps" | "prove"), name, file] => {
            let program = Program::named(name).ok_or("no such statement")?;
            let input = std::fs::read(file).map_err(|e| e.to_string())?;
            let start = Instant::now();
            let journal = if what == "steps" {
                let (journal, steps) = program.run(&input)?;
                println!("{steps} steps");
                journal
            } else {
                let receipt = program.prove(&input)?;
                println!("proved and checked in {:.1} s", start.elapsed().as_secs_f64());
                receipt.journal.bytes
            };
            println!("{}", String::from_utf8_lossy(&journal));
        }
        _ => return Err("check <statement> <receipt>, ids, answer <statement>, or steps|prove <statement> <input.bin>".into()),
    }
    Ok(())
}
