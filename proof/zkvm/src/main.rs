//! `count_prover <steps|prove> <selection|aggregation|publish> <input.bin>`, or `count_prover ids`. An input is postcard's bytes of the
//! statement's `Input`. It holds one aggregator's shares: prove only where that aggregator's shares may be.

use count_prover::Program;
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
        _ => return Err("steps|prove <selection|aggregation|publish> <input.bin>, or ids".into()),
    }
    Ok(())
}
