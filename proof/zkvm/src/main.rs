//! - `count_prover check <statement> <receipt>`: checks a stage's receipt file and prints the image id of the program it is a proof by, then its
//!   journal. For anyone. It takes the programs the record uses now and those it used before (`programs/PAST_IMAGE_IDS`), and no others.
//! - `count_prover ids`: the image ids of the programs in use.
//! - `count_prover answer <statement> <seconds>`: proves a job, on its standard input and output. In: two parts, each behind its length
//!   (big-endian u32), the statement's input and what an earlier try had done (or nothing). Out: messages, a byte for the kind and then a
//!   part: 0, what is done so far, about every so many seconds, to be kept for a next try; 1, the answer. Exit code 2 if the statement
//!   refuses the input. What is done so far is for whoever may see the input.
//! - `count_prover steps|prove <statement> <input.bin>`: counts a proof's steps, or times it.
//!
//! A statement is `selection`, `aggregation` or `publish`, and an input is postcard's bytes of its `Input`. It holds one aggregator's
//! shares, or which label sent which ballot: prove only where those may be.

use count_prover::{answer, check, Failed, Program};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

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
            let (id, journal) = check(name, &std::fs::read(file).map_err(|e| e.to_string())?)?;
            println!("{id}");
            println!("{}", String::from_utf8_lossy(&journal));
        }
        ["answer", name, seconds] => {
            let every = Duration::from_secs(seconds.parse().map_err(|_| "how many seconds?")?);
            let (input, kept) = (part()?, part()?);
            match answer(name, &input, &kept, every, &mut |done| say(0, &done).unwrap_or_else(|e| eprintln!("not kept: {e}"))) {
                Ok(a) => say(1, &a).map_err(|e| e.to_string())?,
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
        _ => return Err("check <statement> <receipt>, ids, answer <statement> <seconds>, or steps|prove <statement> <input.bin>".into()),
    }
    Ok(())
}

/// The next part of the standard input.
fn part() -> Result<Vec<u8>, String> {
    let mut len = [0; 4];
    std::io::stdin().read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut out = vec![];
    let len = u64::from(u32::from_be_bytes(len));
    std::io::stdin().take(len).read_to_end(&mut out).map_err(|e| e.to_string())?;
    if out.len() as u64 != len {
        return Err("a part is cut off".into());
    }
    Ok(out)
}

fn say(kind: u8, bytes: &[u8]) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(&[kind])?;
    out.write_all(&u32::try_from(bytes.len()).map_err(std::io::Error::other)?.to_be_bytes())?;
    out.write_all(bytes)?;
    out.flush()
}
