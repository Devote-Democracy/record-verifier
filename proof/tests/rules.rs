//! The account rules against the reference's own histories: every step must be accepted or refused as it was there, and leave
//! exactly the same state. `RULES_VECTORS` names another file of histories to replay (a longer run than the committed one).

use count_proof::rules::{Account, Clock, Env, Event, Id, Outcome, Set, Settings, Via, Who, NONE};
use serde_json::{json, Value};

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or_else(|| panic!("a number, not {v}"))
}
fn id(v: &Value) -> Id {
    int(v) as Id
}
fn yes(v: &Value) -> bool {
    int(v) == 1
}
fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap()
}
fn set(v: &Value) -> Set {
    Set::of(list(v).iter().map(id))
}
fn pairs(v: &Value) -> Vec<(i64, i64)> {
    list(v).iter().map(|x| (int(&x[0]), int(&x[1]))).collect()
}

fn who(v: &Value) -> Who {
    let f = |i: usize| yes(&v[1][i]);
    Who { id: id(&v[0]), vd: f(0), vd_cancel: f(1), trusted: f(2), pw: f(3), pw_a: f(4), face: f(5), t2: f(6), reviewers: f(7), own: set(&v[2]) }
}

fn event(o: &Value) -> Event {
    match o[0].as_str().unwrap() {
        "cast" => Event::Cast { bill: id(&o[1]), who: who(&o[2]), ballot: id(&o[3]) },
        "queueKill" => Event::QueueKill { bill: id(&o[1]), who: who(&o[2]) },
        "cancelQueuedKill" => Event::CancelQueuedKill { bill: id(&o[1]), who: who(&o[2]) },
        "kill" => Event::Kill { bill: id(&o[1]), via: if id(&o[2]) == NONE { Via::Chip } else { Via::Device(id(&o[2])) } },
        "move" => Event::Move { who: who(&o[1]), to: id(&o[2]) },
        "recover" => Event::Recover {
            who: who(&o[1]),
            tier: int(&o[2]) as u8,
            to: id(&o[3]),
            face: yes(&o[4]),
            chip: yes(&o[5]),
            h: int(&o[6]),
            id: yes(&o[7]),
        },
        "cancelRecovery" => Event::CancelRecovery { who: who(&o[1]) },
        "review" => Event::Review { who: who(&o[1]) },
        "changePassword" => Event::ChangePassword { who: who(&o[1]) },
        "approve" => Event::Approve { who: who(&o[1]), device: id(&o[2]), face: yes(&o[3]) },
        "cancelAgeing" => Event::CancelAgeing { who: who(&o[1]), face: yes(&o[2]) },
        "remove" => Event::Remove { who: who(&o[1]), from_vd: yes(&o[2]) },
        "suspend" => Event::Suspend { who: who(&o[1]) },
        "reverify" => Event::Reverify { who: who(&o[1]), face: yes(&o[2]), chip: yes(&o[3]) },
        "close" => Event::Close { who: who(&o[1]) },
        "cancelClose" => Event::CancelClose { who: who(&o[1]) },
        "coerce" => Event::Coerce { who: who(&o[1]), len: int(&o[2]) },
        "coerceEnd" => Event::CoerceEnd { who: who(&o[1]) },
        "blockHistory" => Event::BlockHistory { who: who(&o[1]) },
        "setDeleg" => Event::SetDeleg { who: who(&o[1]), follow: id(&o[2]) },
        other => panic!("an event this port doesn't know: {other}"),
    }
}

fn outcome(o: &Outcome) -> Value {
    match o {
        Outcome::None => json!([0]),
        Outcome::NoResult => json!([1]),
        Outcome::Ballot(c) => json!([2, c]),
        Outcome::Unresolved(f) => json!([3, f]),
    }
}

/// The state in the vectors' order.
fn state(a: &Account) -> Value {
    let b = |x: bool| i64::from(x);
    let p = &a.pending;
    let mut hb = p.hb.clone();
    hb.sort_unstable();
    let mut bills: Vec<_> = a.bills.iter().collect();
    bills.sort_unstable_by_key(|x| x.id);
    let bills: Vec<Value> = bills
        .iter()
        .map(|x| {
            let ballots: Vec<Value> =
                x.ballots.iter().map(|y| json!([y.e, y.q, y.c, b(y.void), b(y.late), y.at, b(y.coerced), b(y.killed)])).collect();
            json!([
                x.id,
                x.start,
                x.len,
                x.ex,
                x.stage,
                x.later,
                b(x.more),
                b(x.waiting),
                x.rb,
                b(x.nores),
                b(x.killed),
                b(x.silent),
                b(x.outranks),
                [i64::from(x.qkill.who), x.qkill.left],
                b(x.qkb),
                x.snap.as_slice(),
                x.cc,
                x.cct,
                b(x.hold),
                x.res.iter().map(outcome).collect::<Vec<_>>(),
                ballots
            ])
        })
        .collect();
    let pending = if p.tier == 0 { json!([]) } else { json!([p.tier, p.who, p.nd, p.left, p.rt, b(p.id), b(p.gd), b(p.esc), hb]) };
    let ins: Vec<Value> = a.ins.iter().map(|x| json!([x.t, x.f, b(x.void), b(x.coerced)])).collect();
    Value::Array(vec![
        json!(a.vd),
        json!(a.epoch),
        json!(a.seq),
        json!(b(a.suspended)),
        pending,
        json!(a.rec90),
        json!(a.acct),
        json!(b(a.gone)),
        json!([i64::from(a.close_q.who), a.close_q.left]),
        json!(b(a.close_due)),
        json!(a.trusted.as_slice()),
        json!(a.approved.as_slice()),
        json!(a.unbl.as_slice()),
        json!(a.rem.as_slice()),
        json!(a.rem_left),
        json!(a.kept.as_slice()),
        json!(a.coerce),
        json!(a.hrel),
        json!(b(a.hblk)),
        json!(a.hr_t),
        json!(a.apk.as_slice()),
        json!(a.apt.as_slice()),
        json!(a.pt.as_slice()),
        json!(a.r9t),
        json!(a.ct),
        json!(a.cdue),
        Value::Array(ins),
        Value::Array(bills),
    ])
}

/// Where two states part, as a path of indexes into the vectors' order.
fn difference(mine: &Value, reference: &Value) -> Option<String> {
    match (mine, reference) {
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            x.iter().zip(y).enumerate().find_map(|(i, (x, y))| difference(x, y).map(|d| format!("[{i}]{d}")))
        }
        _ if mine == reference => None,
        _ => Some(format!(": {mine} here, {reference} in the reference")),
    }
}

fn stance(bill: Id, stage: usize, f: Id) -> Id {
    match (bill * 7 + stage as Id * 3 + f) % 5 {
        0 => NONE,
        r => 900_000 + r,
    }
}

/// The ticks of a history, and those that `quiet_until` lets a proof leave out.
#[derive(Default)]
struct Quiet {
    until: i64,
    ticks: usize,
    skipped: usize,
}
/// Runs a tick, and holds `quiet_until` to it: one that isn't down and comes before then changes nothing, whatever the devices.
fn tick(a: &mut Account, cfg: &Settings, now: i64, env: &Env, down: bool, quiet: &mut Quiet) {
    let before = (!down && now < quiet.until).then(|| a.clone());
    a.sweep(cfg, now, env, down);
    quiet.ticks += 1;
    if let Some(before) = before {
        assert_eq!(*a, before, "a tick at {now} that a proof would skip changes something");
        let mut dropped = a.clone();
        dropped.drop_closed(now);
        assert_eq!(dropped, before, "a tick at {now} that a proof would skip drops a bill");
        quiet.skipped += 1;
    }
    quiet.until = a.quiet_until(cfg, now);
}

#[test]
fn every_step_of_every_history_leaves_the_references_state() {
    let histories: Value = match std::env::var("RULES_VECTORS") {
        Ok(file) => serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap(),
        Err(_) => serde_json::from_reader(flate2::read::GzDecoder::new(&include_bytes!("../../tests/vectors/rules-v1.json.gz")[..])).unwrap(),
    };
    let (mut steps, mut ticks, mut skipped) = (0, 0, 0);
    for (n, h) in list(&histories).iter().enumerate() {
        let c: Vec<i64> = list(&h["settings"]).iter().map(int).collect();
        let cfg = Settings {
            wait: c[0],
            wait_h: c[1],
            final_lead: c[2],
            tw: c[3],
            age_t: c[4],
            hist_t: c[5],
            allow_t: c[6],
            coer_t: c[7],
            coer_t_max: c[8],
            r_ext: c[9],
            r_ext_next: if c.len() > 11 { (c[11], c[12]) } else { (i64::MAX, 0) },
            deleg: c[10] == 1,
        };
        // every fourth history runs on production's hours
        if n % 4 == 0 {
            assert_eq!(cfg, Settings { deleg: cfg.deleg, ..Settings::HOURS });
        }
        let resolved = yes(&h["resolved"]);
        let env = |pc: bool, devs: Set| Env { old_key_pc: pc, person_devs: devs, resolve: if resolved { Some(&stance) } else { None } };
        let mut a = Account::new(id(&h["vd"]));
        let mut quiet = Quiet::default();
        for (i, s) in list(&h["steps"]).iter().enumerate() {
            let (now, o) = (int(&s[0]), &s[1]);
            let before = a.clone();
            let ok = match o[0].as_str().unwrap() {
                "sweep" => {
                    tick(&mut a, &cfg, now, &env(yes(&o[1]), set(&o[2])), yes(&o[3]), &mut quiet);
                    true
                }
                "quiet" => {
                    let nobody = Env { old_key_pc: false, person_devs: Set::default(), resolve: None };
                    (0..int(&o[1])).for_each(|k| tick(&mut a, &cfg, now + k, &nobody, false, &mut quiet));
                    true
                }
                "join" => {
                    let k = &o[2];
                    let clock = Clock {
                        start: int(&k[0]),
                        len: int(&k[1]),
                        ex: int(&k[2]),
                        stage: int(&k[3]) as usize,
                        later: pairs(&k[4]),
                        rb: int(&k[5]),
                        nores: yes(&k[6]),
                        more: yes(&k[7]),
                        waiting: yes(&k[8]),
                    };
                    a.join(id(&o[1]), clock, list(&o[3]).iter().map(int).collect(), now);
                    true
                }
                "announce" => a.announce(id(&o[1]), int(&o[2]), int(&o[3]), now, yes(&o[4])),
                "end" => a.end(id(&o[1])),
                _ => a.step(&cfg, now, &event(o)),
            };
            if !matches!(o[0].as_str(), Some("sweep" | "quiet")) {
                quiet.until = i64::MIN;
            }
            assert_eq!(ok, yes(&s[2]), "history {n} step {i}: {o} at {now}");
            if !ok {
                assert_eq!(a, before, "history {n} step {i}: a refused {o} changed the state");
            }
            if s[3] != json!(0) {
                if let Some(d) = difference(&state(&a), &s[3]) {
                    panic!("history {n} step {i}: {o} at {now}, settings {c:?}: {d}");
                }
            }
            steps += 1;
        }
        (ticks, skipped) = (ticks + quiet.ticks, skipped + quiet.skipped);
    }
    println!("{steps} steps; {skipped} of {ticks} ticks are ones a proof skips");
    assert!(skipped * 10 > ticks, "too few quiet ticks to say anything");
}

/// The histories above don't drop closed bills: a proof does, on the same tick whether or not it skips the quiet ones.
#[test]
fn a_closed_bill_goes_on_the_same_tick_when_quiet_ones_are_skipped() {
    let cfg = Settings::HOURS;
    let env = Env { old_key_pc: false, person_devs: Set::default(), resolve: None };
    let mut every = Account::new(12);
    every.join(4001, Clock { start: 5, len: 200, stage: 1, ..Clock::default() }, vec![0], 0);
    let (mut skipping, mut until, mut run) = (every.clone(), i64::MIN, 0);
    for now in 0..1500 {
        every.sweep(&cfg, now, &env, false);
        every.drop_closed(now);
        if now >= until {
            skipping.sweep(&cfg, now, &env, false);
            skipping.drop_closed(now);
            until = skipping.quiet_until(&cfg, now);
            run += 1;
        }
        assert_eq!(every, skipping, "at {now}");
    }
    assert!(every.bills.is_empty());
    assert!(run < 8, "{run} ticks run of 1500");
}
