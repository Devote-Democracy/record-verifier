//! `selection` against what the reference selects over made-up registries, then every way a prover could cheat.
#[path = "common/selection.rs"]
mod common;

use common::{file, History, Stage};
use count_proof::rlog::Entry;
use count_proof::selection::{selection, Cast, Done, Input, Leaf};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn journal(d: &Done) -> Value {
    serde_json::from_slice(&d.journal).unwrap()
}
fn refused(i: &Input) -> String {
    selection(i).err().expect("the program should refuse this")
}

/// Everything in the journal that the reference knows.
fn check(hist: &History, s: &Stage, d: &Done, whom: &str) {
    let j = journal(d);
    let mut want = json!({
        "v": 1, "statement": "selection", "manifest": s.manifest, "bill": s.bill, "stage": s.stage, "opens": s.opens, "closes": s.closes, "held": s.held,
        "beacon": s.beacon, "result": s.result,
        "received": { "root": s.received.root, "shardBits": s.received.shard_bits, "leafCount": s.received.leaf_count },
        "from": j["from"], "to": j["to"], "heads": j["heads"],
    });
    if let (Some(csel), Some(count)) = (&s.csel, s.count) {
        want["csel"] = json!(csel);
        want["count"] = json!(count);
    }
    if let Some(x) = &s.standing {
        let r = &x.delegations;
        want["delegations"] = json!({ "root": r.root, "shardBits": r.shard_bits, "leafCount": r.leaf_count });
        want["delegation"] = j["delegation"].clone();
    }
    if let Some(r) = hist.restated.filter(|_| j["from"]["accounts"].is_null()) {
        want["restated"] = json!(r.hour);
    }
    assert_eq!(j, want, "{whom}");
}

/// Every stage of a history in the order they closed, a bill's first stage from the log's start or from an earlier proof by turns.
fn replay(hist: &History, n: usize) -> BTreeMap<u64, Done> {
    let mut done: BTreeMap<u64, Done> = BTreeMap::new();
    for (i, s) in hist.stages.iter().enumerate() {
        let whom = format!("history {n}, stage {} of {}", s.stage, s.bill);
        let earlier: Option<&Stage> = if s.stage > 1 {
            Some(hist.stages.iter().find(|e| e.bill == s.bill && e.stage == s.stage - 1).expect("closed before this one"))
        } else if i % 2 == 0 {
            hist.stages[..i].iter().rev().find(|e| e.closed < s.opened)
        } else {
            None
        };
        let d = selection(&hist.input(s, earlier.map(|e| (e.closed, &done[&e.manifest])))).unwrap_or_else(|e| panic!("{whom}: {e}"));
        check(hist, s, &d, &whom);
        // the heads it passed are the record's, from the last one the proof before it passed
        let j = journal(&d);
        let start = hist.restated.map_or(0, |r| r.head);
        let after = earlier.map_or(start, |e| hist.published.iter().map(|p| p.seq).filter(|p| *p <= e.closed).max().unwrap_or(0));
        assert_eq!(j["from"]["head"], hist.published.iter().find(|p| p.seq == after).map_or("0".repeat(64), |p| p.head.clone()), "{whom}");
        let to = hist.head_after(s.closed);
        let heads: Vec<_> = hist.published.iter().filter(|p| p.seq > earlier.map_or(start, |e| e.closed) && p.seq <= to).map(|p| &p.head).collect();
        assert_eq!(j["to"]["head"], **heads.last().unwrap(), "{whom}");
        let of = Sha256::digest([b"devote-record/proof-heads/v1\0", json!(heads).to_string().as_bytes()].concat());
        assert_eq!(j["heads"], hex::encode(of), "{whom}");
        if let Some(e) = earlier {
            let (was, is) = (journal(&done[&e.manifest]), journal(&d));
            assert_eq!(is["from"]["accounts"], was["to"]["accounts"], "{whom}");
            assert_eq!(is["from"]["lanes"], was["to"]["lanes"], "{whom}");
            assert_eq!(is["from"]["bill"], if s.stage > 1 { was["to"]["bill"].clone() } else { Value::Null }, "{whom}");
        }
        done.insert(s.manifest, d);
    }
    done
}

#[test]
fn every_stage_comes_out_as_the_reference_selects_it() {
    let f = file();
    std::thread::scope(|t| {
        for (n, hist) in f.histories.iter().enumerate() {
            t.spawn(move || replay(hist, n));
        }
    });
}

const JOURNALS: [usize; 4] = [2, 7, 11, 19];
/// The journals of some histories, by their place in the file and their manifest, which `tests/selection.test.ts` checks as a reader of the record would.
#[test]
fn the_checkers_journals_are_these() {
    let f = file();
    let text = |d: &Done| Value::from(String::from_utf8(d.journal.clone()).unwrap());
    let one = |n: usize| replay(&f.histories[n], n).iter().map(|(m, d)| (m.to_string(), text(d))).collect::<serde_json::Map<_, _>>();
    let is: Value = JOURNALS.iter().map(|n| (n.to_string(), one(*n).into())).collect::<serde_json::Map<_, _>>().into();
    let path = "../tests/vectors/selection-journals-v1.json";
    if std::env::var("WRITE_VECTORS").is_ok() {
        std::fs::write(path, serde_json::to_string_pretty(&is).unwrap() + "\n").unwrap();
    }
    let was: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(is, was);
}

fn first_with(hist: &History, f: impl Fn(&Stage) -> bool) -> Option<&Stage> {
    hist.stages.iter().find(|s| s.stage == 1 && f(s))
}
/// A first stage with ballots, padding and a counted result, with its input from the log's start and its honest journal.
fn scene(f: &common::File) -> (&History, &Stage, Input, Value) {
    let (hist, s) = f
        .histories
        .iter()
        .find_map(|x| Some((x, first_with(x, |s| s.count >= Some(4) && s.padding.len() >= 2 && s.leaves.len() >= 3)?)))
        .expect("a stage to cheat on");
    let i = hist.input(s, None);
    let j = journal(&selection(&i).unwrap());
    (hist, s, i, j)
}
/// Entry `n` of a log with something else in it: what a prover can always hand over, as nothing in the program can know.
fn rewrite(e: &mut Entry, f: impl Fn(&str) -> String) {
    let Entry::Committed { plain, .. } = e else { panic!("a key entry") };
    let json = f(std::str::from_utf8(&plain[32..]).unwrap().trim_end());
    plain.truncate(32);
    plain.extend(json.bytes());
    plain.resize(plain.len().div_ceil(512) * 512, b' ');
}
fn says(e: &Entry, what: &str) -> bool {
    matches!(e, Entry::Committed { plain, .. } if String::from_utf8_lossy(plain).contains(what))
}

#[test]
fn where_it_starts_changes_nothing_it_says_of_the_stage() {
    let f = file();
    let mut both = 0;
    for hist in &f.histories {
        for (i, s) in hist.stages.iter().enumerate().filter(|(_, s)| s.stage == 1) {
            let Some(e) = hist.stages[..i].iter().rev().find(|e| e.stage == 1 && e.closed < s.opened) else { continue };
            let before = selection(&hist.input(e, None)).unwrap();
            let (mut a, mut b) =
                (journal(&selection(&hist.input(s, None)).unwrap()), journal(&selection(&hist.input(s, Some((e.closed, &before)))).unwrap()));
            assert_ne!(a["from"], b["from"]);
            for j in [&mut a, &mut b] {
                j["from"] = Value::Null;
                j["restated"] = Value::Null;
                j["heads"] = Value::Null;
                j["to"]["accounts"] = Value::Null;
                j["to"]["bill"] = Value::Null;
                j["to"]["lanes"] = Value::Null;
            }
            assert_eq!(a, b);
            both += 1;
        }
    }
    assert!(both >= 5, "only {both} stages start from another's proof");
}

#[test]
fn the_salt_hides_the_state_and_changes_nothing_else() {
    let f = file();
    let (_, _, mut i, was) = scene(&f);
    i.salt = [0xee; 32];
    let mut j = journal(&selection(&i).unwrap());
    assert_ne!(j["to"]["accounts"], was["to"]["accounts"]);
    j["to"] = was["to"].clone();
    assert_eq!(j, was);
}

#[test]
fn a_ballot_must_be_the_voters_own_and_stand_where_it_arrived() {
    let f = file();
    let (_, _, honest, was) = scene(&f);
    let change = |f: &dyn Fn(&mut Input)| {
        let mut i = honest.clone();
        f(&mut i);
        i
    };
    // every member the signature covers
    let changes: [&dyn Fn(&mut Input); 6] = [
        &|i| i.ballots[0].digest[0] ^= 1,
        &|i| i.ballots[0].seq += 1,
        &|i| i.ballots[0].epoch += 1,
        &|i| i.ballots[0].label = i.ballots.iter().find(|b| b.label != i.ballots[0].label).unwrap().label.clone(),
        &|i| i.manifest += 1,
        &|i| i.ballots[0].sig[40] ^= 1,
    ];
    for c in changes {
        assert!(refused(&change(c)).contains("didn't sign"));
    }
    // a key of the prover's own signs whatever it likes, but the registry never made it a voting device
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let stolen = change(&|i| {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let x = &mut i.ballots[0];
        let said = json!({ "ballot": hex::encode(x.digest), "epoch": x.epoch, "label": x.label, "manifest": honest.manifest, "seq": x.seq });
        let sig: Signature = key.sign(&[b"devote-record/ballot-sig/v1\0", said.to_string().as_bytes()].concat());
        x.key = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        x.sig = sig.to_bytes().to_vec();
    });
    assert!(refused(&stolen).contains("never voted for its label"));
    assert!(refused(&change(&|i| i.ballots.swap(0, 1))).contains("order"));
    assert!(refused(&change(&|i| i.ballots.insert(1, honest.ballots[0].clone()))).contains("order"));
    // left out of the tree as well as of the count: the root differs from the one the voters' phones check
    let label = honest.ballots[0].label.clone();
    let mut quiet = change(&|i| {
        i.ballots.retain(|b| b.label != label);
        i.leaves.retain(|l| l.label != label);
    });
    assert!(refused(&quiet).contains("padding"));
    quiet.padding.push([9; 32]);
    assert_ne!(journal(&selection(&quiet).unwrap())["received"], was["received"]);
}

#[test]
fn padding_is_padding_and_every_chain_has_its_leaf() {
    let f = file();
    let (_, _, honest, was) = scene(&f);
    let mut i = honest.clone();
    i.leaves.pop();
    assert!(refused(&i).contains("a leaf for a label") || refused(&i).contains("has no leaf"));
    let mut i = honest.clone();
    i.leaves[0] = i.leaves[1].clone();
    assert!(refused(&i).contains("two leaves"));
    let mut i = honest.clone();
    i.padding.pop();
    assert!(refused(&i).contains("one leaf for each"));
    let mut i = honest.clone();
    i.padding.push([1; 32]);
    assert!(refused(&i).contains("one leaf for each"));
    let mut i = honest.clone();
    i.padding[0] = i.padding[1];
    assert!(refused(&i).contains("share a slot"));
    // the voter's own secrets aren't checked here, but a wrong one can't keep the published root
    let mut i = honest.clone();
    i.leaves[0].chain_key[0] ^= 1;
    assert_ne!(journal(&selection(&i).unwrap())["received"], was["received"]);
}

#[test]
fn the_log_is_the_one_whose_heads_are_published() {
    let f = file();
    let (hist, s, honest, was) = scene(&f);
    let heads = |i: &Input| journal(&selection(i).unwrap())["heads"].clone();
    // a head left out of the list, or an entry's words changed: other heads than the record's
    let mut i = honest.clone();
    i.published.remove(0);
    assert_ne!(heads(&i), was["heads"]);
    let mut i = honest.clone();
    let n = i.log.iter().position(|e| says(e, "\"k\":\"tick\"")).unwrap();
    rewrite(&mut i.log[n], |j| j.replace("\"oldKeyPC\":true", "\"oldKeyPC\":false").replace("\"down\":false", "\"down\":true"));
    if let Ok(d) = selection(&i) {
        assert_ne!(journal(&d)["heads"], was["heads"]);
    }
    // a log that stops short, at the wrong place, or before the stage closes
    let mut i = honest.clone();
    i.log.pop();
    assert!(refused(&i).contains("published head") || refused(&i).contains("doesn't close"));
    let mut i = honest.clone();
    i.published.pop();
    assert!(refused(&i).contains("published head"));
    let mut i = honest.clone();
    i.log.truncate(s.closed as usize - 1);
    assert!(refused(&i).contains("doesn't close"));
    let mut i = honest.clone();
    i.published = vec![];
    assert!(refused(&i).contains("published head"));
    // and further than it need go is still the same stage, tied to more heads
    let mut i = honest.clone();
    let more = hist.published.iter().filter(|p| p.seq as usize > i.log.len()).nth(1).unwrap().seq;
    i.log = hist.entries(0, more);
    i.published = hist.published.iter().map(|p| p.seq).filter(|p| *p <= more).collect();
    let j = journal(&selection(&i).unwrap());
    assert_eq!((&j["csel"], &j["received"], &j["to"]["accounts"]), (&was["csel"], &was["received"], &was["to"]["accounts"]));
}

#[test]
fn an_entry_it_does_not_know_stops_it() {
    let f = file();
    let (_, _, honest, _) = scene(&f);
    let n = honest.log.iter().position(|e| says(e, "\"k\":\"tick\"")).unwrap();
    let with = |f: &dyn Fn(&str) -> String| {
        let mut i = honest.clone();
        rewrite(&mut i.log[n], f);
        refused(&i)
    };
    assert!(with(&|j| j.replace("\"k\":\"tick\"", "\"k\":\"sweep\"")).contains("doesn't know"));
    assert!(with(&|j| j.replace("\"k\":\"tick\"", "\"k\":\"merge\"")).contains("doesn't know"));
    assert!(with(&|j| j.replace("\"now\":", "\"new\":1,\"now\":")).contains("isn't what the registry writes"));
    assert!(with(&|j| j.replace("\"now\":", "\"now\":1,\"now\":")).contains("isn't what the registry writes"));
    assert!(with(&|j| j.replace("\"at\":", "\"at\":1")).contains("chained under"));
    let mut i = honest.clone();
    let n = i.log.iter().position(|e| says(e, "\"k\":\"step\"")).unwrap();
    rewrite(&mut i.log[n], |j| j.replace("\"t\":\"", "\"t\":\"un"));
    assert!(refused(&i).contains("doesn't take"));
}

#[test]
fn a_later_stage_goes_on_from_the_last_ones_own_state() {
    let f = file();
    let mut tried = 0;
    for hist in &f.histories {
        for s in hist.stages.iter().filter(|s| s.stage == 2) {
            let e = hist.stages.iter().find(|e| e.bill == s.bill && e.stage == 1).unwrap();
            let before = selection(&hist.input(e, None)).unwrap();
            let honest = hist.input(s, Some((e.closed, &before)));
            let was = journal(&selection(&honest).unwrap());
            // without the carried ballots, or as if it were a first stage from the log's start
            let mut i = honest.clone();
            i.carried = vec![];
            assert!(refused(&i).contains("carried ballots"));
            let mut i = hist.input(s, None);
            i.ballots.clear();
            i.leaves.clear();
            assert!(selection(&i).map_or(true, |d| journal(&d)["stage"] == 1), "a second stage from the start says it is the first");
            let mut i = honest.clone();
            i.log = hist.entries(0, hist.head_after(s.closed));
            assert!(selection(&i).map_or(true, |d| journal(&d)["heads"] != was["heads"]));
            // a carried ballot changed: another state than the last proof left
            if before.carried.len() > s.bill.len() + 40 {
                let mut i = honest.clone();
                let n = i.carried.len() - 10;
                i.carried[n] ^= 1;
                assert!(selection(&i).map_or(true, |d| journal(&d)["from"]["bill"] != was["from"]["bill"]));
                tried += 1;
            }
            // another bill's
            if let Some(o) = hist.stages.iter().find(|o| o.stage == 1 && o.bill != s.bill) {
                let mut i = honest.clone();
                i.carried = selection(&hist.input(o, None)).unwrap().carried;
                assert!(refused(&i).contains("another bill's"));
            }
        }
    }
    assert!(tried >= 5, "only {tried} stages carry ballots");
}

/// A device the registry has heard of, but never made the label's voting device.
#[test]
fn a_known_device_that_never_voted_casts_nothing() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let key = |n| SigningKey::from_slice(&[n; 32]).unwrap();
    let point = |k: &SigningKey| k.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let device = |k: &SigningKey| {
        let spki = [&hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap()[..], &point(k)].concat();
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, Sha256::digest(spki))
    };
    let run = |signer: &SigningKey| {
        let mut i = scene(&file()).2;
        i.delegation = None;
        let log = [
            json!({ "k": "enrol", "at": 1, "now": 0, "label": "L", "vd": device(&key(1)), "bills": {} }),
            json!({ "k": "stage", "at": 2, "now": 0, "bill": "b", "start": 0, "len": 30, "later": [] }),
            json!({ "k": "tick", "at": 3, "now": 0, "down": false, "facts": { "L": { "oldKeyPC": false, "personDevs": [device(&key(1)), device(&key(2))] } } }),
        ];
        i.log = log.into_iter().enumerate().map(|(n, v)| entry(n as u64 + 1, v)).collect();
        i.log.extend((1..30).map(|h| entry(h + 3, json!({ "k": "tick", "at": h + 3, "now": h, "down": false, "facts": {} }))));
        (i.manifest, i.bill, i.published, i.padding) = (1, "b".into(), vec![32], vec![]);
        let said = json!({ "ballot": hex::encode([4; 32]), "epoch": 0, "label": "L", "manifest": 1, "seq": 1 }).to_string();
        let sig: Signature = signer.sign(&[b"devote-record/ballot-sig/v1\0", said.as_bytes()].concat());
        i.ballots = vec![Cast { at: 3, label: "L".into(), epoch: 0, seq: 1, digest: [4; 32], key: point(signer), sig: sig.to_bytes().to_vec() }];
        i.leaves = vec![Leaf { label: "L".into(), chain_key: [5; 32], sealed: vec![0; 80] }];
        i.beacon = [0; 32];
        i.beacon[31] = 23; // T in the stage's last hour
        selection(&i).map(|d| journal(&d)["count"].clone())
    };
    assert_eq!(run(&key(1)).unwrap(), 1);
    assert!(run(&key(2)).unwrap_err().contains("never voted for its label"));
}

/// An entry of a made-up log.
fn entry(i: u64, v: Value) -> Entry {
    let mut plain = [vec![i as u8; 32], v.to_string().into_bytes()].concat();
    plain.resize(plain.len().div_ceil(512) * 512, b' ');
    Entry::Committed { at: i, plain, sealed: [0; 32] }
}

/// The first stage of a history that starts at its restatement, having ballots from before it.
#[test]
fn a_restatement_is_read_where_the_log_has_it() {
    let f = file();
    let (mut tried, mut instructed) = (0, 0);
    for hist in f.histories.iter().filter(|x| x.restated.is_some()) {
        let r = hist.restated.unwrap();
        let since = hist.log[r.at as usize - 1].at;
        // an instruction that came before it did something to its account that nobody could see left out
        let parts = |i: &Input| i.delegation.as_ref().map_or(0, |d| d.parts.len());
        if let Some(mut i) = hist.stages.iter().filter(|s| s.stage == 1).map(|s| hist.input(s, None)).find(|i| parts(i) > 0) {
            let part = &mut i.delegation.as_mut().unwrap().parts[0];
            assert!(part.at >= since);
            part.at = since - 1;
            assert!(refused(&i).contains("an instruction from before the restatement"));
            instructed += 1;
        }
        let Some(s) = first_with(hist, |s| hist.input(s, None).ballots.iter().any(|b| b.at < since)) else { continue };
        let honest = hist.input(s, None);
        let was = journal(&selection(&honest).unwrap());
        assert_eq!((&was["restated"], &was["from"]["accounts"]), (&json!(r.hour), &Value::Null));
        let starting = |seq: u64| {
            let mut i = honest.clone();
            i.restated = Some((seq, hist.head(seq)));
            i.log = hist.entries(seq, r.head + honest.log.len() as u64);
            i.published = hist.published.iter().map(|p| p.seq).filter(|p| *p > seq && honest.published.last() >= Some(p)).collect();
            i
        };
        // from an earlier head, over more entries that say nothing here: the same, under that head
        let sooner = hist.published.iter().rev().find(|p| p.seq < r.head).unwrap().seq;
        let mut j = journal(&selection(&starting(sooner)).unwrap());
        assert_ne!((&j["from"], &j["heads"]), (&was["from"], &was["heads"]));
        for k in ["from", "heads", "to"] {
            j[k] = was[k].clone();
        }
        assert_eq!(j, was);
        // past it, or from the log's start, there is nothing to start from
        let later = hist.published.iter().find(|p| p.seq > r.at).unwrap().seq;
        assert!(refused(&starting(later)).contains("doesn't close"));
        let mut i = starting(0);
        i.restated = None;
        assert!(refused(&i).contains("first form"));
        // the head it says it came from is the one the log goes on from
        let mut i = honest.clone();
        i.restated = Some((r.head, [7; 32]));
        assert_ne!(journal(&selection(&i).unwrap())["heads"], was["heads"]);
        let mut i = honest.clone();
        i.restated = Some((r.head + 1, hist.head(r.head)));
        assert!(selection(&i).map_or(true, |d| journal(&d)["heads"] != was["heads"]));
        let mut i = honest.clone();
        i.accounts = selection(&honest).unwrap().accounts;
        assert!(refused(&i).contains("from an earlier proof and from a restatement"));
        // an account left out, or told twice
        let n = (r.at - r.head) as usize;
        assert!(says(&honest.log[n], "\"k\":\"account\""));
        let mut i = honest.clone();
        i.log.remove(n);
        assert!(refused(&i).contains("breaks off"));
        let mut i = honest.clone();
        i.log[n + 1] = i.log[n].clone();
        assert!(refused(&i).contains("restated twice"));
        tried += 1;
    }
    assert!(tried >= 2 && instructed >= 1, "only {tried} histories have ballots from before their restatement, {instructed} of them instructions");
}

/// A made-up log with a restatement in it, one entry changed at a time.
#[test]
fn a_restatement_that_is_not_what_the_registry_writes_stops_it() {
    let nobody = json!({ "who": "none", "left": 0 });
    let state = |start: i64, stage: u32| -> Value {
        let mut bill = json!({ "id": "b", "start": start, "len": 1, "ex": 0, "stage": stage, "later": [], "rb": 0, "qkill": nobody, "snap": [] });
        for k in ["more", "waiting", "nores", "killed", "tko", "qkb", "hold"] {
            bill[k] = json!(false);
        }
        let mut a = json!({ "vd": "d1", "epoch": 1, "pending": null, "acct": "A", "closeQ": nobody, "hrel": "none", "apt": {}, "pt": {}, "r9t": -1, "bills": [bill] });
        for k in ["selfSusp", "aGone", "closeDue", "hblk"] {
            a[k] = json!(false);
        }
        for k in ["rec90", "remLeft", "coerce", "hrT", "ct", "cdue"] {
            a[k] = json!(0);
        }
        for k in ["trusted", "approved", "unbl", "rem", "kept", "apk"] {
            a[k] = json!([]);
        }
        a
    };
    let facts = json!({ "oldKeyPC": false, "personDevs": ["d1"] });
    let account = |state: Value| json!({ "k": "account", "label": "L", "now": 9, "state": state, "facts": facts });
    let run = |f: &dyn Fn(&mut Vec<Value>)| {
        let mut log = vec![
            json!({ "k": "anything", "of": "any shape" }),
            json!({ "k": "restate", "now": 9, "labels": 1 }),
            account(state(10, 1)),
            json!({ "k": "tick", "now": 9, "down": false, "facts": {} }),
            json!({ "k": "tick", "now": 10, "down": false, "facts": {} }),
        ];
        f(&mut log);
        let mut i = scene(&file()).2;
        i.delegation = None;
        i.published = vec![100 + log.len() as u64];
        i.log = log
            .into_iter()
            .enumerate()
            .map(|(n, mut v)| {
                v["at"] = json!(n + 1);
                entry(n as u64 + 1, v)
            })
            .collect();
        (i.manifest, i.bill, i.restated, i.padding, i.ballots, i.leaves) = (1, "b".into(), Some((100, [1; 32])), vec![[3; 32]], vec![], vec![]);
        selection(&i).map(|d| journal(&d))
    };
    let j = run(&|_| {}).unwrap();
    assert_eq!((&j["restated"], &j["opens"], &j["from"]["head"]), (&json!(9), &json!(10), &json!("01".repeat(32))));
    let no = |f: &dyn Fn(&mut Vec<Value>)| run(f).expect_err("the program should refuse this");
    // a bill already open, or in a later stage: whoever voted on it may have had another device then
    assert!(no(&|l| l[2] = account(state(9, 1))).contains("opened before"));
    assert!(no(&|l| l[2] = account(state(10, 2))).contains("opened before"));
    assert!(no(&|l| l[2] = account(state(10, 0))).contains("no stage"));
    assert!(no(&|l| l[1]["labels"] = json!(2)).contains("breaks off"));
    assert!(no(&|l| l[1]["labels"] = json!(0)).contains("doesn't know"));
    assert!(no(&|l| l[1]["more"] = json!(1)).contains("isn't what the registry writes"));
    assert!(no(&|l| l[2]["now"] = json!(8)).contains("another hour"));
    assert!(no(&|l| l[2]["state"]["seq"] = json!(1)).contains("isn't what the registry writes"));
    assert!(no(&|l| _ = l[2]["state"].as_object_mut().unwrap().remove("epoch")).contains("isn't what the registry writes"));
    assert!(no(&|l| l[2]["state"]["coerce"] = json!(3)).contains("coercion mode"));
    let pending = |tier| json!({ "tier": tier, "who": "A", "nd": "d2", "left": 5, "rt": 0, "id": false, "gd": false, "esc": false, "hb": [] });
    assert!(no(&|l| l[2]["state"]["pending"] = pending(0)).contains("no tier"));
    assert!(run(&|l| l[2]["state"]["pending"] = pending(2)).is_ok());
    assert!(no(&|l| {
        let b = l[2]["state"]["bills"][0].clone();
        l[2]["state"]["bills"].as_array_mut().unwrap().push(b);
    })
    .contains("twice"));
    // only a tick says what devices a label has, and here none has yet
    assert!(no(&|l| _ = l[2].as_object_mut().unwrap().remove("facts")).contains("before saying what devices"));
    // once the replay has begun, another restatement is one it can't take
    assert!(no(&|l| l.insert(4, json!({ "k": "restate", "now": 10, "labels": 1 }))).contains("doesn't know"));
    assert!(no(&|l| l.insert(4, account(state(10, 1)))).contains("doesn't know"));
}

/// 2,100 labels that send nothing: a tree of two shards, all padding.
#[test]
fn a_tree_of_more_than_one_shard() {
    let f = file();
    let n = u64::from(f.padding.labels);
    let mut log: Vec<Entry> =
        (1..=n).map(|i| entry(i, json!({ "k": "enrol", "at": i, "now": 0, "label": format!("L{i}"), "vd": format!("d{i}"), "bills": {} }))).collect();
    log.push(entry(n + 1, json!({ "k": "stage", "at": n + 1, "now": 0, "bill": "b", "start": 0, "len": 1, "later": [] })));
    let facts: Value = (1..=n).map(|i| (format!("L{i}"), json!({ "oldKeyPC": false, "personDevs": [] }))).collect::<serde_json::Map<_, _>>().into();
    log.push(entry(n + 2, json!({ "k": "tick", "at": n + 2, "now": 0, "down": false, "facts": facts })));
    let mut i = scene(&f).2;
    i.delegation = None;
    (i.manifest, i.bill, i.log, i.published) = (1, "b".into(), log, vec![n + 2]);
    (i.ballots, i.leaves) = (vec![], vec![]);
    i.padding = (0..f.padding.labels).map(|x| [&[0; 28][..], &x.to_be_bytes()].concat().try_into().unwrap()).collect();
    let r = &journal(&selection(&i).unwrap())["received"];
    let want = &f.padding.received;
    assert_eq!(r, &json!({ "root": want.root, "shardBits": want.shard_bits, "leafCount": want.leaf_count }));
    assert_eq!(want.shard_bits, 1);
}

/// A stage that takes instructions and selects some parts, with an earlier proof to start from: its input and honest journal.
fn standing_scene(f: &common::File) -> (Input, Value) {
    let find = |hist: &History| {
        let s = hist.stages.iter().find(|s| {
            let of = |i: &Input| i.delegation.as_ref().map_or(0, |d| d.sets.iter().filter(|x| x.manifest == s.manifest).count());
            s.stage == 1 && s.standing.is_some() && s.result == "counted" && of(&hist.input(s, None)) >= 3
        })?;
        let mut i = hist.input(s, None);
        let j = journal(&selection(&i).unwrap());
        // with no instruction read, fewer are counted: some of them decide
        let d = i.delegation.as_mut().unwrap();
        d.parts.clear();
        let x = d.stage.as_mut().unwrap();
        x.padding = (0..s.received.leaf_count).map(|n| [&n.to_be_bytes()[..], &[7; 28]].concat().try_into().unwrap()).collect();
        x.leaves.clear();
        let without = journal(&selection(&i).unwrap());
        (without["count"] != j["count"]).then(|| (hist.input(s, None), j))
    };
    f.histories.iter().find_map(find).expect("a stage instructions decide")
}

#[test]
fn an_instruction_must_be_the_voters_own() {
    let (honest, _) = standing_scene(&file());
    let change = |f: &dyn Fn(&mut count_proof::selection::Delegation)| {
        let mut i = honest.clone();
        f(i.delegation.as_mut().unwrap());
        refused(&i)
    };
    let other = honest.delegation.as_ref().unwrap().sets.iter().map(|x| &x.label).find(|l| **l != honest.delegation.as_ref().unwrap().sets[0].label);
    let changes: [&dyn Fn(&mut count_proof::selection::Delegation); 8] = [
        &|d| d.sets[0].dseq += 1,
        &|d| d.sets[0].epoch += 1,
        &|d| d.sets[0].manifest += 1,
        &|d| d.sets[0].label.clone_from(other.unwrap()),
        &|d| d.sets[0].plan[0] ^= 1,
        &|d| d.sets[0].parts[0][0] ^= 1,
        &|d| d.sets[0].rule.follow.push(count_proof::standing::Follow { collective: "blues".into(), topics: None }),
        &|d| _ = d.sets[0].parts.pop(),
    ];
    for c in changes {
        assert!(change(c).contains("didn't sign"));
    }
    // a key of the prover's own
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let sign = |x: &mut count_proof::standing::SignedSet| {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let sig: Signature = key.sign(&x.said());
        (x.key, x.sig) = (key.verifying_key().to_encoded_point(false).as_bytes().to_vec(), sig.to_bytes().to_vec());
    };
    assert!(change(&|d| sign(&mut d.sets[0])).contains("never voted for its label"));
    assert!(change(&|d| d.parts.swap(0, 1)).contains("order of arrival"));
    assert!(change(&|d| d.parts.insert(0, d.parts[0])).contains("order of arrival"));
    assert!(change(&|d| d.parts[0].part = 99).contains("a part of no set"));
}

#[test]
fn what_the_record_says_of_a_stage_is_in_its_journal() {
    let (honest, was) = standing_scene(&file());
    let with = |f: &dyn Fn(&mut count_proof::standing::Public)| {
        let mut i = honest.clone();
        f(&mut i.delegation.as_mut().unwrap().stage.as_mut().unwrap().public);
        journal(&selection(&i).unwrap())
    };
    let changes: [&dyn Fn(&mut count_proof::standing::Public); 6] = [
        &|p| p.stances.clear(),
        &|p| p.topics.push("99".into()),
        &|p| p.choices.reverse(),
        &|p| p.plan[0] ^= 1,
        &|p| p.lock_at = "1999-01-01T00:00:00.000Z".into(),
        &|p| p.carriers.clear(),
    ];
    for c in changes {
        assert_ne!(with(c)["delegation"], was["delegation"]);
    }
    assert_ne!(with(&|p| p.stances.clear())["count"], was["count"]);
    assert_ne!(with(&|p| p.carriers.clear())["count"], was["count"]);
    // an instruction left out leaves its label's leaf without a chain, or the published root behind
    let mut i = honest.clone();
    let d = i.delegation.as_mut().unwrap();
    let gone = d.sets.iter().position(|x| x.manifest == honest.manifest).unwrap() as u32;
    d.parts.retain(|p| p.set != gone);
    assert!(selection(&i).map_or(true, |d| journal(&d)["delegations"] != was["delegations"]));
}

#[test]
fn instructions_go_on_from_proof_to_proof() {
    let f = file();
    let mut tried = 0;
    for hist in &f.histories {
        for (n, s) in hist.stages.iter().enumerate().filter(|(_, s)| s.stage == 1 && s.standing.is_some()) {
            let Some(e) =
                hist.stages[..n].iter().rev().find(|e| e.stage == 1 && e.closed < s.opened && e.parts.as_ref().is_some_and(|p| !p.is_empty()))
            else {
                continue;
            };
            let before = selection(&hist.input(e, None)).unwrap();
            let honest = hist.input(s, Some((e.closed, &before)));
            let was = journal(&selection(&honest).unwrap());
            assert_eq!(was["from"]["lanes"], journal(&before)["to"]["lanes"]);
            // left out, the journal says so; changed, it names another state; ignored, there is no proof
            let mut i = honest.clone();
            i.lanes = vec![];
            assert_eq!(journal(&selection(&i).unwrap())["from"]["lanes"], Value::Null);
            let mut i = honest.clone();
            let mid = i.lanes.len() / 2;
            i.lanes[mid] ^= 1;
            assert!(selection(&i).map_or(true, |d| journal(&d)["from"]["lanes"] != was["from"]["lanes"]));
            let mut i = honest.clone();
            i.delegation = None;
            assert!(refused(&i).contains("doesn't read them"));
            // one from before that state belongs in the proof that left it
            let mut i = honest.clone();
            i.delegation = hist.input(s, None).delegation;
            let parts = |i: &Input| i.delegation.as_ref().unwrap().parts.len();
            if parts(&i) > parts(&honest) {
                assert!(refused(&i).contains("before the starting state"));
                tried += 1;
            }
        }
    }
    assert!(tried >= 2, "only {tried} stages go on from instructions");
}
