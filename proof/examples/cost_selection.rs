//! `cost_selection <labels> <hours> <ballots> <file> [<bills>]`: an input for `count_prover steps selection`, with a made-up registry of that many
//! labels, one bill open for that many hours and one ballot from each of the first labels. With `bills`, the log starts by restating
//! every account, each with that many bills.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use count_proof::rlog::Entry;
use count_proof::selection::{selection, Cast, Input, Leaf};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// An account that has a trusted phone and has moved once, as the registry restates it.
fn account(device: &str, bills: u64, hours: u64) -> Value {
    let nobody = json!({ "who": "none", "left": 0 });
    let bill = |n: u64| {
        let id = if n == 0 { "bill".into() } else { format!("https://bills.parliament.uk/bills/{}", 3900 + n) };
        let mut b = json!({ "id": id, "start": 1, "len": hours + n, "ex": 0, "stage": 1, "later": [], "rb": 0, "qkill": nobody, "snap": [] });
        for k in ["more", "waiting", "nores", "killed", "tko", "qkb", "hold"] {
            b[k] = json!(false);
        }
        b
    };
    let mut a = json!({ "vd": device, "epoch": 1, "pending": null, "acct": "A", "closeQ": nobody, "hrel": "none", "r9t": -1, "bills": (0..bills).map(bill).collect::<Vec<_>>() });
    (a["trusted"], a["approved"], a["apt"], a["pt"]) = (json!([device]), json!([device]), json!({ device: 0 }), json!({ device: 0 }));
    for k in ["selfSusp", "aGone", "closeDue", "hblk"] {
        a[k] = json!(false);
    }
    for k in ["rec90", "remLeft", "coerce", "hrT", "ct", "cdue"] {
        a[k] = json!(0);
    }
    for k in ["unbl", "rem", "kept", "apk"] {
        a[k] = json!([]);
    }
    a
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [labels, hours, ballots] = [0, 1, 2].map(|i| args[i].parse::<u64>().unwrap());
    let name = |i: u64| URL_SAFE_NO_PAD.encode(Sha256::digest(i.to_be_bytes()));
    let keys: Vec<SigningKey> = (1..=labels).map(|i| SigningKey::from_slice(&Sha256::digest(i.to_be_bytes())).unwrap()).collect();
    let point = |k: &SigningKey| k.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    let device = |k: &SigningKey| URL_SAFE_NO_PAD.encode(Sha256::digest([&spki[..], &point(k)].concat()));
    let mut log = vec![];
    let mut push = |mut v: Value| {
        let at = log.len() as u64 + 1;
        v["at"] = at.into();
        let mut plain = [vec![7; 32], v.to_string().into_bytes()].concat();
        plain.resize(plain.len().div_ceil(512) * 512, b' ');
        log.push(Entry::Committed { at, plain, sealed: [0; 32] });
    };
    let bills: Option<u64> = args.get(4).map(|x| x.parse().unwrap());
    let facts = |k: &SigningKey| json!({ "oldKeyPC": false, "personDevs": [device(k)] });
    let mut changed = Map::new();
    if let Some(bills) = bills {
        push(json!({ "k": "restate", "now": 0, "labels": labels }));
        for (i, k) in (0..).zip(&keys) {
            push(json!({ "k": "account", "now": 0, "label": name(i), "state": account(&device(k), bills, hours), "facts": facts(k) }));
        }
    } else {
        for (i, k) in (0..).zip(&keys) {
            push(json!({ "k": "enrol", "now": 0, "label": name(i), "vd": device(k), "bills": {} }));
        }
        push(json!({ "k": "stage", "now": 0, "bill": "bill", "start": 1, "len": hours, "later": [] }));
        changed = (0..).zip(&keys).map(|(i, k)| (name(i), facts(k))).collect();
    }
    for h in 0..=hours {
        push(json!({ "k": "tick", "now": h, "down": false, "facts": std::mem::take(&mut changed) }));
    }
    let end = log.len() as u64;
    let epoch = u32::from(bills.is_some());
    let mut cast: Vec<Cast> = (0..ballots)
        .map(|i| {
            let k = &keys[i as usize];
            let digest: [u8; 32] = Sha256::digest([9; 9].iter().copied().chain(i.to_be_bytes()).collect::<Vec<_>>()).into();
            let said = json!({ "ballot": hex::encode(digest), "epoch": epoch, "label": name(i), "manifest": 1, "seq": 1 }).to_string();
            let sig: Signature = k.sign(&[b"devote-record/ballot-sig/v1\0", said.as_bytes()].concat());
            Cast { at: labels + 1 + u64::from(bills.is_none()), label: name(i), epoch, seq: 1, digest, key: point(k), sig: sig.to_bytes().to_vec() }
        })
        .collect();
    cast.sort_by_key(|x| x.digest);
    let mut beacon = [0; 32];
    beacon[31] = 23;
    let input = Input {
        manifest: 1,
        bill: "bill".into(),
        beacon,
        salt: [1; 32],
        accounts: vec![],
        restated: bills.map(|_| (0, [0; 32])),
        carried: vec![],
        log,
        published: vec![end],
        leaves: cast.iter().map(|x| Leaf { label: x.label.clone(), chain_key: Sha256::digest(&x.label).into(), sealed: vec![0; 80] }).collect(),
        ballots: cast,
        padding: (ballots..labels).map(|i| Sha256::digest(i.to_le_bytes()).into()).collect(),
        lanes: vec![],
        delegation: None,
    };
    println!("{}", String::from_utf8(selection(&input).unwrap().journal).unwrap());
    std::fs::write(&args[3], postcard::to_stdvec(&input).unwrap()).unwrap();
}
