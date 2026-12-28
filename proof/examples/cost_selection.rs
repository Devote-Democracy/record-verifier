//! `cost_selection <labels> <hours> <ballots> <file>`: an input for `count_prover steps selection`, with a made-up registry of that many
//! labels, one bill open for that many hours and one ballot from each of the first labels.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use count_proof::rlog::Entry;
use count_proof::selection::{selection, Cast, Input, Leaf};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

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
    for (i, k) in (0..).zip(&keys) {
        push(json!({ "k": "enrol", "now": 0, "label": name(i), "vd": device(k), "bills": {} }));
    }
    push(json!({ "k": "stage", "now": 0, "bill": "bill", "start": 0, "len": hours, "later": [] }));
    let mut facts: Map<String, Value> = (0..).zip(&keys).map(|(i, k)| (name(i), json!({ "oldKeyPC": false, "personDevs": [device(k)] }))).collect();
    for h in 0..hours {
        push(json!({ "k": "tick", "now": h, "down": false, "facts": std::mem::take(&mut facts) }));
    }
    let end = log.len() as u64;
    let mut cast: Vec<Cast> = (0..ballots)
        .map(|i| {
            let k = &keys[i as usize];
            let digest: [u8; 32] = Sha256::digest([9; 9].iter().copied().chain(i.to_be_bytes()).collect::<Vec<_>>()).into();
            let said = json!({ "ballot": hex::encode(digest), "epoch": 0, "label": name(i), "manifest": 1, "seq": 1 }).to_string();
            let sig: Signature = k.sign(&[b"devote-record/ballot-sig/v1\0", said.as_bytes()].concat());
            Cast { at: labels + 1, label: name(i), epoch: 0, seq: 1, digest, key: point(k), sig: sig.to_bytes().to_vec() }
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
