//! Canonical JSON (RFC 8785) for the values the statements write: strings, whole numbers, one fraction, arrays and objects.

use std::collections::BTreeMap;

pub enum Json {
    Null,
    Str(String),
    Num(u64),
    /// A number as its canonical text, for a value taken from canonical JSON.
    Raw(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<Key, Json>),
}

/// Members sort by UTF-16 code units, which isn't the order of UTF-8 bytes.
#[derive(PartialEq, Eq)]
pub struct Key(pub String);
impl Ord for Key {
    fn cmp(&self, o: &Self) -> core::cmp::Ordering {
        self.0.encode_utf16().cmp(o.0.encode_utf16())
    }
}
impl PartialOrd for Key {
    fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

pub fn s(x: impl Into<String>) -> Json {
    Json::Str(x.into())
}
pub fn n(x: usize) -> Json {
    Json::Num(x as u64)
}
pub fn arr(items: impl IntoIterator<Item = Json>) -> Json {
    Json::Arr(items.into_iter().collect())
}
pub fn obj<K: Into<String>>(members: impl IntoIterator<Item = (K, Json)>) -> Json {
    Json::Obj(members.into_iter().map(|(k, v)| (Key(k.into()), v)).collect())
}

impl Json {
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write(&mut out);
        out.into_bytes()
    }
    fn write(&self, out: &mut String) {
        match self {
            // serde_json escapes strings as ECMAScript's JSON.stringify does, which is what RFC 8785 asks for
            Json::Str(x) => out.push_str(&serde_json::to_string(x).expect("a string always serialises")),
            Json::Null => out.push_str("null"),
            Json::Num(x) => out.push_str(&x.to_string()),
            Json::Raw(x) => out.push_str(x),
            Json::Arr(xs) => {
                out.push('[');
                for (i, x) in xs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    x.write(out);
                }
                out.push(']');
            }
            Json::Obj(m) => {
                out.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    Json::Str(k.0.clone()).write(out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}
