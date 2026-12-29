// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

mod decode;

use regex_lite::Regex;
use serde::{de, Deserialize, Deserializer};
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, BufRead, Write};
use std::sync::LazyLock;
use tlv_codec::DecodeError;

const PROTOCOL_VERSION: u64 = 2;
const FIXED: &str = "urn:opentlv:corpus:standard:fixed";
const MAX_INTEGER: u64 = (1 << 53) - 1;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    r#type: String,
    versions: Vec<u64>,
}

fn handshake(line: &str) -> Result<Value> {
    let hello: Hello = serde_json::from_str(line)?;
    let versions: BTreeSet<_> = hello.versions.iter().copied().collect();
    if hello.r#type != "hello"
        || versions.len() != hello.versions.len()
        || versions.iter().any(|v| !(1..=MAX_INTEGER).contains(v))
        || !versions.contains(&PROTOCOL_VERSION)
    {
        return Err("invalid hello or no common protocol version".into());
    }
    let pins: Value = serde_json::from_str(include_str!("../../../../pins.json"))?;
    let library = &pins["tlv_codec"];
    Ok(json!({
        "type":"handshake", "version":PROTOCOL_VERSION,
        "adapter":{"name":env!("CARGO_PKG_NAME"), "version":env!("CARGO_PKG_VERSION")},
        "implementation":{"name":"tlv-codec", "version":library["version"], "revision":library["revision"]},
        "standards":[{
            "ref":FIXED, "rules":"flat", "capabilities":[],
            "request":{"operation":"decode", "strictness":"strict", "view":"sequence"},
            "configurations":{"properties":{
                // A one-octet field reads the same in either byte order.
                "tag":{"anyOf":[
                    {"properties":{"width":{"const":1}}},
                    {"properties":{"width":{"enum":decode::TAG_WIDTHS}, "byte_order":{"const":"big-endian"}}}
                ]},
                "length":{"anyOf":[
                    {"properties":{"width":{"const":1}}},
                    {"properties":{"byte_order":{"const":"big-endian"}}}
                ]}
            }}
        }],
        "limits":{"complete":true, "known":[]}
    }))
}

#[derive(Deserialize)]
struct Correlation {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    r#type: String,
    id: String,
    #[serde(deserialize_with = "object")]
    standard: Standard,
    #[serde(deserialize_with = "object")]
    request: Selector,
    #[serde(borrow)]
    configuration: &'a RawValue,
    #[serde(borrow)]
    input: &'a RawValue,
}

// Serde also accepts positional arrays for structs. Protocol objects are named.
fn object<'a, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'a>,
    T: Deserialize<'a>,
{
    let raw = <&RawValue>::deserialize(deserializer)?;
    if !raw.get().starts_with('{') {
        return Err(de::Error::custom("expected object"));
    }
    serde_json::from_str(raw.get()).map_err(de::Error::custom)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Standard {
    r#ref: String,
    rules: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    operation: String,
    strictness: String,
    view: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "object")]
    tag: Field,
    #[serde(deserialize_with = "object")]
    length: Field,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    width: u8,
    byte_order: Order,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Order {
    BigEndian,
    LittleEndian,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    octets: String,
}

fn unsupported(cause: &str) -> Value {
    json!({"status":"unsupported", "cause":cause})
}

fn bad_request() -> Value {
    json!({"status":"bad-request", "detail":"Invalid protocol or Fixed domain member."})
}

fn observe(req: &Request) -> Result<Value> {
    static STANDARD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^urn:opentlv:corpus:standard:[a-z]+$").unwrap());
    static RULES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9]{0,15}$").unwrap());
    static KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$").unwrap());
    let selector = &req.request;
    if req.r#type != "request"
        || !STANDARD.is_match(&req.standard.r#ref)
        || !RULES.is_match(&req.standard.rules)
        || [&selector.operation, &selector.strictness, &selector.view]
            .iter()
            .any(|s| s.len() > 32 || !KEY.is_match(s))
        || !req.configuration.get().starts_with('{')
        || !req.input.get().starts_with('{')
    {
        return Ok(bad_request());
    }
    if req.standard.r#ref != FIXED || req.standard.rules != "flat" {
        return Ok(unsupported("standard"));
    }
    if selector.operation != "decode"
        || selector.strictness != "strict"
        || selector.view != "sequence"
    {
        return Ok(unsupported("request"));
    }
    let Ok(config) = serde_json::from_str::<Config>(req.configuration.get()) else {
        return Ok(bad_request());
    };
    let Ok(input) = serde_json::from_str::<Input>(req.input.get()) else {
        return Ok(bad_request());
    };
    if !(1..=8).contains(&config.tag.width)
        || !(1..=8).contains(&config.length.width)
        || input.octets.bytes().any(|c| c.is_ascii_uppercase())
    {
        return Ok(bad_request());
    }
    let Ok(bytes) = hex::decode(input.octets) else {
        return Ok(bad_request());
    };
    let big = |field: &Field| field.width == 1 || matches!(field.byte_order, Order::BigEndian);
    if !decode::TAG_WIDTHS.contains(&config.tag.width) || !big(&config.tag) || !big(&config.length)
    {
        return Ok(unsupported("configuration"));
    }
    let (reason, native_code, error) = match decode::decode(
        &bytes,
        config.tag.width,
        config.length.width,
    ) {
        Ok(elements) => {
            return Ok(
                json!({"status":"completed", "observation":{"outcome":"accept", "elements":elements}}),
            )
        }
        // The variant does not say whether the tag or the length is short.
        Err(error @ DecodeError::HeaderTruncated { .. }) => (
            Some("truncated.header"),
            "DecodeError::HeaderTruncated",
            error,
        ),
        Err(error @ DecodeError::ValueTruncated { .. }) => (
            Some("truncated.value"),
            "DecodeError::ValueTruncated",
            error,
        ),
        // TlvIter refuses a zero-length value. No Fixed reason describes that.
        Err(error @ DecodeError::EmptyValue { .. }) => (None, "DecodeError::EmptyValue", error),
        Err(error) => return Err(format!("unexpected tlv-codec decoder error: {error}").into()),
    };
    let mut observation = json!({"outcome":"reject"});
    if let Some(reason) = reason {
        observation["reason"] = json!(reason);
    }
    Ok(json!({
        "status":"completed", "observation":observation,
        "native_code":native_code, "detail":error.to_string()
    }))
}

fn response(line: &str) -> Result<Value> {
    static ID: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").unwrap());
    let parsed = serde_json::from_str::<Request>(line);
    let id = match &parsed {
        Ok(req) => req.id.clone(),
        Err(_) => serde_json::from_str::<Correlation>(line)?.id,
    };
    if !ID.is_match(&id) {
        return Err("invalid correlation ID".into());
    }
    let mut reply = match parsed {
        Ok(req) => observe(&req)?,
        Err(_) => bad_request(),
    };
    reply["type"] = json!("response");
    reply["id"] = json!(id);
    Ok(reply)
}

fn main() -> Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = String::new();
    let mut negotiated = false;
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return if negotiated {
                Ok(())
            } else {
                Err("missing hello".into())
            };
        }
        let record = line.strip_suffix('\n').ok_or("unterminated record")?;
        let record = record.strip_suffix('\r').unwrap_or(record);
        if record.contains('\r') || !record.trim_start_matches([' ', '\t']).starts_with('{') {
            return Err("expected a single JSON object".into());
        }
        let reply = if negotiated {
            response(record)?
        } else {
            handshake(record)?
        };
        serde_json::to_writer(&mut output, &reply)?;
        output.write_all(b"\n")?;
        output.flush()?;
        negotiated = true;
    }
}
