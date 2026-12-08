//! aeos-verify: verify AE-OS action records offline.

use aeos_verify::canon::{hex, json_digest, unhex};
use aeos_verify::{
    verify_action_record_detail, verify_consistency_doc, verify_log_kept, Checkpoint, LogFiles,
    SignatureState,
};
use serde_json::Value as Json;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
aeos-verify: verify AE-OS action records offline

Usage:
  aeos-verify action-record FILE --public-key KEY  verify one action record (old name: receipt)
  aeos-verify consistency FILE --public-key KEY    check that an audit trail only grew
  aeos-verify log DIR --public-key KEY [--kept-checkpoint FILE]...
                                                   recompute and check a whole audit trail
  aeos-verify digest FILE                          SHA-256 of a JSON file's canonical form

KEY is the audit trail's Ed25519 public key as hex, a file holding the hex, or a log.json file.
Take the key from a source you trust, not from the evidence under review.

--kept-checkpoint FILE is a checkpoint you kept from outside the trail: a checkpoint, action
record, consistency proof, witness state file or checkpoints.jsonl from an earlier audit. The
trail must reach and match it, which catches records cut from its end. Repeatable.

Exit status: 0 valid, 1 invalid, 2 usage or input error.";

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn read_json(path: &str) -> Result<Json, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{path} is not JSON: {e}"))
}

/// Accept a hex key, a file holding one, or a log.json file.
fn public_key(value: &str) -> Result<Vec<u8>, String> {
    let text = if Path::new(value).is_file() {
        read(value)?
    } else {
        value.to_string()
    };
    let text = text.trim();
    let hex_key = if text.starts_with('{') {
        let d: Json = serde_json::from_str(text).map_err(|e| format!("{value}: {e}"))?;
        d.get("public_key")
            .and_then(Json::as_str)
            .ok_or("log.json has no public_key")?
            .to_string()
    } else {
        text.to_string()
    };
    let key = unhex(&hex_key).map_err(|_| "public key must be hex".to_string())?;
    if key.len() != 32 {
        return Err("an Ed25519 public key is 32 bytes (64 hex digits)".into());
    }
    Ok(key)
}

/// The checkpoints a kept file holds (the same file kinds `aeos verify --kept-checkpoint` reads).
fn kept_checkpoints(path: &str) -> Result<Vec<Checkpoint>, String> {
    let text = read(path)?;
    let docs: Vec<Json> = match serde_json::from_str::<Json>(&text) {
        Ok(d) => vec![d],
        Err(_) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(|e| format!("{path} is not JSON: {e}")))
            .collect::<Result<_, _>>()?,
    };
    let parse = |d: &Json| Checkpoint::from_json(d).map_err(|e| format!("{path}: {e}"));
    let mut out = Vec::new();
    for d in &docs {
        let Some(map) = d.as_object() else {
            return Err(format!("{path}: not a checkpoint"));
        };
        if map.contains_key("sig") && map.contains_key("root") {
            out.push(parse(d)?);
        } else if map.get("checkpoint").is_some_and(Json::is_object) {
            out.push(parse(&d["checkpoint"])?);
        } else if map.get("old").is_some_and(Json::is_object)
            && map.get("new").is_some_and(Json::is_object)
        {
            out.push(parse(&d["old"])?);
            out.push(parse(&d["new"])?);
        } else {
            let held: Vec<&Json> = map
                .values()
                .filter_map(|v| v.get("checkpoint").filter(|c| c.is_object()))
                .collect();
            if held.is_empty() {
                return Err(format!("{path}: holds no checkpoint"));
            }
            for c in held {
                out.push(parse(c)?);
            }
        }
    }
    Ok(out)
}

fn report(problems: &[String], ok_message: String) -> ExitCode {
    if problems.is_empty() {
        println!("VALID: {ok_message}");
        return ExitCode::SUCCESS;
    }
    println!("INVALID");
    for p in problems {
        println!("  - {p}");
    }
    ExitCode::from(1)
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let mut positional = Vec::new();
    let mut key = None;
    let mut kept = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "--version" => {
                println!("aeos-verify {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "--public-key" => key = Some(it.next().ok_or("--public-key needs a value")?.clone()),
            s if s.starts_with("--public-key=") => {
                key = Some(s["--public-key=".len()..].to_string())
            }
            "--kept-checkpoint" => {
                kept.push(it.next().ok_or("--kept-checkpoint needs a value")?.clone())
            }
            s if s.starts_with("--kept-checkpoint=") => {
                kept.push(s["--kept-checkpoint=".len()..].to_string())
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => positional.push(s.to_string()),
        }
    }
    let [cmd, target] = positional.as_slice() else {
        return Err("expected a command and one file or directory".into());
    };
    if cmd == "digest" {
        let digest = json_digest(&read_json(target)?).map_err(|e| e.to_string())?;
        println!("{}", hex(&digest));
        return Ok(ExitCode::SUCCESS);
    }
    let key = public_key(&key.ok_or("--public-key is required")?)?;
    match cmd.as_str() {
        "action-record" | "receipt" => {
            let doc = read_json(target)?;
            let (problems, state) = verify_action_record_detail(&doc, &key);
            let how = match state {
                SignatureState::IssuerSigned => {
                    "signed by its issuer and sealed in the audit trail"
                }
                SignatureState::LogSignedOnly => {
                    "log-signed only: it carries no issuer signature, only the audit trail's \
                     checkpoint vouches for it"
                }
            };
            let ok = format!(
                "action record {} ({}) is verified ({how}): it is in audit trail {} at \
                 checkpoint size {}",
                doc["index"],
                doc["cid"].as_str().unwrap_or("?"),
                doc["log_id"].as_str().unwrap_or("?"),
                doc["checkpoint"]["size"]
            );
            Ok(report(&problems, ok))
        }
        "consistency" => {
            let doc = read_json(target)?;
            let ok = format!(
                "checkpoint size {} extends checkpoint size {}",
                doc["new"]["size"], doc["old"]["size"]
            );
            Ok(report(&verify_consistency_doc(&doc, &key), ok))
        }
        "log" => {
            let dir = Path::new(target);
            let file = |name: &str| read(&dir.join(name).to_string_lossy());
            let (log_json, records, checkpoints) = (
                file("log.json")?,
                file("records.jsonl")?,
                file("checkpoints.jsonl")?,
            );
            let pending = std::fs::read_to_string(dir.join(".pending")).ok();
            let mut kept_cps = Vec::new();
            for f in &kept {
                kept_cps.extend(kept_checkpoints(f)?);
            }
            let rep = verify_log_kept(
                &LogFiles {
                    log_json: &log_json,
                    records: &records,
                    checkpoints: &checkpoints,
                    pending: pending.as_deref(),
                },
                &key,
                &kept_cps,
            );
            let unsigned = rep.records - rep.issuer_signed.min(rep.records);
            let note = if unsigned > 0 && rep.issuer_signed != rep.records {
                format!(", {unsigned} of them log-signed only (no issuer signature)")
            } else {
                String::new()
            };
            let ok = format!(
                "{} records{note} and {} signed checkpoints in {}",
                rep.records, rep.checkpoints, rep.log_id
            );
            Ok(report(&rep.problems, ok))
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aeos-verify: {e}\n\nRun aeos-verify --help for usage.");
            ExitCode::from(2)
        }
    }
}
