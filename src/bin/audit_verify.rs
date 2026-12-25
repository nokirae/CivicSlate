use std::env;
use std::fs;
use std::process::ExitCode;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use civic_slate::crypto::merkle::{
    compute_root_from_leaf_hashes_hex, snapshot_signing_payload, verify_proof_local, AuditProofV1,
    CanonicalBallotLeaf,
};

const DEFAULT_SNAPSHOT_PUBKEY_HEX: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

fn print_usage() {
    eprintln!(
        "Usage: audit_verify <proof.json> [--ballot <canonical_ballot.json>] [--pubkey-hex <hex>]\n       audit_verify --snapshot <snapshot.json> [--pubkey-hex <hex>]"
    );
}

fn extract_leaf_hashes_hex(v: &serde_json::Value) -> Result<Option<Vec<String>>, String> {
    for key in ["leaves", "ballot_leaves", "leaf_hashes_hex"] {
        let Some(arr) = v.get(key) else {
            continue;
        };
        let list = arr
            .as_array()
            .ok_or_else(|| format!("field '{key}' must be a JSON array"))?;

        let mut out = Vec::with_capacity(list.len());
        for item in list {
            if let Some(hex_str) = item.as_str() {
                out.push(hex_str.trim().to_ascii_lowercase());
                continue;
            }
            if let Some(obj) = item.as_object() {
                if let Some(h) = obj
                    .get("leaf_hash_hex")
                    .or_else(|| obj.get("hash_hex"))
                    .and_then(|x| x.as_str())
                {
                    out.push(h.trim().to_ascii_lowercase());
                    continue;
                }
                let leaf: CanonicalBallotLeaf = serde_json::from_value(item.clone())
                    .map_err(|e| format!("invalid CanonicalBallotLeaf in '{key}': {e}"))?;
                out.push(leaf.leaf_hash_hex());
                continue;
            }
            return Err(format!("unsupported element inside '{key}'"));
        }
        return Ok(Some(out));
    }
    Ok(None)
}

fn verify_snapshot_json(
    path: &str,
    pubkey_hex: Option<&str>,
    require_leaves: bool,
) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read snapshot: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid snapshot JSON: {e}"))?;

    let snapshot_date = v["snapshot_date"]
        .as_str()
        .ok_or_else(|| "missing snapshot_date".to_string())?;
    let prev_hash = v["prev_snapshot_hash_hex"]
        .as_str()
        .ok_or_else(|| "missing prev_snapshot_hash_hex".to_string())?;
    let merkle_root = v["merkle_root_hex"]
        .as_str()
        .ok_or_else(|| "missing merkle_root_hex".to_string())?;
    let sig_hex = v["signature_hex"]
        .as_str()
        .ok_or_else(|| "missing signature_hex".to_string())?;

    let key_hex = pubkey_hex.unwrap_or(DEFAULT_SNAPSHOT_PUBKEY_HEX);
    let pub_bytes = hex::decode(key_hex.trim()).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "pubkey must be exactly 32 bytes".to_string())?;
    let verifying_key =
        VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;

    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| format!("invalid signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be exactly 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let payload = snapshot_signing_payload(snapshot_date, prev_hash, merkle_root);
    verifying_key
        .verify(&payload, &signature)
        .map_err(|e| format!("Ed25519 snapshot signature verification failed: {e}"))?;

    match extract_leaf_hashes_hex(&v)? {
        Some(leaf_hashes) => {
            if let Some(expected_count) = v.get("ballot_count").and_then(|x| x.as_u64()) {
                if expected_count as usize != leaf_hashes.len() {
                    return Err(format!(
                        "ballot_count mismatch: bundle={}, leaves={}",
                        expected_count,
                        leaf_hashes.len()
                    ));
                }
            }
            let computed_root = compute_root_from_leaf_hashes_hex(&leaf_hashes)
                .map_err(|e| format!("merkle root calculation failed: {e}"))?;
            if computed_root != merkle_root.trim().to_ascii_lowercase() {
                return Err(format!(
                    "merkle_root_hex mismatch: bundle={}, computed={}",
                    merkle_root, computed_root
                ));
            }
            Ok(format!(
                "OK: snapshot signature + merkle_root verified ({} leaves)",
                leaf_hashes.len()
            ))
        }
        None if require_leaves => Err("snapshot has no leaves array to verify merkle_root_hex".to_string()),
        None => Ok(
            "OK: snapshot signature verified (WARN: no leaves array in bundle, merkle_root not recomputed)"
                .to_string(),
        ),
    }
}

fn verify_ed25519_signature(proof: &AuditProofV1, pubkey_hex: &str) -> Result<(), String> {
    let pub_bytes = hex::decode(pubkey_hex.trim()).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    let pub_arr: [u8; 32] = pub_bytes
    .try_into()
    .map_err(|_| "pubkey must be exactly 32 bytes".to_string())?;
    let verifying_key =
    VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;

    let sig_bytes =
    hex::decode(proof.signature_hex.trim()).map_err(|e| format!("invalid signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| "signature must be exactly 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let payload = snapshot_signing_payload(
        &proof.snapshot_date,
        &proof.prev_snapshot_hash_hex,
        &proof.merkle_root_hex,
    );

    verifying_key
    .verify(&payload, &signature)
    .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        print_usage();
        return ExitCode::from(2);
    };

    if first == "-h" || first == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut snapshot_path: Option<String> = None;
    let mut proof_path: Option<String> = None;
    let mut ballot_path: Option<String> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut require_leaves = false;

    if first == "--snapshot" {
        let Some(path) = args.next() else {
            eprintln!("Error: --snapshot requires a file path");
            return ExitCode::from(2);
        };
        snapshot_path = Some(path);
    } else {
        proof_path = Some(first);
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--snapshot" => {
                let Some(path) = args.next() else {
                    eprintln!("Error: --snapshot requires a file path");
                    return ExitCode::from(2);
                };
                snapshot_path = Some(path);
            }
            "--ballot" => {
                let Some(path) = args.next() else {
                    eprintln!("Error: --ballot requires a file path");
                    return ExitCode::from(2);
                };
                ballot_path = Some(path);
            }
            "--pubkey-hex" => {
                let Some(key) = args.next() else {
                    eprintln!("Error: --pubkey-hex requires a hex string");
                    return ExitCode::from(2);
                };
                pubkey_hex = Some(key);
            }
            "--require-leaves" => {
                require_leaves = true;
            }
            other => {
                eprintln!("Error: unknown argument '{other}'");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    if let Some(snap) = snapshot_path {
        match verify_snapshot_json(&snap, pubkey_hex.as_deref(), require_leaves) {
            Ok(msg) => {
                println!("{msg} ({snap})");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let proof_path = proof_path.expect("proof_path checked");

    let proof_raw = match fs::read_to_string(&proof_path) {
        Ok(content) => content,
        Err(err) => {
            eprintln!("FAIL: cannot read proof file '{proof_path}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let proof: AuditProofV1 = match serde_json::from_str(&proof_raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("FAIL: invalid proof JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let expected_leaf: Option<CanonicalBallotLeaf> = if let Some(path) = ballot_path {
        let ballot_raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                eprintln!("FAIL: cannot read ballot file '{path}': {err}");
                return ExitCode::FAILURE;
            }
        };
        match serde_json::from_str(&ballot_raw) {
            Ok(leaf) => Some(leaf),
            Err(err) => {
                eprintln!("FAIL: invalid canonical ballot JSON: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    if let Err(err) = verify_proof_local(&proof, expected_leaf.as_ref()) {
        eprintln!("FAIL: {err}");
        return ExitCode::FAILURE;
    }

    let mut sig_status = "skipped";
    if let Some(ref key_hex) = pubkey_hex {
        if let Err(err) = verify_ed25519_signature(&proof, key_hex) {
            eprintln!("FAIL: {err}");
            return ExitCode::FAILURE;
        }
        sig_status = "valid (Ed25519)";
    }

    println!("OK: Merkle proof valid");
    println!("  version:      {}", proof.version);
    println!("  snapshot:     {}", proof.snapshot_date);
    println!("  prev_hash:    {}", proof.prev_snapshot_hash_hex);
    println!("  merkle_root:  {}", proof.merkle_root_hex);
    println!("  signer_key:   {}", proof.signer_key_id);
    println!("  siblings:     {}", proof.siblings.len());
    println!("  signature:    {sig_status}");
    if expected_leaf.is_some() {
        println!("  leaf_check:   matched canonical ballot");
    }

    ExitCode::SUCCESS
}
