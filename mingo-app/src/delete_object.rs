//! `mingo delete-object` — the chain admin deletes one object.
//!
//! For junk the ordinary rules let in before a policy was tightened: the
//! object's owner may hold no `delete` grant there, but the root policy grants
//! `delete` on `/**` to admin. Shows the object first; dry-run by default,
//! `--execute` submits.

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::seed::{load_signing_key_file, signed_delete};

pub struct DeleteObjectArgs {
    pub path: String,
    pub id: String,
    pub daemon: String,
    pub repo: String,
    pub sys_key_file: String,
    pub execute: bool,
}

fn expand_tilde(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => format!("{}/{}", std::env::var("HOME").unwrap_or_default(), rest),
        None => path.to_string(),
    }
}

pub fn run(args: &DeleteObjectArgs) -> Result<()> {
    let daemon = args.daemon.trim_end_matches('/');
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("building HTTP client")?;
    let resp = client
        .get(format!("{daemon}/v1/object"))
        .query(&[("path", args.path.as_str()), ("id", args.id.as_str()), ("repo", args.repo.as_str())])
        .send()
        .context("fetching the object")?;
    if resp.status().as_u16() == 404 {
        println!("{}{} is not on {} — nothing to delete.", args.path, args.id, args.repo);
        return Ok(());
    }
    let obj: Value = resp.error_for_status()?.json().context("parsing the object")?;
    println!("{}{} on {}", args.path, args.id, args.repo);
    for k in ["creator", "owner_ref", "block", "confirmed", "payload_text"] {
        println!("  {k:<12} {}", obj.get(k).unwrap_or(&Value::Null));
    }
    if !args.execute {
        println!("\nDry run — nothing submitted. Re-run with --execute to delete it.");
        return Ok(());
    }
    let sys_key = load_signing_key_file(&expand_tilde(&args.sys_key_file))
        .with_context(|| format!("loading admin key {}", args.sys_key_file))?;
    let resp = client
        .post(format!("{daemon}/v1/submit"))
        .query(&[("repo", args.repo.as_str())])
        .header("Content-Type", "application/octet-stream")
        .body(signed_delete(&sys_key, &args.path, &args.id))
        .send()
        .context("submitting the delete")?;
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    if !status.is_success() {
        bail!("submit failed: HTTP {status}: {body}");
    }
    println!("\n✓ delete submitted, signed by the admin key\n  {body}");
    Ok(())
}
