// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

//! `resident`: one JSON job per stdin line, one JSON reply per stdout line.

use eyre::{bail, eyre, Result, WrapErr};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufRead, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
pub enum SetupVk {
    File(PathBuf),
    Limbs([u64; 4]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Job {
    Leaf {
        input: PathBuf,
        out: PathBuf,
        elf: Option<PathBuf>,
    },
    Fold {
        a: PathBuf,
        b: PathBuf,
        out: PathBuf,
    },
    Wrap {
        input: PathBuf,
        out: PathBuf,
    },
    Verify {
        proof: PathBuf,
        setup_vk: Option<SetupVk>,
        pilfflonk_vk: Option<PathBuf>,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    pub prove_ms: Option<u64>,
    pub steps: Option<u64>,
}

fn path(j: &Value, key: &str) -> Result<PathBuf> {
    match j.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Ok(PathBuf::from(s)),
        _ => bail!("field {key:?} must be a non-empty string"),
    }
}

fn opt_path(j: &Value, key: &str) -> Result<Option<PathBuf>> {
    match j.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => path(j, key).map(Some),
    }
}

/// Ops: leaf{input,out,elf?}, fold{a,b,out}, wrap{in,out}, verify{proof,setupVk,pilfflonkVk}.
pub fn parse_job(line: &str) -> Result<Job> {
    let j: Value = serde_json::from_str(line).map_err(|e| eyre!("job is not JSON: {e}"))?;
    if !j.is_object() {
        bail!("job is not a JSON object");
    }
    let op = j
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| eyre!("job lacks \"op\""))?;
    let allowed: &[&str] = match op {
        "leaf" => &["op", "input", "out", "elf"],
        "fold" => &["op", "a", "b", "out"],
        "wrap" => &["op", "in", "out"],
        "verify" => &["op", "proof", "setupVk", "pilfflonkVk"],
        _ => bail!("unknown op {op:?}"),
    };
    if let Some(k) = j
        .as_object()
        .unwrap()
        .keys()
        .find(|k| !allowed.contains(&k.as_str()))
    {
        bail!("unknown field {k:?} for op {op}");
    }
    Ok(match op {
        "leaf" => Job::Leaf {
            input: path(&j, "input")?,
            out: path(&j, "out")?,
            elf: opt_path(&j, "elf")?,
        },
        "fold" => Job::Fold {
            a: path(&j, "a")?,
            b: path(&j, "b")?,
            out: path(&j, "out")?,
        },
        "wrap" => Job::Wrap {
            input: path(&j, "in")?,
            out: path(&j, "out")?,
        },
        _ => {
            let setup_vk = match j.get("setupVk") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.is_empty() => Some(SetupVk::File(PathBuf::from(s))),
                Some(Value::Array(a)) => {
                    let l: Vec<u64> = a.iter().filter_map(Value::as_u64).collect();
                    let l: [u64; 4] = l
                        .try_into()
                        .ok()
                        .filter(|_| a.len() == 4)
                        .ok_or_else(|| eyre!("setupVk array must hold 4 u64"))?;
                    Some(SetupVk::Limbs(l))
                }
                Some(_) => bail!("setupVk must be null, a path or 4 u64"),
            };
            Job::Verify {
                proof: path(&j, "proof")?,
                setup_vk,
                pilfflonk_vk: opt_path(&j, "pilfflonkVk")?,
            }
        }
    })
}

/// Longest job line accepted, newline excluded.
pub const MAX_LINE: usize = 1 << 20;

/// zisk-sdk version from Cargo.lock (build.rs).
pub const ZISK_SDK_VERSION: &str = env!("Z6M_ZISK_SDK_VERSION");

pub fn ready_line(ms: u128) -> String {
    json!({
        "ready": true,
        "ms": u64::try_from(ms).unwrap_or(u64::MAX),
        "zisk": ZISK_SDK_VERSION,
    })
    .to_string()
}

extern "C" {
    fn dup2(old: std::os::raw::c_int, new: std::os::raw::c_int) -> std::os::raw::c_int;
}

/// Moves the protocol fds off 0 and 1.
pub fn take_stdio() -> Result<(File, File)> {
    std::io::stdout().flush()?;
    let input = std::io::stdin().as_fd().try_clone_to_owned()?;
    let proto = std::io::stdout().as_fd().try_clone_to_owned()?;
    let null = File::open("/dev/null")?;
    // SAFETY: plain dup2 onto fds 1 and 0.
    if unsafe { dup2(2, 1) } < 0 {
        return Err(std::io::Error::last_os_error()).wrap_err("dup2(2, 1)");
    }
    // SAFETY: as above.
    if unsafe { dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(std::io::Error::last_os_error()).wrap_err("dup2(/dev/null, 0)");
    }
    Ok((File::from(input), File::from(proto)))
}

/// Next line without its newline; Err names a line over MAX_LINE (already skipped) or not UTF-8.
fn next_line<R: BufRead>(
    input: &mut R,
) -> std::io::Result<Option<std::result::Result<String, String>>> {
    let mut buf = Vec::new();
    let mut over = false;
    let mut any = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (chunk.len(), false),
        };
        if !over {
            if buf.len() + take > MAX_LINE {
                over = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        input.consume(take + usize::from(done));
        if done {
            break;
        }
    }
    if !any {
        return Ok(None);
    }
    Ok(Some(if over {
        Err(format!("line too long (over {MAX_LINE} bytes)"))
    } else {
        String::from_utf8(buf).map_err(|_| "line is not valid UTF-8".to_string())
    }))
}

/// `{ok, ms, proveMs, steps, error}`.
pub fn reply(result: &Result<Done>, ms: u128) -> String {
    let (ok, done, error) = match result {
        Ok(d) => (true, Some(d), Value::Null),
        Err(e) => (false, None, Value::String(format!("{e:#}"))),
    };
    json!({
        "ok": ok,
        "ms": u64::try_from(ms).unwrap_or(u64::MAX),
        "proveMs": done.and_then(|d| d.prove_ms),
        "steps": done.and_then(|d| d.steps),
        "error": error,
    })
    .to_string()
}

/// Runs jobs until EOF; a bad line or failed job gives ok:false and the loop goes on.
pub fn serve<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    mut run: impl FnMut(&Job) -> Result<Done>,
) -> Result<()> {
    while let Some(line) = next_line(&mut input)? {
        let t = Instant::now();
        let result = match line {
            Err(e) => Err(eyre!(e)),
            Ok(l) if l.trim().is_empty() => continue,
            Ok(l) => parse_job(l.trim()).and_then(|job| run(&job)),
        };
        if let Err(e) = &result {
            eprintln!("resident: job failed: {e:#}");
        }
        writeln!(output, "{}", reply(&result, t.elapsed().as_millis()))?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_op() {
        assert_eq!(
            parse_job(r#"{"op":"leaf","input":"i.bin","out":"o.proof"}"#).unwrap(),
            Job::Leaf {
                input: "i.bin".into(),
                out: "o.proof".into(),
                elf: None
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"leaf","input":"i","out":"o","elf":"eez.elf"}"#).unwrap(),
            Job::Leaf {
                input: "i".into(),
                out: "o".into(),
                elf: Some("eez.elf".into())
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"fold","a":"a","b":"b","out":"o"}"#).unwrap(),
            Job::Fold {
                a: "a".into(),
                b: "b".into(),
                out: "o".into()
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"wrap","in":"p","out":"s"}"#).unwrap(),
            Job::Wrap {
                input: "p".into(),
                out: "s".into()
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"verify","proof":"p","setupVk":null,"pilfflonkVk":null}"#).unwrap(),
            Job::Verify {
                proof: "p".into(),
                setup_vk: None,
                pilfflonk_vk: None
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"verify","proof":"p","setupVk":"r.json","pilfflonkVk":"k.json"}"#)
                .unwrap(),
            Job::Verify {
                proof: "p".into(),
                setup_vk: Some(SetupVk::File("r.json".into())),
                pilfflonk_vk: Some("k.json".into())
            }
        );
        assert_eq!(
            parse_job(r#"{"op":"verify","proof":"p","setupVk":[1,2,3,18446744073709551615]}"#)
                .unwrap(),
            Job::Verify {
                proof: "p".into(),
                setup_vk: Some(SetupVk::Limbs([1, 2, 3, u64::MAX])),
                pilfflonk_vk: None
            }
        );
    }

    #[test]
    fn rejects_bad_lines() {
        for (line, want) in [
            ("not json", "not JSON"),
            ("[1]", "not a JSON object"),
            (r#"{"input":"i"}"#, "lacks \"op\""),
            (r#"{"op":"prove"}"#, "unknown op"),
            (r#"{"op":"leaf","input":"i"}"#, "\"out\""),
            (r#"{"op":"leaf","input":"","out":"o"}"#, "\"input\""),
            (
                r#"{"op":"leaf","input":"i","out":"o","gpu":1}"#,
                "unknown field",
            ),
            (r#"{"op":"wrap","input":"p","out":"s"}"#, "unknown field"),
            (r#"{"op":"leaf","input":"i","out":"o","elf":""}"#, "\"elf\""),
            (r#"{"op":"verify","proof":"p","setupVk":[1,2,3]}"#, "4 u64"),
            (
                r#"{"op":"verify","proof":"p","setupVk":[1,2,3,-4]}"#,
                "4 u64",
            ),
            (r#"{"op":"verify","proof":"p","setupVk":7}"#, "setupVk"),
            (
                r#"{"op":"verify","proof":"p","pilfflonkVk":3}"#,
                "pilfflonkVk",
            ),
        ] {
            let e = parse_job(line).unwrap_err().to_string();
            assert!(e.contains(want), "{line}: {e}");
        }
    }

    #[test]
    fn serve_replies_per_line_and_continues() {
        let input = concat!(
            "{\"op\":\"leaf\",\"input\":\"i\",\"out\":\"o\"}\n",
            "\n",
            "garbage\n",
            "{\"op\":\"wrap\",\"in\":\"p\",\"out\":\"s\"}\n",
            "{\"op\":\"fold\",\"a\":\"a\",\"b\":\"b\",\"out\":\"o\"}",
        );
        let mut out = Vec::new();
        let mut seen = Vec::new();
        serve(input.as_bytes(), &mut out, |job| {
            seen.push(format!("{job:?}"));
            match job {
                Job::Leaf { .. } => Ok(Done {
                    prove_ms: Some(7),
                    steps: Some(14),
                }),
                Job::Wrap { .. } => bail!("wrap broke"),
                _ => Ok(Done::default()),
            }
        })
        .unwrap();
        assert_eq!(seen.len(), 3);
        let replies: Vec<Value> = std::str::from_utf8(&out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 4);
        assert_eq!(replies[0]["ok"], true);
        assert_eq!(replies[0]["proveMs"], 7);
        assert_eq!(replies[0]["steps"], 14);
        assert_eq!(replies[0]["error"], Value::Null);
        assert_eq!(replies[1]["ok"], false);
        assert!(replies[1]["error"].as_str().unwrap().contains("not JSON"));
        assert_eq!(replies[1]["proveMs"], Value::Null);
        assert_eq!(replies[2]["ok"], false);
        assert_eq!(replies[2]["error"], "wrap broke");
        assert_eq!(replies[3]["ok"], true);
        assert_eq!(replies[3]["steps"], Value::Null);
        for r in &replies {
            assert!(r["ms"].is_u64());
        }
    }

    #[test]
    fn long_and_non_utf8_lines_do_not_stop_the_loop() {
        let mut input = vec![b'x'; MAX_LINE + 10];
        input.push(b'\n');
        input.extend_from_slice(b"{\"op\":\"leaf\",\"input\":\"i\xff\",\"out\":\"o\"}\n");
        input.extend_from_slice(b"{\"op\":\"wrap\",\"in\":\"p\",\"out\":\"s\"}\n");
        let mut out = Vec::new();
        let mut seen = Vec::new();
        serve(input.as_slice(), &mut out, |job| {
            seen.push(format!("{job:?}"));
            Ok(Done::default())
        })
        .unwrap();
        let replies: Vec<Value> = std::str::from_utf8(&out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0]["ok"], false);
        assert!(replies[0]["error"]
            .as_str()
            .unwrap()
            .contains("line too long"));
        assert_eq!(replies[1]["ok"], false);
        assert!(replies[1]["error"]
            .as_str()
            .unwrap()
            .contains("not valid UTF-8"));
        assert_eq!(replies[2]["ok"], true);
        assert_eq!(seen.len(), 1);
    }

    /// Child half of `take_stdio_keeps_the_protocol_private`.
    #[test]
    fn take_stdio_child() {
        if std::env::var_os("Z6M_TAKE_STDIO_CHILD").is_none() {
            return;
        }
        let (input, mut proto) = take_stdio().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(input).read_line(&mut line).unwrap();
        std::io::stdout().write_all(b"noise-on-fd1\n").unwrap();
        std::io::stdout().flush().unwrap();
        let mut rest = String::new();
        let n = std::io::stdin().read_line(&mut rest).unwrap();
        writeln!(proto, "proto:{}:fd0-bytes={n}", line.trim()).unwrap();
    }

    #[test]
    fn take_stdio_keeps_the_protocol_private() {
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "resident::tests::take_stdio_child", "--nocapture", "--test-threads=1"])
            .env("Z6M_TAKE_STDIO_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"job-1\nmore\n").unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(stdout.contains("proto:job-1:fd0-bytes=0"), "{stdout}");
        assert!(!stdout.contains("noise-on-fd1"), "{stdout}");
        assert!(stderr.contains("noise-on-fd1"), "{stderr}");
    }

    #[test]
    fn ready_line_names_the_linked_sdk() {
        let v: Value = serde_json::from_str(&ready_line(9)).unwrap();
        assert_eq!(v["ready"], true);
        assert_eq!(v["ms"], 9);
        assert_eq!(v["zisk"], ZISK_SDK_VERSION);
        let lock = include_str!("../Cargo.lock");
        let want = format!("name = \"zisk-sdk\"\nversion = \"{ZISK_SDK_VERSION}\"");
        assert!(lock.contains(&want), "{want}");
    }
}
