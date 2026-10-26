//! Controlled test peer. Never part of an application release.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

fn main() {
    if run().is_err() {
        std::process::exit(41);
    }
}

fn run() -> io::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "environment" => {
            let valid = if cfg!(windows) {
                let root = std::env::var_os("SystemRoot");
                std::env::vars_os().count() == 2
                    && root.as_ref().is_some_and(|root| !root.is_empty())
                    && std::env::var_os("WINDIR") == root
                    && std::env::vars_os().all(|(name, _)| {
                        name.eq_ignore_ascii_case("SystemRoot")
                            || name.eq_ignore_ascii_case("WINDIR")
                    })
            } else {
                std::env::vars_os().next().is_none()
            };
            if !valid {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut rest = [0];
            if io::stdin().read(&mut rest)? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            io::stdout().write_all(b"environment-ok\0")?;
        }
        "reply" | "split" | "wrong" | "short" | "extra" | "large" | "diagnostic-ok"
        | "diagnostic-wrong" | "diagnostic-missing" | "diagnostic-prefix" | "diagnostic-extra"
        | "diagnostic-large" => {
            let mut command = [0; 5];
            io::stdin().read_exact(&mut command)?;
            let mut rest = [0; 1];
            // The parent closes stdin only after confirming its flush.
            let remaining = io::stdin().read(&mut rest)?;
            if command != *b"ping\0" || remaining != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let output: &[u8] = match mode.as_str() {
                "wrong" => b"bang\0",
                "short" => b"pon",
                "extra" => b"pong\0x",
                "large" => &[b'z'; 2049],
                _ => b"pong\0",
            };
            if mode == "split" {
                for byte in output {
                    io::stdout().write_all(&[*byte])?;
                    io::stdout().flush()?;
                }
            } else {
                io::stdout().write_all(output)?;
                io::stdout().flush()?;
            }
            let diagnostic: &[u8] = match mode.as_str() {
                "diagnostic-ok" => b"OK 1\n",
                "diagnostic-wrong" => b"NO 1\n",
                "diagnostic-prefix" => b"OK 1",
                "diagnostic-extra" => b"OK 1\n!",
                "diagnostic-large" => &[b'z'; 2049],
                _ => b"",
            };
            io::stderr().write_all(diagnostic)?;
        }
        "request-first" | "request-wrong" => {
            io::stdout().write_all(if mode == "request-first" {
                b"ready\n"
            } else {
                b"wrong\n"
            })?;
            io::stdout().flush()?;
            let mut command = [0; 5];
            io::stdin().read_exact(&mut command)?;
            let mut rest = [0];
            if command != *b"ping\0" || io::stdin().read(&mut rest)? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            io::stderr().write_all(b"OK 1\n")?;
        }
        "empty" => {
            let mut byte = [0];
            if io::stdin().read(&mut byte)? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        "large-input" => {
            let mut command = [0; 2049];
            io::stdin().read_exact(&mut command)?;
            let mut rest = [0];
            if command != [b'w'; 2049] || io::stdin().read(&mut rest)? != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            io::stdout().write_all(b"pong\0")?;
        }
        "silent" => {}
        "failure" => std::process::exit(7),
        "blocked" => {
            io::stdout().write_all(b"ready\n")?;
            io::stdout().flush()?;
            loop {
                std::hint::spin_loop();
            }
        }
        "stdout-flood" | "stderr-flood" => {
            let bytes = [b'x'; 1024];
            if mode == "stdout-flood" {
                loop {
                    io::stdout().write_all(&bytes)?;
                }
            } else {
                loop {
                    io::stderr().write_all(&bytes)?;
                }
            }
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    Ok(())
}
