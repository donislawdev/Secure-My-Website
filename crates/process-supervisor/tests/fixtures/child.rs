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
        "environment" => environment(),
        "reply" | "split" | "wrong" | "short" | "extra" | "large" | "diagnostic-ok"
        | "diagnostic-wrong" | "diagnostic-missing" | "diagnostic-prefix" | "diagnostic-extra"
        | "diagnostic-large" => reply(&mode),
        "request-first" => request(b"ready\n"),
        "request-wrong" => request(b"wrong\n"),
        "empty" => read_input(b""),
        "large-input" => {
            read_input(&[b'w'; 2049])?;
            io::stdout().write_all(b"pong\0")
        }
        "silent" => Ok(()),
        "failure" => std::process::exit(7),
        "blocked" => {
            print(b"ready\n")?;
            loop {
                std::hint::spin_loop();
            }
        }
        "stdout-flood" => flood(io::stdout()),
        "stderr-flood" => flood(io::stderr()),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn require(expected: bool) -> io::Result<()> {
    if expected {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Reads exactly these bytes and then the end of the input, which the parent closes only
/// after confirming its flush.
fn read_input(expected: &[u8]) -> io::Result<()> {
    let mut command = vec![0; expected.len()];
    io::stdin().read_exact(&mut command)?;
    let remaining = io::stdin().read(&mut [0])?;
    require(command == expected && remaining == 0)
}

fn print(output: &[u8]) -> io::Result<()> {
    io::stdout().write_all(output)?;
    io::stdout().flush()
}

fn environment() -> io::Result<()> {
    require(if cfg!(windows) {
        let root = std::env::var_os("SystemRoot");
        std::env::vars_os().count() == 2
            && root.as_ref().is_some_and(|root| !root.is_empty())
            && std::env::var_os("WINDIR") == root
            && std::env::vars_os().all(|(name, _)| {
                name.eq_ignore_ascii_case("SystemRoot") || name.eq_ignore_ascii_case("WINDIR")
            })
    } else {
        std::env::vars_os().next().is_none()
    })?;
    read_input(b"")?;
    io::stdout().write_all(b"environment-ok\0")
}

/// Answers one command, in the way the mode says.
fn reply(mode: &str) -> io::Result<()> {
    read_input(b"ping\0")?;
    let output: &[u8] = match mode {
        "wrong" => b"bang\0",
        "short" => b"pon",
        "extra" => b"pong\0x",
        "large" => &[b'z'; 2049],
        _ => b"pong\0",
    };
    let part = if mode == "split" { 1 } else { output.len() };
    output.chunks(part).try_for_each(print)?;
    let diagnostic: &[u8] = match mode {
        "diagnostic-ok" => b"OK 1\n",
        "diagnostic-wrong" => b"NO 1\n",
        "diagnostic-prefix" => b"OK 1",
        "diagnostic-extra" => b"OK 1\n!",
        "diagnostic-large" => &[b'z'; 2049],
        _ => b"",
    };
    io::stderr().write_all(diagnostic)
}

/// Speaks first, and reads the command after that.
fn request(greeting: &[u8]) -> io::Result<()> {
    print(greeting)?;
    read_input(b"ping\0")?;
    io::stderr().write_all(b"OK 1\n")
}

/// Writes until the parent closes the pipe.
fn flood(mut output: impl Write) -> io::Result<()> {
    loop {
        output.write_all(&[b'x'; 1024])?;
    }
}
