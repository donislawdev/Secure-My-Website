//! Fixed two-step test peer. No protocol bytes or native errors are logged.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

fn main() {
    if run().is_err() {
        std::process::exit(41);
    }
}

fn run() -> io::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let large = mode == "large";
    let first = if large {
        vec![b'x'; 1025]
    } else {
        b"ONE\0".to_vec()
    };
    let second = if large {
        vec![b'y'; 1025]
    } else {
        b"TWO\0".to_vec()
    };
    let size = if large { 1025 } else { 2 };
    for bytes in first.chunks(if mode == "split" { 1 } else { first.len() }) {
        io::stdout().write_all(bytes)?;
        io::stdout().flush()?;
    }
    let mut input = vec![0; size];
    io::stdin().read_exact(&mut input)?;
    let expected = if large {
        vec![b'a'; size]
    } else {
        b"A\0".to_vec()
    };
    if input != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if mode == "between" || mode == "no-second" {
        io::stderr().write_all(b"BETWEEN\n")?;
        io::stderr().flush()?;
        if mode == "no-second" {
            loop {
                std::thread::park();
            }
        }
        let mut extra = [0];
        if io::stdin().read(&mut extra)? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return Ok(());
    }
    if mode == "partial" {
        io::stdout().write_all(b"TW")?;
        return Ok(());
    }
    io::stdout().write_all(if mode == "wrong" { b"BAD\0" } else { &second })?;
    io::stdout().flush()?;
    io::stdin().read_exact(&mut input)?;
    let expected = if large {
        vec![b'b'; size]
    } else {
        b"B\0".to_vec()
    };
    let mut rest = [0];
    if input != expected || io::stdin().read(&mut rest)? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    io::stderr().write_all(b"OK2\n")?;
    Ok(())
}
