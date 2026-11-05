//! A loopback-only development fixture. It is not part of the production server.
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

fn main() -> std::io::Result<()> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    println!(
        "{} http://{}",
        header_audit::text::english("fixture.ready"),
        server.local_addr()?
    );
    for stream in server.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut request = Vec::new();
        for _ in 0..4096 {
            let mut byte = [0];
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            request.push(byte[0]);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if request.starts_with(b"GET /redirect-loop ") {
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /redirect-loop#again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        } else if request.starts_with(b"GET /no-content ") {
            stream.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n",
            )?;
        } else if request.starts_with(b"GET /not-modified ") {
            stream.write_all(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n")?;
        } else {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=()\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        }
    }
    Ok(())
}
