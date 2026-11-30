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
            stream.write_all(concat!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n",
                "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; sandbox allow-scripts allow-forms; upgrade-insecure-requests; require-trusted-types-for 'script'; trusted-types App default; ",
                "script-src 'none' 'self' 'unsafe-inline' 'nonce-example' 'strict-dynamic' 'unsafe-hashes' 'wasm-unsafe-eval' https://cdn.example.test:443/assets/; img-src 'self' https://*.images.example.test:*; SCRIPT-SRC *\r\n",
                "Content-Security-Policy-Report-Only: script-src 'self' 'unsafe-eval' 'wasm-unsafe-eval' preview.example.test; connect-src 'none' wss://socket.example.test:8443 'future-keyword'; object-src https:; base-uri 'self'; form-action 'none'; script-src 'none'; SCRIPT-SRC; sandbox; upgrade-insecure-requests 0; require-trusted-types-for 'script' unknown; trusted-types * 'allow-duplicates' 'none'\r\n",
                "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
                "Access-Control-Expose-Headers: ETag, X-Request-ID, *, Set-Cookie\r\nETag: synthetic-private-value\r\n",
                "Access-Control-Max-Age: 600\r\n",
                "Access-Control-Allow-Methods: *, PUT, PROPFIND, get\r\nAccess-Control-Allow-Headers: *, Authorization, X-CSRF-Token\r\n",
                "Referrer-Policy: no-referrer\r\n",
                "X-XSS-Protection: 1; mode=block\r\nX-XSS-Protection: 1\r\nExpect-CT: max-age=0\r\n",
                "Cross-Origin-Opener-Policy: same-origin-allow-popups; report-to=\"coop\"\r\n",
                "Cross-Origin-Embedder-Policy-Report-Only: require-corp\r\nCross-Origin-Resource-Policy: same-site\r\n",
                "Server: synthetic-server/1.0 (Fixture)\r\nX-Powered-By: Express\r\nX-Envoy-Upstream-Service-Time: 3\r\n",
                "Set-Cookie: theme=synthetic; Max-Age=31536000; SameSite=Lax\r\n",
                "Set-Cookie: __Host-session=synthetic; Secure; HttpOnly; Path=/\r\n",
                "Set-Cookie: consent=synthetic; Domain=127.0.0.1; HttpOnly; SameSite=Strict; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n",
                "Permissions-Policy: camera=(self \"https://*.video.example:8443\"), microphone=(), geolocation=self, ",
                "usb=(), clipboard-read=*, fullscreen=self, publickey-credentials-get=self\r\n",
                "Permissions-Policy-Report-Only: camera=(), microphone=(), geolocation=(), ",
                "display-capture=(), clipboard-read=self, usb=()\r\n",
                "Access-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ).as_bytes())?;
        }
    }
    Ok(())
}
