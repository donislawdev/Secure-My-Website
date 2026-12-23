//! Whether the server still takes TLS 1.1 and TLS 1.0, which RFC 8996 forbids. Asked once
//! per host in a scan.
//!
//! The TLS library of the program cannot speak them, so the first message of a
//! conversation is written here by hand and only the version in the reply is read. No key
//! is agreed on and no request is sent.

use crate::{text::Language, tls};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

/// Time for one conversation, the connection included.
const TIME: Duration = Duration::from_secs(4);
/// Bytes read before a reply counts as none.
const MAX_REPLY: u64 = 40_000;

/// The second number of the version on the wire: TLS 1.0 is 3.1 and TLS 1.1 is 3.2.
const TLS_1_0: u8 = 1;
const TLS_1_1: u8 = 2;

const ALERT: u8 = 21;
const WARNING: u8 = 1;
const HANDSHAKE: u8 = 22;
const SERVER_HELLO: u8 = 2;

/// The ciphers servers of that time have: AES, Camellia, 3DES and RC4, with every way to
/// agree on a key. The last one says that the client is not open to an attack on
/// renegotiation (RFC 5746), without which some servers refuse.
const CIPHERS: [u16; 18] = [
    0xC013, 0xC014, 0xC009, 0xC00A, 0xC012, 0xC008, 0xC011, 0xC007, 0x0033, 0x0039, 0x0016, 0x002F,
    0x0035, 0x000A, 0x0005, 0x0041, 0x0084, 0x00FF,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OldTls {
    pub tls11: OldTlsAnswer,
    pub tls10: OldTlsAnswer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OldTlsAnswer {
    Accepted,
    Refused,
    /// The server did not answer, or not in a way that tells.
    Unknown,
}

/// What a server said to an offer of one version and every version below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Chose(u8),
    Refused,
    Unknown,
}

/// Offers the old versions to the server of `origin`, an https origin.
pub(crate) fn probe(origin: &Url) -> OldTls {
    look_up(|version| offer(origin, version, TIME).unwrap_or_else(|error| lost(&error)))
}

/// [`probe`] with any way to ask, so it can run without a network. A server takes the
/// highest version both sides know, so only one that took TLS 1.1 is asked again.
pub(crate) fn look_up(mut offer: impl FnMut(u8) -> Reply) -> OldTls {
    use OldTlsAnswer::{Accepted, Refused, Unknown};
    let (tls11, tls10) = match offer(TLS_1_1) {
        Reply::Chose(TLS_1_1) => {
            let tls10 = match offer(TLS_1_0) {
                Reply::Chose(TLS_1_0) => Accepted,
                Reply::Refused => Refused,
                Reply::Chose(_) | Reply::Unknown => Unknown,
            };
            (Accepted, tls10)
        }
        Reply::Chose(_) => (Refused, Accepted),
        Reply::Refused => (Refused, Refused),
        Reply::Unknown => (Unknown, Unknown),
    };
    OldTls { tls11, tls10 }
}

/// The end of a conversation, so a server that sends one byte at a time cannot hold it.
#[derive(Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    fn left(self) -> io::Result<Duration> {
        let left = self.0.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

/// What a server sends until the deadline.
struct InTime(TcpStream, Deadline);

impl Read for InTime {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.1.left()?))?;
        self.0.read(buffer)
    }
}

fn offer(origin: &Url, version: u8, time: Duration) -> io::Result<Reply> {
    let deadline = Deadline(Instant::now() + time);
    let mut stream = Err(io::ErrorKind::NotFound.into());
    for address in origin.socket_addrs(|| None)? {
        stream = TcpStream::connect_timeout(&address, deadline.left()?);
        if stream.is_ok() {
            break;
        }
    }
    // Without a connection nothing was refused.
    let Ok(mut stream) = stream else {
        return Ok(Reply::Unknown);
    };
    stream.set_write_timeout(Some(deadline.left()?))?;
    let mut random = [0; 32];
    if tls::crypto_provider()
        .secure_random
        .fill(&mut random)
        .is_err()
    {
        return Ok(Reply::Unknown);
    }
    stream.write_all(&hello(origin.domain(), version, &random))?;
    Ok(read_reply(InTime(stream, deadline)))
}

/// Many servers close the connection instead of saying no.
fn lost(error: &io::Error) -> Reply {
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => Reply::Refused,
        _ => Reply::Unknown,
    }
}

/// What the server says first, from the records of its reply (RFC 4346, sections 6.2.1,
/// 7.2 and 7.4.1.3).
pub(crate) fn read_reply(stream: impl Read) -> Reply {
    let mut stream = stream.take(MAX_REPLY);
    let mut record = || {
        let mut head = [0; 5];
        stream.read_exact(&mut head)?;
        // Every version of TLS says 3 here.
        if head[1] != 3 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut body = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        stream.read_exact(&mut body)?;
        Ok((head[0], body))
    };
    loop {
        match record() {
            Err(error) => return lost(&error),
            // A warning, for example about the name, comes before the answer.
            Ok((ALERT, body)) if matches!(body[..], [WARNING, _]) => {}
            Ok((ALERT, _)) => return Reply::Refused,
            Ok((HANDSHAKE, body)) => {
                return match body[..] {
                    [SERVER_HELLO, _, _, _, 3, version @ (TLS_1_0 | TLS_1_1), ..] => {
                        Reply::Chose(version)
                    }
                    _ => Reply::Unknown,
                };
            }
            Ok(_) => return Reply::Unknown,
        }
    }
}

/// `body` after its length, which takes `bytes` bytes.
fn with_length(bytes: usize, body: &[u8]) -> Vec<u8> {
    let length = body.len().to_be_bytes();
    [&length[length.len() - bytes..], body].concat()
}

/// The first message of a client that knows `version` and nothing newer (RFC 4346,
/// section 7.4.1.2).
fn hello(host: Option<&str>, version: u8, random: &[u8; 32]) -> Vec<u8> {
    let extension = |kind: u8, body: &[u8]| [&[0, kind], &with_length(2, body)[..]].concat();
    let ciphers: Vec<u8> = CIPHERS.iter().flat_map(|c| c.to_be_bytes()).collect();
    // The name of the site (RFC 6066), unless it is an IP address.
    let name = host.map(|host| {
        let name = [&[0], &with_length(2, host.as_bytes())[..]].concat();
        extension(0, &with_length(2, &name))
    });
    let extensions = [
        name.unwrap_or_default(),
        // The curves X25519, P-256, P-384 and P-521, and points in the plain form (RFC 8422).
        extension(10, &with_length(2, &[0, 29, 0, 23, 0, 24, 0, 25])),
        extension(11, &with_length(1, &[0])),
    ]
    .concat();
    let body = [
        &[3, version],
        &random[..],
        // No earlier conversation to go on with.
        &[0],
        &with_length(2, &ciphers),
        // No compression.
        &[1, 0],
        &with_length(2, &extensions),
    ]
    .concat();
    let message = [&[1], &with_length(3, &body)[..]].concat();
    [&[HANDSHAKE, 3, TLS_1_0], &with_length(2, &message)[..]].concat()
}

impl OldTls {
    pub(crate) fn accepted(self) -> bool {
        [self.tls11, self.tls10].contains(&OldTlsAnswer::Accepted)
    }

    pub(crate) fn display_rows(self, language: Language) -> Vec<(&'static str, String)> {
        [("oldTls.tls11", self.tls11), ("oldTls.tls10", self.tls10)]
            .map(|(label, answer)| {
                let key = match answer {
                    OldTlsAnswer::Accepted => "oldTls.accepted",
                    OldTlsAnswer::Refused => "oldTls.refused",
                    OldTlsAnswer::Unknown => "oldTls.unknown",
                };
                (label, language.text(key).to_owned())
            })
            .into()
    }

    /// Only the answers [`look_up`] can give together.
    pub(crate) fn valid(self) -> bool {
        use OldTlsAnswer::{Accepted, Refused, Unknown};
        matches!(
            (self.tls11, self.tls10),
            (Accepted, _) | (Refused, Accepted | Refused) | (Unknown, Unknown)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        OldTls, OldTlsAnswer, Reply, TIME, TLS_1_0, TLS_1_1, hello, look_up, offer, read_reply,
    };
    use OldTlsAnswer::{Accepted, Refused, Unknown};
    use reqwest::Url;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };

    #[test]
    fn a_server_is_asked_about_the_older_version_only_when_it_took_the_newer_one() {
        for (replies, tls11, tls10) in [
            (
                vec![Reply::Chose(TLS_1_1), Reply::Chose(TLS_1_0)],
                Accepted,
                Accepted,
            ),
            (
                vec![Reply::Chose(TLS_1_1), Reply::Refused],
                Accepted,
                Refused,
            ),
            (
                vec![Reply::Chose(TLS_1_1), Reply::Unknown],
                Accepted,
                Unknown,
            ),
            (vec![Reply::Chose(TLS_1_0)], Refused, Accepted),
            (vec![Reply::Refused], Refused, Refused),
            (vec![Reply::Unknown], Unknown, Unknown),
        ] {
            let mut left = replies.into_iter();
            let mut asked = Vec::new();
            let found = look_up(|version| {
                asked.push(version);
                left.next().expect("no more questions")
            });
            assert_eq!(found, OldTls { tls11, tls10 });
            assert!(found.valid());
            assert_eq!(left.next(), None);
            assert_eq!(asked[0], TLS_1_1);
        }
        let contradiction = OldTls {
            tls11: Refused,
            tls10: Unknown,
        };
        assert!(!contradiction.valid());
    }

    #[test]
    fn the_reply_tells_the_version_the_server_chose() {
        let chose = |minor| vec![22, 3, minor, 0, 7, 2, 0, 0, 3, 3, minor, 0];
        let warning = [21, 3, 1, 0, 2, 1, 112];
        for (reply, expected) in [
            (chose(1), Reply::Chose(1)),
            (chose(2), Reply::Chose(2)),
            // The name is not known, and the server goes on.
            ([&warning[..], &chose(2)].concat(), Reply::Chose(2)),
            // The version is not supported.
            (vec![21, 3, 1, 0, 2, 2, 70], Reply::Refused),
            (Vec::new(), Reply::Refused),
            (vec![22, 3], Reply::Refused),
            // A version nobody offered, and something that is not TLS.
            (chose(3), Reply::Unknown),
            (b"HTTP/1.1 400 Bad Request\r\n".to_vec(), Reply::Unknown),
            (vec![23, 3, 1, 0, 1, 0], Reply::Unknown),
            (vec![22, 3, 1, 0, 0], Reply::Unknown),
        ] {
            assert_eq!(read_reply(&reply[..]), expected, "{reply:?}");
        }
        // Warnings without an end.
        assert_eq!(read_reply(&*warning.repeat(10_000)), Reply::Refused);
    }

    /// Reads the message as RFC 4346 describes it.
    #[test]
    fn every_length_in_the_message_fits_what_follows() {
        fn take<'a>(bytes: usize, from: &mut &'a [u8]) -> &'a [u8] {
            let length = from[..bytes]
                .iter()
                .fold(0, |sum, byte| sum * 256 + usize::from(*byte));
            let (part, rest) = from[bytes..].split_at(length);
            *from = rest;
            part
        }
        for (host, extensions) in [(Some("shop.example"), 3), (None, 2)] {
            let message = hello(host, TLS_1_1, &[7; 32]);
            let mut rest = &message[3..];
            let mut record = take(2, &mut rest);
            assert_eq!((&message[..3], rest), (&[22, 3, 1][..], &[][..]));
            assert_eq!(record[0], 1);
            record = &record[1..];
            let mut body = take(3, &mut record);
            assert!(record.is_empty());
            assert_eq!(&body[..35], [&[3, 2], &[7; 32][..], &[0]].concat());
            body = &body[35..];
            assert_eq!(take(2, &mut body).len(), 36);
            assert_eq!(take(1, &mut body), [0]);
            let mut list = take(2, &mut body);
            assert!(body.is_empty());
            let mut kinds = Vec::new();
            while !list.is_empty() {
                kinds.push(list[1]);
                list = &list[2..];
                let mut content = take(2, &mut list);
                if kinds == [0] {
                    let mut names = take(2, &mut content);
                    assert_eq!(names[0], 0);
                    names = &names[1..];
                    assert_eq!(take(2, &mut names), b"shop.example");
                }
            }
            assert_eq!(kinds.len(), extensions);
        }
    }

    #[test]
    fn a_closed_connection_is_a_refusal_and_a_closed_port_is_not() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("https://{}/", listener.local_addr().unwrap());
        let address = Url::parse(&address).unwrap();
        let server = std::thread::spawn(move || {
            for reply in [&[22, 3, 2, 0, 6, 2, 0, 0, 2, 3, 2][..], &[]] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut head = [0; 5];
                stream.read_exact(&mut head).unwrap();
                let mut body = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
                stream.read_exact(&mut body).unwrap();
                stream.write_all(reply).unwrap();
            }
        });
        assert_eq!(
            offer(&address, TLS_1_1, TIME).unwrap(),
            Reply::Chose(TLS_1_1)
        );
        assert_eq!(offer(&address, TLS_1_0, TIME).unwrap(), Reply::Refused);
        server.join().unwrap();
        assert_eq!(offer(&address, TLS_1_1, TIME).unwrap(), Reply::Unknown);
    }

    #[test]
    fn a_server_that_sends_a_byte_at_a_time_cannot_hold_the_check() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("https://{}/", listener.local_addr().unwrap());
        let address = Url::parse(&address).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&[22, 3, 2, 0x40, 0]).unwrap();
            while stream.write_all(&[2]).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        let reply = offer(&address, TLS_1_1, Duration::from_millis(300)).unwrap();
        assert_eq!(reply, Reply::Unknown);
        assert!(start.elapsed() < Duration::from_secs(3));
        server.join().unwrap();
    }
}
