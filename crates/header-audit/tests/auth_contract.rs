use header_audit::{
    AuditError,
    auth::{BearerToken, MAX_TOKEN_BYTES},
    inspect,
};
use std::{io::Cursor, net::TcpListener};

#[test]
fn bearer_accepts_opaque_and_jwt_shaped_tokens_without_inspecting_claims() {
    for token in [
        "opaque-token_123",
        "eyJhbGciOiJub25lIn0.e30.signature",
        "a-._~+/==",
    ] {
        let value = BearerToken::new(token.into()).unwrap();
        let debug = format!("{value:?}");
        assert!(!debug.contains(token));
        assert!(debug.contains("REDACTED"));
    }
    assert!(BearerToken::new("a".repeat(MAX_TOKEN_BYTES)).is_ok());
    assert_eq!(
        BearerToken::new("a".repeat(MAX_TOKEN_BYTES + 1)).unwrap_err(),
        AuditError::InvalidToken
    );
}

#[test]
fn bearer_rejects_header_injection_whitespace_and_invalid_padding() {
    for token in [
        "",
        "Bearer secret",
        " secret",
        "secret ",
        "secret\r\nX-Extra: injected",
        "secret\n",
        "s\t",
        "s\0",
        "=",
        "a=b",
        "a==b",
        "a:b",
        "a\u{100}",
    ] {
        assert_eq!(
            BearerToken::new(token.into()).unwrap_err(),
            AuditError::InvalidToken
        );
    }
}

#[test]
fn bounded_stdin_accepts_one_line_and_does_not_consume_the_next() {
    // Windows PowerShell 5.1 on a UTF-8 console pipes the mark and the line ending.
    for (mark, ending) in [("", ""), ("", "\n"), ("", "\r\n"), ("\u{feff}", "\r\n")] {
        let longest = "a".repeat(MAX_TOKEN_BYTES);
        let mut input = Cursor::new(format!("{mark}{longest}{ending}"));
        assert!(BearerToken::read_from(&mut input).is_ok());
        let mut input = Cursor::new(format!("{mark}{longest}a{ending}"));
        assert!(BearerToken::read_from(&mut input).is_err());
    }
    let mut input = Cursor::new(b"valid-token\r\nleave-this-unread");
    assert!(BearerToken::read_from(&mut input).is_ok());
    assert_eq!(input.position(), 13);
    let mut huge = Cursor::new(vec![b'a'; MAX_TOKEN_BYTES * 10]);
    assert_eq!(
        BearerToken::read_from(&mut huge).unwrap_err(),
        AuditError::InvalidToken
    );
    assert_eq!(huge.position(), (MAX_TOKEN_BYTES + 6) as u64);
    for bytes in [
        b"\n".as_slice(),
        b"a\rb\n",
        b"a\r",
        b"\xff\n",
        b"\xEF\xBB\xBF\n",
        b"a\xEF\xBB\xBF\n",
    ] {
        assert_eq!(
            BearerToken::read_from(&mut Cursor::new(bytes)).unwrap_err(),
            AuditError::InvalidToken
        );
    }
}

#[test]
fn token_read_errors_do_not_expose_the_underlying_input_error() {
    struct FailedInput;
    impl std::io::Read for FailedInput {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("private-canary"))
        }
    }
    let error = BearerToken::read_from(&mut std::io::BufReader::new(FailedInput)).unwrap_err();
    assert_eq!(error, AuditError::TokenInput);
    assert_eq!(error.key(), "error.tokenInput");
    assert!(!format!("{error:?}").contains("private-canary"));
}

#[test]
fn bearer_refuses_cleartext_before_contacting_even_a_loopback_target() {
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("http://{}/private", trap.local_addr().unwrap());
    let token = BearerToken::new("synthetic-canary".into()).unwrap();
    let failure = inspect(&url, Some(&token), false).unwrap_err();
    assert_eq!(failure.key, AuditError::BearerRequiresHttps.key());
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
