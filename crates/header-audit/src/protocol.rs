//! The response protocol and an independent, anonymous HTTP/3 capability probe.
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use reqwest::{Url, Version};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use std::{
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpVersion {
    #[serde(rename = "HTTP/0.9")]
    Http09,
    #[serde(rename = "HTTP/1.0")]
    Http10,
    #[serde(rename = "HTTP/1.1")]
    Http11,
    #[serde(rename = "HTTP/2")]
    Http2,
    #[serde(rename = "HTTP/3")]
    Http3,
}

impl HttpVersion {
    pub(crate) fn from_response(version: Version) -> Option<Self> {
        Some(match version {
            Version::HTTP_09 => Self::Http09,
            Version::HTTP_10 => Self::Http10,
            Version::HTTP_11 => Self::Http11,
            Version::HTTP_2 => Self::Http2,
            Version::HTTP_3 => Self::Http3,
            _ => return None,
        })
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Http09 => "HTTP/0.9",
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Http3Probe {
    NotTested,
    Confirmed,
    Unconfirmed,
    TimedOut,
    RequiresHttps,
}

pub fn probe_key(result: Option<Http3Probe>) -> &'static str {
    match result {
        None => "protocol.unrecorded",
        Some(Http3Probe::NotTested) => "protocol.notTested",
        Some(Http3Probe::Confirmed) => "protocol.confirmed",
        Some(Http3Probe::Unconfirmed) => "protocol.unconfirmed",
        Some(Http3Probe::TimedOut) => "protocol.timeout",
        Some(Http3Probe::RequiresHttps) => "protocol.requiresHttps",
    }
}

pub(crate) fn probe_origin(origin: &str) -> Http3Probe {
    let Ok(url) = Url::parse(origin) else {
        return Http3Probe::Unconfirmed;
    };
    if url.scheme() != "https" {
        return Http3Probe::RequiresHttps;
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Http3Probe::Unconfirmed;
    };
    let outcome = runtime.block_on(timeout_probe(url, platform_tls));
    // A system name lookup may outlive cancellation. Do not wait for its blocking worker.
    runtime.shutdown_background();
    outcome
}

fn platform_tls() -> Option<rustls::ClientConfig> {
    Some(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_platform_verifier()
        .ok()?
        .with_no_client_auth(),
    )
}

async fn timeout_probe(
    url: Url,
    make_tls: impl FnOnce() -> Option<rustls::ClientConfig>,
) -> Http3Probe {
    match timeout(Duration::from_secs(8), async {
        let tls = make_tls()?;
        let host = url.host_str()?.trim_matches(['[', ']']);
        let port = url.port_or_known_default()?;
        let addresses = tokio::net::lookup_host((host, port)).await.ok()?;
        let mut candidates: Vec<SocketAddr> = Vec::with_capacity(2);
        for addr in addresses {
            if !candidates
                .iter()
                .any(|existing| existing.is_ipv4() == addr.is_ipv4())
            {
                candidates.push(addr);
            }
            if candidates.len() == 2 {
                break;
            }
        }
        let config = client_config(tls)?;
        let mut outcome = Http3Probe::Unconfirmed;
        for address in candidates {
            let bind = if address.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let Ok(endpoint) = Endpoint::client(SocketAddr::new(bind, 0)) else {
                continue;
            };
            let Ok(connecting) = endpoint.connect_with(config.clone(), address, host) else {
                continue;
            };
            match timeout(Duration::from_secs(3), connecting).await {
                Ok(Ok(connection)) => {
                    return Some(if exchange(connection, &url).await.is_some() {
                        Http3Probe::Confirmed
                    } else {
                        Http3Probe::Unconfirmed
                    });
                }
                Err(_) => outcome = Http3Probe::TimedOut,
                Ok(Err(_)) => {}
            }
        }
        Some(outcome)
    })
    .await
    {
        Ok(outcome) => outcome.unwrap_or(Http3Probe::Unconfirmed),
        Err(_) => Http3Probe::TimedOut,
    }
}

fn client_config(mut tls: rustls::ClientConfig) -> Option<quinn::ClientConfig> {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).ok()?));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(3u32.into())
        .receive_window(262_144u32.into())
        .stream_receive_window(65_536u32.into());
    config.transport_config(Arc::new(transport));
    Some(config)
}

async fn exchange(connection: quinn::Connection, url: &Url) -> Option<()> {
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(crate::MAX_HEADER_BYTES as u64)
        .build::<_, _, &'static [u8]>(h3_quinn::Connection::new(connection))
        .await
        .ok()?;
    let request = http::Request::head(format!("{}/", url.origin().ascii_serialization()))
        .body(())
        .ok()?;
    tokio::select! {
        result = async {
            let mut stream = sender.send_request(request).await.ok()?;
            stream.finish().await.ok()?;
            for _ in 0..5 {
                let status = stream.recv_response().await.ok()?.status().as_u16();
                if (200..=599).contains(&status) { return Some(()) }
            }
            None
        } => result,
        _ = poll_fn(|cx| driver.poll_close(cx)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    #[tokio::test]
    async fn http3_requires_a_verified_response_and_only_sends_anonymous_head_to_root() {
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let url = Url::parse(&format!(
            "https://{}/private-path?token=private-canary",
            endpoint.local_addr().unwrap()
        ))
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let server = tokio::spawn(async move {
            let first = endpoint.accept().await.unwrap();
            assert!(
                first.await.is_err(),
                "the platform must reject the ephemeral certificate"
            );
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let mut h3 = h3::server::builder()
                .build::<_, &'static [u8]>(h3_quinn::Connection::new(connection.clone()))
                .await
                .unwrap();
            let (request, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(request.method(), http::Method::HEAD);
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), "/");
            for field in ["authorization", "cookie", "referer", "proxy-authorization"] {
                assert!(!request.headers().contains_key(field));
            }
            stream
                .send_response(http::Response::builder().status(403).body(()).unwrap())
                .await
                .unwrap();
            stream.finish().await.unwrap();
            connection.closed().await;
        });
        assert_eq!(
            timeout_probe(url.clone(), platform_tls).await,
            Http3Probe::Unconfirmed
        );
        assert_eq!(
            timeout_probe(url, || Some(client)).await,
            Http3Probe::Confirmed
        );
        timeout(Duration::from_secs(4), server)
            .await
            .unwrap()
            .unwrap();
    }
}
