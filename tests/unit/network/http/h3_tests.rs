use super::{H3Limits, serve};
use crate::network::http::session::{HAsyncService, Session};
use bytes::{Buf, Bytes};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

type Client = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type ClientStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

#[derive(Clone, Default)]
struct Service {
    live: Arc<AtomicUsize>,
}

struct Guard(Arc<AtomicUsize>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait(?Send)]
impl<S: Session> HAsyncService<S> for Service {
    async fn call(&self, session: &mut S) -> io::Result<()> {
        let body = match session.req_path().as_str() {
            "/echo" => {
                let mut data = Vec::new();
                while let Some(chunk) = session.req_body_async(Duration::from_secs(2)).await {
                    data.extend_from_slice(&chunk?);
                }
                Bytes::from(data)
            }
            // A body read that times out can be retried without losing bytes.
            "/retry" => {
                let first = session.req_body_async(Duration::from_millis(150)).await;
                if !matches!(&first, Some(Err(e)) if e.kind() == io::ErrorKind::TimedOut) {
                    return Err(io::Error::other(format!("first read: {first:?}")));
                }
                session
                    .req_body_async(Duration::from_secs(2))
                    .await
                    .ok_or_else(|| io::Error::other("the body was lost after a timeout"))??
            }
            "/large" => {
                self.live.fetch_add(1, Ordering::SeqCst);
                let _guard = Guard(self.live.clone());
                return session
                    .body(Bytes::from(vec![b'x'; 256 * 1024]))
                    .eom_async()
                    .await;
            }
            _ => Bytes::from_static(b"hello"),
        };
        session
            .header_str("content-length", &body.len().to_string())?
            .body(body)
            .eom_async()
            .await
    }
}

fn limits() -> H3Limits {
    H3Limits {
        io_timeout: Duration::from_millis(300),
        max_request_body_bytes: 8,
        max_field_section_size: 32 * 1024,
        enable_connect_protocol: false,
    }
}

/// Serve one HTTP/3 connection with `limits` on this LocalSet; return a
/// client connected with `transport`, and the live count of `/large` handlers.
async fn h3_pair(
    limits: H3Limits,
    transport: quinn::TransportConfig,
) -> (Client, Arc<AtomicUsize>, quinn::Endpoint, quinn::Endpoint) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
    ));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();

    let service = Service::default();
    let live = service.live.clone();
    let accept = server.clone();
    tokio::task::spawn_local(async move {
        let connection = accept.accept().await.unwrap().await.unwrap();
        let _ = serve(connection, service, "127.0.0.1".parse().unwrap(), limits).await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
    ));
    client_config.transport_config(Arc::new(transport));
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    let connection = client
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::task::spawn_local(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    (send_request, live, server, client)
}

/// Send a request with `body` (if any) and return the response status and body.
async fn exchange(
    client: &mut Client,
    request: http::Request<()>,
    body: &[&'static [u8]],
    pause: Duration,
) -> (http::StatusCode, Vec<u8>) {
    let mut stream: ClientStream = client.send_request(request).await.unwrap();
    for (i, part) in body.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(pause).await;
        }
        // The server may refuse before the upload ends.
        let _ = stream.send_data(Bytes::from_static(part)).await;
    }
    let _ = stream.finish().await;
    let response = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    let mut received = Vec::new();
    while let Ok(Some(mut chunk)) = stream.recv_data().await {
        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (response.status(), received)
}

fn post(path: &str) -> http::request::Builder {
    http::Request::post(format!("https://localhost{path}"))
}

async fn local<F: std::future::Future<Output = ()>>(test: F) {
    tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::LocalSet::new().run_until(test),
    )
    .await
    .expect("HTTP/3 test must finish");
}

#[tokio::test(flavor = "current_thread")]
async fn h3_body_over_the_limit_gets_413_whether_declared_or_not() {
    local(async {
        let (mut client, _live, _server, _client) =
            h3_pair(limits(), quinn::TransportConfig::default()).await;
        let (status, body) = exchange(
            &mut client,
            post("/echo").body(()).unwrap(),
            &[b"12345678"],
            Duration::ZERO,
        )
        .await;
        assert_eq!(
            (status, body.as_slice()),
            (http::StatusCode::OK, &b"12345678"[..])
        );

        let (status, _) = exchange(
            &mut client,
            post("/echo").body(()).unwrap(),
            &[b"12345", b"6789"],
            Duration::ZERO,
        )
        .await;
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);

        let (status, _) = exchange(
            &mut client,
            post("/echo")
                .header("content-length", "100")
                .body(())
                .unwrap(),
            &[],
            Duration::ZERO,
        )
        .await;
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn h3_body_read_that_times_out_can_be_retried() {
    local(async {
        let (mut client, _live, _server, _client) = h3_pair(
            H3Limits {
                max_request_body_bytes: 1024,
                io_timeout: Duration::from_secs(2),
                ..limits()
            },
            quinn::TransportConfig::default(),
        )
        .await;
        let (status, body) = exchange(
            &mut client,
            post("/retry").body(()).unwrap(),
            &[b"before ", b"after"],
            Duration::from_millis(400),
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(body, b"before after");
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn h3_peer_that_never_grants_credit_loses_the_stream() {
    local(async {
        // Room for control streams and the response head, not for the body; the
        // client never reads, so it never grants more.
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(quinn::VarInt::from_u32(4 * 1024));
        let (mut client, live, _server, _client) = h3_pair(limits(), transport).await;
        let mut stream: ClientStream = client
            .send_request(
                http::Request::get("https://localhost/large")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        stream.finish().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while live.load(Ordering::SeqCst) != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the handler never started");
        // The stalled send gives up after io_timeout (300 ms).
        tokio::time::timeout(Duration::from_secs(2), async {
            while live.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the handler is still waiting for flow-control credit");
        drop(stream);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn h3_advertises_a_bounded_field_section_size() {
    local(async {
        let (mut client, _live, _server, _client) =
            h3_pair(limits(), quinn::TransportConfig::default()).await;
        // A first exchange makes sure the server's SETTINGS have arrived.
        let (status, _) = exchange(
            &mut client,
            http::Request::get("https://localhost/").body(()).unwrap(),
            &[],
            Duration::ZERO,
        )
        .await;
        assert_eq!(status, http::StatusCode::OK);

        let big = "a".repeat(40 * 1024);
        let sent = client
            .send_request(
                http::Request::get("https://localhost/")
                    .header("x-big", big)
                    .body(())
                    .unwrap(),
            )
            .await;
        // The client may refuse on its own, if the SETTINGS reached it in time;
        // otherwise the server must refuse to decode the head.
        if let Ok(mut stream) = sent {
            let _ = stream.finish().await;
            let response = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
                .await
                .expect("no answer to an oversized head");
            assert!(
                !matches!(&response, Ok(r) if r.status() == http::StatusCode::OK),
                "a 40 KiB header section was served: {response:?}"
            );
        }
    })
    .await;
}
