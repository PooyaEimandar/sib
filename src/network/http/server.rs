#[cfg(any(
    feature = "net-h1-server",
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux"),
    feature = "net-wt-server"
))]
use tracing::error;

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
macro_rules! resolve_addr {
    ($addr:expr) => {
        $addr.to_socket_addrs()?.next().map_or_else(
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Could not resolve to any address",
                ))
            },
            |x| Ok(x),
        )
    };
}

#[cfg(feature = "net-h1-server")]
#[derive(Debug, Clone)]
pub struct H1Config {
    pub client_ca_pem: Option<Vec<u8>>,
    /// Bounds each read and write, a whole request head once its first byte
    /// arrived, and a whole TLS handshake. Zero disables these timeouts.
    pub io_timeout: std::time::Duration,
    /// Largest request body accepted; a larger `Content-Length` gets a 413.
    pub max_request_body_bytes: usize,
    /// Most connections served at once by one `start_h1`/`start_h1_tls`
    /// listener; a connection over the limit is closed at once.
    pub max_sessions: usize,
    pub sni: bool,
    /// Stack size of the accept coroutine and of every connection coroutine;
    /// zero falls back to 512 KiB.
    pub stack_size: usize,
}

#[cfg(feature = "net-h1-server")]
impl Default for H1Config {
    fn default() -> Self {
        Self {
            client_ca_pem: None,
            io_timeout: std::time::Duration::from_secs(60),
            max_request_body_bytes: super::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_sessions: 10_000,
            sni: false,
            stack_size: 1024 * 1024,
        }
    }
}

/// A slot counted against `H1Config::max_sessions`, freed when dropped.
#[cfg(feature = "net-h1-server")]
struct SessionSlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(feature = "net-h1-server")]
impl SessionSlot {
    fn acquire(live: &std::sync::Arc<std::sync::atomic::AtomicUsize>, max: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // Take the slot first so racing acceptors cannot both pass the check.
        let slot = Self(live.clone());
        (live.fetch_add(1, Ordering::AcqRel) < max).then_some(slot)
    }
}

#[cfg(feature = "net-h1-server")]
impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Exponential pause after failed accepts. Without one, running out of file
/// descriptors turns the accept loop into a busy loop that logs nonstop.
#[cfg(feature = "net-h1-server")]
#[derive(Default)]
struct AcceptBackoff {
    delay: std::time::Duration,
}

#[cfg(feature = "net-h1-server")]
impl AcceptBackoff {
    const MIN: std::time::Duration = std::time::Duration::from_millis(5);
    const MAX: std::time::Duration = std::time::Duration::from_secs(1);

    fn succeeded(&mut self) {
        self.delay = std::time::Duration::ZERO;
    }

    /// The pause after another failure: 5 ms, doubling up to 1 s.
    fn next_delay(&mut self) -> std::time::Duration {
        self.delay = (self.delay * 2).clamp(Self::MIN, Self::MAX);
        self.delay
    }

    fn failed(&mut self, error: &std::io::Error) {
        let delay = self.next_delay();
        error!("Accept error: {error}; retrying in {delay:?}");
        may::coroutine::sleep(delay);
    }
}

/// Log why an HTTP/1.1 connection ended in an error. What a client causes
/// (resets, timeouts, malformed input) goes to debug, anything else to warn.
#[cfg(feature = "net-h1-server")]
fn log_h1_conn_error(what: &str, peer_addr: &std::net::SocketAddr, e: &std::io::Error) {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | TimedOut
        | WouldBlock | NotConnected | InvalidData => {
            tracing::debug!("{what} from {peer_addr} ended: {e}");
        }
        _ => tracing::warn!("{what} from {peer_addr} ended: {e}"),
    }
}

/// The may worker that should first run a connection's coroutine. Since may
/// 0.3.52, `Builder::id` must name a worker (`id < workers`) or spawning
/// fails, so a socket handle cannot be passed as is.
#[cfg(feature = "net-h1-server")]
fn may_worker_for(handle: usize) -> usize {
    handle % may::config().get_workers().max(1)
}

/// The BoringSSL acceptor for `start_h1_tls`. The certificate PEM may hold a
/// whole chain (leaf first, as in a `fullchain.pem`); every certificate after
/// the leaf, then those in the optional chain PEM, is sent as the chain.
#[cfg(feature = "net-h1-server")]
fn make_h1_tls_acceptor(
    chain_cert_key: &(Option<&[u8]>, &[u8], &[u8]),
    cfg: &H1Config,
) -> std::io::Result<boring::ssl::SslAcceptor> {
    use boring::x509::X509;

    let invalid = |what: &str, e: boring::error::ErrorStack| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{what}: {e}"))
    };
    let mut certs = X509::stack_from_pem(chain_cert_key.1)
        .map_err(|e| invalid("Cert error", e))?
        .into_iter();
    let cert = certs.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Cert error: no certificate in PEM",
        )
    })?;
    let pkey = boring::pkey::PKey::private_key_from_pem(chain_cert_key.2)
        .map_err(|e| invalid("Key error", e))?;

    let mut tls_builder =
        boring::ssl::SslAcceptor::mozilla_intermediate(boring::ssl::SslMethod::tls())
            .map_err(|e| std::io::Error::other(format!("Builder error: {e}")))?;

    tls_builder.set_private_key(&pkey)?;
    tls_builder.set_certificate(&cert)?;
    for extra in certs {
        tls_builder.add_extra_chain_cert(extra)?;
    }
    if let Some(chain) = chain_cert_key.0 {
        for extra in X509::stack_from_pem(chain).map_err(|e| invalid("Chain error", e))? {
            tls_builder.add_extra_chain_cert(extra)?;
        }
    }
    tls_builder.check_private_key()?;
    tls_builder.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_2))?;
    tls_builder.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_3))?;
    tls_builder.set_options(boring::ssl::SslOptions::NO_TICKET);
    tls_builder.set_session_id_context(b"sib\0")?;
    // The server selects from the client's offer; set_alpn_protos only offers.
    tls_builder.set_alpn_select_callback(|_, client_protocols| {
        boring::ssl::select_next_proto(b"\x08http/1.1", client_protocols)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });

    if let Some(client_ca_pem) = cfg.client_ca_pem.as_deref() {
        add_mtls_client_auth_to_boringssl(&mut tls_builder, client_ca_pem)?;
    }

    if cfg.sni {
        tls_builder.set_servername_callback(|ssl_ref, _| {
            if ssl_ref
                .servername(boring::ssl::NameType::HOST_NAME)
                .is_none()
            {
                error!("SNI not provided, rejecting connection");
                return Err(boring::ssl::SniError::ALERT_FATAL);
            }
            Ok(())
        });
    }

    Ok(tls_builder.build())
}

#[cfg(feature = "net-h2-server")]
#[derive(Debug, Clone)]
pub struct H2Config {
    pub alpn_protocols: Vec<Vec<u8>>,
    pub backlog: usize,
    pub client_ca_pem: Option<Vec<u8>>,
    /// Advertise extended CONNECT (RFC 8441, SETTINGS_ENABLE_CONNECT_PROTOCOL).
    /// Handlers then receive CONNECT requests with a `:protocol`. The built-in
    /// WebSocket API (`WsSessionAsync`) serves WebSockets only over HTTP/1.1
    /// (`H1SessionAsync`), and browsers
    /// that see this setting may open their WebSockets over HTTP/2 instead, so
    /// leave it off unless your handlers serve extended CONNECT themselves.
    pub enable_connect_protocol: bool,
    /// Receive window shared by all streams of a connection. Keep it several
    /// times `initial_window_size`, or one stream whose handler does not read
    /// its upload stalls every other stream of the connection.
    pub initial_connection_window_size: u32,
    /// Receive window of each stream.
    pub initial_window_size: u32,
    /// Bounds the TLS and HTTP/2 handshakes and each HTTP/1.1 request head, and
    /// closes a connection that cannot make progress for this long: a write
    /// that stalls, or a read while the connection is idle. An HTTP/2
    /// connection with a live stream, and an upgraded WebSocket between
    /// messages, are not idle; a WebSocket frame that stalls part way still is.
    /// An HTTP/1.1 request body must arrive within this long plus one second
    /// per 8 KiB. Zero disables these limits.
    pub io_timeout: std::time::Duration,
    pub keep_alive: bool, // for h1 over h2 compatibility
    /// Streams a client may open at once on one connection. It also caps the
    /// connection's running handlers: a stream reset by the client keeps its
    /// handler's slot until the handler stops.
    pub max_concurrent_streams: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: u32,
    /// Largest request body accepted, over HTTP/2 and the HTTP/1.1 fallback.
    /// A larger `Content-Length` gets a 413 before the handler runs; a body
    /// without one fails in `req_body_async` once it passes the limit.
    pub max_request_body_bytes: usize,
    pub max_sessions: u64,
    pub num_of_shards: usize,
}

#[cfg(feature = "net-h2-server")]
impl Default for H2Config {
    fn default() -> Self {
        Self {
            alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            backlog: 512,
            client_ca_pem: None,
            enable_connect_protocol: false,
            initial_connection_window_size: 1024 * 1024,
            initial_window_size: 256 * 1024,
            io_timeout: std::time::Duration::from_secs(60),
            keep_alive: true,
            max_concurrent_streams: 256,
            max_frame_size: 32 * 1024,
            max_header_list_size: 32 * 1024,
            max_request_body_bytes: super::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_sessions: 1024,
            num_of_shards: 2,
        }
    }
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
#[derive(Debug, Clone)]
pub struct H3Config {
    pub backlog: usize,
    pub client_ca_pem: Option<Vec<u8>>,
    /// Advertise extended CONNECT (RFC 9220). Handlers then receive CONNECT
    /// requests with a `:protocol`; `H3Session` has no built-in WebSocket API,
    /// so leave this off unless your handlers serve them.
    pub enable_connect_protocol: bool,
    /// Bounds the HTTP/3 handshake and each request head, and closes a
    /// connection that has had no live request for this long (QUIC keep-alive
    /// alone would keep it open forever). Each response send (head, data,
    /// finish) that the peer's flow control holds up for this long resets the
    /// stream. Zero disables these limits.
    pub io_timeout: std::time::Duration,
    /// QUIC keep-alive. It keeps the transport from hitting `max_idle_timeout`;
    /// `io_timeout` still closes a connection without requests.
    pub keep_alive_interval: std::time::Duration,
    pub max_concurrent_bidi_streams: u32,
    pub max_concurrent_uni_streams: u32,
    /// Largest request header section accepted (SETTINGS_MAX_FIELD_SECTION_SIZE),
    /// counted as in RFC 9114 section 4.2.2.
    pub max_field_section_size: u64,
    pub max_idle_timeout: std::time::Duration,
    /// Largest request body `req_body_async` returns. A handler that fails
    /// with `RequestBodyTooLarge` before it responds gets a 413 sent for it.
    pub max_request_body_bytes: usize,
    pub max_sessions: u64,
    pub num_of_shards: usize,
    pub receive_window: u32,
    pub send_window: u64,
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
impl Default for H3Config {
    fn default() -> Self {
        Self {
            backlog: 512,
            client_ca_pem: None,
            enable_connect_protocol: false,
            io_timeout: std::time::Duration::from_secs(60),
            keep_alive_interval: std::time::Duration::from_secs(10),
            max_concurrent_bidi_streams: 1024,
            max_concurrent_uni_streams: 256,
            max_field_section_size: 32 * 1024,
            max_idle_timeout: std::time::Duration::from_secs(20),
            max_request_body_bytes: super::session::DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_sessions: 1024,
            num_of_shards: 2,
            receive_window: 8 * 1024 * 1024,
            send_window: 8 * 1024 * 1024,
        }
    }
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
fn make_socket(
    addr: std::net::SocketAddr,
    protocol: socket2::Protocol,
    backlog: usize,
) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Socket, Type};

    let domain = Domain::for_address(addr);
    let sock = if protocol == socket2::Protocol::TCP {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let socket_type = Type::STREAM.nonblocking();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let socket_type = Type::STREAM;

        Socket::new(domain, socket_type, Some(protocol))?
    } else {
        Socket::new(domain, Type::DGRAM, Some(protocol))?
    };

    sock.set_reuse_address(true)?;
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos",))]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;

    const DEFAULT_BACKLOG: i32 = 512;
    let backlog: i32 = if backlog == 0 {
        DEFAULT_BACKLOG
    } else {
        match i32::try_from(backlog) {
            Ok(y) => y,
            Err(_) => {
                error!("backlog too large, using {}", DEFAULT_BACKLOG);
                DEFAULT_BACKLOG
            }
        }
    };

    if protocol == socket2::Protocol::TCP {
        sock.listen(backlog)?;
    }

    Ok(sock)
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
fn make_rustls_config(
    chain_cert_key: &(Option<&[u8]>, &[u8], &[u8]),
    alpn_protocols: Vec<Vec<u8>>,
    client_ca_pem: Option<&[u8]>,
) -> std::io::Result<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    fn io_err(e: impl std::fmt::Display) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
    }

    // Load optional chain certs from PEM.
    let mut certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_cert_key.1)
        .map(|c| c.map(|x| x.into_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(io_err)?;

    if let Some(extra_chain_pem) = chain_cert_key.0 {
        let extra: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(extra_chain_pem)
            .map(|c| c.map(|x| x.into_owned()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io_err)?;
        certs.extend(extra);
    }

    if certs.is_empty() {
        return Err(io_err("Server could not find any certificates in PEM"));
    }

    // Load private key (supports PKCS#8, PKCS#1 RSA, SEC1 EC) from PEM.
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(chain_cert_key.2)
        .map_err(io_err)?
        .clone_key();

    let mut cfg = if let Some(client_ca_pem) = client_ca_pem {
        // Build trust store for verifying client certificates
        let mut roots = rustls::RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(client_ca_pem)
            .map(|c| c.map(|x| x.into_owned()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(io_err)?;

        if ca_certs.is_empty() {
            return Err(io_err("Client CA PEM contained no certificates"));
        }

        for ca in ca_certs {
            roots.add(ca).map_err(io_err)?;
        }

        let verifier = rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(roots))
            .build()
            .map_err(io_err)?;

        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| io_err(format!("Server could not load cert/key: {e}")))?
    } else {
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| io_err(format!("Server could not load cert/key: {e}")))?
    };

    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

#[cfg(feature = "net-h1-server")]
fn add_mtls_client_auth_to_boringssl(
    tls_builder: &mut boring::ssl::SslAcceptorBuilder,
    client_ca_pem: &[u8],
) -> std::io::Result<()> {
    use boring::{
        ssl::SslVerifyMode,
        stack::Stack,
        x509::{X509, X509Name, store::X509StoreBuilder},
    };

    // Parse CA certs from PEM
    let ca_vec: Vec<X509> = X509::stack_from_pem(client_ca_pem).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("client_ca pem: {e}"),
        )
    })?;

    if ca_vec.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "client_ca_pem contained no certificates",
        ));
    }

    // Build X509 store
    let mut store_builder = X509StoreBuilder::new().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("store builder: {e}"),
        )
    })?;

    for ca in &ca_vec {
        store_builder.add_cert(ca.clone()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("add ca cert: {e}"),
            )
        })?;
    }

    let store = store_builder.build();

    // Use this store to verify *client* certificates
    tls_builder.set_verify_cert_store(store).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("set verify store: {e}"),
        )
    })?;

    // Require a client certificate and verify it
    tls_builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    tls_builder.set_verify_depth(4);

    // Send “acceptable CA list” to clients
    let mut ca_name_list: Stack<X509Name> = Stack::new().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("create ca name stack: {e}"),
        )
    })?;

    for ca in &ca_vec {
        let der = ca.subject_name().to_der().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("name to_der: {e}"),
            )
        })?;

        let owned_name = X509Name::from_der(&der).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("name from_der: {e}"),
            )
        })?;

        ca_name_list.push(owned_name).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("push ca name: {e}"),
            )
        })?;
    }

    tls_builder.set_client_ca_list(ca_name_list);

    Ok(())
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
fn h3_limits(h3_cfg: &H3Config) -> crate::network::http::h3_server::H3Limits {
    crate::network::http::h3_server::H3Limits {
        io_timeout: h3_cfg.io_timeout,
        max_request_body_bytes: h3_cfg.max_request_body_bytes,
        max_field_section_size: h3_cfg.max_field_section_size,
        enable_connect_protocol: h3_cfg.enable_connect_protocol,
    }
}

#[cfg(all(feature = "net-h3-server", target_os = "linux"))]
fn make_quinn_server(
    chain_cert_key: &(Option<&[u8]>, &[u8], &[u8]),
    h3_cfg: &H3Config,
) -> std::io::Result<quinn::ServerConfig> {
    // create server config
    let alpn_protocols = vec![b"h3".to_vec()];
    let cfg = make_rustls_config(
        chain_cert_key,
        alpn_protocols,
        h3_cfg.client_ca_pem.as_deref(),
    )?;

    // create transport config
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(h3_cfg.max_idle_timeout.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "H3 could not set idle timeout",
        )
    })?));
    transport.keep_alive_interval(Some(h3_cfg.keep_alive_interval));
    transport.send_window(h3_cfg.send_window);
    transport.receive_window(quinn::VarInt::from_u32(h3_cfg.receive_window));
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(h3_cfg.max_concurrent_bidi_streams));
    transport
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(h3_cfg.max_concurrent_uni_streams));

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(cfg).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("H3 could not create quic TLS config: {e}"),
        )
    })?;
    let mut server = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_tls));
    server.transport = std::sync::Arc::new(transport);

    Ok(server)
}

#[cfg(all(
    feature = "net-h2-server",
    feature = "rt-tokio",
    not(feature = "rt-glommio")
))]
async fn serve_h2_listener<F: HFactory>(
    factory: std::sync::Arc<F>,
    listener: tokio::net::TcpListener,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    h2_cfg: std::sync::Arc<H2Config>,
    shard_id: usize,
    shutdown_shard: tokio_util::sync::CancellationToken,
) -> std::io::Result<()>
where
    F::HAsyncService: crate::network::http::session::HAsyncService<crate::network::http::h2_session::H2Session>
        + for<'a> crate::network::http::session::HAsyncService<
            crate::network::http::h1_session_async::H1SessionAsync<'a>,
        >,
{
    use std::sync::Arc;
    use tokio::{io::AsyncWriteExt, sync::Semaphore};
    // Local helper (shareable across threads/tasks)
    let is_tls_eof_no_close_notify: Arc<dyn Fn(&std::io::Error) -> bool + Send + Sync> =
        Arc::new(|e: &std::io::Error| -> bool {
            let msg = e.to_string();
            matches!(e.kind(), std::io::ErrorKind::UnexpectedEof)
                || msg.contains("peer closed connection without sending TLS close_notify")
                || msg.contains("unexpected eof")
                || msg.contains("UnexpectedEof")
        });

    tracing::info!(
        "Tokio H2/TLS shard {shard_id} listening on {}",
        listener
            .local_addr()
            .map_err(|e| std::io::Error::other(format!("local_addr: {e}")))?,
    );

    let sem = Arc::new(Semaphore::new(h2_cfg.max_sessions as usize));
    let local = tokio::task::LocalSet::new();
    let mut backoff = crate::network::http::h2_server::AcceptBackoff::default();

    local
        .run_until(async move {
            loop {
                let accept_res = tokio::select! {
                    _ = shutdown_shard.cancelled() => {
                        tracing::info!("h2 shard {shard_id} shutdown requested");
                        return Ok::<(), std::io::Error>(());
                    }
                    r = listener.accept() => r
                };

                let (mut stream, peer_addr) = match accept_res {
                    Ok(x) => {
                        backoff.succeeded();
                        x
                    }
                    Err(e) => {
                        tokio::select! {
                            _ = shutdown_shard.cancelled() => return Ok(()),
                            _ = backoff.failed(&e) => {}
                        }
                        continue;
                    }
                };

                let _ = stream.set_nodelay(true);
                let peer_ip = peer_addr.ip();

                // Try-acquire a session slot
                let permit = match sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = stream.shutdown().await;
                        continue;
                    }
                };

                let tls_acceptor = tls_acceptor.clone();
                let factory = factory.clone();
                let h2_cfg_cloned = h2_cfg.clone();
                let is_tls_eof_no_close_notify = is_tls_eof_no_close_notify.clone();
                let shutdown_shard_cloned = shutdown_shard.clone();

                tokio::task::spawn_local(async move {
                    let _permit = permit;

                    let Some(tls_acceptor) = tls_acceptor else {
                        let service = factory.async_service(shard_id);
                        if let Err(error) = crate::network::http::h2_server::serve_h1(
                            stream,
                            service,
                            &h2_cfg_cloned,
                            peer_ip,
                            shutdown_shard_cloned,
                        )
                        .await
                        {
                            tracing::debug!("HTTP/1 connection ended: {error}");
                        }
                        return;
                    };
                    // check for cancellation before starting TLS handshake
                    let mut stream_opt = Some(stream);
                    let tls_result = tokio::select! {
                        _ = shutdown_shard_cloned.cancelled() => {
                            if let Some(mut s) = stream_opt.take() {
                                let _ = s.shutdown().await;
                            }
                            return;
                        }

                        r = async {
                            let Some(s) = stream_opt.take() else {
                                return Err(std::io::Error::other("TCP stream already taken"));
                            };
                            let limit = crate::network::http::h2_server::io_limit(&h2_cfg_cloned);
                            crate::network::http::h2_server::within(limit, tls_acceptor.accept(s))
                                .await
                                .unwrap_or_else(|| Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TLS handshake timed out",
                                )))
                        } => r
                    };

                    // TLS handshake
                    let tls_stream = match tls_result {
                        Ok(s) => s,
                        Err(e) => {
                            error!("TLS handshake error (shard {shard_id}) from {peer_addr}: {e}");
                            return;
                        }
                    };

                    // check negotiated ALPN
                    let negotiated = tls_stream
                        .get_ref()
                        .1
                        .alpn_protocol()
                        .map(|v| String::from_utf8_lossy(v).to_string());

                    match negotiated.as_deref() {
                        Some("h2") => {
                            use crate::network::http::h2_server::serve_h2;

                            let service = factory.async_service(shard_id);
                            match serve_h2(
                                tls_stream,
                                service,
                                &h2_cfg_cloned,
                                peer_ip,
                                shutdown_shard_cloned,
                            )
                            .await
                            {
                                Ok(()) => {}
                                Err(e) if (*is_tls_eof_no_close_notify)(&e) => {}
                                Err(e) => {
                                    error!(
                                        "h2 serve error (shard {shard_id}) from {peer_addr}: {e}"
                                    );
                                }
                            }
                        }
                        _ => {
                            use crate::network::http::h2_server::serve_h1;

                            let service = factory.async_service(shard_id);
                            match serve_h1(
                                tls_stream,
                                service,
                                &h2_cfg_cloned,
                                peer_ip,
                                shutdown_shard_cloned,
                            )
                            .await
                            {
                                Ok(()) => {}
                                Err(e) if (*is_tls_eof_no_close_notify)(&e) => {}
                                Err(e) => {
                                    error!(
                                        "h1 serve error (shard {shard_id}) from {peer_addr}: {e}"
                                    );
                                }
                            }
                        }
                    }
                });
            }

            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        })
        .await
}

#[cfg(feature = "net-wt-server")]
fn make_wt_identity(chain_cert_key: (&[u8], &[u8])) -> std::io::Result<wtransport::Identity> {
    // Load full certificate chain (PEM or DER)
    fn load_cert_chain_pem(pem: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
        use rustls_pki_types::{CertificateDer, pem::PemObject};
        let mut ders = Vec::new();
        for item in CertificateDer::pem_slice_iter(pem) {
            let der =
                item.map_err(|e| std::io::Error::other(format!("Invalid cert in PEM: {e}")))?;
            ders.push(der.to_vec());
        }
        if ders.is_empty() {
            Err(std::io::Error::other("No certificates found in PEM"))
        } else {
            Ok(ders)
        }
    }

    fn load_cert_chain_der_or_pem(bytes: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
        // Heuristic: if it looks like PEM, parse as PEM; otherwise assume DER (single cert)
        let is_pem = bytes.starts_with(b"-----BEGIN");
        if is_pem {
            load_cert_chain_pem(bytes)
        } else {
            // Single DER cert
            Ok(vec![bytes.to_vec()])
        }
    }

    fn load_private_key_der_or_pem(bytes: &[u8]) -> std::io::Result<wtransport::tls::PrivateKey> {
        use rustls_pki_types::{PrivatePkcs8KeyDer, pem::PemObject};

        if bytes.starts_with(b"-----BEGIN") {
            // Try PKCS#8
            {
                let keys = PrivatePkcs8KeyDer::pem_slice_iter(bytes)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| std::io::Error::other(format!("Invalid PKCS#8 PEM key: {e}")))?;
                if let Some(k) = keys.into_iter().next() {
                    return Ok(wtransport::tls::PrivateKey::from_der_pkcs8(
                        k.secret_pkcs8_der().to_vec(),
                    ));
                }
            }
            Err(std::io::Error::other("No usable private key found in PEM"))
        } else {
            // Assume DER PKCS#8 by default; you can add a toggle if you need PKCS#1 here
            Ok(wtransport::tls::PrivateKey::from_der_pkcs8(bytes.to_vec()))
        }
    }

    let cert_chain_ders = load_cert_chain_der_or_pem(chain_cert_key.0)?;
    // Build wtransport cert chain
    let chain = {
        let mut v = Vec::with_capacity(cert_chain_ders.len());
        for der in cert_chain_ders {
            let c = wtransport::tls::Certificate::from_der(der)
                .map_err(|e| std::io::Error::other(format!("Certificate DER error: {e}")))?;
            v.push(c);
        }
        wtransport::tls::CertificateChain::new(v)
    };

    let key = load_private_key_der_or_pem(chain_cert_key.1)?;

    Ok(wtransport::Identity::new(chain, key))
}

#[cfg(feature = "net-wt-server")]
async fn serve_wt_endpoint<F: HFactory>(
    factory: std::sync::Arc<F>,
    endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Server>,
    wt_cfg: std::sync::Arc<crate::network::http::wt::WTConfig>,
    shard_id: usize,
    shutdown: tokio_util::sync::CancellationToken,
) -> std::io::Result<()>
where
    F::WtService: crate::network::http::wt::WtService,
{
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    tracing::info!(
        "WT shard {shard_id} listening on {}",
        endpoint.local_addr()?
    );

    let sem = Arc::new(Semaphore::new(wt_cfg.max_sessions));
    let local = tokio::task::LocalSet::new();

    local
        .run_until(async {
            loop {
                let incoming = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    incoming = endpoint.accept() => incoming,
                };

                // Admission control: cheap non-blocking gate
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    // No capacity: drop incoming fast; client will see refusal/timeout early
                    continue;
                };

                let service = factory.wt_service(shard_id);
                let request_timeout = wt_cfg.request_timeout;
                tokio::task::spawn_local(async move {
                    use crate::network::http::wt::{WtAdmission, WtRequest, WtService, WtSession};
                    let _permit = permit;
                    let mut svc = service;

                    let setup = async {
                        let session_req = incoming.await.map_err(|e| {
                            std::io::Error::other(format!("WT session request error: {e}"))
                        })?;
                        let decision = match svc.admit(&WtRequest::new(&session_req)).await {
                            Ok(decision) => decision,
                            Err(_) => {
                                // Policy errors may contain credentials. Fail closed without logging them.
                                tracing::warn!("WT admission failed; rejecting request");
                                WtAdmission::Forbidden
                            }
                        };
                        match decision {
                            WtAdmission::Accept => {
                                session_req.accept().await.map(Some).map_err(|e| {
                                    std::io::Error::other(format!("WT accept error: {e}"))
                                })
                            }
                            WtAdmission::Forbidden => {
                                session_req.forbidden().await;
                                Ok(None)
                            }
                            WtAdmission::NotFound => {
                                session_req.not_found().await;
                                Ok(None)
                            }
                            WtAdmission::TooManyRequests => {
                                session_req.too_many_requests().await;
                                Ok(None)
                            }
                        }
                    };
                    let conn = match tokio::time::timeout(request_timeout, setup).await {
                        Ok(Ok(Some(conn))) => conn,
                        Ok(Ok(None)) => return,
                        Ok(Err(e)) => {
                            error!("{e}");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!("WT request admission timed out");
                            return;
                        }
                    };

                    let mut sess = WtSession::new(conn);
                    if let Err(e) = svc.call(&mut sess).await {
                        error!("WT service error: {e}");
                    }
                });
            }
        })
        .await;
    endpoint.close(wtransport::VarInt::from_u32(0), b"server shutdown");
    drop(local);
    endpoint.wait_idle().await;
    Ok(())
}

/// Creates the services a server runs, and starts servers with them.
///
/// The associated service types carry no bound of their own: each `start_*`
/// and `serve_*` function requires what it runs them on, so a service that
/// uses a capability some session of that server lacks fails to compile where
/// it is started.
///
/// | Function | Requires |
/// |---|---|
/// | `start_h1`, `start_h1_tls` | `Service: for<'a> HService<H1Session<'a>>` |
/// | `start_h2_tls`, `serve_h2_tls`, `serve_http1` | `HAsyncService: HAsyncService<H2Session> + for<'a> HAsyncService<H1SessionAsync<'a>>` |
/// | `start_h3_tls` | `HAsyncService: HAsyncService<H3Session>` |
/// | `start_wt_tls`, `serve_wt_tls` | `WtService: WtService` |
pub trait HFactory: Send + Sync + Sized + 'static {
    /// The blocking service of the `may` HTTP/1.1 server.
    #[cfg(feature = "net-h1-server")]
    type Service: Send;

    /// The async service of the HTTP/2 (with its HTTP/1.1 side) and HTTP/3 servers.
    #[cfg(any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    type HAsyncService: Send;

    /// The service of the WebTransport server.
    #[cfg(feature = "net-wt-server")]
    type WtService: Send;

    // create a new http service for each connection
    #[cfg(feature = "net-h1-server")]
    fn service(&self, id: usize) -> Self::Service;

    // create a new http async service for each connection
    #[cfg(any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    fn async_service(&self, id: usize) -> Self::HAsyncService;

    // create a new webtransport service for each connection
    #[cfg(feature = "net-wt-server")]
    fn wt_service(&self, id: usize) -> Self::WtService;

    /// Every `start_*` and `serve_*` function calls this once with the
    /// address it is about to serve on, before accepting anything, and fails
    /// to start if it returns an error. A factory overrides it to refuse
    /// addresses it is unsafe on (for example a public address with no
    /// authentication configured) or to start work that lives as long as the
    /// server. The default accepts any address and does nothing.
    fn on_start(&self, _addr: std::net::SocketAddr) -> std::io::Result<()> {
        Ok(())
    }

    /// Serve HTTP/2 and HTTP/1.1 (including WebSocket upgrades) on the caller's Tokio runtime.
    ///
    /// This method owns a LocalSet for non-Send service futures, but creates no threads or
    /// runtimes. Drive it alongside other services with `tokio::join!` or `try_join!`.
    /// `num_of_shards` is only used by `start_h2_tls`; this serves the supplied listener.
    /// Cancellation stops acceptance and drops active connection tasks before returning.
    #[cfg(all(
        feature = "net-h2-server",
        feature = "rt-tokio",
        not(feature = "rt-glommio")
    ))]
    #[allow(async_fn_in_trait)] // Service futures intentionally support non-Send state.
    async fn serve_h2_tls(
        self,
        listener: tokio::net::TcpListener,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        h2_cfg: H2Config,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h2_session::H2Session,
            > + for<'a> crate::network::http::session::HAsyncService<
                crate::network::http::h1_session_async::H1SessionAsync<'a>,
            >,
    {
        self.on_start(listener.local_addr()?)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(make_rustls_config(
            &chain_cert_key,
            h2_cfg.alpn_protocols.clone(),
            h2_cfg.client_ca_pem.as_deref(),
        )?));
        serve_h2_listener(
            std::sync::Arc::new(self),
            listener,
            Some(acceptor),
            std::sync::Arc::new(h2_cfg),
            0,
            shutdown,
        )
        .await
    }

    /// Serve plaintext HTTP/1.1 on the caller's Tokio runtime (for loopback development or TLS termination).
    /// Uses the same bounded HTTP/1 fallback implementation as `serve_h2_tls`.
    #[cfg(all(
        feature = "net-h2-server",
        feature = "rt-tokio",
        not(feature = "rt-glommio")
    ))]
    #[allow(async_fn_in_trait)]
    async fn serve_http1(
        self,
        listener: tokio::net::TcpListener,
        config: H2Config,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h2_session::H2Session,
            > + for<'a> crate::network::http::session::HAsyncService<
                crate::network::http::h1_session_async::H1SessionAsync<'a>,
            >,
    {
        self.on_start(listener.local_addr()?)?;
        serve_h2_listener(
            std::sync::Arc::new(self),
            listener,
            None,
            std::sync::Arc::new(config),
            0,
            shutdown,
        )
        .await
    }

    /// Serve WebTransport on the caller's Tokio runtime using an already-bound UDP socket.
    ///
    /// Like `serve_h2_tls`, this owns a LocalSet, not a runtime or worker thread.
    /// `num_of_shards` is not used; this serves the supplied socket.
    /// Cancellation closes the endpoint, drops service tasks, and waits for QUIC cleanup.
    #[cfg(feature = "net-wt-server")]
    #[allow(async_fn_in_trait)] // Service futures intentionally support non-Send state.
    async fn serve_wt_tls(
        self,
        socket: std::net::UdpSocket,
        chain_cert_key: (&[u8], &[u8]),
        wt_cfg: crate::network::http::wt::WTConfig,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::WtService: crate::network::http::wt::WtService,
    {
        self.on_start(socket.local_addr()?)?;
        let identity = make_wt_identity(chain_cert_key)?;
        let config = wtransport::ServerConfig::builder()
            .with_bind_socket(socket)
            .with_custom_transport(identity, wt_cfg.transport_config()?)
            .keep_alive_interval(Some(wt_cfg.keep_alive_interval))
            .build();
        let endpoint = wtransport::Endpoint::server(config)?;
        serve_wt_endpoint(
            std::sync::Arc::new(self),
            endpoint,
            std::sync::Arc::new(wt_cfg),
            0,
            shutdown,
        )
        .await
    }

    /// Start the http service
    #[cfg(feature = "net-h1-server")]
    fn start_h1<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        cfg: H1Config,
    ) -> std::io::Result<may::coroutine::JoinHandle<()>>
    where
        Self::Service: for<'a> crate::network::http::session::HService<
                crate::network::http::h1_session::H1Session<'a>,
            >,
    {
        let stacksize = if cfg.stack_size > 0 {
            cfg.stack_size
        } else {
            error!("stacksize can not be zero, using default stack size (512 KB) for H1 server");
            512 * 1024
        };
        let listener = may::net::TcpListener::bind(addr)?;
        self.on_start(listener.local_addr()?)?;
        super::date::start_date_ticker();
        may::go!(
            may::coroutine::Builder::new()
                .name("Sib_H1_Factory".to_owned())
                .stack_size(stacksize),
            move || {
                use crate::network::http::h1_server::{ConnLimits, serve};

                #[cfg(unix)]
                use std::os::fd::AsRawFd;
                #[cfg(windows)]
                use std::os::windows::io::AsRawSocket;

                let limits = ConnLimits::from_config(&cfg);
                let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut backoff = AcceptBackoff::default();
                for stream in listener.incoming() {
                    let mut stream = match stream {
                        Ok(stream) => {
                            backoff.succeeded();
                            stream
                        }
                        Err(e) => {
                            backoff.failed(&e);
                            continue;
                        }
                    };
                    // Over the limit: close at once rather than queue the client.
                    let Some(slot) = SessionSlot::acquire(&live, cfg.max_sessions) else {
                        continue;
                    };

                    // get the client IP address
                    let peer_addr = stream.peer_addr().unwrap_or(std::net::SocketAddr::new(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        0,
                    ));

                    #[cfg(unix)]
                    let id = stream.as_raw_fd() as usize;
                    #[cfg(windows)]
                    let id = stream.as_raw_socket() as usize;

                    if let Err(e) = stream.set_nodelay(true) {
                        error!("set_nodelay failed for {peer_addr}: {e}");
                        continue;
                    }
                    // Bound idle and stalled connections, as start_h1_tls does.
                    let _ = stream.set_read_timeout(Some(cfg.io_timeout));
                    let _ = stream.set_write_timeout(Some(cfg.io_timeout));
                    let service = self.service(id);
                    let builder = may::coroutine::Builder::new()
                        .id(may_worker_for(id))
                        .stack_size(stacksize);
                    let spawned = may::go!(builder, move || {
                        let _slot = slot;
                        if let Err(e) = serve(&mut stream, &peer_addr.ip(), service, limits) {
                            log_h1_conn_error("h1 connection", &peer_addr, &e);
                            stream.shutdown(std::net::Shutdown::Both).ok();
                        }
                    });
                    if let Err(e) = spawned {
                        error!("could not start a coroutine for {peer_addr}: {e}");
                    }
                }
            }
        )
    }

    #[cfg(feature = "net-h1-server")]
    fn start_h1_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        cfg: H1Config,
    ) -> std::io::Result<may::coroutine::JoinHandle<()>>
    where
        Self::Service: for<'a> crate::network::http::session::HService<
                crate::network::http::h1_session::H1Session<'a>,
            >,
    {
        use std::net::Shutdown;

        let tls_acceptor = std::sync::Arc::new(make_h1_tls_acceptor(&chain_cert_key, &cfg)?);

        let stacksize = if cfg.stack_size > 0 {
            cfg.stack_size
        } else {
            error!(
                "stacksize can not be zero, using default stack size (512 KB) for H1 TLS server"
            );
            512 * 1024
        };
        let listener = may::net::TcpListener::bind(addr)?;
        self.on_start(listener.local_addr()?)?;
        super::date::start_date_ticker();

        may::go!(
            may::coroutine::Builder::new()
                .name("Sib_H1_TLS_Factory".to_owned())
                .stack_size(stacksize),
            move || {
                use crate::network::http::h1_server::{ConnLimits, DeadlineStream, serve_tls};

                #[cfg(unix)]
                use std::os::fd::AsRawFd;
                #[cfg(windows)]
                use std::os::windows::io::AsRawSocket;

                let limits = ConnLimits::from_config(&cfg);
                let io_timeout = (!cfg.io_timeout.is_zero()).then_some(cfg.io_timeout);
                let live = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut backoff = AcceptBackoff::default();
                for stream_incoming in listener.incoming() {
                    let stream = match stream_incoming {
                        Ok(stream) => {
                            backoff.succeeded();
                            stream
                        }
                        Err(e) => {
                            backoff.failed(&e);
                            continue;
                        }
                    };
                    // Over the limit: close at once rather than queue the client.
                    let Some(slot) = SessionSlot::acquire(&live, cfg.max_sessions) else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(cfg.io_timeout));
                    let _ = stream.set_read_timeout(Some(cfg.io_timeout));

                    let peer_addr = stream.peer_addr().unwrap_or_else(|_| {
                        std::net::SocketAddr::new(
                            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                            0,
                        )
                    });

                    #[cfg(unix)]
                    let id = stream.as_raw_fd() as usize;
                    #[cfg(windows)]
                    let id = stream.as_raw_socket() as usize;

                    let builder = may::coroutine::Builder::new()
                        .id(may_worker_for(id))
                        .stack_size(stacksize);
                    let service = self.service(id);
                    let stream_cloned = stream.try_clone();
                    let tls_acceptor_cloned = tls_acceptor.clone();

                    let spawned = may::go!(builder, move || {
                        let _slot = slot;
                        // The whole handshake, not each read of it, must finish
                        // within io_timeout, or a slow client holds the slot.
                        let deadline =
                            io_timeout.and_then(|t| std::time::Instant::now().checked_add(t));
                        let stream = DeadlineStream::new(stream, deadline, io_timeout);
                        match tls_acceptor_cloned.accept(stream) {
                            Ok(mut tls_stream) => {
                                tls_stream.get_mut().clear_deadline();
                                if let Err(e) =
                                    serve_tls(&mut tls_stream, &peer_addr.ip(), service, limits)
                                {
                                    tls_stream.get_mut().tcp().shutdown(Shutdown::Both).ok();
                                    log_h1_conn_error("h1 TLS connection", &peer_addr, &e);
                                }
                            }
                            Err(e) => {
                                // Scanners and clients that go away cause most of these.
                                tracing::debug!("TLS handshake failed {e} from {peer_addr}");
                                match stream_cloned {
                                    Ok(stream_owned) => {
                                        stream_owned.shutdown(Shutdown::Both).ok();
                                    }
                                    Err(e) => {
                                        error!(
                                            "Failed to shut down the stream after TLS handshake failure: {e} from {peer_addr}"
                                        );
                                    }
                                };
                            }
                        }
                    });
                    if let Err(e) = spawned {
                        error!("could not start a coroutine for {peer_addr}: {e}");
                    }
                }
            }
        )
    }

    /// Start the h2 service with TLS based on glommio on linux
    #[cfg(all(
        feature = "net-h2-server",
        feature = "rt-glommio",
        not(feature = "rt-tokio"),
        target_os = "linux",
    ))]
    fn start_h2_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        h2_cfg: H2Config,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h2_session::H2Session,
            > + for<'a> crate::network::http::session::HAsyncService<
                crate::network::http::h1_session_async::H1SessionAsync<'a>,
            >,
    {
        // get socket address
        let socket_addr = resolve_addr!(addr)?;
        self.on_start(socket_addr)?;

        // create tls acceptor
        let tls_acceptor =
            futures_rustls::TlsAcceptor::from(std::sync::Arc::new(make_rustls_config(
                &chain_cert_key,
                h2_cfg.alpn_protocols.clone(),
                h2_cfg.client_ca_pem.as_deref(),
            )?));

        let factory = std::sync::Arc::new(self);

        glommio::LocalExecutorPoolBuilder::new(glommio::PoolPlacement::MaxSpread(
            h2_cfg.num_of_shards,
            glommio::CpuSet::online().ok(),
        ))
        .on_all_shards(move || {
            // Per-shard clones
            let tls_acceptor = tls_acceptor.clone();
            let factory = factory.clone();
            let h2_cfg = h2_cfg.clone();
            let shutdown = shutdown.clone();

            async move {
                let shard_id = glommio::executor().id();

                // Listener per shard with SO_REUSEPORT
                let listener =
                    match make_socket(socket_addr, socket2::Protocol::TCP, h2_cfg.backlog) {
                        Ok(socket) => {
                            use std::os::fd::{FromRawFd, IntoRawFd};
                            unsafe { glommio::net::TcpListener::from_raw_fd(socket.into_raw_fd()) }
                        }
                        Err(e) => {
                            error!("Failed to create h2 listener on {socket_addr}: {e}");
                            return;
                        }
                    };

                tracing::info!("Shard {shard_id} listening for H2/TLS on {socket_addr}");

                // Per-shard session limiter
                let sem = std::rc::Rc::new(glommio::sync::Semaphore::new(h2_cfg.max_sessions));
                let mut backoff = crate::network::http::h2_server::AcceptBackoff::default();

                loop {
                    // Graceful shutdown: stop accepting once cancelled, even while
                    // waiting in accept(), as the tokio variant does. Live
                    // connections see the same token and end too.
                    let accepted = futures_lite::future::or(
                        async {
                            shutdown.cancelled().await;
                            None
                        },
                        async { Some(listener.accept().await) },
                    )
                    .await;
                    let Some(accepted) = accepted else {
                        tracing::info!("Shard {shard_id} shutting down (cancelled)");
                        break;
                    };
                    let stream = match accepted {
                        Ok(s) => {
                            backoff.succeeded();
                            s
                        }
                        Err(e) => {
                            backoff.failed(&std::io::Error::other(e.to_string())).await;
                            continue;
                        }
                    };

                    // Try-acquire a session slot now; if none, close fast to drain the listen queue.
                    let sess_token = match std::rc::Rc::clone(&sem).try_acquire_static_permit(1) {
                        Ok(p) => p,
                        Err(_) => {
                            let _ = stream.shutdown(std::net::Shutdown::Both).await;
                            continue;
                        }
                    };

                    // Set no delay
                    let _ = stream.set_nodelay(true);

                    let peer_ip = stream
                        .peer_addr()
                        .unwrap_or_else(|_| {
                            std::net::SocketAddr::new(
                                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                                0,
                            )
                        })
                        .ip();

                    let factory_cloned = std::sync::Arc::clone(&factory);
                    let h2_cfg_cloned = h2_cfg.clone();
                    let acceptor = tls_acceptor.clone();
                    let shutdown_cloned = shutdown.clone();

                    glommio::spawn_local({
                        async move {
                            // Hold for the lifetime of the session
                            let _permit = sess_token;

                            // Handshake off the accept loop and bounded, so a silent
                            // peer cannot stall the shard or hold its slot forever.
                            use crate::network::http::h2_server::{io_limit, within};
                            let handshake =
                                within(io_limit(&h2_cfg_cloned), acceptor.accept(stream)).await;
                            let tls_stream = match handshake {
                                Some(Ok(s)) => s,
                                Some(Err(e)) => {
                                    error!("H2 TLS handshake error (shard {shard_id}): {e}");
                                    return;
                                }
                                None => {
                                    error!("H2 TLS handshake timed out (shard {shard_id})");
                                    return;
                                }
                            };

                            // check negotiated ALPN
                            let negotiated = tls_stream
                                .get_ref()
                                .1
                                .alpn_protocol()
                                .map(|v| String::from_utf8_lossy(v).to_string());

                            match negotiated.as_deref() {
                                Some("h2") => {
                                    use crate::network::http::h2_server::serve_h2;
                                    let service = factory_cloned.async_service(shard_id);
                                    if let Err(e) = serve_h2(
                                        tls_stream,
                                        service,
                                        &h2_cfg_cloned,
                                        peer_ip,
                                        shutdown_cloned,
                                    )
                                    .await
                                    {
                                        error!("h2 serve error (shard {shard_id}): {e}");
                                    }
                                }
                                _ => {
                                    use crate::network::http::h2_server::serve_h1;
                                    let service = factory_cloned.async_service(shard_id);
                                    if let Err(e) =
                                        serve_h1(tls_stream, service, &h2_cfg_cloned, peer_ip).await
                                    {
                                        error!("h1 fallback serve error (shard {shard_id}): {e}");
                                    }
                                }
                            };
                        }
                    })
                    .detach();
                }
            }
        })
        .map_err(|e| {
            std::io::Error::other(format!("Failed to create H2 Glommio executor pool: {e}"))
        })?
        .join_all();

        Ok(())
    }

    /// Start the H2/TLS service on dedicated Tokio shard threads.
    #[cfg(all(
        feature = "net-h2-server",
        feature = "rt-tokio",
        not(feature = "rt-glommio")
    ))]
    fn start_h2_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        h2_cfg: H2Config,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h2_session::H2Session,
            > + for<'a> crate::network::http::session::HAsyncService<
                crate::network::http::h1_session_async::H1SessionAsync<'a>,
            >,
    {
        use std::sync::Arc;
        use tokio::net::TcpListener;

        // Resolve bind address once
        let socket_addr = resolve_addr!(addr)?;
        self.on_start(socket_addr)?;

        // Shared TLS acceptor
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(make_rustls_config(
            &chain_cert_key,
            h2_cfg.alpn_protocols.clone(),
            h2_cfg.client_ca_pem.as_deref(),
        )?));

        let factory = Arc::new(self);
        let h2_cfg_arc = Arc::new(h2_cfg);

        // Prepare listeners (use your make_socket for each shard)
        let requested_shards = h2_cfg_arc.num_of_shards.max(1);
        let mut std_listeners: Vec<std::net::TcpListener> = Vec::new();

        for shard_id in 0..requested_shards {
            match make_socket(socket_addr, socket2::Protocol::TCP, h2_cfg_arc.backlog) {
                Ok(sock) => {
                    let std_listener: std::net::TcpListener = sock.into();
                    std_listeners.push(std_listener);
                }
                Err(e) => {
                    // If additional binds fail (likely no SO_REUSEPORT), fall back to first listener.
                    if shard_id > 0 && e.kind() == std::io::ErrorKind::AddrInUse {
                        tracing::warn!(
                            "SO_REUSEPORT unavailable; falling back to a single shard ({} -> 1)",
                            requested_shards
                        );
                        std_listeners.truncate(1);
                        break;
                    } else {
                        return Err(e);
                    }
                }
            }
        }

        // One OS thread per shard, each with a current-thread Tokio runtime + LocalSet
        let mut handles = Vec::with_capacity(std_listeners.len());

        for (shard_id, std_listener) in std_listeners.into_iter().enumerate() {
            let tls_acceptor = tls_acceptor.clone();
            let factory = factory.clone();
            let h2_cfg = h2_cfg_arc.clone();
            let shutdown_shard = shutdown.clone();

            handles.push(
                std::thread::Builder::new()
                    .name(format!("h2-shard-{shard_id}"))
                    .spawn(move || -> std::io::Result<()> {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;

                        rt.block_on(async move {
                            let listener = TcpListener::from_std(std_listener).map_err(|e| {
                                std::io::Error::other(format!("tokio from_std: {e}"))
                            })?;

                            serve_h2_listener(
                                factory,
                                listener,
                                Some(tls_acceptor),
                                h2_cfg,
                                shard_id,
                                shutdown_shard,
                            )
                            .await
                        })?;

                        Ok(())
                    })?,
            );
        }

        // block by joining shard threads
        for h in handles {
            h.join()
                .map_err(|_| std::io::Error::other("A shard thread panicked in start_h2_tls"))??;
        }

        Ok(())
    }

    /// Start the h3 service with TLS based on glommio on linux
    #[cfg(all(
        all(feature = "net-h3-server", target_os = "linux"),
        feature = "rt-glommio",
        not(feature = "rt-tokio"),
        target_os = "linux",
    ))]
    fn start_h3_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        h3_cfg: H3Config,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h3_session::H3Session,
            >,
    {
        let server = make_quinn_server(&chain_cert_key, &h3_cfg)?;
        let socket_addr = resolve_addr!(addr)?;
        self.on_start(socket_addr)?;
        let factory = std::sync::Arc::new(self);

        glommio::LocalExecutorPoolBuilder::new(glommio::PoolPlacement::MaxSpread(
            h3_cfg.num_of_shards,
            glommio::CpuSet::online().ok(),
        ))
        .on_all_shards(move || {
            // Per-shard clones
            let factory = factory.clone();
            let h3_cfg = h3_cfg.clone();

            async move {
                let shard_id = glommio::executor().id();

                // Runtime per shard with SO_REUSEPORT
                let endpoint_res =
                    match make_socket(socket_addr, socket2::Protocol::UDP, h3_cfg.backlog) {
                        Ok(socket) => {
                            let std_sock: std::net::UdpSocket = socket.into();
                            let ep_cfg = quinn::EndpointConfig::default();
                            let runtime = std::sync::Arc::new(quinn::AsyncStdRuntime);
                            quinn::Endpoint::new(ep_cfg, Some(server), std_sock, runtime)
                        }
                        Err(e) => {
                            error!("Failed to create h3 listener on {socket_addr}: {e}");
                            return;
                        }
                    };
                let endpoint = match &endpoint_res {
                    Ok(ep) => ep,
                    Err(e) => {
                        error!("H3 endpoint creation error on shard {shard_id}: {e}");
                        return;
                    }
                };

                // Per-shard concurrency budget
                tracing::info!("Shard {shard_id} listening for H3/TLS on {socket_addr}");

                let sem = std::rc::Rc::new(glommio::sync::Semaphore::new(h3_cfg.max_sessions));
                let limits = h3_limits(&h3_cfg);
                while let Some(incoming) = endpoint.accept().await {
                    // Rate-limit check
                    let peer_ip = incoming.remote_address().ip();

                    // Acquire a session slot (or skip if none available)
                    let permit = match std::rc::Rc::clone(&sem).try_acquire_static_permit(1) {
                        Ok(p) => p,
                        Err(_) => {
                            // Tell the peer immediately; don't just drop.
                            incoming.refuse();
                            continue;
                        }
                    };

                    let factory_cloned = std::sync::Arc::clone(&factory);

                    // accept connection
                    glommio::spawn_local(async move {
                        // Hold for the lifetime of the session
                        let _permit = permit;

                        match incoming.await {
                            Ok(connection) => {
                                use crate::network::http::h3_server::serve;
                                let service = factory_cloned.async_service(shard_id);

                                if let Err(e) = serve(connection, service, peer_ip, limits).await {
                                    error!("h3 serve error (shard {shard_id}): {e}");
                                }
                            }
                            Err(e) => {
                                error!("h3 handshake error (shard {shard_id}): {e}");
                            }
                        };
                    })
                    .detach();
                }
            }
        })
        .map_err(|e| {
            std::io::Error::other(format!("Failed to create H3 Glommio executor pool: {e}"))
        })?
        .join_all();

        Ok(())
    }

    /// Start the h3 service with TLS based on tokio (multi-shard using num_of_shards + make_socket)
    #[cfg(all(
        all(feature = "net-h3-server", target_os = "linux"),
        feature = "rt-tokio",
        not(feature = "rt-glommio")
    ))]
    fn start_h3_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (Option<&[u8]>, &[u8], &[u8]),
        h3_cfg: H3Config,
    ) -> std::io::Result<()>
    where
        Self::HAsyncService: crate::network::http::session::HAsyncService<
                crate::network::http::h3_session::H3Session,
            >,
    {
        use std::sync::Arc;
        use tokio::sync::Semaphore;
        use tracing::{info, warn};

        let server = make_quinn_server(&chain_cert_key, &h3_cfg)?;
        let socket_addr = resolve_addr!(addr)?;
        self.on_start(socket_addr)?;

        let factory = Arc::new(self);
        let h3_cfg_arc = Arc::new(h3_cfg);

        // Bind one UDP socket per shard using your helper (SO_REUSEPORT when available)
        let requested_shards = h3_cfg_arc.num_of_shards.max(1);
        let mut udp_sockets: Vec<std::net::UdpSocket> = Vec::new();
        for shard_id in 0..requested_shards {
            match make_socket(socket_addr, socket2::Protocol::UDP, h3_cfg_arc.backlog) {
                Ok(sock) => udp_sockets.push(sock.into()),
                Err(e) => {
                    if shard_id > 0 && e.kind() == std::io::ErrorKind::AddrInUse {
                        warn!(
                            "H3: SO_REUSEPORT unavailable; falling back to a single shard ({} -> 1)",
                            requested_shards
                        );
                        udp_sockets.truncate(1);
                        break;
                    } else {
                        return Err(e);
                    }
                }
            }
        }

        // One OS thread per shard; each has a current-thread runtime + LocalSet for !Send tasks
        let mut handles = Vec::with_capacity(udp_sockets.len());
        for (shard_id, std_sock) in udp_sockets.into_iter().enumerate() {
            let server = server.clone();
            let factory = factory.clone();
            let h3_cfg = h3_cfg_arc.clone();

            handles.push(
                std::thread::Builder::new()
                    .name(format!("h3-shard-{shard_id}"))
                    .spawn(move || -> std::io::Result<()> {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;

                        rt.block_on(async move {
                            // Create endpoint on this shard’s UDP socket
                            let ep_cfg = quinn::EndpointConfig::default();
                            let runtime = std::sync::Arc::new(quinn::TokioRuntime);
                            let endpoint =
                                match quinn::Endpoint::new(ep_cfg, Some(server), std_sock, runtime)
                                {
                                    Ok(ep) => ep,
                                    Err(e) => {
                                        info!("H3 endpoint creation error (shard {shard_id}): {e}");
                                        return Err(std::io::Error::other(e));
                                    }
                                };

                            info!("Tokio H3/TLS shard {shard_id} listening on {}", socket_addr);

                            let sem = Arc::new(Semaphore::new(h3_cfg.max_sessions as usize));
                            let limits = h3_limits(&h3_cfg);
                            let local = tokio::task::LocalSet::new();

                            local
                                .run_until(async move {
                                    loop {
                                        let Some(incoming) = endpoint.accept().await else {
                                            // Endpoint closed
                                            break;
                                        };

                                        // Get peer ip
                                        let peer_ip = incoming.remote_address().ip();

                                        // Try-acquire a session slot (non-blocking)
                                        let permit = match sem.clone().try_acquire_owned() {
                                            Ok(p) => p,
                                            Err(_) => {
                                                // Prefer refusing so the client learns quickly.
                                                incoming.refuse();
                                                continue;
                                            }
                                        };

                                        let factory_cloned = factory.clone();

                                        // Now it's safe to use spawn_local
                                        tokio::task::spawn_local(async move {
                                            let _permit = permit;
                                            match incoming.await {
                                                Ok(connection) => {
                                                    use crate::network::http::h3_server::serve;
                                                    let service =
                                                        factory_cloned.async_service(shard_id);
                                                    if let Err(e) =
                                                        serve(connection, service, peer_ip, limits)
                                                            .await
                                                    {
                                                        error!(
                                                            "h3 serve error (shard {shard_id}): {e}"
                                                        );
                                                    }
                                                }
                                                Err(e) => {
                                                    error!(
                                                        "h3 handshake error (shard {shard_id}): {e}"
                                                    );
                                                }
                                            }
                                        });
                                    }
                                })
                                .await;

                            Ok(())
                        })?;

                        Ok(())
                    })?,
            );
        }

        // Join shard threads and propagate any error
        for h in handles {
            h.join().map_err(|_| {
                std::io::Error::other("A shard thread panicked in start_h3_tls (tokio)")
            })??
        }

        Ok(())
    }

    /// Serve WebTransport on a thread of its own, with its own Tokio runtime,
    /// until `shutdown` is cancelled or the endpoint fails; either way this
    /// returns the result.
    ///
    /// The UDP socket is bound before this starts serving, so an address in use
    /// is returned at once. It serves one shard: WebTransport endpoints cannot
    /// share a UDP port, so a larger `num_of_shards` is served as 1, with a
    /// warning. To serve more, bind one socket each and call `serve_wt_tls`.
    #[cfg(feature = "net-wt-server")]
    fn start_wt_tls<L: std::net::ToSocketAddrs>(
        self,
        addr: L,
        chain_cert_key: (&[u8], &[u8]),
        wt_cfg: crate::network::http::wt::WTConfig,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()>
    where
        Self::WtService: crate::network::http::wt::WtService,
    {
        use std::sync::Arc;

        let identity = make_wt_identity(chain_cert_key)?;

        // Resolve address coherently
        let bind = match addr.to_socket_addrs()?.next() {
            Some(socket_addr) => socket_addr,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Could not resolve address",
                ));
            }
        };
        self.on_start(bind)?;

        wt_cfg.transport_config()?;
        if wt_cfg.num_of_shards > 1 {
            tracing::warn!(
                "WT: start_wt_tls serves one shard; ignoring num_of_shards = {}",
                wt_cfg.num_of_shards
            );
        }
        // Bind here, so an address in use or not permitted is returned to the caller.
        let socket = std::net::UdpSocket::bind(bind)?;
        let factory = Arc::new(self);
        let wt_cfg = Arc::new(wt_cfg);

        let handle = std::thread::Builder::new()
            .name("wt-shard-0".to_string())
            .spawn(move || -> std::io::Result<()> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;

                rt.block_on(async move {
                    let cfg = wtransport::ServerConfig::builder()
                        .with_bind_socket(socket)
                        .with_custom_transport(identity, wt_cfg.transport_config()?)
                        .keep_alive_interval(Some(wt_cfg.keep_alive_interval))
                        .build();
                    let endpoint = wtransport::Endpoint::server(cfg).map_err(|e| {
                        std::io::Error::other(format!("WT failed to create endpoint: {e}"))
                    })?;

                    serve_wt_endpoint(factory, endpoint, wt_cfg, 0, shutdown).await
                })
            })?;

        handle
            .join()
            .map_err(|_| std::io::Error::other("WT shard panicked"))?
    }
}

#[cfg(any(
    feature = "net-h1-server",
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
/// Parse an authority without userinfo (RFC 3986 `host [ ":" port ]`):
/// - "example.com"
/// - "example.com:8080"
/// - "[::1]"
/// - "[::1]:8443"
///
/// The host must be an IPv6 literal in brackets or a reg-name (letters,
/// digits, `-._~!$&'()*+,;=` and `%`), and the port, if any, a number up to
/// 65535; an empty port (`"example.com:"`) counts as none. Anything else,
/// such as `"a@b"`, `"a/b"` or `"a:99999"`, is `None`.
pub(crate) fn parse_authority(s: &str) -> Option<(String, Option<u16>)> {
    fn port(digits: &str) -> Option<Option<u16>> {
        if digits.is_empty() {
            return Some(None);
        }
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok().map(Some)
    }

    let trim = s.trim();
    if let Some(bracketed) = trim.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match rest {
            "" => None,
            _ => port(rest.strip_prefix(':')?)?,
        };
        return Some((host.to_string(), port));
    }

    let (host, port) = match trim.rsplit_once(':') {
        Some((host, digits)) => (host, port(digits)?),
        None => (trim, None),
    };
    let reg_name = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%".contains(&b);
    if host.is_empty() || !host.bytes().all(reg_name) {
        return None;
    }
    Some((host.to_string(), port))
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/server_tests.rs"]
pub mod tests;

#[cfg(all(
    test,
    feature = "rt-tokio",
    not(feature = "rt-glommio"),
    feature = "net-h2-server",
    feature = "net-wt-server"
))]
#[path = "../../../tests/unit/network/http/shared_runtime_tests.rs"]
mod shared_runtime_tests;
