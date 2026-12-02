//! Plain STUN over UDP, for server-reflexive candidates.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tracing::warn;

/// One outstanding STUN binding request.
pub(super) struct StunQuery {
    /// Index of the socket the request goes out on.
    pub(super) socket: usize,
    pub(super) server: SocketAddr,
    pub(super) tx_id: [u8; 12],
    pub(super) sent: u32,
    pub(super) next_send: Instant,
}

/// Binding requests per STUN query before it is given up.
pub(super) const STUN_ATTEMPTS: u32 = 4;

/// First retransmission delay; it doubles after each attempt.
pub(super) const STUN_RTO: Duration = Duration::from_millis(500);

/// Time allowed to resolve one STUN server's name.
const STUN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_DEFAULT_PORT: u16 = 3478;

/// Host and port of a `stun:` URL, or `None` for anything else (`stuns:`,
/// `turn:`, malformed). A `?transport=` suffix is ignored.
pub(super) fn parse_stun_url(url: &str) -> Option<(String, u16)> {
    let rest = url.trim().strip_prefix("stun:")?;
    let rest = rest.split('?').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        match after {
            "" => (host, STUN_DEFAULT_PORT),
            _ => (host, after.strip_prefix(':')?.parse().ok()?),
        }
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (rest, STUN_DEFAULT_PORT),
        }
    };
    (!host.is_empty() && !host.contains(['/', '@', ' '])).then(|| (host.to_owned(), port))
}

/// A STUN binding request (RFC 5389) with no attributes.
pub(super) fn stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut msg = [0u8; 20];
    msg[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    msg[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg[8..20].copy_from_slice(tx_id);
    msg
}

/// The mapped address in a successful binding response to `tx_id`, from
/// XOR-MAPPED-ADDRESS or else MAPPED-ADDRESS. `None` for anything else.
pub(super) fn parse_stun_binding_response(msg: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    let header = msg.get(..20)?;
    if header[0..2] != 0x0101_u16.to_be_bytes()
        || header[4..8] != STUN_MAGIC_COOKIE.to_be_bytes()
        || header[8..20] != tx_id[..]
    {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut attrs = msg.get(20..20 + len)?;
    let mut mapped = None;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + len)?;
        match kind {
            0x0020 => return stun_address(value, Some(tx_id)),
            0x0001 => mapped = stun_address(value, None),
            _ => {}
        }
        // Attribute values are padded to four bytes.
        attrs = attrs.get(4 + len.div_ceil(4) * 4..).unwrap_or_default();
    }
    mapped
}

/// Decodes a (XOR-)MAPPED-ADDRESS value; `tx_id` is given for the XOR form.
pub(super) fn stun_address(value: &[u8], tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    let mut mask = [0u8; 16];
    if let Some(tx_id) = tx_id {
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..].copy_from_slice(tx_id);
    }
    let port = u16::from_be_bytes([value.get(2)? ^ mask[0], value.get(3)? ^ mask[1]]);
    let unmask =
        |bytes: &[u8]| -> Vec<u8> { bytes.iter().zip(mask.iter()).map(|(b, m)| b ^ m).collect() };
    let ip = match *value.get(1)? {
        0x01 => {
            let o: [u8; 4] = unmask(value.get(4..8)?).try_into().ok()?;
            IpAddr::from(o)
        }
        0x02 => {
            let o: [u8; 16] = unmask(value.get(4..20)?).try_into().ok()?;
            IpAddr::from(o)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Resolves the configured STUN servers.
pub(super) async fn resolve_stun_servers(urls: &[String]) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for url in urls {
        let Some((host, port)) = parse_stun_url(url) else {
            continue;
        };
        match tokio::time::timeout(
            STUN_RESOLVE_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(addrs)) => servers.extend(addrs),
            Ok(Err(e)) => warn!("STUN server {url}: {e}"),
            Err(_) => warn!("STUN server {url}: name lookup timed out"),
        }
    }
    servers
}
