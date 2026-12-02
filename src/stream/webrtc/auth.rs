//! Who may open WS signalling: loopback rules, the `Origin` allow-list and
//! the shared-secret token.

use super::server::Server;
use crate::network::http::session::Session;
use std::net::IpAddr;

/// Extract the WS auth token from the `?token=` query parameter or the
/// `Sec-WebSocket-Protocol` header (the two channels a browser `WebSocket` can use).
fn ws_token_from_request<S: Session>(session: &S) -> Option<String> {
    let query = session.req_query();
    for pair in query.trim_start_matches('?').split('&') {
        if let Some(v) = pair.strip_prefix("token=") {
            // Browsers send it through encodeURIComponent.
            return percent_decode(v);
        }
    }
    session
        .req_header(&http::HeaderName::from_static("sec-websocket-protocol"))
        .and_then(|v| v.to_str().ok().map(|s| s.trim().to_owned()))
}

/// Decode `%XX` escapes in a query value; `+` stays literal. Malformed escapes yield `None`.
pub(super) fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Constant-time byte comparison, to avoid leaking the secret via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Whether `host` (no port; IPv6 with or without brackets) names loopback:
/// a loopback address, `localhost`, or a name under `.localhost`, which
/// browsers resolve to loopback themselves (RFC 6761).
pub(super) fn is_loopback_name(host: &str) -> bool {
    const SUFFIX: &str = ".localhost";
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let bare = bare.strip_suffix('.').unwrap_or(bare);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let under_localhost = bare
        .len()
        .checked_sub(SUFFIX.len())
        .and_then(|at| Some((bare.get(..at)?, bare.get(at..)?)))
        .is_some_and(|(labels, suffix)| {
            suffix.eq_ignore_ascii_case(SUFFIX)
                && labels.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                })
        });
    under_localhost
        || bare
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Whether an `Origin` header value (`scheme://host[:port]`) is a page on
/// this machine's loopback. `null` and malformed origins are not, nor is
/// any origin with userinfo (`http://localhost@evil.example`), which
/// browsers never send.
pub(super) fn is_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.trim().split_once("://") else {
        return false;
    };
    let scheme_ok = scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return false;
    }
    // An origin has no path, query or fragment; tolerate a bare "/".
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['@', '/', '\\', '?', '#'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after {
            "" => (host, None),
            _ => match after.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    port_ok && is_loopback_name(host)
}

impl Server {
    /// Authorize a WS signaling upgrade before it can start capture.
    ///
    /// Enforces (in order) the loopback-only rule for servers without a
    /// token, the `Origin` allow-list and the shared-secret token. The
    /// concurrent-session cap is enforced by [`SessionSlot::try_acquire`](super::server::SessionSlot::try_acquire).
    /// Returns `Err((status, reason))` on rejection.
    pub(super) fn authorize_ws<S: Session>(
        &self,
        session: &S,
    ) -> Result<(), (http::StatusCode, String)> {
        // 0) Without a token (and without the explicit opt-in), signaling is
        //    for this machine only: a loopback client, and if it is a browser,
        //    a page this machine serves. Any web page can make a local browser
        //    open a WebSocket to localhost, and a rebound DNS name can reach
        //    it too, so the `Host` and `Origin` must name loopback as well.
        if !self.cfg.admits_unauthenticated(*session.peer_addr()) {
            return Err((
                http::StatusCode::FORBIDDEN,
                "no auth_token: only loopback clients may connect".into(),
            ));
        }
        if !self.cfg.has_auth_token()
            && !self.cfg.allow_unauthenticated
            && self.cfg.allowed_origins.is_empty()
        {
            match session.req_host() {
                Some((host, _)) if !is_loopback_name(&host) => {
                    return Err((
                        http::StatusCode::FORBIDDEN,
                        format!("no auth_token: host {host:?} is not loopback"),
                    ));
                }
                Some(_) => {}
                // No host at all: a non-browser client (browsers always send
                // one). A host that does not parse is not known loopback.
                None if session.req_header(&http::header::HOST).is_some() => {
                    return Err((
                        http::StatusCode::FORBIDDEN,
                        "no auth_token: malformed host".into(),
                    ));
                }
                None => {}
            }
            if let Some(origin) = session.req_header(&http::header::ORIGIN) {
                let origin = origin.to_str().unwrap_or_default();
                if !is_loopback_origin(origin) {
                    return Err((
                        http::StatusCode::FORBIDDEN,
                        format!("no auth_token: origin {origin:?} is not loopback"),
                    ));
                }
            }
        }

        // 1) Origin allow-list — blocks cross-site WebSocket hijacking.
        if !self.cfg.allowed_origins.is_empty() {
            match session
                .req_header(&http::header::ORIGIN)
                .and_then(|v| v.to_str().ok().map(str::to_owned))
            {
                Some(o) if self.cfg.allowed_origins.iter().any(|a| a == &o) => {}
                Some(o) => {
                    return Err((
                        http::StatusCode::FORBIDDEN,
                        format!("origin not allowed: {o}"),
                    ));
                }
                None => {
                    return Err((http::StatusCode::FORBIDDEN, "missing Origin header".into()));
                }
            }
        }

        // 2) Shared-secret token (constant-time compare). An empty token is
        //    no token: step 0 already decided.
        if self.cfg.has_auth_token()
            && let Some(expected) = self.cfg.auth_token.as_deref()
        {
            match ws_token_from_request(session) {
                Some(tok) if ct_eq(tok.as_bytes(), expected.as_bytes()) => {}
                _ => {
                    return Err((
                        http::StatusCode::UNAUTHORIZED,
                        "invalid or missing token".into(),
                    ));
                }
            }
        }

        Ok(())
    }
}
