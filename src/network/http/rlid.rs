//! rlid.rs - Signed, NAT-safe rate-limit identity cookie
//!
//! Cookie value format (URL-safe, no padding):
//!   rlid = "v1." <kid> "." <b64url(payload)> "." <b64url(signature)>
//!
//! Where:
//!   payload = ASCII: "<id>.<exp>"  (id is base64url, exp is unix secs)
//!   signature = HMAC-SHA256(key_kid, payload)
//!
//! - <kid> is a small decimal (u8) key identifier for rotation.
//! - <id> is a random base64url token (16 bytes raw -> 22 chars).
//! - <exp> is expiry unix timestamp (seconds).
//!
//! Validation:
//! - Parse, pick key by kid from `current` or `previous`.
//! - Verify HMAC in constant time.
//! - Check exp >= now.
//!
//! Re-issue hint:
//! - If remaining TTL <= ttl/3, `must_issue = true` (refresh cookie).
//!
//! Limitation: an identity is free to obtain. The signature proves the server
//! issued an id, not who holds it, and a client that drops its cookie is given
//! a new one. So an rlid tells apart cooperating clients behind one address
//! (a NAT), but it does not bound an adversary, who can mint ids until a
//! per-id limit no longer applies. `RateLimitedService` therefore rations new
//! ids per IP bucket and charges every request to the IP bucket as well; use
//! verified credentials for limits a client cannot reset.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct KeyRecord {
    kid: u8,
    key: [u8; 32],
}

/// Outcome of verifying/creating an RL identity.
pub struct VerifyOutcome {
    /// The stable identity to use as the user bucket key (e.g., "ck:<id>").
    pub id: String,
    /// True if the server should send a new `Set-Cookie` (rotation/refresh).
    pub must_issue: bool,
}

pub struct RlidSigner {
    /// Cookie name (e.g., "rlid")
    pub cookie_name: &'static str,
    /// Total validity window for a token
    ttl: Duration,
    /// Current signing key (+ kid)
    current: KeyRecord,
    /// Previously active keys we still accept for validation
    previous: Vec<KeyRecord>,
    /// Reissue when remaining TTL <= ttl / reissue_divisor (default: 3)
    reissue_divisor: u32,
    /// Rations fresh ids per IP bucket for every `RateLimitedService` built
    /// from this signer; made on first use.
    mint_limiter: OnceLock<Arc<crate::network::http::ratelimit::IpLimiter>>,
}

impl RlidSigner {
    /// Build a signer.
    ///
    /// - `cookie_name`: usually "rlid"
    /// - `ttl`: e.g. 24h
    /// - `current`: (kid, 32-byte key)
    /// - `previous`: zero or more (kid, 32-byte key) entries
    pub fn new(
        cookie_name: &'static str,
        ttl: Duration,
        current: (u8, [u8; 32]),
        previous: Vec<(u8, [u8; 32])>,
    ) -> Self {
        let current = KeyRecord {
            kid: current.0,
            key: current.1,
        };
        let previous = previous
            .into_iter()
            .map(|(kid, key)| KeyRecord { kid, key })
            .collect();

        Self {
            cookie_name,
            ttl,
            current,
            previous,
            reissue_divisor: 3,
            mint_limiter: OnceLock::new(),
        }
    }

    /// Optionally tweak the refresh threshold (default 3 ⇒ refresh when ≤ TTL/3 remaining).
    pub fn with_reissue_divisor(mut self, divisor: u32) -> Self {
        self.reissue_divisor = divisor.max(1);
        self
    }

    /// Verify an incoming cookie value; if missing/invalid/expired, mint a new id.
    ///
    /// Returns a stable `id` and a `must_issue` flag indicating whether you should
    /// respond with a fresh `Set-Cookie` to the client. Fails only if the OS
    /// random source does. Minting is unmetered here: ration new ids per client
    /// address yourself (see the module docs).
    pub fn verify_or_new(&self, token_opt: Option<&str>) -> std::io::Result<VerifyOutcome> {
        if let Some(token) = token_opt
            && let Some(ok) = self.verify_v1(token)
        {
            return Ok(ok);
        }
        // create a new identity when missing or invalid
        Ok(VerifyOutcome {
            id: self.gen_id()?,
            must_issue: true,
        })
    }

    /// The limiter, keyed by IP bucket, that rations fresh ids at
    /// [`default_rlid_mint_quota`] for every `RateLimitedService` sharing this
    /// signer, unless a service is given its own with
    /// `RateLimitedService::with_rlid_mint_limiter`. Services are typically
    /// built per connection, so a limiter per service would hand a client
    /// that reconnects a fresh quota.
    ///
    /// [`default_rlid_mint_quota`]: crate::network::http::ratelimit::default_rlid_mint_quota
    pub fn mint_limiter(&self) -> &Arc<crate::network::http::ratelimit::IpLimiter> {
        use crate::network::http::ratelimit::{IpLimiter, default_rlid_mint_quota};
        self.mint_limiter
            .get_or_init(|| IpLimiter::shared(default_rlid_mint_quota()))
    }

    /// Verify an incoming cookie value without minting a replacement identity.
    pub fn verify(&self, token: &str) -> Option<VerifyOutcome> {
        self.verify_v1(token)
    }

    /// Create a full `Set-Cookie` header value for an existing `id`.
    ///
    /// - `secure`: set to true for HTTPS sites (recommended).
    /// - `domain`: optional Domain attribute (None = omit).
    /// - `path`: optional Path attribute (default Some("/")).
    pub fn issue_set_cookie(
        &self,
        id: &str,
        secure: bool,
        domain: Option<&str>,
        path: Option<&str>,
    ) -> std::io::Result<String> {
        let now = now_unix();
        let exp = now.saturating_add(self.ttl.as_secs());
        let value = self.make_v1_value(self.current.kid, id, exp)?;

        // Build attributes
        let mut parts = Vec::with_capacity(8);
        parts.push(format!("{}={}", self.cookie_name, value));
        if let Some(p) = path.or(Some("/")) {
            parts.push(format!("Path={}", p));
        }
        parts.push(format!("Max-Age={}", self.ttl.as_secs()));
        parts.push("HttpOnly".to_string());
        parts.push("SameSite=Lax".to_string());
        if secure {
            parts.push("Secure".to_string());
        }
        if let Some(d) = domain {
            // NOTE: add your own validation if needed
            parts.push(format!("Domain={}", d));
        }

        Ok(parts.join("; "))
    }

    /// Build the cookie *value* (no "name=" prefix) using the **current** key.
    pub fn make_value_current(&self, id: &str) -> std::io::Result<String> {
        let exp = now_unix().saturating_add(self.ttl.as_secs());
        self.make_v1_value(self.current.kid, id, exp)
    }

    // ---------- internals ----------

    fn verify_v1(&self, token: &str) -> Option<VerifyOutcome> {
        // Expect "v1.<kid>.<payload>.<mac>"
        let mut it = token.split('.');
        let v = it.next()?;
        if v != "v1" {
            return None;
        }
        let kid_s = it.next()?;
        let payload_b64 = it.next()?;
        let mac_b64 = it.next()?;
        if it.next().is_some() {
            return None;
        }

        let kid: u8 = kid_s.parse().ok()?;
        let key = self.find_key(kid)?;

        let payload = B64.decode(payload_b64).ok()?;
        let mac = B64.decode(mac_b64).ok()?;

        // Verify HMAC(payload)
        let mut mac_calc = HmacSha256::new_from_slice(&key.key).ok()?;
        mac_calc.update(&payload);
        if mac_calc.verify_slice(&mac).is_err() {
            return None;
        }

        // Parse payload "<id>.<exp>"
        let payload_str = std::str::from_utf8(&payload).ok()?;
        let (id, exp) = parse_payload_id_exp(payload_str)?;

        // Expiry check
        let now = now_unix();
        if exp < now {
            return None;
        }

        // Determine refresh threshold
        let remaining = exp.saturating_sub(now);
        let refresh_cutoff = (self.ttl.as_secs() / self.reissue_divisor as u64).max(1);
        let must_issue = remaining <= refresh_cutoff || kid != self.current.kid;

        Some(VerifyOutcome {
            id: id.to_string(),
            must_issue,
        })
    }

    fn make_v1_value(&self, kid: u8, id: &str, exp_unix: u64) -> std::io::Result<String> {
        let payload = format!("{}.{}", id, exp_unix);
        let payload_b = payload.as_bytes();

        // HMAC accepts keys of any length, so this does not fail in practice.
        let mut mac = HmacSha256::new_from_slice(&self.current.key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        mac.update(payload_b);
        let sig = mac.finalize().into_bytes();

        let payload_b64 = B64.encode(payload_b);
        let sig_b64 = B64.encode(sig);
        Ok(format!("v1.{}.{}.{}", kid, payload_b64, sig_b64))
    }

    fn find_key(&self, kid: u8) -> Option<&KeyRecord> {
        if self.current.kid == kid {
            return Some(&self.current);
        }
        self.previous.iter().find(|k| k.kid == kid)
    }

    fn gen_id(&self) -> std::io::Result<String> {
        use rand::TryRng;
        use rand::rngs::SysRng;
        let mut b = [0u8; 16];
        SysRng
            .try_fill_bytes(&mut b)
            .map_err(std::io::Error::other)?;
        Ok(B64.encode(b))
    }
}

fn parse_payload_id_exp(s: &str) -> Option<(&str, u64)> {
    let (id, exp_s) = s.rsplit_once('.')?;
    let exp = exp_s.parse::<u64>().ok()?;
    Some((id, exp))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/rlid_tests.rs"]
mod tests;
