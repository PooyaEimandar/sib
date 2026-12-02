use crate::network::http::rlid::RlidSigner;
use bytes::Bytes;
use governor::{Quota, RateLimiter as GovLimiter, clock::Clock};
use http::{HeaderName, StatusCode, header};
use std::{
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

// Keyed limiters keep every key they see until pruned.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
// `next_prune_ms` value that turns inline pruning off.
const NEVER: u64 = u64::MAX;

pub type IpLimiter = KeyedLimiter<IpAddr>;
pub type UserLimiter = KeyedLimiter<String>;
pub type NotUntil = governor::NotUntil<<governor::clock::DefaultClock as Clock>::Instant>;

/// A keyed rate limiter with its own pruning schedule. Services that share the
/// limiter through an `Arc` share its schedule; independent limiters never
/// delay each other's cleanup.
pub struct KeyedLimiter<K: Hash + Eq + Clone> {
    limiter: governor::DefaultKeyedRateLimiter<K>,
    // Monotonic, so a wall-clock step cannot stall pruning.
    epoch: Instant,
    next_prune_ms: AtomicU64,
}

impl<K: Hash + Eq + Clone> KeyedLimiter<K> {
    /// A limiter that prunes inline, on the first check of each interval.
    pub fn keyed(quota: Quota) -> Self {
        GovLimiter::keyed(quota).into()
    }

    /// A limiter pruned by a background thread, so no request pays for a sweep
    /// of the whole key map. The thread exits once the limiter is dropped.
    pub fn shared(quota: Quota) -> Arc<Self>
    where
        K: Send + Sync + 'static,
    {
        let limiter = Arc::new(Self::keyed(quota));
        let weak = Arc::downgrade(&limiter);
        let pruner = std::thread::Builder::new()
            .name("sib-rl-prune".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(PRUNE_INTERVAL);
                    let Some(limiter) = weak.upgrade() else {
                        break;
                    };
                    limiter.limiter.retain_recent();
                }
            });
        // Without a thread, keep pruning inline.
        if pruner.is_ok() {
            limiter.next_prune_ms.store(NEVER, Ordering::Relaxed);
        }
        limiter
    }

    /// Check `key`, pruning first when due.
    pub fn check_key(&self, key: &K) -> Result<(), NotUntil> {
        self.prune_if_due();
        self.limiter.check_key(key)
    }

    /// Check `n` cells for `key`, pruning first when due.
    pub fn check_key_n(
        &self,
        key: &K,
        n: NonZeroU32,
    ) -> Result<Result<(), NotUntil>, governor::InsufficientCapacity> {
        self.prune_if_due();
        self.limiter.check_key_n(key, n)
    }

    /// How long until the cells `not_until` refused become available.
    pub fn wait_time(&self, not_until: &NotUntil) -> Duration {
        not_until.wait_time_from(self.limiter.clock().now())
    }

    /// Drop keys whose buckets have fully refilled, at most once per interval,
    /// so unverified credentials cannot grow memory forever.
    pub fn prune_if_due(&self) {
        let now = self.epoch.elapsed().as_millis() as u64;
        let next = self.next_prune_ms.load(Ordering::Relaxed);
        if now < next
            || self
                .next_prune_ms
                .compare_exchange(
                    next,
                    now + PRUNE_INTERVAL.as_millis() as u64,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return;
        }
        self.limiter.retain_recent();
    }
}

impl<K: Hash + Eq + Clone> From<governor::DefaultKeyedRateLimiter<K>> for KeyedLimiter<K> {
    fn from(limiter: governor::DefaultKeyedRateLimiter<K>) -> Self {
        Self {
            limiter,
            epoch: Instant::now(),
            next_prune_ms: AtomicU64::new(0),
        }
    }
}

// Read-only access to the governor limiter; `check_key` and `check_key_n` above
// shadow its methods so direct callers prune too.
impl<K: Hash + Eq + Clone> std::ops::Deref for KeyedLimiter<K> {
    type Target = governor::DefaultKeyedRateLimiter<K>;

    fn deref(&self) -> &Self::Target {
        &self.limiter
    }
}

#[derive(Clone)]
pub struct RLGuards {
    pub accept_ip: Arc<IpLimiter>,
    pub user_req: Arc<UserLimiter>,
}

/// Limiters that refill `*_per_sec` cells each second and hold at most
/// `*_burst`. For other periods, build the quotas and use [`build_with_quotas`].
pub fn build(
    ip_per_sec: NonZeroU32,
    ip_burst: NonZeroU32,
    user_per_sec: NonZeroU32,
    user_burst: NonZeroU32,
) -> RLGuards {
    build_with_quotas(
        Quota::per_second(ip_per_sec).allow_burst(ip_burst),
        Quota::per_second(user_per_sec).allow_burst(user_burst),
    )
}

/// Limiters for any governor quota, such as `Quota::per_minute(n)`.
pub fn build_with_quotas(ip_quota: Quota, user_quota: Quota) -> RLGuards {
    RLGuards {
        accept_ip: IpLimiter::shared(ip_quota),
        user_req: UserLimiter::shared(user_quota),
    }
}

/// A credential the client presented, before it is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential<'a> {
    /// `Authorization: Bearer <token>`
    Bearer(&'a str),
    /// `Authorization: ApiKey <key>`, or `X-API-Key: <key>`
    ApiKey(&'a str),
}

/// Maps a credential to the client that owns it, so the client keeps one bucket
/// however many credentials it holds.
///
/// It runs on the request path for every request that carries a credential, so
/// it should be fast and must not block: check a signature or a cache.
pub trait CredentialVerifier: Send + Sync {
    /// A stable id for the owner of `credential`, or `None` when it is unknown,
    /// expired or malformed. An unknown credential is limited with its IP.
    fn verify(&self, credential: Credential<'_>) -> Option<String>;
}

impl<F> CredentialVerifier for F
where
    F: Fn(Credential<'_>) -> Option<String> + Send + Sync,
{
    fn verify(&self, credential: Credential<'_>) -> Option<String> {
        self(credential)
    }
}

/// Owned form of [`Credential`], read from the request headers.
enum PresentedCredential {
    Bearer(String),
    ApiKey(String),
}

impl PresentedCredential {
    fn from_session<S: super::session::Session>(sess: &S) -> Option<Self> {
        let authorization = sess
            .req_header(&header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok().map(str::to_owned));
        if let Some(h) = authorization {
            if let Some(token) = h.strip_prefix("Bearer ") {
                return Some(Self::Bearer(token.to_owned()));
            }
            if let Some(key) = h.strip_prefix("ApiKey ") {
                return Some(Self::ApiKey(key.to_owned()));
            }
        }
        sess.req_header(&HeaderName::from_static("x-api-key"))
            .and_then(|v| v.to_str().ok().map(|k| Self::ApiKey(k.to_owned())))
    }

    fn as_credential(&self) -> Credential<'_> {
        match self {
            Self::Bearer(token) => Credential::Bearer(token),
            Self::ApiKey(key) => Credential::ApiKey(key),
        }
    }
}

/// `prefix:` and the first 128 bits of SHA-256(`secret`) in hex, so limiter
/// keys have a fixed size and never hold a credential.
fn hashed_key(prefix: &str, secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(secret.as_bytes());
    format!("{prefix}:{}", hex::encode(&digest[..16]))
}

/// IPv6 prefix whose addresses share one IP bucket by default. A /64 is the
/// smallest block a network assigns a subscriber, who may use any address in
/// it, so a narrower key would hand out a fresh bucket per address.
pub const DEFAULT_IPV6_PREFIX_LEN: u8 = 64;

/// The address an IP bucket is keyed by: an IPv4-mapped IPv6 address as its
/// IPv4 address, and any other IPv6 address cut to its first `v6_prefix_len`
/// bits (at most 128).
pub fn ip_bucket(ip: IpAddr, v6_prefix_len: u8) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let bits = u32::from(v6_prefix_len.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

fn ip_bucket_key(bucket: IpAddr) -> String {
    format!("ip:{bucket}")
}

/// Fresh rlid identities one IP bucket may mint, unless replaced with
/// [`RateLimitedService::with_rlid_mint_limiter`]: 32 at once, then one every
/// two seconds. The limiter lives on the [`RlidSigner`]
/// ([`RlidSigner::mint_limiter`]), so it holds across all services built from
/// one signer.
pub fn default_rlid_mint_quota() -> Quota {
    const PER_MINUTE: NonZeroU32 = match NonZeroU32::new(30) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    };
    const BURST: NonZeroU32 = match NonZeroU32::new(32) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    };
    Quota::per_minute(PER_MINUTE).allow_burst(BURST)
}

#[derive(Clone)]
pub struct RLKey {
    pub cookie_name: &'static str,
    pub trusted_proxies: Vec<IpAddr>,
}

impl RLKey {
    /// A user-bucket key for the request, without verifying anything: a hash
    /// of its credential, its rlid cookie value, or its client IP.
    /// `RateLimitedService` verifies credentials and cookies before it trusts them.
    /// A client without either is keyed by [`ip_key`](Self::ip_key).
    pub fn make_key<S: super::session::Session>(&self, sess: &S) -> String {
        self.make_key_with_prefix(sess, DEFAULT_IPV6_PREFIX_LEN)
    }

    /// [`make_key`](Self::make_key), keying a client without a credential
    /// or cookie by [`ip_key_with_prefix`](Self::ip_key_with_prefix).
    pub fn make_key_with_prefix<S: super::session::Session>(
        &self,
        sess: &S,
        v6_prefix_len: u8,
    ) -> String {
        if let Some(credential) = PresentedCredential::from_session(sess) {
            return match credential.as_credential() {
                Credential::Bearer(token) => hashed_key("jwt", token),
                Credential::ApiKey(key) => hashed_key("key", key),
            };
        }

        // Signed cookie
        if let Some(c) = sess
            .req_header(&http::header::COOKIE)
            .and_then(|v| v.to_str().ok().map(|s| s.to_owned()))
            && let Some(v) = c
                .split(';')
                .map(str::trim)
                .find_map(|p| p.strip_prefix(&format!("{}=", self.cookie_name)))
        {
            return format!("ck:{v}");
        }

        self.ip_key_with_prefix(sess, v6_prefix_len)
    }

    /// Key for the client address, see [`RLKey::client_ip`]. IPv6 clients
    /// are keyed by their /64 ([`DEFAULT_IPV6_PREFIX_LEN`]); a service set up
    /// with [`RateLimitedService::with_ipv6_prefix_len`] keys them by its own
    /// prefix, as [`ip_key_with_prefix`](Self::ip_key_with_prefix) does.
    pub fn ip_key<S: super::session::Session>(&self, sess: &S) -> String {
        self.ip_key_with_prefix(sess, DEFAULT_IPV6_PREFIX_LEN)
    }

    /// Key for the client's IP bucket ([`RLKey::ip_bucket`]), with IPv6
    /// clients keyed by their first `v6_prefix_len` bits.
    pub fn ip_key_with_prefix<S: super::session::Session>(
        &self,
        sess: &S,
        v6_prefix_len: u8,
    ) -> String {
        ip_bucket_key(self.ip_bucket(sess, v6_prefix_len))
    }

    /// The client's IP bucket: [`RLKey::client_ip`] grouped by [`ip_bucket`]
    /// with IPv6 clients cut to their first `v6_prefix_len` bits.
    pub fn ip_bucket<S: super::session::Session>(&self, sess: &S, v6_prefix_len: u8) -> IpAddr {
        ip_bucket(self.client_ip(sess), v6_prefix_len)
    }

    /// The client's address. From a trusted proxy, it is the nearest
    /// X-Forwarded-For hop that is not itself a trusted proxy: hops further left
    /// were written by the client and can be forged. Otherwise it is the peer.
    /// IPv4-mapped IPv6 addresses are compared and returned as IPv4.
    pub fn client_ip<S: super::session::Session>(&self, sess: &S) -> IpAddr {
        let peer = sess.peer_addr().to_canonical();
        if !self.is_trusted(peer) {
            return peer;
        }
        let headers = sess.req_headers();
        let hops: Vec<&str> = headers
            .get_all(HeaderName::from_static("x-forwarded-for"))
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .collect();

        let mut client = peer;
        for hop in hops.iter().rev() {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                break;
            };
            let ip = ip.to_canonical();
            client = ip;
            if !self.is_trusted(ip) {
                break;
            }
        }
        client
    }

    /// Whether `ip` (canonical) is one of the trusted proxies, in either form.
    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted_proxies
            .iter()
            .any(|proxy| proxy.to_canonical() == ip)
    }
}

/// Request cost by method and path (without the query). A cost of 0 is free.
type CostFn = dyn Fn(&http::Method, &str) -> u32 + Send + Sync;

/// What `check` decided for one request.
struct Decision {
    allowed: bool,
    /// When a denied client may retry; `None` if it can never be allowed.
    retry_after: Option<Duration>,
    set_cookie: Option<String>,
}

/// Charges each request to a user bucket and to its client's IP bucket, and
/// answers 429 when either is empty.
///
/// The user bucket is that of a verified credential, else of a valid rlid
/// cookie, else the IP bucket's key. A client without a cookie is issued one,
/// but rlid identities cost the client nothing to obtain: one that throws its
/// cookie away and asks for another gets a fresh user bucket. So new
/// identities are rationed per IP bucket (see
/// [`with_rlid_mint_limiter`](Self::with_rlid_mint_limiter)), and against such
/// a client the IP bucket is the limit that holds; the user bucket only tells
/// apart well-behaved clients that share an address. Use a verifier for
/// limits an adversary cannot reset.
pub struct RateLimitedService<Svc> {
    inner: Svc,
    user_rl: Arc<UserLimiter>,
    ip_rl: Arc<IpLimiter>,
    key_policy: RLKey,
    rlid_signer: Arc<RlidSigner>,
    rlid_cookie: bool,
    // fresh rlid identities, per IP bucket; `None`: the signer's
    rlid_mint_rl: Option<Arc<IpLimiter>>,
    ipv6_prefix_len: u8,
    verifier: Option<Arc<dyn CredentialVerifier>>,
    cost: Option<Arc<CostFn>>,
}

impl<Svc> RateLimitedService<Svc> {
    pub fn new(
        inner: Svc,
        user_rl: Arc<UserLimiter>,
        ip_rl: Arc<IpLimiter>,
        key_policy: RLKey,
        rlid_signer: Arc<RlidSigner>,
    ) -> Self {
        Self {
            inner,
            user_rl,
            ip_rl,
            key_policy,
            rlid_signer,
            rlid_cookie: true,
            rlid_mint_rl: None,
            ipv6_prefix_len: DEFAULT_IPV6_PREFIX_LEN,
            verifier: None,
            cost: None,
        }
    }

    /// Key IPv6 clients' IP buckets by their first `len` bits (default 64, see
    /// [`DEFAULT_IPV6_PREFIX_LEN`]); 128 keys each address on its own.
    pub fn with_ipv6_prefix_len(mut self, len: u8) -> Self {
        self.ipv6_prefix_len = len.min(128);
        self
    }

    /// Ration fresh rlid identities with `limiter`, keyed by IP bucket, in
    /// place of the default. A client over it is served without a cookie and
    /// stays limited by its IP. The default limiter, at
    /// [`default_rlid_mint_quota`], belongs to the [`RlidSigner`]
    /// ([`RlidSigner::mint_limiter`]), so every service built from the same
    /// `Arc<RlidSigner>` shares it; a replacement should likewise be one
    /// limiter shared by the services of all connections and workers, or a
    /// client that reconnects gets a fresh quota.
    pub fn with_rlid_mint_limiter(mut self, limiter: Arc<IpLimiter>) -> Self {
        self.rlid_mint_rl = Some(limiter);
        self
    }

    /// Give each verified client its own user bucket. Without a verifier, or
    /// when it returns `None`, a request with a credential uses its IP's bucket.
    pub fn with_verifier(mut self, verifier: impl CredentialVerifier + 'static) -> Self {
        self.verifier = Some(Arc::new(verifier));
        self
    }

    /// Share one verifier between services, such as one per worker.
    pub fn with_shared_verifier(mut self, verifier: Arc<dyn CredentialVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Charge each request `cost(method, path)` cells from both buckets instead
    /// of 1. A cost of 0 is not limited; a cost above a bucket's burst is
    /// always refused.
    pub fn with_cost(
        mut self,
        cost: impl Fn(&http::Method, &str) -> u32 + Send + Sync + 'static,
    ) -> Self {
        self.cost = Some(Arc::new(cost));
        self
    }

    /// Neither read nor issue the rlid cookie: clients without a verified
    /// credential share their IP's bucket, and no response sets a cookie.
    pub fn without_rlid_cookie(mut self) -> Self {
        self.rlid_cookie = false;
        self
    }

    #[cfg(feature = "net-h1-server")]
    fn stamp_429_h1<S: super::session::BlockingSession>(
        sess: &mut S,
        retry_after: Option<Duration>,
    ) -> std::io::Result<()> {
        let body = Bytes::from_static(b"Too Many Requests");
        Self::retry_after_header(sess, retry_after)?;
        sess.status_code(StatusCode::TOO_MANY_REQUESTS)
            .header(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("text/plain"),
            )?
            .header(
                header::CONTENT_LENGTH,
                header::HeaderValue::from_str(&body.len().to_string())
                    .map_err(std::io::Error::other)?,
            )?
            .body(body)
            .eom()
    }

    #[cfg(any(
        feature = "net-h2-server",
        all(feature = "net-h3-server", target_os = "linux")
    ))]
    async fn stamp_429_async<S: super::session::Session>(
        sess: &mut S,
        retry_after: Option<Duration>,
    ) -> std::io::Result<()> {
        let body = Bytes::from_static(b"Too Many Requests");
        Self::retry_after_header(sess, retry_after)?;
        sess.status_code(StatusCode::TOO_MANY_REQUESTS)
            .header(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("text/plain"),
            )?
            .header(
                header::CONTENT_LENGTH,
                header::HeaderValue::from_str(&body.len().to_string())
                    .map_err(std::io::Error::other)?,
            )?
            .body(body)
            .eom_async()
            .await
    }

    /// `Retry-After` in whole seconds, rounded up so a client that waits that
    /// long is allowed.
    fn retry_after_header<S: super::session::Session>(
        sess: &mut S,
        retry_after: Option<Duration>,
    ) -> std::io::Result<()> {
        if let Some(wait) = retry_after {
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            sess.header(header::RETRY_AFTER, header::HeaderValue::from(secs.max(1)))?;
        }
        Ok(())
    }

    /// Charge the request to its user and IP buckets.
    fn check<S: super::session::Session>(&self, sess: &S) -> Decision {
        // The IP bucket: all of an IPv6 client's prefix shares one.
        let client_ip = self.key_policy.ip_bucket(sess, self.ipv6_prefix_len);
        let (user_key, set_cookie) = match PresentedCredential::from_session(sess) {
            // A credential replaces the cookie identity. An unverified one must
            // not buy a fresh bucket, so it is limited with its IP.
            Some(credential) => {
                let client = self
                    .verifier
                    .as_deref()
                    .and_then(|v| v.verify(credential.as_credential()));
                let key =
                    client.map_or_else(|| ip_bucket_key(client_ip), |id| hashed_key("cid", &id));
                (key, None)
            }
            None if self.rlid_cookie => {
                let (verified, set_cookie) = self.user_key_and_cookie(sess, client_ip);
                // A forged or expired cookie must not buy a fresh bucket per request.
                (
                    verified.unwrap_or_else(|| ip_bucket_key(client_ip)),
                    set_cookie,
                )
            }
            None => (ip_bucket_key(client_ip), None),
        };

        let cost = match &self.cost {
            Some(cost) => {
                let path = sess.req_path();
                let path = path.split_once('?').map_or(path.as_str(), |(p, _)| p);
                cost(&sess.req_method(), path)
            }
            None => 1,
        };
        let Some(cost) = NonZeroU32::new(cost) else {
            return Decision {
                allowed: true,
                retry_after: None,
                set_cookie,
            };
        };

        let user = charge(&self.user_rl, &user_key, cost);
        let ip = charge(&self.ip_rl, &client_ip, cost);
        let retry_after = match (user, ip) {
            (Ok(()), Ok(())) => {
                return Decision {
                    allowed: true,
                    retry_after: None,
                    set_cookie,
                };
            }
            (Err(Some(a)), Err(Some(b))) => Some(a.max(b)),
            (Err(wait), Ok(())) | (Ok(()), Err(wait)) => wait,
            (Err(_), Err(_)) => None,
        };
        Decision {
            allowed: false,
            retry_after,
            set_cookie,
        }
    }

    /// Returns the user key of a verified rlid cookie, plus a `Set-Cookie` value
    /// when a new or refreshed cookie must be issued.
    fn user_key_and_cookie<S: super::session::Session>(
        &self,
        sess: &S,
        client_ip: IpAddr,
    ) -> (Option<String>, Option<String>) {
        let cookie_header = sess
            .req_header(&header::COOKIE)
            .and_then(|v| v.to_str().ok().map(|s| s.to_owned()));
        // Match the whole cookie name: `rlid_pref=...` is not `rlid=...`.
        let rlid_val = cookie_header.and_then(|c| {
            c.split(';').map(str::trim).find_map(|p| {
                p.split_once('=')
                    .filter(|(name, _)| *name == self.rlid_signer.cookie_name)
                    .map(|(_, v)| v.to_owned())
            })
        });

        let verified = rlid_val.as_deref().and_then(|v| self.rlid_signer.verify(v));
        let user_key = verified.as_ref().map(|chk| format!("ck:{}", chk.id));
        // Without a new cookie the client stays limited by IP until a later request.
        let set_cookie = self
            .set_cookie_for(verified, client_ip)
            .unwrap_or_else(|e| {
                tracing::warn!("rlid cookie not issued: {e}");
                None
            });

        (user_key, set_cookie)
    }

    /// The `Set-Cookie` value for a verified identity that needs refreshing, or
    /// for a newly minted one if `client_ip`'s bucket may mint another.
    fn set_cookie_for(
        &self,
        verified: Option<crate::network::http::rlid::VerifyOutcome>,
        client_ip: IpAddr,
    ) -> std::io::Result<Option<String>> {
        let chk = match verified {
            Some(chk) => chk,
            None => {
                let mint_rl = self
                    .rlid_mint_rl
                    .as_ref()
                    .unwrap_or_else(|| self.rlid_signer.mint_limiter());
                if mint_rl.check_key(&client_ip).is_err() {
                    tracing::debug!("rlid mint quota of {client_ip} spent; no cookie issued");
                    return Ok(None);
                }
                self.rlid_signer.verify_or_new(None)?
            }
        };
        if !chk.must_issue {
            return Ok(None);
        }
        self.rlid_signer
            .issue_set_cookie(
                &chk.id,
                /*secure=*/ true,
                /*domain=*/ None,
                /*path=*/ Some("/"),
            )
            .map(Some)
    }
}

/// Take `cost` cells from `key`'s bucket. On refusal, the error is how long to
/// wait, or `None` when the cost exceeds the bucket's burst.
fn charge<K: Hash + Eq + Clone>(
    limiter: &KeyedLimiter<K>,
    key: &K,
    cost: NonZeroU32,
) -> Result<(), Option<Duration>> {
    match limiter.check_key_n(key, cost) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(not_until)) => Err(Some(limiter.wait_time(&not_until))),
        Err(governor::InsufficientCapacity(_)) => Err(None),
    }
}

/// Forwards to the inner service on any session it serves, with the
/// capabilities that session has.
#[cfg(feature = "net-h1-server")]
impl<Svc, SE> super::session::HService<SE> for RateLimitedService<Svc>
where
    SE: super::session::BlockingSession,
    Svc: super::session::HService<SE>,
{
    fn call(&self, sess: &mut SE) -> std::io::Result<()> {
        let decision = self.check(sess);

        if let Some(sc) = decision.set_cookie.as_ref() {
            let _ = sess.header_str("Set-Cookie", sc);
        }

        if !decision.allowed {
            return Self::stamp_429_h1(sess, decision.retry_after);
        }
        self.inner.call(sess)
    }
}

#[cfg(any(
    feature = "net-h2-server",
    all(feature = "net-h3-server", target_os = "linux")
))]
/// Forwards to the inner service on any session it serves, with the
/// capabilities that session has.
#[async_trait::async_trait(?Send)]
impl<Svc, SE> super::session::HAsyncService<SE> for RateLimitedService<Svc>
where
    SE: super::session::Session,
    Svc: super::session::HAsyncService<SE>,
{
    async fn call(&self, sess: &mut SE) -> std::io::Result<()> {
        let decision = self.check(sess);

        if let Some(sc) = decision.set_cookie.as_ref() {
            let _ = sess.header_str("Set-Cookie", sc);
        }

        if !decision.allowed {
            return Self::stamp_429_async(sess, decision.retry_after).await;
        }
        self.inner.call(sess).await
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/network/http/ratelimit_tests.rs"]
mod tests;
