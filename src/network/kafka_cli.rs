use rdkafka::{
    ClientContext, Message, Offset, TopicPartitionList,
    config::ClientConfig,
    consumer::{BaseConsumer, Consumer, ConsumerContext, Rebalance},
    error::{KafkaError, RDKafkaErrorCode},
    message::{BorrowedMessage, OwnedMessage},
    producer::Producer,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::CStr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::error;

#[derive(Clone, Debug)]
pub struct KafkaSettings {
    pub brokers: String,
    pub client_id: Option<String>,
    pub group_id: String,
    pub auto_offset_reset: String,             // "earliest" | "latest"
    pub partition_assignment_strategy: String, // "range" | "roundrobin" | "cooperative-sticky"
    /// Producer: the delivery timeout (`message.timeout.ms`), and how long
    /// `send` (on a full queue) and `flush` wait. Consumer: how long a
    /// stopping `run` waits to leave its group.
    pub timeout: Duration,
    pub buffering_max_ms: u32,

    /// How often the consumer commits the offsets of handled messages in the
    /// background (`auto.commit.interval.ms`). Stopping `run` commits them at once.
    pub auto_commit_interval: Duration,

    /// How long the group coordinator keeps this consumer as a member
    /// without a heartbeat (`session.timeout.ms`; heartbeats go every third
    /// of it, at most every 3 s). A consumer that vanishes without leaving
    /// the group holds its partitions this long. The broker's
    /// `group.min.session.timeout.ms` and `group.max.session.timeout.ms`
    /// bound it.
    pub session_timeout: Duration,

    /// Handler attempts per message, the first one included, before the message
    /// goes to the dead-letter callback and is committed. 0 retries forever.
    pub handler_max_attempts: u32,
    /// Delay before the first retry of a failed message; it doubles per attempt.
    pub handler_retry_backoff: Duration,
    /// Longest delay between two retries of a message.
    pub handler_retry_backoff_max: Duration,

    // TLS
    /// Connect with TLS (`security.protocol=ssl`). Without `tls_ca`, the
    /// system's trusted CAs verify the broker. Setting any of `tls_ca`,
    /// `tls_cert` or `tls_key` enables TLS as well.
    pub tls: bool,
    pub tls_ca: Option<String>,   // path to CA (ca.crt)
    pub tls_cert: Option<String>, // client cert (optional if broker only authenticates server)
    pub tls_key: Option<String>,  // client key  (optional if broker only authenticates server)
    pub tls_key_password: Option<String>,
    pub tls_verify: bool,          // verify broker cert chain
    pub tls_verify_hostname: bool, // verify hostname/SAN match
}

impl Default for KafkaSettings {
    fn default() -> Self {
        Self {
            brokers: "localhost:9092".into(),
            client_id: None,
            group_id: "default-group".into(),
            auto_offset_reset: "latest".into(),
            partition_assignment_strategy: "cooperative-sticky".into(),
            timeout: Duration::from_secs(5),
            buffering_max_ms: 5,
            auto_commit_interval: Duration::from_secs(5),
            session_timeout: Duration::from_secs(45),
            handler_max_attempts: 10,
            handler_retry_backoff: Duration::from_millis(100),
            handler_retry_backoff_max: Duration::from_secs(10),
            // TLS
            tls: false,
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            tls_key_password: None,
            tls_verify: true,
            tls_verify_hostname: true,
        }
    }
}

fn base_client_config(cfg: &KafkaSettings) -> ClientConfig {
    let mut cc = ClientConfig::new();
    cc.set("bootstrap.servers", &cfg.brokers);

    if let Some(cid) = &cfg.client_id {
        cc.set("client.id", cid);
    }

    // TLS wiring
    if cfg.tls || cfg.tls_ca.is_some() || cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
        cc.set("security.protocol", "ssl");

        if let Some(ca) = &cfg.tls_ca {
            cc.set("ssl.ca.location", ca);
        } else {
            // The system's trusted CAs. Windows builds use its certificate
            // store by default; elsewhere, look in the usual locations rather
            // than only where the linked OpenSSL was configured to.
            #[cfg(not(windows))]
            cc.set("ssl.ca.location", "probe");
        }
        if let Some(cert) = &cfg.tls_cert {
            cc.set("ssl.certificate.location", cert);
        }
        if let Some(key) = &cfg.tls_key {
            cc.set("ssl.key.location", key);
        }
        if let Some(pw) = &cfg.tls_key_password {
            cc.set("ssl.key.password", pw);
        }

        // cc.set("debug", "broker,security,protocol");
        // cc.set("log.connection.close", "false");
        // cc.set("socket.timeout.ms", "10000");
        // cc.set("request.timeout.ms", "10000");

        // Verify broker cert chain
        cc.set(
            "enable.ssl.certificate.verification",
            if cfg.tls_verify { "true" } else { "false" },
        );

        // Verify hostname/SAN match
        cc.set(
            "ssl.endpoint.identification.algorithm",
            if cfg.tls_verify_hostname {
                "https"
            } else {
                "none"
            },
        );
    }

    cc
}

fn create_producer_client_config(cfg: &KafkaSettings) -> ClientConfig {
    let mut cc = base_client_config(cfg);
    cc.set("message.timeout.ms", cfg.timeout.as_millis().to_string());
    cc.set("queue.buffering.max.ms", cfg.buffering_max_ms.to_string());
    cc
}

fn create_consumer_client_config(cfg: &KafkaSettings) -> ClientConfig {
    let mut cc = base_client_config(cfg);
    // librdkafka accepts 1 to 3 600 000 ms for both; its default heartbeat
    // interval is 3 s, and the heartbeat must come well within the session.
    let session_ms = cfg.session_timeout.as_millis().clamp(1, 3_600_000);
    let heartbeat_ms = (session_ms / 3).clamp(1, 3_000);
    // librdkafka refuses a session longer than the poll interval (default
    // 5 min), so a longer session raises the interval with it.
    let max_poll_ms = session_ms.max(300_000);
    // At least once: `run` stores a message's offset only once it is handled
    // (or dead-lettered), and librdkafka commits the stored offsets in the
    // background, on rebalance and when `run` stops.
    cc.set("group.id", &cfg.group_id)
        .set("enable.auto.commit", "true")
        .set(
            "auto.commit.interval.ms",
            // librdkafka accepts 0 (off) to 86 400 000 ms; keep it on.
            cfg.auto_commit_interval
                .as_millis()
                .clamp(1, 86_400_000)
                .to_string(),
        )
        .set("session.timeout.ms", session_ms.to_string())
        .set("heartbeat.interval.ms", heartbeat_ms.to_string())
        .set("max.poll.interval.ms", max_poll_ms.to_string())
        .set("enable.auto.offset.store", "false")
        .set("auto.offset.reset", &cfg.auto_offset_reset)
        .set(
            "partition.assignment.strategy",
            &cfg.partition_assignment_strategy,
        );
    cc
}

fn topic_ready_client<C>(
    client: &rdkafka::client::Client<C>,
    topic: &str,
    timeout: Duration,
) -> std::io::Result<()>
where
    C: rdkafka::ClientContext,
{
    use rdkafka::util::Timeout;

    let md = client
        .fetch_metadata(Some(topic), Timeout::After(timeout))
        .map_err(|e| std::io::Error::other(format!("metadata fetch failed: {e}")))?;

    let t = md
        .topics()
        .iter()
        .find(|t| t.name() == topic)
        .ok_or_else(|| std::io::Error::other("topic not present in metadata"))?;

    if let Some(err) = t.error() {
        return Err(std::io::Error::other(format!(
            "topic metadata error: {:?}",
            err
        )));
    }

    if t.partitions().is_empty() {
        return Err(std::io::Error::other("topic has no partitions"));
    }

    for p in t.partitions() {
        if let Some(perr) = p.error() {
            return Err(std::io::Error::other(format!(
                "partition {} metadata error: {:?}",
                p.id(),
                perr
            )));
        }
        if p.leader() < 0 {
            return Err(std::io::Error::other(format!(
                "partition {} has no leader",
                p.id()
            )));
        }
    }

    Ok(())
}

/// A message whose handler failed `handler_max_attempts` times. The consumer
/// passes it to the dead-letter callback, then commits past it once the
/// callback succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KafkaDeadLetter {
    pub topic: String,
    pub partition: i32,
    pub offset: i64,
    pub key: Option<Vec<u8>>,
    pub payload: Vec<u8>,
    /// Handler attempts made, the first one included.
    pub attempts: u32,
    /// The last handler error.
    pub error: String,
}

/// The default dead-letter callback: log the message and skip it.
fn log_dead_letter(dead: KafkaDeadLetter) -> Result<(), String> {
    error!(
        "Kafka handler gave up on {}[{}]@{} after {} attempts, skipping it: {}",
        dead.topic, dead.partition, dead.offset, dead.attempts, dead.error
    );
    Ok(())
}

/// The reason to stop consuming after `error`, if the consumer cannot recover
/// from it: a fatal client error. librdkafka recovers from everything else by
/// itself, failed authentication and authorization included (it reconnects,
/// and an operator may fix credentials or ACLs meanwhile): those are logged and
/// the consumer backs off (see `is_auth_error`).
fn fatal_consumer_error(
    consumer: &impl Consumer<KafkaConsumerContext>,
    error: &KafkaError,
) -> Option<String> {
    if let Some((code, reason)) = consumer.client().fatal_error() {
        return Some(format!("fatal Kafka error {code:?}: {reason}"));
    }
    if is_fatal_error(error) {
        Some(error.to_string())
    } else {
        None
    }
}

fn is_fatal_error(error: &KafkaError) -> bool {
    matches!(error, KafkaError::MessageConsumptionFatal(_))
        || error.rdkafka_error_code() == Some(RDKafkaErrorCode::Fatal)
}

/// A failed authentication or authorization. librdkafka keeps retrying it,
/// so the consumer keeps running, but waits `AUTH_ERROR_BACKOFF` before it
/// polls again rather than logging the same error at once.
fn is_auth_error(error: &KafkaError) -> bool {
    matches!(
        error.rdkafka_error_code(),
        Some(
            RDKafkaErrorCode::Authentication
                | RDKafkaErrorCode::SaslAuthenticationFailed
                | RDKafkaErrorCode::TopicAuthorizationFailed
                | RDKafkaErrorCode::GroupAuthorizationFailed
                | RDKafkaErrorCode::ClusterAuthorizationFailed
        )
    )
}

/// The pause after an authentication or authorization error.
const AUTH_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Shortest delay before a retry, so even a zero backoff lets the consumer poll.
const MIN_RETRY_DELAY: Duration = Duration::from_millis(1);

/// How often a stopping `run` checks whether the consumer has left its group.
const LEAVE_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug)]
struct RetryPolicy {
    max_attempts: u32,
    backoff: Duration,
    backoff_max: Duration,
}

impl RetryPolicy {
    fn from_settings(settings: &KafkaSettings) -> Self {
        Self {
            max_attempts: settings.handler_max_attempts,
            backoff: settings.handler_retry_backoff,
            backoff_max: settings.handler_retry_backoff_max,
        }
    }

    fn exhausted(&self, attempts: u32) -> bool {
        self.max_attempts != 0 && attempts >= self.max_attempts
    }

    /// Delay after the `attempts`-th failed attempt.
    fn delay(&self, attempts: u32) -> Duration {
        let factor = 1u32
            .checked_shl(attempts.saturating_sub(1))
            .unwrap_or(u32::MAX);
        self.backoff
            .saturating_mul(factor)
            .min(self.backoff_max)
            .max(MIN_RETRY_DELAY)
    }
}

type PartitionKey = (String, i32);

/// The consumer context of `KafkaConsumer` and `KafkaAsyncConsumer`.
///
/// It records the partitions revoked from this member, so `run` drops their
/// retry queues (their new owner restarts from the last commit) and resumes
/// them: a partition paused for a retry otherwise stays paused, even when it
/// is assigned back to this member.
///
/// It also records why the consumer cannot run again, if it cannot: see
/// `KafkaConsumer::stop_error` and `KafkaAsyncConsumer::stop_error`; and
/// whether a `run` holds the consumer, so two runs never share it.
///
/// Failed offset commits, in the background or while leaving the group, are
/// logged here: librdkafka reports them through this context.
#[derive(Debug, Default)]
pub struct KafkaConsumerContext {
    revoked: Mutex<HashSet<PartitionKey>>,
    stopped: Mutex<Option<String>>,
    running: AtomicBool,
}

/// One `run`'s hold on its consumer, from before it subscribes until it has
/// left the group (or given up waiting). A second `run` meanwhile would have
/// its subscription removed by the first one's `unsubscribe`, so it is refused.
struct RunClaim(Arc<KafkaConsumerContext>);

impl RunClaim {
    fn new(context: &Arc<KafkaConsumerContext>) -> Option<Self> {
        context
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(Arc::clone(context)))
    }
}

impl Drop for RunClaim {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
    }
}

impl KafkaConsumerContext {
    fn take_revoked(&self) -> HashSet<PartitionKey> {
        std::mem::take(&mut *self.revoked.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Why the consumer cannot run again, if it cannot.
    pub fn stop_error(&self) -> Option<String> {
        self.stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Refuse every later `run`; the first reason is kept.
    fn stop(&self, reason: String) {
        self.stopped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(reason);
    }
}

impl ClientContext for KafkaConsumerContext {}

impl ConsumerContext for KafkaConsumerContext {
    fn commit_callback(
        &self,
        result: rdkafka::error::KafkaResult<()>,
        _offsets: &TopicPartitionList,
    ) {
        match result {
            Ok(()) => {}
            // A manual commit with nothing stored since the last one.
            Err(e) if e.rdkafka_error_code() == Some(RDKafkaErrorCode::NoOffset) => {}
            // The group redelivers from the last successful commit.
            Err(e) => error!("Kafka consumer offset commit failed: {e}"),
        }
    }

    fn pre_rebalance(&self, _consumer: &BaseConsumer<Self>, rebalance: &Rebalance<'_>) {
        if let Rebalance::Revoke(tpl) = rebalance {
            self.revoked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(
                    tpl.elements()
                        .iter()
                        .map(|e| (e.topic().to_owned(), e.partition())),
                );
        }
    }
}

/// Messages of one partition waiting for a retry, in offset order.
struct PartitionRetries {
    messages: VecDeque<OwnedMessage>,
    /// Failed attempts of the first message.
    attempts: u32,
    retry_at: Instant,
}

/// Failed messages waiting for a retry, per partition.
///
/// A partition with a waiting message is paused, and later messages of it that
/// were already fetched queue behind it, so its order is kept. The consumer
/// keeps polling meanwhile: it stays in its group (`max.poll.interval.ms`) and
/// other partitions keep flowing.
#[derive(Default)]
struct RetryQueues {
    partitions: HashMap<PartitionKey, PartitionRetries>,
}

/// What to do after handling the first queued message of a partition.
enum Settled {
    /// Commit past the message: it was handled, or given up with this dead
    /// letter, which must be delivered first.
    Commit(OwnedMessage, Option<Box<KafkaDeadLetter>>),
    /// Leave it queued for its next retry.
    Wait,
}

impl Settled {
    /// Take the dead letter to deliver, if any.
    fn take_dead_letter(&mut self) -> Option<KafkaDeadLetter> {
        match self {
            Settled::Commit(_, dead) => dead.take().map(|dead| *dead),
            Settled::Wait => None,
        }
    }
}

impl RetryQueues {
    fn is_pending(&self, topic: &str, partition: i32) -> bool {
        !self.partitions.is_empty() && self.partitions.contains_key(&(topic.to_owned(), partition))
    }

    /// Queue `msg` behind the earlier messages of its partition.
    fn push(&mut self, msg: OwnedMessage) {
        self.partitions
            .entry((msg.topic().to_owned(), msg.partition()))
            .or_insert_with(|| PartitionRetries {
                messages: VecDeque::new(),
                attempts: 0,
                retry_at: Instant::now(),
            })
            .messages
            .push_back(msg);
    }

    /// A partition whose first message is due for its next attempt.
    fn next_due(&self, now: Instant) -> Option<PartitionKey> {
        self.partitions
            .iter()
            .find(|(_, p)| p.retry_at <= now)
            .map(|(key, _)| key.clone())
    }

    /// When the earliest retry is due.
    fn next_wake(&self) -> Option<Instant> {
        self.partitions.values().map(|p| p.retry_at).min()
    }

    fn head_payload(&self, key: &PartitionKey) -> Option<Vec<u8>> {
        let msg = self.partitions.get(key)?.messages.front()?;
        Some(msg.payload().unwrap_or(&[]).to_vec())
    }

    /// Record the handler result of the first queued message of `key`.
    fn settle(
        &mut self,
        key: &PartitionKey,
        result: Result<(), String>,
        policy: &RetryPolicy,
        now: Instant,
    ) -> Settled {
        let Some(p) = self.partitions.get_mut(key) else {
            return Settled::Wait;
        };
        let dead = match result {
            Ok(()) => None,
            Err(error) => {
                p.attempts = p.attempts.saturating_add(1);
                if !policy.exhausted(p.attempts) {
                    p.retry_at = now + policy.delay(p.attempts);
                    return Settled::Wait;
                }
                Some((p.attempts, error))
            }
        };
        // The next queued message, if any, is due at once.
        p.attempts = 0;
        p.retry_at = now;
        let Some(msg) = p.messages.pop_front() else {
            return Settled::Wait;
        };
        let dead = dead.map(|(attempts, error)| {
            Box::new(KafkaDeadLetter {
                topic: msg.topic().to_owned(),
                partition: msg.partition(),
                offset: msg.offset(),
                key: msg.key().map(<[u8]>::to_vec),
                payload: msg.payload().unwrap_or(&[]).to_vec(),
                attempts,
                error,
            })
        });
        Settled::Commit(msg, dead)
    }

    /// Put a message given up on back at the head of its partition, because
    /// its dead letter was not delivered. Its next attempt is its last one,
    /// after the longest backoff, so the dead letter is retried as well.
    fn requeue(&mut self, msg: OwnedMessage, policy: &RetryPolicy, now: Instant) {
        let p = self
            .partitions
            .entry((msg.topic().to_owned(), msg.partition()))
            .or_insert_with(|| PartitionRetries {
                messages: VecDeque::new(),
                attempts: 0,
                retry_at: now,
            });
        p.messages.push_front(msg);
        p.attempts = policy.max_attempts.saturating_sub(1);
        p.retry_at = now + policy.delay(policy.max_attempts);
    }

    /// Forget `key` once its queue is empty; returns whether it was.
    fn finish_if_drained(&mut self, key: &PartitionKey) -> bool {
        let drained = self
            .partitions
            .get(key)
            .is_none_or(|p| p.messages.is_empty());
        if drained {
            self.partitions.remove(key);
        }
        drained
    }

    fn has(&self, key: &PartitionKey) -> bool {
        self.partitions.contains_key(key)
    }

    fn keys(&self) -> Vec<PartitionKey> {
        self.partitions.keys().cloned().collect()
    }

    /// Forget the queue of `key`.
    fn remove(&mut self, key: &PartitionKey) {
        self.partitions.remove(key);
    }
}

/// Mark everything before `offset + 1` of a partition as handled. The consumer
/// commits stored offsets in the background (`enable.auto.commit`); a message
/// is stored only once it and every earlier one of its partition are settled.
fn store_handled(
    consumer: &impl Consumer<KafkaConsumerContext>,
    topic: &str,
    partition: i32,
    offset: i64,
) {
    let mut tpl = TopicPartitionList::new();
    let stored = tpl
        .add_partition_offset(topic, partition, Offset::Offset(offset.saturating_add(1)))
        .and_then(|()| consumer.store_offsets(&tpl));
    if let Err(e) = stored {
        // After a rebalance the partition's new owner redelivers the message.
        error!("Kafka consumer could not store the offset of {topic}[{partition}]@{offset}: {e}");
    }
}

fn set_paused(consumer: &impl Consumer<KafkaConsumerContext>, key: &PartitionKey, paused: bool) {
    let mut tpl = TopicPartitionList::new();
    tpl.add_partition(&key.0, key.1);
    let result = if paused {
        consumer.pause(&tpl)
    } else {
        consumer.resume(&tpl)
    };
    if let Err(e) = result {
        error!(
            "Kafka consumer could not {} {}[{}]: {e}",
            if paused { "pause" } else { "resume" },
            key.0,
            key.1
        );
    }
}

/// Whether this member still owns `key`. After a rebalance its new owner
/// redelivers the queued messages from the last commit, so they are dropped here.
fn still_assigned(consumer: &impl Consumer<KafkaConsumerContext>, key: &PartitionKey) -> bool {
    match consumer.assignment() {
        Ok(tpl) => tpl.find_partition(&key.0, key.1).is_some(),
        Err(_) => true,
    }
}

/// Forget the retry queue of `key` and resume its partition, which otherwise
/// stays paused, even when it is assigned to this member again later.
fn abandon(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    key: &PartitionKey,
) {
    retries.remove(key);
    set_paused(consumer, key, false);
}

/// Drop the retry queues of the partitions revoked since the last call.
/// Rebalance callbacks run inside a poll, so call this after every poll.
fn forget_revoked(consumer: &impl Consumer<KafkaConsumerContext>, retries: &mut RetryQueues) {
    for key in consumer.context().take_revoked() {
        if retries.has(&key) {
            abandon(consumer, retries, &key);
        }
    }
}

/// Start leaving the group when `run` stops: drop the retry queues, resume
/// their partitions, and unsubscribe. None of this waits on the network (each
/// call is a quick request to librdkafka's own thread), so it may run on an
/// async executor thread.
///
/// Unsubscribing only queues a rebalance that revokes every assigned
/// partition; the consumer still has to be polled to serve it (see
/// `has_left_group`). Once the application has unassigned the partitions,
/// librdkafka commits their stored offsets (`enable.auto.commit`), waits for
/// that commit to be answered, and then sends LeaveGroup. Messages fetched but
/// not handled are not lost: their offsets were never stored, so whoever is
/// assigned their partition next, this consumer included, starts from the
/// last commit, at or before the first unhandled message.
fn release_all(consumer: &impl Consumer<KafkaConsumerContext>, retries: &mut RetryQueues) {
    forget_revoked(consumer, retries);
    for key in retries.keys() {
        abandon(consumer, retries, &key);
    }
    consumer.unsubscribe();
}

/// The broker-assigned member id, or `None` when the consumer has none: it
/// never joined, or it sent LeaveGroup, which resets the id at once.
fn member_id<C: ClientContext>(client: &rdkafka::client::Client<C>) -> Option<String> {
    let rk = client.native_ptr();
    // SAFETY: `rk` is a live handle for as long as `client` is borrowed.
    // `rd_kafka_memberid` returns NULL or a NUL-terminated string allocated
    // by librdkafka that the caller owns; it is copied before being freed
    // once, with `rd_kafka_mem_free` as librdkafka documents.
    unsafe {
        let id = rdkafka::bindings::rd_kafka_memberid(rk);
        if id.is_null() {
            return None;
        }
        let owned = CStr::from_ptr(id).to_string_lossy().into_owned();
        rdkafka::bindings::rd_kafka_mem_free(rk, id.cast());
        Some(owned).filter(|id| !id.is_empty())
    }
}

/// Whether an unsubscribed consumer is out of its group: it has no partitions
/// left (the revoke was served) and no member id (LeaveGroup was sent, after
/// the final commit of the revoked partitions was answered, or the consumer
/// never joined). Until then a new `subscribe` is postponed behind the pending
/// rebalance and rejoins under the old member id, which makes the group
/// coordinator wait for the old membership to rebalance.
fn has_left_group(consumer: &impl Consumer<KafkaConsumerContext>) -> bool {
    // An assignment that cannot be read leaves nothing to wait for.
    let unassigned = consumer.assignment().map_or(true, |tpl| tpl.count() == 0);
    unassigned && member_id(consumer.client()).is_none()
}

/// Retry the first message of `key`, now due: abandon the queue if this member
/// no longer owns the partition. `None` asks the caller for the handler result.
fn due_payload(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    key: &PartitionKey,
) -> Option<Vec<u8>> {
    let payload = if still_assigned(consumer, key) {
        retries.head_payload(key)
    } else {
        None
    };
    if payload.is_none() {
        abandon(consumer, retries, key);
    }
    payload
}

/// Finish a settled message: store its offset, unless its dead letter was not
/// `delivered`, in which case it goes back to the head of its partition to be
/// tried again. Then pause the partition while anything of it waits for a
/// retry, and resume it once nothing does.
fn finish_settled(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    key: &PartitionKey,
    settled: Settled,
    delivered: Result<(), String>,
    policy: &RetryPolicy,
) {
    if let Settled::Commit(msg, _) = settled {
        match delivered {
            Ok(()) => store_handled(consumer, msg.topic(), msg.partition(), msg.offset()),
            Err(e) => {
                error!(
                    "Kafka dead-letter callback failed for {}[{}]@{}, keeping the message: {e}",
                    msg.topic(),
                    msg.partition(),
                    msg.offset()
                );
                retries.requeue(msg, policy, Instant::now());
            }
        }
    }
    let drained = retries.finish_if_drained(key);
    set_paused(consumer, key, !drained);
}

/// Record the first attempt at a freshly polled message. A handled message has
/// its offset stored; a failed one is queued for a retry, and the returned
/// settlement must be finished with `finish_settled`.
fn after_first_attempt(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    policy: &RetryPolicy,
    msg: &BorrowedMessage<'_>,
    result: Result<(), String>,
) -> Option<(PartitionKey, Settled)> {
    if result.is_ok() {
        store_handled(consumer, msg.topic(), msg.partition(), msg.offset());
        return None;
    }
    let key = (msg.topic().to_owned(), msg.partition());
    retries.push(msg.detach());
    let settled = retries.settle(&key, result, policy, Instant::now());
    Some((key, settled))
}

cfg_if::cfg_if! {
    if #[cfg(feature = "rt-may")] {
        use rdkafka::producer::{BaseProducer, BaseRecord, DeliveryResult, ProducerContext};
        use std::sync::atomic::AtomicU64;

        /// Shortest and longest pause between two polls of an idle consumer.
        const MIN_IDLE_NAP: Duration = Duration::from_millis(1);
        const MAX_IDLE_NAP: Duration = Duration::from_millis(10);

        /// Producer context that records deliveries which failed after `send`
        /// enqueued them; `KafkaProducer::flush` reports them.
        #[derive(Debug, Default)]
        pub struct KafkaDeliveryTracker {
            failed: AtomicU64,
            reported: AtomicU64,
            last_error: Mutex<Option<String>>,
        }

        impl KafkaDeliveryTracker {
            /// Failed deliveries since the producer was created.
            pub fn failed(&self) -> u64 {
                self.failed.load(Ordering::Acquire)
            }

            /// Failures not reported yet, with the last error message.
            fn take_unreported(&self) -> Option<(u64, String)> {
                let failed = self.failed.load(Ordering::Acquire);
                // `fetch_max` never moves the mark back, so concurrent flushes on
                // clones report each failure once.
                let reported = self.reported.fetch_max(failed, Ordering::AcqRel);
                if failed <= reported {
                    return None;
                }
                let last = self
                    .last_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
                    .unwrap_or_default();
                Some((failed - reported, last))
            }
        }

        impl ClientContext for KafkaDeliveryTracker {}

        impl ProducerContext for KafkaDeliveryTracker {
            type DeliveryOpaque = ();

            fn delivery(&self, result: &DeliveryResult<'_>, _opaque: Self::DeliveryOpaque) {
                if let Err((e, msg)) = result {
                    let text = format!(
                        "delivery to {}[{}] failed: {e}",
                        msg.topic(),
                        msg.partition()
                    );
                    error!("KafkaProducer {text}");
                    *self.last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(text);
                    self.failed.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        #[derive(Clone)]
        pub struct KafkaProducer {
            pub producer: Arc<BaseProducer<KafkaDeliveryTracker>>,
            pub settings: KafkaSettings,
        }

        impl KafkaProducer {
            pub fn new(settings: KafkaSettings) -> std::io::Result<Self> {
                let producer: BaseProducer<KafkaDeliveryTracker> =
                    create_producer_client_config(&settings)
                        .create_with_context(KafkaDeliveryTracker::default())
                        .map_err(|e| {
                            std::io::Error::other(format!("Kafka producer creation failed: {e}"))
                        })?;

                Ok(Self {
                    producer: Arc::new(producer),
                    settings,
                })
            }

            /// Enqueue a message. Delivery happens later: a failed delivery is
            /// reported by `flush` and counted by `failed_deliveries`. When the
            /// local queue is full, wait (cooperatively) up to `settings.timeout`
            /// for deliveries to free room.
            pub fn send(&self, topic: &str, key: &str, payload: &[u8]) -> Result<(), String> {
                // Serve delivery reports, which also frees their queue slots.
                self.producer.poll(Duration::ZERO);
                let deadline = Instant::now() + self.settings.timeout;
                let mut record = BaseRecord::to(topic).key(key).payload(payload);
                loop {
                    match self.producer.send(record) {
                        Ok(()) => return Ok(()),
                        Err((KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull), back))
                            if Instant::now() < deadline =>
                        {
                            record = back;
                            self.serve_delivery_reports();
                            may::coroutine::sleep(MIN_IDLE_NAP);
                        }
                        Err((e, msg)) => {
                            return Err(format!("Kafka producer enqueue error: {e}, {msg:?}"));
                        }
                    }
                }
            }

            /// Wait up to `settings.timeout` until every enqueued message is
            /// delivered or failed. Returns an error on timeout, or when any
            /// delivery failed since the previous `flush`. A `may` coroutine
            /// sleeps between polls instead of blocking its worker.
            pub fn flush(&self) -> std::io::Result<()> {
                let deadline = Instant::now() + self.settings.timeout;
                loop {
                    self.serve_delivery_reports();
                    // A zero-timeout flush also sends lingering batches at once.
                    match self.producer.flush(Duration::ZERO) {
                        Ok(()) => break,
                        Err(e) if Instant::now() >= deadline => {
                            return Err(std::io::Error::other(format!(
                                "Kafka producer flush error: {e}"
                            )));
                        }
                        Err(_) => may::coroutine::sleep(MIN_IDLE_NAP),
                    }
                }
                match self.producer.context().take_unreported() {
                    None => Ok(()),
                    Some((count, last)) => Err(std::io::Error::other(format!(
                        "{count} Kafka deliveries failed since the last flush; last: {last}"
                    ))),
                }
            }

            /// Failed deliveries since the producer was created, after serving
            /// the delivery reports that are ready.
            pub fn failed_deliveries(&self) -> u64 {
                self.serve_delivery_reports();
                self.producer.context().failed()
            }

            /// Serve ready delivery reports without waiting.
            fn serve_delivery_reports(&self) {
                // Each poll serves at most one event; stop once one serves nothing.
                for _ in 0..1024 {
                    let before = self.producer.in_flight_count();
                    self.producer.poll(Duration::ZERO);
                    if self.producer.in_flight_count() >= before {
                        break;
                    }
                }
            }

            pub fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                topic_ready_client(self.producer.client(), topic, timeout)
            }
        }

        #[derive(Clone)]
        pub struct KafkaConsumer {
            pub consumer: Arc<BaseConsumer<KafkaConsumerContext>>,
            pub settings: KafkaSettings,
        }

        impl KafkaConsumer {
            pub fn new(settings: KafkaSettings) -> std::io::Result<Self> {
                let consumer: BaseConsumer<KafkaConsumerContext> =
                    create_consumer_client_config(&settings)
                        .create_with_context(KafkaConsumerContext::default())
                        .map_err(|e| {
                            std::io::Error::other(format!("Kafka consumer creation failed: {e}"))
                        })?;

                Ok(Self {
                    consumer: Arc::new(consumer),
                    settings,
                })
            }

            pub fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                topic_ready_client(self.consumer.client(), topic, timeout)
            }

            /// Why this consumer stopped for good, if it did: a fatal Kafka
            /// error stopped its `run` coroutine. `run` then returns an error:
            /// drop this consumer and create a new one, and its group
            /// redelivers from the last commit. `run` itself returns before
            /// the coroutine stops, so poll this to notice a fatal stop.
            pub fn stop_error(&self) -> Option<String> {
                self.consumer.context().stop_error()
            }

            /// Whether a `run` coroutine is consuming, or still leaving the
            /// group after `cancel` fired.
            pub fn is_running(&self) -> bool {
                self.consumer.context().running.load(Ordering::Acquire)
            }

            /// Claim the consumer for a new `run`. A run that was cancelled
            /// leaves its group within `settings.timeout`, so wait a little
            /// longer than that for it (cooperatively in a coroutine) before
            /// giving up.
            fn claim(&self) -> std::io::Result<RunClaim> {
                let deadline = Instant::now() + self.settings.timeout + Duration::from_secs(1);
                loop {
                    if let Some(claim) = RunClaim::new(self.consumer.context()) {
                        return Ok(claim);
                    }
                    if Instant::now() >= deadline {
                        return Err(std::io::Error::other(
                            "KafkaConsumer is already running: cancel that run and let it stop first",
                        ));
                    }
                    may::coroutine::sleep(MAX_IDLE_NAP);
                }
            }

            /// Consume `topic` on a new coroutine until `cancel` fires. A message
            /// whose handler keeps failing is logged and skipped after
            /// `settings.handler_max_attempts`; see `run_with_dead_letter`.
            ///
            /// `timeout` bounds the pause between polls of an idle consumer (at
            /// most 10 ms): polls never block the worker thread.
            pub fn run<F>(
                &self,
                topic: &str,
                timeout: Duration,
                cancel: CancellationToken,
                handler: F,
            ) -> std::io::Result<()>
            where
                F: FnMut(Vec<u8>) -> Result<(), String> + Send + 'static,
            {
                self.run_with_dead_letter(topic, timeout, cancel, handler, log_dead_letter)
            }

            /// Like `run`, but a message whose handler failed
            /// `settings.handler_max_attempts` times goes to `dead_letter`, then
            /// is committed once `dead_letter` returns `Ok`. On `Err` (say, the
            /// dead-letter topic is unavailable) the message stays queued: after
            /// the longest backoff it gets one more handler attempt, and then
            /// goes to `dead_letter` again. Retries back off per `settings`; the
            /// partition stays paused meanwhile while the consumer keeps polling.
            ///
            /// Offsets of handled messages are committed in the background every
            /// `settings.auto_commit_interval`, and at once when `cancel` fires.
            ///
            /// When `cancel` fires the coroutine leaves the group: it drops its
            /// retry queues, unsubscribes and keeps polling (without handling
            /// anything) until librdkafka has revoked the partitions, committed
            /// the handled offsets and sent LeaveGroup, or `settings.timeout`
            /// passed. It never waits inside a poll meanwhile, but each check
            /// (`assignment`, the member id) is a short synchronous request to
            /// librdkafka's thread, which stalls the worker only as long as
            /// that thread is busy. The rest of
            /// the group gets the partitions without waiting for a session
            /// timeout, and unhandled messages are redelivered from the last
            /// commit, to this consumer too when it runs again. If the wait
            /// times out (say, the broker is unreachable), the rest happens when
            /// the consumer is next polled or dropped.
            ///
            /// One `run` holds the consumer at a time, until its coroutine has
            /// stopped (see `is_running`): a second `run` meanwhile waits up to
            /// `settings.timeout` plus a second for it, then returns an error.
            ///
            /// On a fatal Kafka error the coroutine logs it and stops for good:
            /// `stop_error` returns it from then on, and `run` returns it as an
            /// error. Failed authentication or authorization is not fatal:
            /// librdkafka keeps retrying, and the coroutine logs it and polls
            /// again after a pause.
            pub fn run_with_dead_letter<F, D>(
                &self,
                topic: &str,
                timeout: Duration,
                cancel: CancellationToken,
                mut handler: F,
                mut dead_letter: D,
            ) -> std::io::Result<()>
            where
                F: FnMut(Vec<u8>) -> Result<(), String> + Send + 'static,
                D: FnMut(KafkaDeadLetter) -> Result<(), String> + Send + 'static,
            {
                if let Some(reason) = self.stop_error() {
                    return Err(std::io::Error::other(format!(
                        "KafkaConsumer stopped for good: {reason}"
                    )));
                }
                let claim = self.claim()?;
                self.consumer
                    .subscribe(&[topic])
                    .map_err(|e| std::io::Error::other(format!("subscribe failed: {e}")))?;

                let consumer = Arc::clone(&self.consumer);
                let policy = RetryPolicy::from_settings(&self.settings);
                let max_nap = timeout.clamp(MIN_IDLE_NAP, MAX_IDLE_NAP);
                let leave_timeout = self.settings.timeout;

                may::go!(move || {
                    let consumer = &*consumer;
                    let mut retries = RetryQueues::default();
                    let mut nap = MIN_IDLE_NAP;
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        // Retry at most one due message per pass, so polling continues.
                        if let Some(key) = retries.next_due(Instant::now())
                            && let Some(payload) = due_payload(consumer, &mut retries, &key)
                        {
                            let settled =
                                retries.settle(&key, handler(payload), &policy, Instant::now());
                            settle_now(consumer, &mut retries, &key, settled, &policy, &mut dead_letter);
                            if cancel.is_cancelled() {
                                break;
                            }
                        }
                        // Poll without waiting: a blocking poll would hold the worker.
                        let polled = consumer.poll(Duration::ZERO);
                        // Rebalances run inside poll; drop revoked queues first.
                        forget_revoked(consumer, &mut retries);
                        match polled {
                            Some(Ok(m)) => {
                                nap = MIN_IDLE_NAP;
                                if retries.is_pending(m.topic(), m.partition()) {
                                    retries.push(m.detach());
                                } else {
                                    let payload = m.payload().unwrap_or(&[]).to_vec();
                                    let result = handler(payload);
                                    if let Some((key, settled)) =
                                        after_first_attempt(consumer, &mut retries, &policy, &m, result)
                                    {
                                        settle_now(
                                            consumer,
                                            &mut retries,
                                            &key,
                                            settled,
                                            &policy,
                                            &mut dead_letter,
                                        );
                                    }
                                }
                                // Let other coroutines on this worker run between messages.
                                may::coroutine::yield_now();
                                continue;
                            }
                            Some(Err(e)) => {
                                if let Some(reason) = fatal_consumer_error(consumer, &e) {
                                    error!("KafkaConsumer stops after an unrecoverable error: {reason}");
                                    consumer.context().stop(reason);
                                    break;
                                }
                                error!("KafkaConsumer got an error: {e}");
                                if is_auth_error(&e) {
                                    // librdkafka retries; wait for it, still cancellable.
                                    let until = Instant::now() + AUTH_ERROR_BACKOFF;
                                    while !cancel.is_cancelled() && Instant::now() < until {
                                        may::coroutine::sleep(MAX_IDLE_NAP);
                                    }
                                    nap = max_nap;
                                    continue;
                                }
                            }
                            None => {}
                        }
                        let wait = retries.next_wake().map_or(nap, |at| {
                            nap.min(at.saturating_duration_since(Instant::now()))
                        });
                        may::coroutine::sleep(wait);
                        nap = (nap * 2).min(max_nap);
                    }
                    release_all(consumer, &mut retries);
                    leave_group(consumer, leave_timeout);
                    // Drop the handlers before letting another `run` claim
                    // the consumer, so whatever they hold is released first.
                    drop(handler);
                    drop(dead_letter);
                    drop(claim);
                });

                Ok(())
            }
        }

        /// Poll an unsubscribed consumer until it has left its group (see
        /// `has_left_group`) or `timeout` passed, sleeping cooperatively in
        /// between. Messages polled meanwhile are dropped unhandled: their
        /// offsets are not stored, so they are redelivered from the last commit.
        fn leave_group(consumer: &BaseConsumer<KafkaConsumerContext>, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            while !has_left_group(consumer) && Instant::now() < deadline {
                // Serve what is queued, the revoke included (a poll serves at
                // most one event, and a served rebalance returns `None`).
                for _ in 0..1024 {
                    if consumer.poll(Duration::ZERO).is_none() {
                        break;
                    }
                }
                if has_left_group(consumer) {
                    break;
                }
                may::coroutine::sleep(LEAVE_POLL_INTERVAL);
            }
            // Revocations served while leaving concern no retry queue any more.
            consumer.context().take_revoked();
        }

        /// Deliver the dead letter of a settled message, if any, then finish it.
        fn settle_now(
            consumer: &impl Consumer<KafkaConsumerContext>,
            retries: &mut RetryQueues,
            key: &PartitionKey,
            mut settled: Settled,
            policy: &RetryPolicy,
            dead_letter: &mut impl FnMut(KafkaDeadLetter) -> Result<(), String>,
        ) {
            let delivered = settled.take_dead_letter().map_or(Ok(()), dead_letter);
            finish_settled(consumer, retries, key, settled, delivered, policy);
        }

    } else if #[cfg(any(feature = "rt-glommio", feature = "rt-tokio"))] {

        use rdkafka::{consumer::StreamConsumer, producer::{FutureRecord, FutureProducer}};

        #[derive(Clone)]
        pub struct KafkaAsyncProducer {
            pub producer: Arc<FutureProducer>,
            pub settings: KafkaSettings,
        }

        impl KafkaAsyncProducer {
            pub fn new(settings: KafkaSettings) -> std::io::Result<Self> {
                let producer: FutureProducer = create_producer_client_config(&settings)
                    .create()
                    .map_err(|e| std::io::Error::other(format!("KafkaAsyncProducer creation failed: {e}")))?;

                Ok(Self {
                    producer: Arc::new(producer),
                    settings,
                })
            }

            pub async fn send(&self, topic: &str, key: &str, payload: &[u8]) -> std::io::Result<()> {
                let record = FutureRecord::to(topic).key(key).payload(payload);

                self.producer
                    .send(record, self.settings.timeout)
                    .await
                    .map(|_delivery| ()) // success
                    .map_err(|(e, msg)| {
                        std::io::Error::other(
                            format!("KafkaAsyncProducer delivery failed: {e}, {msg:?}"),
                        )
                    })
            }

            /// Wait up to `settings.timeout` until every enqueued message is
            /// delivered or failed. The wait runs on a blocking thread, not on
            /// the executor.
            pub async fn flush(&self) -> std::io::Result<()> {
                use rdkafka::util::Timeout;
                let (producer, timeout) = (Arc::clone(&self.producer), self.settings.timeout);
                off_executor(move || {
                    producer
                        .flush(Timeout::After(timeout))
                        .map_err(|e| std::io::Error::other(format!("KafkaAsyncProducer flush error: {e}")))
                })
                .await?
            }

            /// Check that `topic` exists and every partition has a leader. The
            /// metadata request runs on a blocking thread, not on the executor.
            pub async fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                let (producer, topic) = (Arc::clone(&self.producer), topic.to_owned());
                off_executor(move || topic_ready_client(producer.client(), &topic, timeout)).await?
            }
        }

        /// Run blocking librdkafka work (flush, metadata) on
        /// the runtime's blocking threads, so it never stalls the executor.
        async fn off_executor<R, F>(work: F) -> std::io::Result<R>
        where
            F: FnOnce() -> R + Send + 'static,
            R: Send + 'static,
        {
            #[cfg(all(feature = "rt-glommio", not(feature = "rt-tokio"), target_os = "linux"))]
            {
                Ok(glommio::executor().spawn_blocking(work).await)
            }
            #[cfg(not(all(feature = "rt-glommio", not(feature = "rt-tokio"), target_os = "linux")))]
            {
                tokio::task::spawn_blocking(work)
                    .await
                    .map_err(std::io::Error::other)
            }
        }

        /// Sleep on the runtime's timer.
        async fn nap(duration: Duration) {
            #[cfg(all(feature = "rt-glommio", not(feature = "rt-tokio"), target_os = "linux"))]
            glommio::timer::Timer::new(duration).await;
            #[cfg(not(all(feature = "rt-glommio", not(feature = "rt-tokio"), target_os = "linux")))]
            tokio::time::sleep(duration).await;
        }

        /// Run one handler attempt; `None` if `cancel` fired first. A handler that
        /// finishes in the same poll wins, so its message is still committed.
        async fn attempt<Fut>(fut: Fut, cancel: &CancellationToken) -> Option<Result<(), String>>
        where
            Fut: std::future::Future<Output = Result<(), String>>,
        {
            futures_lite::future::or(
                async { Some(fut.await) },
                async {
                    cancel.cancelled().await;
                    None
                },
            )
            .await
        }

        /// Poll an unsubscribed consumer's stream until the consumer has left
        /// its group (see `has_left_group`) or `timeout` passed. The stream
        /// serves the revoke; nothing announces the LeaveGroup that follows
        /// on librdkafka's thread, so check again every `LEAVE_POLL_INTERVAL`.
        /// Each check is a short synchronous request to librdkafka's thread,
        /// not an await, so a busy librdkafka briefly holds this executor
        /// thread. Messages polled meanwhile are dropped unhandled: their offsets are
        /// not stored, so they are redelivered from the last commit.
        async fn leave_group<S>(consumer: &StreamConsumer<KafkaConsumerContext>, stream: &mut S, timeout: Duration)
        where
            S: futures_lite::Stream + Unpin,
        {
            use futures_lite::StreamExt;

            let deadline = Instant::now() + timeout;
            while !has_left_group(consumer) {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                futures_lite::future::or(
                    async {
                        let _ = stream.next().await;
                    },
                    nap(LEAVE_POLL_INTERVAL.min(left)),
                )
                .await;
            }
            // Revocations served while leaving concern no retry queue any more.
            consumer.context().take_revoked();
        }

        enum Event<M> {
            Message(Option<M>),
            RetryDue,
            Cancelled,
        }

        #[derive(Clone)]
        pub struct KafkaAsyncConsumer {
            pub consumer: Arc<StreamConsumer<KafkaConsumerContext>>,
            pub settings: KafkaSettings,
        }

        impl KafkaAsyncConsumer {
            pub fn new(settings: KafkaSettings) -> std::io::Result<Self> {
                let consumer: StreamConsumer<KafkaConsumerContext> = create_consumer_client_config(&settings)
                    .create_with_context(KafkaConsumerContext::default())
                    .map_err(|e| {
                        std::io::Error::other(
                            format!("KafkaAsyncConsumer creation failed: {e}"),
                        )
                    })?;

                Ok(Self {
                    consumer: Arc::new(consumer),
                    settings,
                })
            }

            /// Check that `topic` exists and every partition has a leader. The
            /// metadata request runs on a blocking thread, not on the executor.
            pub async fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                let (consumer, topic) = (Arc::clone(&self.consumer), topic.to_owned());
                off_executor(move || topic_ready_client(consumer.client(), &topic, timeout)).await?
            }

            /// Why this consumer stopped for good, if it did: `run` returned a
            /// fatal Kafka error. Every later `run` returns an error: drop this
            /// consumer and create a new one, and its group redelivers from the
            /// last commit.
            pub fn stop_error(&self) -> Option<String> {
                self.consumer.context().stop_error()
            }

            /// Consume `topic` until `cancel` fires. A message whose handler keeps
            /// failing is logged and skipped after `settings.handler_max_attempts`;
            /// see `run_with_dead_letter`.
            pub async fn run<F, Fut>(&self, topic: &str, cancel: CancellationToken, handler: F) -> Result<(), String>
            where
                F: FnMut(Vec<u8>) -> Fut + Send,
                Fut: std::future::Future<Output = Result<(), String>> + Send,
            {
                self.run_with_dead_letter(topic, cancel, handler, |dead| {
                    std::future::ready(log_dead_letter(dead))
                })
                .await
            }

            /// Like `run`, but a message whose handler failed
            /// `settings.handler_max_attempts` times goes to `dead_letter`, then
            /// is committed once the future it returns resolves to `Ok`. On `Err`
            /// (say, the dead-letter topic is unavailable) the message stays
            /// queued: after the longest backoff it gets one more handler
            /// attempt, and then goes to `dead_letter` again. Retries back off
            /// per `settings`; the partition stays paused meanwhile while the
            /// stream keeps being polled, so the consumer stays in its group.
            ///
            /// Offsets of handled messages are committed in the background every
            /// `settings.auto_commit_interval`, and at once when `run` stops.
            ///
            /// When `cancel` fires (or a fatal error stops it), `run` leaves the
            /// group before it returns: it drops its retry queues, unsubscribes
            /// and keeps polling the stream (without handling anything) until
            /// librdkafka has revoked the partitions, committed the handled
            /// offsets and sent LeaveGroup, or `settings.timeout` passed. Only
            /// timers and the stream are awaited, so no executor thread blocks.
            /// The rest of the group gets the partitions without waiting for a
            /// session timeout, and unhandled messages are redelivered from the
            /// last commit, to this consumer too when `run` is called again. If
            /// the wait times out (say, the broker is unreachable), the rest
            /// happens when the consumer is next polled or dropped.
            ///
            /// One `run` holds the consumer at a time: another `run` on it (or a
            /// clone of it) meanwhile returns `Err` at once.
            ///
            /// Returns `Err` on a fatal Kafka error, which polling again cannot
            /// fix, and from then on (see `stop_error`). Failed authentication
            /// or authorization is not fatal: librdkafka keeps retrying, and
            /// `run` logs it and polls again after a pause.
            pub async fn run_with_dead_letter<F, Fut, D, DFut>(
                &self,
                topic: &str,
                cancel: CancellationToken,
                mut handler: F,
                mut dead_letter: D,
            ) -> Result<(), String>
            where
                F: FnMut(Vec<u8>) -> Fut + Send,
                Fut: std::future::Future<Output = Result<(), String>> + Send,
                D: FnMut(KafkaDeadLetter) -> DFut + Send,
                DFut: std::future::Future<Output = Result<(), String>> + Send,
            {
                use futures_lite::StreamExt;

                if let Some(reason) = self.stop_error() {
                    return Err(format!("KafkaAsyncConsumer stopped for good: {reason}"));
                }
                let Some(_claim) = RunClaim::new(self.consumer.context()) else {
                    return Err("KafkaAsyncConsumer is already running".to_owned());
                };
                self.consumer
                    .subscribe(&[topic])
                    .map_err(|e| format!("subscribe failed: {e}"))?;

                let consumer = &*self.consumer;
                let policy = RetryPolicy::from_settings(&self.settings);
                let mut retries = RetryQueues::default();
                let mut stream = consumer.stream();
                let mut outcome = Ok(());

                // Deliver the dead letter of a settled message, if any, then
                // finish it. `false` if `cancel` fired first; the message then
                // stays queued, so stopping gives it back.
                macro_rules! settle_now {
                    ($key:expr, $settled:expr) => {{
                        let mut settled = $settled;
                        let delivered = match settled.take_dead_letter() {
                            Some(dead) => attempt(dead_letter(dead), &cancel).await,
                            None => Some(Ok(())),
                        };
                        let finished = delivered.is_some();
                        let delivered = delivered.unwrap_or_else(|| Err("cancelled".to_owned()));
                        finish_settled(consumer, &mut retries, $key, settled, delivered, &policy);
                        finished
                    }};
                }

                loop {
                    // Retry at most one due message per pass, so polling continues.
                    if let Some(key) = retries.next_due(Instant::now())
                        && let Some(payload) = due_payload(consumer, &mut retries, &key)
                    {
                        let Some(result) = attempt(handler(payload), &cancel).await else {
                            break;
                        };
                        let settled = retries.settle(&key, result, &policy, Instant::now());
                        if !settle_now!(&key, settled) {
                            break;
                        }
                    }

                    // Wait for a message, the next retry, or cancellation.
                    let wake = retries.next_wake();
                    let event = futures_lite::future::race(
                        async { Event::Message(stream.next().await) },
                        futures_lite::future::race(
                            async {
                                cancel.cancelled().await;
                                Event::Cancelled
                            },
                            async {
                                match wake {
                                    Some(at) => nap(at.saturating_duration_since(Instant::now())).await,
                                    None => std::future::pending::<()>().await,
                                }
                                Event::RetryDue
                            },
                        ),
                    )
                    .await;
                    // Rebalances run inside the stream's poll; drop revoked queues first.
                    forget_revoked(consumer, &mut retries);

                    match event {
                        Event::Cancelled | Event::Message(None) => break,
                        Event::RetryDue => {}
                        Event::Message(Some(Err(e))) => {
                            if let Some(reason) = fatal_consumer_error(consumer, &e) {
                                error!("KafkaAsyncConsumer stops after an unrecoverable error: {reason}");
                                consumer.context().stop(reason.clone());
                                outcome = Err(reason);
                                break;
                            }
                            error!("KafkaAsyncConsumer got an error: {e}");
                            if is_auth_error(&e) {
                                // librdkafka retries; wait for it, still cancellable.
                                let cancelled = futures_lite::future::or(
                                    async {
                                        cancel.cancelled().await;
                                        true
                                    },
                                    async {
                                        nap(AUTH_ERROR_BACKOFF).await;
                                        false
                                    },
                                )
                                .await;
                                if cancelled {
                                    break;
                                }
                            }
                        }
                        Event::Message(Some(Ok(m))) => {
                            if retries.is_pending(m.topic(), m.partition()) {
                                retries.push(m.detach());
                                continue;
                            }
                            let payload = m.payload().unwrap_or(&[]).to_vec();
                            let Some(result) = attempt(handler(payload), &cancel).await else {
                                // Unhandled: queue it, so stopping rewinds its
                                // partition to it rather than skipping it.
                                retries.push(m.detach());
                                break;
                            };
                            if let Some((key, settled)) =
                                after_first_attempt(consumer, &mut retries, &policy, &m, result)
                                && !settle_now!(&key, settled)
                            {
                                break;
                            }
                        }
                    }
                }

                release_all(consumer, &mut retries);
                leave_group(consumer, &mut stream, self.settings.timeout).await;
                outcome
            }
        }

    } else {
        compile_error!("Enable either `rt-may` or `rt-tokio` to use this Kafka module.");
    }
}

#[cfg(test)]
#[path = "../../tests/unit/network/kafka_cli_tests.rs"]
mod tests;
