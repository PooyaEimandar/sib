use rdkafka::{
    ClientContext, Message, Offset, TopicPartitionList,
    config::ClientConfig,
    consumer::{BaseConsumer, CommitMode, Consumer, ConsumerContext, Rebalance},
    message::{BorrowedMessage, OwnedMessage},
    producer::Producer,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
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
    pub timeout: Duration,
    pub buffering_max_ms: u32,

    /// Handler attempts per message, the first one included, before the message
    /// goes to the dead-letter callback and is committed. 0 retries forever.
    pub handler_max_attempts: u32,
    /// Delay before the first retry of a failed message; it doubles per attempt.
    pub handler_retry_backoff: Duration,
    /// Longest delay between two retries of a message.
    pub handler_retry_backoff_max: Duration,

    // TLS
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
            handler_max_attempts: 10,
            handler_retry_backoff: Duration::from_millis(100),
            handler_retry_backoff_max: Duration::from_secs(10),
            // TLS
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
    if cfg.tls_ca.is_some() || cfg.tls_cert.is_some() || cfg.tls_key.is_some() {
        cc.set("security.protocol", "ssl");

        if let Some(ca) = &cfg.tls_ca {
            cc.set("ssl.ca.location", ca);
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
    cc.set("group.id", &cfg.group_id)
        .set("enable.auto.commit", "false")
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
/// passes it to the dead-letter callback, then commits past it.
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
fn log_dead_letter(dead: KafkaDeadLetter) {
    error!(
        "Kafka handler gave up on {}[{}]@{} after {} attempts, skipping it: {}",
        dead.topic, dead.partition, dead.offset, dead.attempts, dead.error
    );
}

/// Shortest delay before a retry, so even a zero backoff lets the consumer poll.
const MIN_RETRY_DELAY: Duration = Duration::from_millis(1);

/// How long rewinding a partition to its first unhandled message may take.
const SEEK_TIMEOUT: Duration = Duration::from_secs(1);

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
#[derive(Debug, Default)]
pub struct KafkaConsumerContext {
    revoked: Mutex<HashSet<PartitionKey>>,
}

impl KafkaConsumerContext {
    fn take_revoked(&self) -> HashSet<PartitionKey> {
        std::mem::take(&mut *self.revoked.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl ClientContext for KafkaConsumerContext {}

impl ConsumerContext for KafkaConsumerContext {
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
    /// Commit past the message: it was handled, or given up with this dead letter.
    Commit(OwnedMessage, Option<Box<KafkaDeadLetter>>),
    /// Leave it queued for its next retry.
    Wait,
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

    /// Forget the queue of `key`; returns the offset of its first message.
    fn remove(&mut self, key: &PartitionKey) -> Option<i64> {
        self.partitions
            .remove(key)
            .and_then(|p| p.messages.front().map(Message::offset))
    }
}

fn commit_owned(
    consumer: &impl Consumer<KafkaConsumerContext>,
    msg: &OwnedMessage,
) -> rdkafka::error::KafkaResult<()> {
    let mut tpl = TopicPartitionList::new();
    tpl.add_partition_offset(
        msg.topic(),
        msg.partition(),
        Offset::Offset(msg.offset().saturating_add(1)),
    )?;
    consumer.commit(&tpl, CommitMode::Async)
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
/// stays paused. With `rewind`, first seek back to the first queued message:
/// this member still owns it but never handled it, so a later poll (or `run`)
/// delivers it again.
fn abandon(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    key: &PartitionKey,
    rewind: bool,
) {
    let head = retries.remove(key);
    if rewind
        && let Some(offset) = head
        && let Err(e) = consumer.seek(&key.0, key.1, Offset::Offset(offset), SEEK_TIMEOUT)
    {
        error!(
            "Kafka consumer could not rewind {}[{}] to {offset}: {e}",
            key.0, key.1
        );
    }
    set_paused(consumer, key, false);
}

/// Drop the retry queues of the partitions revoked since the last call.
/// Rebalance callbacks run inside a poll, so call this after every poll.
fn forget_revoked(consumer: &impl Consumer<KafkaConsumerContext>, retries: &mut RetryQueues) {
    for key in consumer.context().take_revoked() {
        if retries.has(&key) {
            abandon(consumer, retries, &key, false);
        }
    }
}

/// Give every queued partition back when `run` stops: rewind it to its first
/// unhandled message and resume it, so a later `run` gets those messages.
fn release_all(consumer: &impl Consumer<KafkaConsumerContext>, retries: &mut RetryQueues) {
    forget_revoked(consumer, retries);
    for key in retries.keys() {
        let owned = still_assigned(consumer, &key);
        abandon(consumer, retries, &key, owned);
    }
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
        abandon(consumer, retries, key, false);
    }
    payload
}

/// Commit past a settled message (sending its dead letter first) and resume
/// its partition once nothing of it waits for a retry.
fn finish_settled(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    key: &PartitionKey,
    settled: Settled,
    dead_letter: &mut impl FnMut(KafkaDeadLetter),
) {
    if let Settled::Commit(msg, dead) = settled {
        if let Some(dead) = dead {
            dead_letter(*dead);
        }
        if let Err(e) = commit_owned(consumer, &msg) {
            error!("Kafka consumer commit error: {e}");
        }
    }
    if retries.finish_if_drained(key) {
        set_paused(consumer, key, false);
    }
}

/// Handle the result of the first attempt at a freshly polled message.
fn after_first_attempt(
    consumer: &impl Consumer<KafkaConsumerContext>,
    retries: &mut RetryQueues,
    policy: &RetryPolicy,
    msg: &BorrowedMessage<'_>,
    result: Result<(), String>,
    dead_letter: &mut impl FnMut(KafkaDeadLetter),
) {
    if result.is_ok() {
        if let Err(e) = consumer.commit_message(msg, CommitMode::Async) {
            error!("Kafka consumer commit error: {e}");
        }
        return;
    }
    let key = (msg.topic().to_owned(), msg.partition());
    retries.push(msg.detach());
    let settled = retries.settle(&key, result, policy, Instant::now());
    let waiting = matches!(settled, Settled::Wait);
    finish_settled(consumer, retries, &key, settled, dead_letter);
    if waiting {
        // Hold later messages of this partition back until the retry is done.
        set_paused(consumer, &key, true);
    }
}

cfg_if::cfg_if! {
    if #[cfg(feature = "rt-may")] {
        use rdkafka::{
            error::{KafkaError, RDKafkaErrorCode},
            producer::{BaseProducer, BaseRecord, DeliveryResult, ProducerContext},
        };
        use std::sync::atomic::{AtomicU64, Ordering};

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
            /// is committed. Retries back off per `settings`; the partition stays
            /// paused meanwhile while the consumer keeps polling.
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
                D: FnMut(KafkaDeadLetter) + Send + 'static,
            {
                self.consumer
                    .subscribe(&[topic])
                    .map_err(|e| std::io::Error::other(format!("subscribe failed: {e}")))?;

                let consumer = Arc::clone(&self.consumer);
                let policy = RetryPolicy::from_settings(&self.settings);
                let max_nap = timeout.clamp(MIN_IDLE_NAP, MAX_IDLE_NAP);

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
                            finish_settled(consumer, &mut retries, &key, settled, &mut dead_letter);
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
                                    after_first_attempt(
                                        consumer,
                                        &mut retries,
                                        &policy,
                                        &m,
                                        result,
                                        &mut dead_letter,
                                    );
                                }
                                // Let other coroutines on this worker run between messages.
                                may::coroutine::yield_now();
                                continue;
                            }
                            Some(Err(e)) => error!("KafkaConsumer got an error: {e}"),
                            None => {}
                        }
                        let wait = retries.next_wake().map_or(nap, |at| {
                            nap.min(at.saturating_duration_since(Instant::now()))
                        });
                        may::coroutine::sleep(wait);
                        nap = (nap * 2).min(max_nap);
                    }
                    release_all(consumer, &mut retries);
                });

                Ok(())
            }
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

            pub fn flush(&self) -> std::io::Result<()>  {
                use rdkafka::util::Timeout;
                self.producer
                    .flush(Timeout::After(self.settings.timeout))
                    .map_err(|e| std::io::Error::other(format!("KafkaAsyncProducer flush error: {e}")))
            }

            pub fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                topic_ready_client(self.producer.client(), topic, timeout)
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

            pub fn topic_ready(&self, topic: &str, timeout: Duration) -> std::io::Result<()> {
                topic_ready_client(self.consumer.client(), topic, timeout)
            }

            /// Consume `topic` until `cancel` fires. A message whose handler keeps
            /// failing is logged and skipped after `settings.handler_max_attempts`;
            /// see `run_with_dead_letter`.
            pub async fn run<F, Fut>(&self, topic: &str, cancel: CancellationToken, handler: F) -> Result<(), String>
            where
                F: FnMut(Vec<u8>) -> Fut + Send,
                Fut: std::future::Future<Output = Result<(), String>> + Send,
            {
                self.run_with_dead_letter(topic, cancel, handler, log_dead_letter).await
            }

            /// Like `run`, but a message whose handler failed
            /// `settings.handler_max_attempts` times goes to `dead_letter`, then
            /// is committed. Retries back off per `settings`; the partition stays
            /// paused meanwhile while the stream keeps being polled, so the
            /// consumer stays in its group.
            pub async fn run_with_dead_letter<F, Fut, D>(
                &self,
                topic: &str,
                cancel: CancellationToken,
                mut handler: F,
                mut dead_letter: D,
            ) -> Result<(), String>
            where
                F: FnMut(Vec<u8>) -> Fut + Send,
                Fut: std::future::Future<Output = Result<(), String>> + Send,
                D: FnMut(KafkaDeadLetter) + Send,
            {
                use futures_lite::StreamExt;

                self.consumer
                    .subscribe(&[topic])
                    .map_err(|e| format!("subscribe failed: {e}"))?;

                let consumer = &*self.consumer;
                let policy = RetryPolicy::from_settings(&self.settings);
                let mut retries = RetryQueues::default();
                let mut stream = consumer.stream();

                loop {
                    // Retry at most one due message per pass, so polling continues.
                    if let Some(key) = retries.next_due(Instant::now())
                        && let Some(payload) = due_payload(consumer, &mut retries, &key)
                    {
                        let Some(result) = attempt(handler(payload), &cancel).await else {
                            break;
                        };
                        let settled = retries.settle(&key, result, &policy, Instant::now());
                        finish_settled(consumer, &mut retries, &key, settled, &mut dead_letter);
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
                            error!("KafkaAsyncConsumer got an error: {e}");
                        }
                        Event::Message(Some(Ok(m))) => {
                            if retries.is_pending(m.topic(), m.partition()) {
                                retries.push(m.detach());
                                continue;
                            }
                            let payload = m.payload().unwrap_or(&[]).to_vec();
                            let Some(result) = attempt(handler(payload), &cancel).await else {
                                break;
                            };
                            after_first_attempt(
                                consumer,
                                &mut retries,
                                &policy,
                                &m,
                                result,
                                &mut dead_letter,
                            );
                        }
                    }
                }

                release_all(consumer, &mut retries);
                Ok(())
            }
        }

    } else {
        compile_error!("Enable either `rt-may` or `rt-tokio` to use this Kafka module.");
    }
}

#[cfg(test)]
#[path = "../../tests/unit/network/kafka_cli_tests.rs"]
mod tests;
