use super::*;
use rdkafka::mocking::MockCluster;

fn settings(brokers: String) -> KafkaSettings {
    KafkaSettings {
        brokers,
        auto_offset_reset: "earliest".into(),
        ..Default::default()
    }
}

/// Settings that give up on a message after `attempts` tries, `backoff` apart.
fn retry_settings(brokers: String, attempts: u32, backoff: Duration) -> KafkaSettings {
    KafkaSettings {
        handler_max_attempts: attempts,
        handler_retry_backoff: backoff,
        handler_retry_backoff_max: backoff,
        ..settings(brokers)
    }
}

/// Wait until the group committed `offset` for partition 0 of `topic`.
fn wait_for_commit(consumer: &impl Consumer<KafkaConsumerContext>, topic: &str, offset: i64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let committed = consumer
            .committed(Duration::from_secs(5))
            .ok()
            .and_then(|tpl| tpl.find_partition(topic, 0).map(|p| p.offset()));
        if committed == Some(Offset::Offset(offset)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "committed offset is {committed:?}, expected {offset}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn message(partition: i32, offset: i64, payload: &[u8]) -> OwnedMessage {
    OwnedMessage::new(
        Some(payload.to_vec()),
        Some(b"key".to_vec()),
        "topic".into(),
        rdkafka::Timestamp::NotAvailable,
        partition,
        offset,
        None,
    )
}

#[test]
fn retry_backoff_doubles_up_to_its_cap() {
    let policy = RetryPolicy {
        max_attempts: 0,
        backoff: Duration::from_millis(100),
        backoff_max: Duration::from_millis(500),
    };
    assert_eq!(policy.delay(1), Duration::from_millis(100));
    assert_eq!(policy.delay(2), Duration::from_millis(200));
    assert_eq!(policy.delay(3), Duration::from_millis(400));
    assert_eq!(policy.delay(4), Duration::from_millis(500));
    assert_eq!(policy.delay(u32::MAX), Duration::from_millis(500));
    // A zero backoff still waits a little, so the consumer keeps polling.
    let zero = RetryPolicy {
        max_attempts: 0,
        backoff: Duration::ZERO,
        backoff_max: Duration::ZERO,
    };
    assert_eq!(zero.delay(1), MIN_RETRY_DELAY);
    // Zero attempts means retry forever.
    assert!(!policy.exhausted(u32::MAX));
    let bounded = RetryPolicy {
        max_attempts: 3,
        ..policy
    };
    assert!(!bounded.exhausted(2));
    assert!(bounded.exhausted(3));
}

#[test]
fn retry_queue_keeps_partition_order_and_gives_up_after_max_attempts() {
    let policy = RetryPolicy {
        max_attempts: 2,
        backoff: Duration::from_millis(100),
        backoff_max: Duration::from_millis(100),
    };
    let key = ("topic".to_owned(), 0);
    let now = Instant::now();
    let mut retries = RetryQueues::default();
    retries.push(message(0, 7, b"poison"));
    assert!(retries.is_pending("topic", 0));
    assert!(!retries.is_pending("topic", 1));

    // First failure: wait for the backoff.
    assert!(matches!(
        retries.settle(&key, Err("boom".into()), &policy, now),
        Settled::Wait
    ));
    assert_eq!(retries.next_due(now), None);
    assert_eq!(retries.next_wake(), Some(now + Duration::from_millis(100)));

    // A later message of the partition queues behind it.
    retries.push(message(0, 8, b"next"));
    let later = now + Duration::from_millis(100);
    assert_eq!(retries.next_due(later), Some(key.clone()));
    assert_eq!(retries.head_payload(&key).as_deref(), Some(&b"poison"[..]));

    // Second failure: give up, with a dead letter, and commit past it.
    let Settled::Commit(msg, Some(dead)) =
        retries.settle(&key, Err("again".into()), &policy, later)
    else {
        panic!("expected a dead letter");
    };
    assert_eq!(msg.offset(), 7);
    assert_eq!(
        *dead,
        KafkaDeadLetter {
            topic: "topic".into(),
            partition: 0,
            offset: 7,
            key: Some(b"key".to_vec()),
            payload: b"poison".to_vec(),
            attempts: 2,
            error: "again".into(),
        }
    );
    assert!(!retries.finish_if_drained(&key));

    // The queued message is due at once and starts with a fresh attempt count.
    assert_eq!(retries.next_due(later), Some(key.clone()));
    assert_eq!(retries.head_payload(&key).as_deref(), Some(&b"next"[..]));
    let Settled::Commit(msg, None) = retries.settle(&key, Ok(()), &policy, later) else {
        panic!("expected a commit");
    };
    assert_eq!(msg.offset(), 8);
    assert!(retries.finish_if_drained(&key));
    assert!(!retries.is_pending("topic", 0));
}

#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_message_is_retried_before_later_offsets() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("retry", 1, 1).unwrap();
    let cfg = settings(cluster.bootstrap_servers());
    let producer = KafkaAsyncProducer::new(cfg.clone()).unwrap();
    producer.send("retry", "key", b"first").await.unwrap();
    producer.send("retry", "key", b"second").await.unwrap();
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let mut seen = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("retry", cancel.clone(), |payload| {
            seen.push(payload.clone());
            let result = if seen.len() == 1 {
                Err("temporary failure".into())
            } else {
                Ok(())
            };
            if payload == b"second" {
                cancel.cancel();
            }
            std::future::ready(result)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        seen,
        vec![b"first".to_vec(), b"first".to_vec(), b"second".to_vec()]
    );
}

#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poison_message_is_dead_lettered_and_committed() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("poison", 1, 1).unwrap();
    let cfg = retry_settings(cluster.bootstrap_servers(), 3, Duration::from_millis(20));
    let producer = KafkaAsyncProducer::new(cfg.clone()).unwrap();
    producer.send("poison", "key", b"poison").await.unwrap();
    producer.send("poison", "key", b"next").await.unwrap();
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let mut seen = Vec::new();
    let mut dead = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run_with_dead_letter(
            "poison",
            cancel.clone(),
            |payload| {
                seen.push(payload.clone());
                if payload == b"next" {
                    cancel.cancel();
                }
                std::future::ready(if payload == b"poison" {
                    Err("cannot handle".to_owned())
                } else {
                    Ok(())
                })
            },
            |letter| dead.push(letter),
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let poison = b"poison".to_vec();
    assert_eq!(
        seen,
        vec![poison.clone(), poison.clone(), poison, b"next".to_vec()]
    );
    assert_eq!(dead.len(), 1);
    assert_eq!((dead[0].offset, dead[0].attempts), (0, 3));
    assert_eq!(dead[0].error, "cannot handle");
    wait_for_commit(&*consumer.consumer, "poison", 2);
}

/// While one partition waits to retry a message, the consumer keeps polling and
/// another partition's message is handled.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_partitions_flow_while_one_retries() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("split", 2, 1).unwrap();
    let cfg = retry_settings(cluster.bootstrap_servers(), 2, Duration::from_secs(2));
    let producer = KafkaAsyncProducer::new(cfg.clone()).unwrap();
    let poison = FutureRecord::to("split")
        .key("k")
        .payload(&b"poison"[..])
        .partition(0);
    producer.producer.send(poison, cfg.timeout).await.unwrap();

    let consumer = KafkaAsyncConsumer::new(cfg.clone()).unwrap();
    let cancel = CancellationToken::new();
    let (first_try_tx, first_try_rx) = tokio::sync::oneshot::channel::<()>();
    let mut first_try = Some(first_try_tx);
    let seen = std::sync::Mutex::new(Vec::new());

    // Once the poison message failed once, send a message to the other partition.
    let other = tokio::spawn({
        let producer = producer.clone();
        async move {
            first_try_rx.await.unwrap();
            let record = FutureRecord::to("split")
                .key("k")
                .payload(&b"other"[..])
                .partition(1);
            producer
                .producer
                .send(record, producer.settings.timeout)
                .await
                .unwrap();
        }
    });

    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run_with_dead_letter(
            "split",
            cancel.clone(),
            |payload| {
                seen.lock().unwrap().push(payload.clone());
                if let Some(tx) = first_try.take() {
                    let _ = tx.send(());
                }
                std::future::ready(if payload == b"poison" {
                    Err("cannot handle".to_owned())
                } else {
                    Ok(())
                })
            },
            |_letter| {
                seen.lock().unwrap().push(b"dead".to_vec());
                cancel.cancel();
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    other.await.unwrap();

    assert_eq!(
        seen.into_inner().unwrap(),
        vec![
            b"poison".to_vec(),
            b"other".to_vec(),
            b"poison".to_vec(),
            b"dead".to_vec()
        ]
    );
}

#[cfg(feature = "rt-may")]
#[test]
fn failed_message_is_retried_before_later_offsets() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("retry", 1, 1).unwrap();
    let cfg = settings(cluster.bootstrap_servers());
    let producer = KafkaProducer::new(cfg.clone()).unwrap();
    producer.send("retry", "key", b"first").unwrap();
    producer.send("retry", "key", b"second").unwrap();
    producer.flush().unwrap();
    let consumer = KafkaConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut seen = Vec::new();
    consumer
        .run(
            "retry",
            Duration::from_millis(100),
            cancel.clone(),
            move |payload| {
                seen.push(payload.clone());
                if seen.len() == 1 {
                    return Err("temporary failure".into());
                }
                if payload == b"second" {
                    tx.send(seen.clone()).unwrap();
                    stop.cancel();
                }
                Ok(())
            },
        )
        .unwrap();
    let result = rx.recv_timeout(Duration::from_secs(20));
    cancel.cancel();
    assert_eq!(
        result.unwrap(),
        vec![b"first".to_vec(), b"first".to_vec(), b"second".to_vec()]
    );
}

#[cfg(feature = "rt-may")]
#[test]
fn poison_message_is_dead_lettered_and_committed() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("poison", 1, 1).unwrap();
    let cfg = retry_settings(cluster.bootstrap_servers(), 3, Duration::from_millis(20));
    let producer = KafkaProducer::new(cfg.clone()).unwrap();
    producer.send("poison", "key", b"poison").unwrap();
    producer.send("poison", "key", b"next").unwrap();
    producer.flush().unwrap();
    let consumer = KafkaConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (dead_tx, dead_rx) = std::sync::mpsc::channel();
    let stop = cancel.clone();
    let mut seen = Vec::new();
    consumer
        .run_with_dead_letter(
            "poison",
            Duration::from_millis(5),
            cancel.clone(),
            move |payload| {
                seen.push(payload.clone());
                if payload == b"next" {
                    seen_tx.send(seen.clone()).unwrap();
                    stop.cancel();
                    return Ok(());
                }
                Err("cannot handle".into())
            },
            move |letter| dead_tx.send(letter).unwrap(),
        )
        .unwrap();

    let seen = seen_rx.recv_timeout(Duration::from_secs(20)).unwrap();
    cancel.cancel();
    let poison = b"poison".to_vec();
    assert_eq!(
        seen,
        vec![poison.clone(), poison.clone(), poison, b"next".to_vec()]
    );
    let dead = dead_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!((dead.offset, dead.attempts), (0, 3));
    assert_eq!(dead.error, "cannot handle");
    wait_for_commit(&*consumer.consumer, "poison", 2);
}

/// While one partition waits to retry a message, the consumer keeps polling and
/// another partition's message is handled.
#[cfg(feature = "rt-may")]
#[test]
fn other_partitions_flow_while_one_retries() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("split", 2, 1).unwrap();
    let cfg = retry_settings(cluster.bootstrap_servers(), 2, Duration::from_secs(2));
    let producer = KafkaProducer::new(cfg.clone()).unwrap();
    let poison = BaseRecord::to("split")
        .key("k")
        .payload(&b"poison"[..])
        .partition(0);
    producer.producer.send(poison).map_err(|(e, _)| e).unwrap();
    producer.flush().unwrap();

    let consumer = KafkaConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let (event_tx, event_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let dead_tx = event_tx.clone();
    consumer
        .run_with_dead_letter(
            "split",
            Duration::from_millis(5),
            cancel.clone(),
            move |payload| {
                event_tx.send(payload.clone()).unwrap();
                if payload == b"poison" {
                    return Err("cannot handle".into());
                }
                Ok(())
            },
            move |_letter| {
                dead_tx.send(b"dead".to_vec()).unwrap();
                stop.cancel();
            },
        )
        .unwrap();

    // Once the poison message failed once, send a message to the other partition.
    let first = event_rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(first, b"poison");
    let other = BaseRecord::to("split")
        .key("k")
        .payload(&b"other"[..])
        .partition(1);
    producer.producer.send(other).map_err(|(e, _)| e).unwrap();
    producer.flush().unwrap();

    let rest: Vec<_> = (0..3)
        .map(|_| event_rx.recv_timeout(Duration::from_secs(20)).unwrap())
        .collect();
    cancel.cancel();
    assert_eq!(
        rest,
        vec![b"other".to_vec(), b"poison".to_vec(), b"dead".to_vec()]
    );
}

/// The consumer polls without blocking, so it notices cancellation quickly
/// even with a long poll timeout.
#[cfg(feature = "rt-may")]
#[test]
fn consumer_stops_soon_after_cancel() {
    struct DropSignal(std::sync::mpsc::Sender<Instant>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            let _ = self.0.send(Instant::now());
        }
    }

    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("idle", 1, 1).unwrap();
    let consumer = KafkaConsumer::new(settings(cluster.bootstrap_servers())).unwrap();
    let cancel = CancellationToken::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let guard = DropSignal(tx);
    consumer
        .run("idle", Duration::from_secs(5), cancel.clone(), move |_| {
            let _keep = &guard;
            Ok(())
        })
        .unwrap();

    std::thread::sleep(Duration::from_millis(200));
    let cancelled_at = Instant::now();
    cancel.cancel();
    // The coroutine drops its handler, and the guard in it, when it exits.
    let stopped_at = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        stopped_at.duration_since(cancelled_at) < Duration::from_secs(1),
        "consumer took {:?} to stop",
        stopped_at.duration_since(cancelled_at)
    );
}

/// A delivery that fails after `send` enqueued it is reported by `flush`, once.
#[cfg(feature = "rt-may")]
#[test]
fn flush_reports_failed_deliveries() {
    use rdkafka::types::{RDKafkaApiKey, RDKafkaRespErr};

    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("dr", 1, 1).unwrap();
    let producer = KafkaProducer::new(settings(cluster.bootstrap_servers())).unwrap();
    producer.send("dr", "key", b"ok").unwrap();
    producer.flush().unwrap();
    assert_eq!(producer.failed_deliveries(), 0);

    cluster.request_errors(
        RDKafkaApiKey::Produce,
        &[RDKafkaRespErr::RD_KAFKA_RESP_ERR_MSG_SIZE_TOO_LARGE],
    );
    producer.send("dr", "key", b"rejected").unwrap();
    let error = producer
        .flush()
        .expect_err("the broker rejected the message");
    assert!(
        error.to_string().contains("1 Kafka deliveries failed"),
        "{error}"
    );
    assert_eq!(producer.failed_deliveries(), 1);

    // The failure was reported once; later deliveries succeed again.
    producer.send("dr", "key", b"ok again").unwrap();
    producer.flush().unwrap();
    assert_eq!(producer.failed_deliveries(), 1);
}

/// Produce `payloads` to `partition` of `topic` and wait for their delivery.
fn produce(brokers: &str, topic: &str, partition: i32, payloads: &[&[u8]]) {
    use rdkafka::producer::{BaseProducer, BaseRecord};
    let producer: BaseProducer = ClientConfig::new()
        .set("bootstrap.servers", brokers)
        .create()
        .unwrap();
    for payload in payloads {
        let record = BaseRecord::to(topic)
            .key("k")
            .payload(*payload)
            .partition(partition);
        producer.send(record).map_err(|(e, _)| e).unwrap();
    }
    producer.flush(Duration::from_secs(10)).unwrap();
}

/// The next message within `wait`, as (partition, payload).
fn next_message(
    consumer: &rdkafka::consumer::BaseConsumer<KafkaConsumerContext>,
    wait: Duration,
) -> Option<OwnedMessage> {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if let Some(Ok(m)) = consumer.poll(Duration::from_millis(50)) {
            return Some(m.detach());
        }
    }
    None
}

/// A revoked partition's retry queue is dropped and the partition resumed;
/// otherwise it would stay paused, even if assigned back to this member.
#[test]
fn revoked_retry_queue_is_dropped_and_its_partition_resumed() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("revoke", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "revoke", 0, &[b"a", b"b"]);
    let consumer: rdkafka::consumer::BaseConsumer<KafkaConsumerContext> =
        create_consumer_client_config(&settings(brokers))
            .create_with_context(KafkaConsumerContext::default())
            .unwrap();
    let mut tpl = TopicPartitionList::new();
    tpl.add_partition_offset("revoke", 0, Offset::Beginning)
        .unwrap();
    consumer.assign(&tpl).unwrap();

    // As `run` does after a failed attempt: hold the message, pause the partition.
    let a = next_message(&consumer, Duration::from_secs(10)).expect("first message");
    assert_eq!(a.payload(), Some(&b"a"[..]));
    let key = ("revoke".to_owned(), 0);
    let mut retries = RetryQueues::default();
    retries.push(a);
    set_paused(&consumer, &key, true);
    assert!(
        next_message(&consumer, Duration::from_millis(500)).is_none(),
        "a paused partition delivered a message"
    );

    // A rebalance revokes the partition.
    let mut revoked = TopicPartitionList::new();
    revoked.add_partition("revoke", 0);
    consumer
        .context()
        .pre_rebalance(&consumer, &Rebalance::Revoke(&revoked));
    forget_revoked(&consumer, &mut retries);
    assert!(!retries.has(&key));

    let b = next_message(&consumer, Duration::from_secs(10)).expect("partition was resumed");
    assert_eq!(b.payload(), Some(&b"b"[..]));
}

/// Flushes racing on cloned producers report each failed delivery once.
#[cfg(feature = "rt-may")]
#[test]
fn concurrent_flushes_report_a_failure_once() {
    use std::sync::atomic::Ordering;
    for _ in 0..200 {
        let tracker = std::sync::Arc::new(KafkaDeliveryTracker::default());
        tracker.failed.store(3, Ordering::Release);
        let takers: Vec<_> = (0..4)
            .map(|_| {
                let tracker = std::sync::Arc::clone(&tracker);
                std::thread::spawn(move || tracker.take_unreported().map_or(0, |(n, _)| n))
            })
            .collect();
        // A failure counted while the takers run is reported once too.
        tracker.failed.fetch_add(2, Ordering::AcqRel);
        let mut reported: u64 = takers.into_iter().map(|t| t.join().unwrap()).sum();
        reported += tracker.take_unreported().map_or(0, |(n, _)| n);
        assert_eq!(reported, 5);
    }
}

#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_gives_queued_messages_back() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("stop", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "stop", 0, &[b"poison", b"next"]);
    let cfg = retry_settings(brokers, 0, Duration::from_secs(30));
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();

    // The first attempt fails, so the partition is paused for 30 s; then stop.
    let cancel = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("stop", cancel.clone(), |_payload| {
            cancel.cancel();
            std::future::ready(Err("not now".to_owned()))
        }),
    )
    .await
    .unwrap()
    .unwrap();

    // Running again gets the unhandled messages, in order.
    let cancel = CancellationToken::new();
    let mut seen = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("stop", cancel.clone(), |payload| {
            seen.push(payload.clone());
            if payload == b"next" {
                cancel.cancel();
            }
            std::future::ready(Ok(()))
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(seen, vec![b"poison".to_vec(), b"next".to_vec()]);
}

/// With a zero backoff and endless retries, the consumer still polls (another
/// partition flows) and stops promptly.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_backoff_retries_keep_polling() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("spin", 2, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "spin", 0, &[b"poison"]);
    let cfg = retry_settings(brokers.clone(), 0, Duration::ZERO);
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let (first_try_tx, first_try_rx) = tokio::sync::oneshot::channel::<()>();
    let mut first_try = Some(first_try_tx);
    let other = tokio::task::spawn_blocking(move || {
        if first_try_rx.blocking_recv().is_ok() {
            produce(&brokers, "spin", 1, &[b"other"]);
        }
    });

    let mut poison_attempts = 0u32;
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("spin", cancel.clone(), |payload| {
            if let Some(tx) = first_try.take() {
                let _ = tx.send(());
            }
            if payload == b"other" {
                cancel.cancel();
                return std::future::ready(Ok(()));
            }
            poison_attempts += 1;
            std::future::ready(Err("cannot handle".to_owned()))
        }),
    )
    .await
    .expect("the consumer kept polling and stopped")
    .unwrap();
    other.await.unwrap();
    assert!(poison_attempts > 1);
}

#[cfg(feature = "rt-may")]
struct DropSignal(std::sync::mpsc::Sender<()>);

#[cfg(feature = "rt-may")]
impl Drop for DropSignal {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

#[cfg(feature = "rt-may")]
#[test]
fn stopping_gives_queued_messages_back() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("stop", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "stop", 0, &[b"poison", b"next"]);
    let cfg = retry_settings(brokers, 0, Duration::from_secs(30));
    let consumer = KafkaConsumer::new(cfg).unwrap();

    // The first attempt fails, so the partition is paused for 30 s; then stop.
    let cancel = CancellationToken::new();
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let guard = DropSignal(stopped_tx);
    let stop = cancel.clone();
    consumer
        .run(
            "stop",
            Duration::from_millis(5),
            cancel.clone(),
            move |_payload| {
                let _keep = &guard;
                stop.cancel();
                Err("not now".into())
            },
        )
        .unwrap();
    stopped_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("first run stopped");

    // Running again gets the unhandled messages, in order.
    let cancel = CancellationToken::new();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let guard = DropSignal(stopped_tx);
    consumer
        .run(
            "stop",
            Duration::from_millis(5),
            cancel.clone(),
            move |payload| {
                let _keep = &guard;
                let _ = seen_tx.send(payload);
                Ok(())
            },
        )
        .unwrap();
    let seen: Vec<_> = (0..2)
        .map(|_| seen_rx.recv_timeout(Duration::from_secs(20)).unwrap())
        .collect();
    cancel.cancel();
    // Let the coroutine finish before the cluster goes away.
    stopped_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("second run stopped");
    assert_eq!(seen, vec![b"poison".to_vec(), b"next".to_vec()]);
}

/// With a zero backoff and endless retries, the consumer still polls (another
/// partition flows) and stops promptly.
#[cfg(feature = "rt-may")]
#[test]
fn zero_backoff_retries_keep_polling() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("spin", 2, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "spin", 0, &[b"poison"]);
    let cfg = retry_settings(brokers.clone(), 0, Duration::ZERO);
    let consumer = KafkaConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let (event_tx, event_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let guard = DropSignal(stopped_tx);
    consumer
        .run(
            "spin",
            Duration::from_millis(5),
            cancel.clone(),
            move |payload| {
                let _keep = &guard;
                let _ = event_tx.send(payload.clone());
                if payload == b"poison" {
                    return Err("cannot handle".into());
                }
                Ok(())
            },
        )
        .unwrap();

    assert_eq!(
        event_rx.recv_timeout(Duration::from_secs(20)).unwrap(),
        b"poison"
    );
    produce(&brokers, "spin", 1, &[b"other"]);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let payload = event_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the other partition's message while retrying");
        if payload == b"other" {
            break;
        }
    }
    cancel.cancel();
    stopped_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("stopped promptly");
}
