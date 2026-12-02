use super::*;
use rdkafka::mocking::MockCluster;

fn settings(brokers: String) -> KafkaSettings {
    KafkaSettings {
        brokers,
        auto_offset_reset: "earliest".into(),
        // The mock coordinator waits a session timeout less 1 s before it
        // rebalances a group whose last member left (a real broker empties
        // the group at once), so a second `run`, which joins afresh after
        // the first one left, would otherwise wait 44 s. The session must
        // still outlast the mock's 3 s initial rebalance delay, during which
        // a joining member sends no heartbeats.
        session_timeout: Duration::from_secs(6),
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

/// The offset the group committed for partition 0 of `topic`. Asks for the
/// partition by name: after `run` stops, the consumer has left the group and
/// has no assignment.
fn committed(consumer: &impl Consumer<KafkaConsumerContext>, topic: &str) -> Option<Offset> {
    let mut tpl = TopicPartitionList::new();
    tpl.add_partition(topic, 0);
    consumer
        .committed_offsets(tpl, Duration::from_secs(5))
        .ok()
        .and_then(|tpl| tpl.find_partition(topic, 0).map(|p| p.offset()))
}

/// Wait until the group committed `offset` for partition 0 of `topic`.
fn wait_for_commit(consumer: &impl Consumer<KafkaConsumerContext>, topic: &str, offset: i64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let committed = committed(consumer, topic);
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
            |letter| {
                dead.push(letter);
                std::future::ready(Ok(()))
            },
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
                std::future::ready(Ok(()))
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
            move |letter| {
                dead_tx.send(letter).unwrap();
                Ok(())
            },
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
                Ok(())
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
    // Stopping left the group, so running again joins afresh rather than
    // rejoining under the old member id.
    assert!(has_left_group(&*consumer.consumer));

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
    // Stopping left the group, so running again joins afresh rather than
    // rejoining under the old member id.
    assert!(has_left_group(&*consumer.consumer));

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

/// Without a reachable broker, a cancelled run stops promptly (there is no
/// group to leave), and the consumer runs again.
#[cfg(feature = "rt-may")]
#[test]
fn stopping_without_a_broker_is_prompt_and_runs_again() {
    let consumer = KafkaConsumer::new(unreachable_settings()).unwrap();
    for round in 0..2 {
        let cancel = CancellationToken::new();
        let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
        let guard = DropSignal(stopped_tx);
        consumer
            .run(
                "nowhere",
                Duration::from_millis(5),
                cancel.clone(),
                move |_| {
                    let _keep = &guard;
                    Ok(())
                },
            )
            .unwrap();
        assert!(consumer.is_running());
        std::thread::sleep(Duration::from_millis(200));
        let cancelled_at = Instant::now();
        cancel.cancel();
        stopped_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("run stopped");
        let took = cancelled_at.elapsed();
        assert!(took < Duration::from_secs(2), "round {round} took {took:?}");
        let deadline = Instant::now() + Duration::from_secs(2);
        while consumer.is_running() {
            assert!(Instant::now() < deadline, "run still holds the consumer");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(has_left_group(&*consumer.consumer));
    }
}

/// A second `run` while the first is still running waits for it, bounded by
/// `settings.timeout`, then gives up.
#[cfg(feature = "rt-may")]
#[test]
fn a_second_concurrent_run_is_refused() {
    let consumer = KafkaConsumer::new(KafkaSettings {
        timeout: Duration::from_millis(100),
        ..unreachable_settings()
    })
    .unwrap();
    let cancel = CancellationToken::new();
    let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
    let guard = DropSignal(stopped_tx);
    consumer
        .run(
            "nowhere",
            Duration::from_millis(5),
            cancel.clone(),
            move |_| {
                let _keep = &guard;
                Ok(())
            },
        )
        .unwrap();
    let started = Instant::now();
    let error = consumer
        .run(
            "nowhere",
            Duration::from_millis(5),
            CancellationToken::new(),
            |_| Ok(()),
        )
        .expect_err("refused");
    assert!(error.to_string().contains("already running"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5));
    cancel.cancel();
    stopped_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("run stopped");
}

#[test]
fn only_fatal_errors_stop_the_consumer() {
    assert!(is_fatal_error(&KafkaError::MessageConsumptionFatal(
        RDKafkaErrorCode::Fatal
    )));
    assert!(is_fatal_error(&KafkaError::MessageConsumption(
        RDKafkaErrorCode::Fatal
    )));
    // librdkafka recovers from failed authentication and authorization (it
    // reconnects, and credentials or ACLs may be fixed meanwhile): the
    // consumer backs off instead of stopping.
    for code in [
        RDKafkaErrorCode::Authentication,
        RDKafkaErrorCode::SaslAuthenticationFailed,
        RDKafkaErrorCode::TopicAuthorizationFailed,
        RDKafkaErrorCode::GroupAuthorizationFailed,
        RDKafkaErrorCode::ClusterAuthorizationFailed,
    ] {
        let error = KafkaError::MessageConsumption(code);
        assert!(!is_fatal_error(&error), "{code:?}");
        assert!(is_auth_error(&error), "{code:?}");
    }
    for code in [
        RDKafkaErrorCode::BrokerTransportFailure,
        RDKafkaErrorCode::PartitionEOF,
        RDKafkaErrorCode::UnknownTopicOrPartition,
    ] {
        let error = KafkaError::MessageConsumption(code);
        assert!(!is_fatal_error(&error), "{code:?}");
        assert!(!is_auth_error(&error), "{code:?}");
    }
}

/// The first stop reason is kept.
#[test]
fn a_stopped_consumer_keeps_its_first_reason() {
    let consumer: BaseConsumer<KafkaConsumerContext> =
        create_consumer_client_config(&unreachable_settings())
            .create_with_context(KafkaConsumerContext::default())
            .unwrap();
    assert_eq!(consumer.context().stop_error(), None);
    consumer.context().stop("first".to_owned());
    consumer.context().stop("later".to_owned());
    assert_eq!(consumer.context().stop_error(), Some("first".to_owned()));
}

/// Settings for a broker that refuses connections, with a short leave timeout.
fn unreachable_settings() -> KafkaSettings {
    KafkaSettings {
        timeout: Duration::from_millis(500),
        ..settings("127.0.0.1:1".to_owned())
    }
}

/// Poll until `cond` holds, for at most `wait`; returns whether it held.
fn poll_until(
    consumer: &BaseConsumer<KafkaConsumerContext>,
    wait: Duration,
    mut cond: impl FnMut(&BaseConsumer<KafkaConsumerContext>) -> bool,
) -> bool {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if cond(consumer) {
            return true;
        }
        let _ = consumer.poll(Duration::from_millis(10));
    }
    cond(consumer)
}

/// A consumer that never joined its group has nothing to leave.
#[test]
fn a_consumer_that_never_joined_has_left_its_group() {
    let consumer: BaseConsumer<KafkaConsumerContext> =
        create_consumer_client_config(&unreachable_settings())
            .create_with_context(KafkaConsumerContext::default())
            .unwrap();
    consumer.subscribe(&["nowhere"]).unwrap();
    let _ = consumer.poll(Duration::from_millis(100));
    assert!(has_left_group(&consumer));
    release_all(&consumer, &mut RetryQueues::default());
    assert!(has_left_group(&consumer));
}

/// `release_all` drops the retry queues, resumes their partitions and
/// unsubscribes; once polled, the consumer gives its partition back, commits
/// what it stored and leaves the group.
#[test]
fn releasing_unsubscribes_commits_and_leaves_the_group() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("leave", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "leave", 0, &[b"a", b"b"]);
    let consumer: BaseConsumer<KafkaConsumerContext> =
        create_consumer_client_config(&KafkaSettings {
            auto_commit_interval: Duration::from_secs(3600),
            ..settings(brokers)
        })
        .create_with_context(KafkaConsumerContext::default())
        .unwrap();
    consumer.subscribe(&["leave"]).unwrap();
    let a = next_message(&consumer, Duration::from_secs(20)).expect("first message");
    assert!(!has_left_group(&consumer), "a member with a partition");
    store_handled(&consumer, a.topic(), a.partition(), a.offset());
    // "b" waits for a retry: its partition is paused.
    let key = ("leave".to_owned(), 0);
    let mut retries = RetryQueues::default();
    retries.push(message(0, 1, b"b"));
    set_paused(&consumer, &key, true);

    release_all(&consumer, &mut retries);
    assert!(!retries.has(&key));
    assert!(
        poll_until(&consumer, Duration::from_secs(10), has_left_group),
        "consumer did not leave its group"
    );
    assert_eq!(member_id(consumer.client()), None);
    // Leaving waited for the commit of the stored offset.
    assert_eq!(committed(&consumer, "leave"), Some(Offset::Offset(1)));
}

#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "current_thread")]
async fn a_stopped_consumer_refuses_to_run() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("stopped", 1, 1).unwrap();
    let consumer = KafkaAsyncConsumer::new(settings(cluster.bootstrap_servers())).unwrap();
    assert_eq!(consumer.stop_error(), None);
    consumer.consumer.context().stop("fatal".to_owned());
    let result = consumer
        .run("stopped", CancellationToken::new(), |_| {
            std::future::ready(Ok(()))
        })
        .await;
    let error = result.expect_err("refused");
    assert!(error.contains("fatal"), "{error}");
    assert_eq!(consumer.stop_error(), Some("fatal".to_owned()));
}

#[cfg(feature = "rt-may")]
#[test]
fn a_stopped_consumer_refuses_to_run() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("stopped", 1, 1).unwrap();
    let consumer = KafkaConsumer::new(settings(cluster.bootstrap_servers())).unwrap();
    assert_eq!(consumer.stop_error(), None);
    consumer.consumer.context().stop("fatal".to_owned());
    let error = consumer
        .run(
            "stopped",
            Duration::from_millis(10),
            CancellationToken::new(),
            |_| Ok(()),
        )
        .expect_err("refused");
    assert!(error.to_string().contains("fatal"), "{error}");
    assert_eq!(consumer.stop_error(), Some("fatal".to_owned()));
}

#[test]
fn tls_can_be_enabled_without_certificate_paths() {
    let plain = base_client_config(&KafkaSettings::default());
    assert_eq!(plain.get("security.protocol"), None);

    let tls = base_client_config(&KafkaSettings {
        tls: true,
        ..Default::default()
    });
    assert_eq!(tls.get("security.protocol"), Some("ssl"));
    assert_eq!(tls.get("enable.ssl.certificate.verification"), Some("true"));
    assert_eq!(
        tls.get("ssl.endpoint.identification.algorithm"),
        Some("https")
    );
    #[cfg(not(windows))]
    assert_eq!(tls.get("ssl.ca.location"), Some("probe"));

    // A CA path still enables TLS on its own, and replaces the system CAs.
    let ca = base_client_config(&KafkaSettings {
        tls_ca: Some("/etc/kafka/ca.crt".into()),
        ..Default::default()
    });
    assert_eq!(ca.get("security.protocol"), Some("ssl"));
    assert_eq!(ca.get("ssl.ca.location"), Some("/etc/kafka/ca.crt"));
}

#[test]
fn consumer_stores_handled_offsets_and_commits_them_in_the_background() {
    let cc = create_consumer_client_config(&KafkaSettings {
        auto_commit_interval: Duration::from_millis(250),
        ..Default::default()
    });
    assert_eq!(cc.get("enable.auto.commit"), Some("true"));
    assert_eq!(cc.get("enable.auto.offset.store"), Some("false"));
    assert_eq!(cc.get("auto.commit.interval.ms"), Some("250"));
    assert_eq!(cc.get("session.timeout.ms"), Some("45000"));
    assert_eq!(cc.get("heartbeat.interval.ms"), Some("3000"));
    assert_eq!(cc.get("max.poll.interval.ms"), Some("300000"));
    // librdkafka refuses a session longer than the poll interval.
    let long = create_consumer_client_config(&KafkaSettings {
        session_timeout: Duration::from_secs(600),
        ..Default::default()
    });
    assert_eq!(long.get("session.timeout.ms"), Some("600000"));
    assert_eq!(long.get("max.poll.interval.ms"), Some("600000"));
    let short = create_consumer_client_config(&KafkaSettings {
        session_timeout: Duration::from_secs(2),
        ..Default::default()
    });
    assert_eq!(short.get("session.timeout.ms"), Some("2000"));
    assert_eq!(short.get("heartbeat.interval.ms"), Some("666"));
}

#[test]
fn a_failed_dead_letter_keeps_the_message_queued_for_another_try() {
    let policy = RetryPolicy {
        max_attempts: 3,
        backoff: Duration::from_millis(100),
        backoff_max: Duration::from_millis(400),
    };
    let key = ("topic".to_owned(), 0);
    let now = Instant::now();
    let mut retries = RetryQueues::default();
    retries.push(message(0, 7, b"poison"));
    retries.push(message(0, 8, b"next"));
    for _ in 0..2 {
        assert!(matches!(
            retries.settle(&key, Err("boom".into()), &policy, now),
            Settled::Wait
        ));
    }
    let mut settled = retries.settle(&key, Err("boom".into()), &policy, now);
    assert_eq!(settled.take_dead_letter().map(|d| d.offset), Some(7));
    let Settled::Commit(msg, None) = settled else {
        panic!("expected a commit");
    };

    // The dead letter was not delivered: the message goes back to the head,
    // and its next failure gives up on it again.
    retries.requeue(msg, &policy, now);
    assert_eq!(retries.head_payload(&key).as_deref(), Some(&b"poison"[..]));
    assert_eq!(retries.next_due(now), None);
    assert_eq!(retries.next_wake(), Some(now + Duration::from_millis(400)));
    let later = now + Duration::from_millis(400);
    let mut settled = retries.settle(&key, Err("still".into()), &policy, later);
    assert_eq!(settled.take_dead_letter().map(|d| d.offset), Some(7));
    assert!(!retries.finish_if_drained(&key));
    assert_eq!(retries.head_payload(&key).as_deref(), Some(&b"next"[..]));
}

/// A dead letter that fails is not committed past: the message is retried and
/// dead-lettered again, and only then committed.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_dead_letter_is_retried_before_commit() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("dlq", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "dlq", 0, &[b"poison", b"next"]);
    let cfg = retry_settings(brokers, 1, Duration::from_millis(20));
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    let mut seen = Vec::new();
    let mut letters = 0u32;
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run_with_dead_letter(
            "dlq",
            cancel.clone(),
            |payload| {
                seen.push(payload.clone());
                if payload == b"next" {
                    cancel.cancel();
                    return std::future::ready(Ok(()));
                }
                std::future::ready(Err("cannot handle".to_owned()))
            },
            |letter| {
                assert_eq!(letter.offset, 0);
                letters += 1;
                std::future::ready(if letters == 1 {
                    Err("dead-letter topic unavailable".to_owned())
                } else {
                    Ok(())
                })
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(letters, 2);
    let poison = b"poison".to_vec();
    assert_eq!(seen, vec![poison.clone(), poison, b"next".to_vec()]);
    wait_for_commit(&*consumer.consumer, "dlq", 2);
}

/// Cancelling while a fresh message is being handled neither commits nor skips
/// it: the next `run` gets it.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_handler_does_not_skip_its_message() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("cancel", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "cancel", 0, &[b"first", b"second"]);
    let consumer = KafkaAsyncConsumer::new(settings(brokers)).unwrap();

    // The handler of the first message never finishes: cancel during it.
    let cancel = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("cancel", cancel.clone(), |_payload| {
            cancel.cancel();
            std::future::pending::<Result<(), String>>()
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_ne!(
        committed(&*consumer.consumer, "cancel"),
        Some(Offset::Offset(1))
    );

    let cancel = CancellationToken::new();
    let mut seen = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("cancel", cancel.clone(), |payload| {
            seen.push(payload.clone());
            if payload == b"second" {
                cancel.cancel();
            }
            std::future::ready(Ok(()))
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(seen, vec![b"first".to_vec(), b"second".to_vec()]);
}

/// Without a reachable broker, stopping returns promptly (there is no group
/// to leave), and the consumer runs again.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_without_a_broker_is_prompt_and_runs_again() {
    let consumer = KafkaAsyncConsumer::new(unreachable_settings()).unwrap();
    for round in 0..2 {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            stop.cancel();
        });
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(10),
            consumer.run("nowhere", cancel, |_| std::future::ready(Ok(()))),
        )
        .await
        .expect("run returned")
        .unwrap();
        let took = started.elapsed();
        // 200 ms until cancel, then at most the 500 ms leave timeout.
        assert!(took < Duration::from_secs(2), "round {round} took {took:?}");
        assert!(has_left_group(&*consumer.consumer));
    }
}

/// When the broker goes away before the consumer could leave, stopping gives
/// up after `settings.timeout` rather than waiting for it.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_the_group_is_bounded_by_the_timeout() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("gone", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "gone", 0, &[b"a"]);
    let consumer = KafkaAsyncConsumer::new(KafkaSettings {
        timeout: Duration::from_secs(1),
        auto_commit_interval: Duration::from_secs(3600),
        ..settings(brokers)
    })
    .unwrap();
    let cancel = CancellationToken::new();
    let (handled_tx, handled_rx) = tokio::sync::oneshot::channel::<()>();
    let mut handled_tx = Some(handled_tx);
    let run = tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("gone", cancel.clone(), |_| {
            if let Some(tx) = handled_tx.take() {
                let _ = tx.send(());
            }
            std::future::ready(Ok(()))
        }),
    );
    let stop = async {
        handled_rx.await.unwrap();
        // Let `run` store the handled offset: leaving then has an offset to
        // commit, which cannot be sent with the broker down.
        tokio::time::sleep(Duration::from_millis(100)).await;
        cluster.broker_down(1).unwrap();
        cancel.cancel();
        Instant::now()
    };
    let (result, cancelled_at) = tokio::join!(run, stop);
    result.expect("run returned").unwrap();
    let took = cancelled_at.elapsed();
    assert!(took < Duration::from_secs(3), "stopping took {took:?}");
    // Let the consumer close cleanly before the cluster goes away.
    cluster.broker_up(1).unwrap();
}

/// Two runs never share a consumer: the second is refused while the first is
/// still running.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_concurrent_run_is_refused() {
    let consumer = KafkaAsyncConsumer::new(unreachable_settings()).unwrap();
    let cancel = CancellationToken::new();
    // Both runs share this task, so neither future has to be `Send`.
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        consumer.run("nowhere", cancel.clone(), |_| std::future::ready(Ok(()))),
    );
    let second = async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !consumer.consumer.context().running.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "first run did not start");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let refused = consumer
            .run("nowhere", CancellationToken::new(), |_| {
                std::future::ready(Ok(()))
            })
            .await;
        cancel.cancel();
        refused
    };
    let (first, second) = tokio::join!(first, second);
    first.expect("first run returned").unwrap();
    let error = second.expect_err("refused");
    assert!(error.contains("already running"), "{error}");
    assert!(!consumer.consumer.context().running.load(Ordering::Acquire));
}

/// Stopping commits the handled offsets at once, not at the next interval.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_commits_handled_offsets_at_once() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("final", 1, 1).unwrap();
    let brokers = cluster.bootstrap_servers();
    produce(&brokers, "final", 0, &[b"a", b"b"]);
    let cfg = KafkaSettings {
        auto_commit_interval: Duration::from_secs(3600),
        ..settings(brokers)
    };
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    let cancel = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        consumer.run("final", cancel.clone(), |payload| {
            if payload == b"b" {
                cancel.cancel();
            }
            std::future::ready(Ok(()))
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(has_left_group(&*consumer.consumer));
    assert_eq!(
        committed(&*consumer.consumer, "final"),
        Some(Offset::Offset(2))
    );
}

/// `flush` and `topic_ready` wait on a blocking thread and still work.
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-glommio"),
    not(feature = "rt-may")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_flush_and_topic_ready_run_off_the_executor() {
    let cluster = MockCluster::new(1).unwrap();
    cluster.create_topic("ready", 1, 1).unwrap();
    let cfg = settings(cluster.bootstrap_servers());
    let producer = KafkaAsyncProducer::new(cfg.clone()).unwrap();
    producer
        .topic_ready("ready", Duration::from_secs(5))
        .await
        .unwrap();
    // A message that is only enqueued is delivered by the flush.
    let pending = producer
        .producer
        .send_result(FutureRecord::to("ready").key("k").payload(&b"x"[..]))
        .map_err(|(e, _)| e)
        .unwrap();
    producer.flush().await.unwrap();
    pending.await.unwrap().unwrap();
    let consumer = KafkaAsyncConsumer::new(cfg).unwrap();
    consumer
        .topic_ready("ready", Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        consumer
            .topic_ready("missing", Duration::from_millis(500))
            .await
            .is_err()
    );
}
