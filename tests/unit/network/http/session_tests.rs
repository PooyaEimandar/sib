use super::scope::ConnScope;
use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

/// Counts how often it was woken.
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

#[test]
fn bound_future_runs_to_completion_while_the_scope_lives() {
    let scope = ConnScope::new();
    let mut task = pin!(scope.bind(async { 7 }));
    assert_eq!(scope.live(), 1);
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(Some(7)));
}

#[test]
fn dropping_the_scope_wakes_and_ends_pending_futures() {
    struct Guard(Arc<AtomicUsize>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let scope = ConnScope::new();
    let guard = Guard(dropped.clone());
    let task = scope.bind(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    let mut task = Box::pin(task);
    let (wakes, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert_eq!(task.as_mut().poll(&mut cx), Poll::Pending);

    drop(scope);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "task was not woken");
    assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(None));
    drop(task);
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "stream future outlived it"
    );
}

#[cfg(feature = "net-h2-server")]
#[test]
fn idle_and_probe_follow_the_live_count() {
    let scope = ConnScope::new();
    let probe = scope.probe();
    let (wakes, waker) = counting_waker();
    let mut cx = Context::from_waker(&waker);

    let mut idle = Box::pin(scope.idle());
    assert_eq!(idle.as_mut().poll(&mut cx), Poll::Ready(()));
    assert!(!probe.busy(&cx));

    let first = scope.bind(std::future::pending::<()>());
    let second = scope.bind(std::future::pending::<()>());
    assert_eq!(scope.live(), 2);
    let mut idle = Box::pin(scope.idle());
    assert_eq!(idle.as_mut().poll(&mut cx), Poll::Pending);
    assert!(probe.busy(&cx));

    drop(first);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0, "woken while still busy");
    drop(second);
    // One wake for the registration, however often it was repeated.
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(idle.as_mut().poll(&mut cx), Poll::Ready(()));
    assert!(!probe.busy(&cx));
}
