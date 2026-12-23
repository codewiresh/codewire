//! Bounded, latest-state-coalescing event queues for coordinator sessions.
//!
//! Each peer only needs the latest `Node` state per `peer_id` plus removals.
//! Coalescing by `peer_id` keeps queue memory O(distinct peers) even under
//! rapid update floods, and capping distinct pending entries ensures a stalled
//! consumer is disconnected cleanly instead of exhausting coordinator heap.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use uuid::Uuid;

/// Result of pushing one keyed event into a [`CoalescingSender`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PushOutcome {
    /// Stored as a new pending key.
    Enqueued,
    /// Replaced an older pending event for the same key.
    Coalesced,
    /// Distinct pending keys reached capacity; the queue is now overflowed and
    /// the consumer will be disconnected.
    Overflowed,
    /// The receiver dropped or the queue already overflowed.
    Closed,
}

/// Result of awaiting the next event from a [`CoalescingReceiver`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RecvOutcome<T> {
    Item(T),
    Overflowed,
    Closed,
}

struct QueueState<T> {
    order: VecDeque<Uuid>,
    entries: HashMap<Uuid, T>,
    sender_count: usize,
    receiver_closed: bool,
    overflowed: bool,
}

struct QueueInner<T> {
    max_entries: usize,
    state: Mutex<QueueState<T>>,
    notify: Notify,
}

pub(crate) struct CoalescingSender<T> {
    inner: Arc<QueueInner<T>>,
}

pub(crate) struct CoalescingReceiver<T> {
    inner: Arc<QueueInner<T>>,
}

/// Creates a bounded, per-`peer_id` coalescing channel holding at most
/// `max_entries` distinct keys at a time.
pub(crate) fn coalescing_channel<T>(
    max_entries: usize,
) -> (CoalescingSender<T>, CoalescingReceiver<T>) {
    let inner = Arc::new(QueueInner {
        max_entries: max_entries.max(1),
        state: Mutex::new(QueueState {
            order: VecDeque::new(),
            entries: HashMap::new(),
            sender_count: 1,
            receiver_closed: false,
            overflowed: false,
        }),
        notify: Notify::new(),
    });
    (
        CoalescingSender {
            inner: Arc::clone(&inner),
        },
        CoalescingReceiver { inner },
    )
}

impl<T> CoalescingSender<T> {
    pub(crate) fn push(&self, key: Uuid, value: T) -> PushOutcome {
        let outcome = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.receiver_closed || state.overflowed {
                return PushOutcome::Closed;
            }
            if let Some(existing) = state.entries.get_mut(&key) {
                *existing = value;
                PushOutcome::Coalesced
            } else if state.entries.len() >= self.inner.max_entries {
                state.overflowed = true;
                state.entries.clear();
                state.order.clear();
                PushOutcome::Overflowed
            } else {
                state.entries.insert(key, value);
                state.order.push_back(key);
                PushOutcome::Enqueued
            }
        };
        self.inner.notify.notify_one();
        outcome
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }
}

impl<T> Clone for CoalescingSender<T> {
    fn clone(&self) -> Self {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.sender_count += 1;
        drop(state);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Drop for CoalescingSender<T> {
    fn drop(&mut self) {
        let closed_now = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.sender_count = state.sender_count.saturating_sub(1);
            state.sender_count == 0
        };
        if closed_now {
            self.inner.notify.notify_one();
        }
    }
}

impl<T> CoalescingReceiver<T> {
    pub(crate) async fn recv(&mut self) -> RecvOutcome<T> {
        loop {
            let notified = self.inner.notify.notified();
            {
                let mut state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if state.overflowed {
                    return RecvOutcome::Overflowed;
                }
                while let Some(key) = state.order.pop_front() {
                    if let Some(value) = state.entries.remove(&key) {
                        return RecvOutcome::Item(value);
                    }
                }
                if state.sender_count == 0 {
                    return RecvOutcome::Closed;
                }
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Option<RecvOutcome<T>> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.overflowed {
            return Some(RecvOutcome::Overflowed);
        }
        while let Some(key) = state.order.pop_front() {
            if let Some(value) = state.entries.remove(&key) {
                return Some(RecvOutcome::Item(value));
            }
        }
        if state.sender_count == 0 {
            return Some(RecvOutcome::Closed);
        }
        None
    }
}

impl<T> Drop for CoalescingReceiver<T> {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.receiver_closed = true;
        state.entries.clear();
        state.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coalesces_repeated_updates_for_same_key_in_place() {
        let (tx, mut rx) = coalescing_channel::<u32>(4);
        let peer_a = Uuid::new_v4();
        let peer_b = Uuid::new_v4();

        assert_eq!(tx.push(peer_a, 1), PushOutcome::Enqueued);
        assert_eq!(tx.push(peer_b, 10), PushOutcome::Enqueued);
        for version in 2..=1_000 {
            assert_eq!(tx.push(peer_a, version), PushOutcome::Coalesced);
        }
        assert_eq!(tx.pending_len(), 2);

        assert_eq!(rx.recv().await, RecvOutcome::Item(1_000));
        assert_eq!(rx.recv().await, RecvOutcome::Item(10));
        assert_eq!(tx.pending_len(), 0);
    }

    #[tokio::test]
    async fn distinct_keys_past_capacity_mark_overflow_and_free_buffer() {
        let (tx, mut rx) = coalescing_channel::<u32>(3);
        for i in 0..3 {
            assert_eq!(tx.push(Uuid::new_v4(), i), PushOutcome::Enqueued);
        }
        assert_eq!(tx.pending_len(), 3);
        assert_eq!(tx.push(Uuid::new_v4(), 99), PushOutcome::Overflowed);
        assert_eq!(tx.pending_len(), 0);
        assert_eq!(tx.push(Uuid::new_v4(), 100), PushOutcome::Closed);
        assert_eq!(rx.recv().await, RecvOutcome::Overflowed);
    }

    #[tokio::test]
    async fn closing_last_sender_wakes_waiting_receiver() {
        let (tx, mut rx) = coalescing_channel::<u32>(4);
        let tx2 = tx.clone();
        let waiter = tokio::spawn(async move { rx.recv().await });
        drop(tx);
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(tx2);
        assert_eq!(waiter.await.unwrap(), RecvOutcome::Closed);
    }
}
