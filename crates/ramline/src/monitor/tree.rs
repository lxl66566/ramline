//! Platform-pure process-tree filter shared by the OS backends.
//!
//! Events for one pid arrive in order, but the start of a child can arrive
//! before the start of its parent within the same source batch. Such events
//! are parked in `pending`, keyed by parent pid, and reconciled when the
//! parent's start arrives; a drained start can itself unblock further pending
//! events (grandchildren). Pending entries for unrelated subtrees are bounded
//! and reclaimed when their parent stops or the oldest bucket is evicted, so
//! system-wide fork churn cannot grow memory without bound.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Upper bound on parked events. Pending entries only bridge a source reorder
/// window; keeping them bounded avoids memory growing with unrelated
/// system-wide fork churn.
const MAX_PENDING_EVENTS: usize = 4096;

/// Tree-membership view of a raw lifecycle event from an OS-specific source.
pub trait Event {
    fn pid(&self) -> u32;
    /// Parent pid of a start event; `None` for a stop event.
    fn parent_pid(&self) -> Option<u32>;
}

/// Filters raw source events down to the monitored tree.
pub struct TreeFilter<E> {
    root: u32,
    /// Pids whose current incarnation belongs to the tree and is alive.
    live: HashSet<u32>,
    /// Tree pids whose current incarnation stopped. They remain valid parents
    /// for children whose start event was delayed past the parent's stop,
    /// until a new start for the pid shows it was recycled.
    stopped: HashSet<u32>,
    /// Pid -> parent pid for starts currently parked in `pending`.
    parked: HashMap<u32, u32>,
    /// Unresolved events keyed by parent pid.
    pending: HashMap<u32, Bucket<E>>,
    /// Bucket creation order for evicting the oldest bucket first.
    order: BTreeMap<u64, u32>,
    next_bucket_seq: u64,
    pending_len: usize,
}

struct Bucket<E> {
    seq: u64,
    events: VecDeque<E>,
}

impl<E: Event> TreeFilter<E> {
    pub fn new(root: u32) -> Self {
        Self {
            root,
            live: HashSet::from([root]),
            stopped: HashSet::new(),
            parked: HashMap::new(),
            pending: HashMap::new(),
            order: BTreeMap::new(),
            next_bucket_seq: 0,
            pending_len: 0,
        }
    }

    /// Pre-register pids as tree members (attach-mode snapshot seeding).
    // Used by the Linux backend only.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn seed(&mut self, pids: impl IntoIterator<Item = u32>) {
        self.live.extend(pids);
    }

    /// Drop a pid that the caller rejected after tree filtering (for example,
    /// the opened process turned out to be a recycled pid). Its parked
    /// descendants are discarded and the pid stops being a valid parent.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn forget(&mut self, pid: u32) {
        let was_live = self.live.remove(&pid);
        self.stopped.remove(&pid);
        if let Some(parent) = self.parked.remove(&pid) {
            self.remove_pid_from_bucket(parent, pid);
        }
        if was_live {
            self.discard_bucket(pid);
        }
    }

    /// Feed one raw event; tree-member events are appended to `out` in order.
    pub fn on_event(&mut self, raw: E, out: &mut Vec<E>) {
        let mut work = Vec::new();
        self.handle(raw, out, false, &mut work);
        // Replayed pending events are processed iteratively so a deep pending
        // chain cannot overflow the stack.
        while let Some(event) = work.pop() {
            self.handle(event, out, true, &mut work);
        }
    }

    fn handle(&mut self, raw: E, out: &mut Vec<E>, replay: bool, work: &mut Vec<E>) {
        if let Some(ppid) = raw.parent_pid() {
            self.handle_start(raw, ppid, out, replay, work);
        } else {
            self.handle_stop(raw, out);
        }
    }

    // pid/ppid are the domain names; similar_names does not apply here
    #[allow(clippy::similar_names)]
    fn handle_start(
        &mut self,
        raw: E,
        ppid: u32,
        out: &mut Vec<E>,
        replay: bool,
        work: &mut Vec<E>,
    ) {
        let pid = raw.pid();
        if pid == self.root {
            if self.live.contains(&pid) {
                return; // duplicate start (snapshot plus live event)
            }
            // A stopped root is never adopted again. Invalidate it as a parent
            // too, so a recycled root pid's children cannot join the tree.
            self.stopped.remove(&pid);
            if let Some(parent) = self.parked.remove(&pid) {
                self.remove_pid_from_bucket(parent, pid);
            }
            self.discard_bucket(pid);
            return;
        }
        if self.live.contains(&pid) {
            return; // duplicate start (live event plus a source snapshot)
        }
        if replay {
            // Replaying this start consumes its parked marker.
            self.parked.remove(&pid);
        } else {
            // A fresh start for a pid with parked or stopped history marks a
            // new incarnation; parked events from the old incarnation are
            // stale and must not replay into the new one.
            let previously_started = self.stopped.remove(&pid);
            let was_parked = if let Some(parent) = self.parked.remove(&pid) {
                self.remove_pid_from_bucket(parent, pid);
                true
            } else {
                false
            };
            if previously_started || was_parked {
                self.discard_bucket(pid);
            }
        }
        if self.live.contains(&ppid) || self.stopped.contains(&ppid) {
            self.stopped.remove(&pid);
            self.live.insert(pid);
            out.push(raw);
            self.drain_bucket(pid, work);
        } else if ppid != self.root {
            // A stopped root can parent delayed children until its pid is
            // recycled; a recycled root is never adopted, so drop its
            // children instead of parking them forever.
            self.park(ppid, raw);
        }
    }

    fn handle_stop(&mut self, raw: E, out: &mut Vec<E>) {
        let pid = raw.pid();
        if self.live.remove(&pid) {
            self.parked.remove(&pid);
            self.discard_bucket(pid);
            self.stopped.insert(pid);
            out.push(raw);
            return;
        }
        if self.stopped.contains(&pid) {
            return; // duplicate stop
        }
        if let Some(&parent) = self.parked.get(&pid) {
            // Stop for a child whose start is still pending: park it behind
            // the same parent so replay preserves start-before-stop order.
            self.park(parent, raw);
            return;
        }
        // Stop of a process that never joined the tree: its pending
        // descendants belong to an unrelated subtree and can never join.
        self.discard_bucket(pid);
    }

    fn park(&mut self, parent: u32, event: E) {
        self.evict_to_fit();
        let is_start = event.parent_pid().is_some();
        let pid = event.pid();
        if !self.pending.contains_key(&parent) {
            let seq = self.next_bucket_seq;
            self.next_bucket_seq += 1;
            self.order.insert(seq, parent);
            self.pending.insert(parent, Bucket {
                seq,
                events: VecDeque::new(),
            });
        }
        if is_start {
            self.parked.insert(pid, parent);
        }
        if let Some(bucket) = self.pending.get_mut(&parent) {
            bucket.events.push_back(event);
            self.pending_len += 1;
        }
    }

    fn drain_bucket(&mut self, pid: u32, work: &mut Vec<E>) {
        let Some(bucket) = self.pending.remove(&pid) else {
            return;
        };
        self.pending_len -= bucket.events.len();
        self.order.remove(&bucket.seq);
        // Reverse onto the stack so the earliest event pops first.
        work.extend(bucket.events.into_iter().rev());
    }

    /// Drop a parked bucket and every parked descendant that depends on it.
    fn discard_bucket(&mut self, pid: u32) {
        let mut stack = vec![pid];
        while let Some(key) = stack.pop() {
            let Some(bucket) = self.pending.remove(&key) else {
                continue;
            };
            self.pending_len -= bucket.events.len();
            self.order.remove(&bucket.seq);
            for event in bucket.events {
                let child = event.pid();
                if self.parked.get(&child) == Some(&key) {
                    self.parked.remove(&child);
                }
                if event.parent_pid().is_some()
                    && !self.live.contains(&child)
                    && !self.stopped.contains(&child)
                {
                    stack.push(child);
                }
            }
        }
    }

    fn remove_pid_from_bucket(&mut self, parent: u32, pid: u32) {
        let still_present = if let Some(bucket) = self.pending.get_mut(&parent) {
            let before = bucket.events.len();
            bucket.events.retain(|event| event.pid() != pid);
            self.pending_len -= before - bucket.events.len();
            !bucket.events.is_empty()
        } else {
            return;
        };
        if !still_present {
            if let Some(bucket) = self.pending.remove(&parent) {
                self.order.remove(&bucket.seq);
            }
        }
    }

    fn evict_to_fit(&mut self) {
        while self.pending_len >= MAX_PENDING_EVENTS {
            let Some((_, &parent)) = self.order.first_key_value() else {
                break;
            };
            self.discard_bucket(parent);
        }
    }
}

// pid/ppid are the domain names; similar_names does not apply here
#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use super::*;

    enum TestEvent {
        Start { pid: u32, ppid: u32 },
        Stop { pid: u32 },
    }

    impl Event for TestEvent {
        fn pid(&self) -> u32 {
            match self {
                Self::Start { pid, .. } | Self::Stop { pid } => *pid,
            }
        }

        fn parent_pid(&self) -> Option<u32> {
            match self {
                Self::Start { ppid, .. } => Some(*ppid),
                Self::Stop { .. } => None,
            }
        }
    }

    fn start(pid: u32, ppid: u32) -> TestEvent {
        TestEvent::Start { pid, ppid }
    }

    fn stop(pid: u32) -> TestEvent {
        TestEvent::Stop { pid }
    }

    fn pids(out: &[TestEvent]) -> Vec<u32> {
        out.iter().map(Event::pid).collect()
    }

    fn emitted(out: &[TestEvent]) -> Vec<(u32, bool)> {
        out.iter()
            .map(|event| (event.pid(), event.parent_pid().is_some()))
            .collect()
    }

    #[test]
    fn drops_events_outside_the_tree() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out); // child of root
        filter.on_event(start(3, 99), &mut out); // unrelated
        filter.on_event(stop(3), &mut out); // unrelated stop
        filter.on_event(stop(2), &mut out);
        assert_eq!(pids(&out), vec![2, 2]);
    }

    #[test]
    fn reconciles_child_start_arriving_before_parent_start() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        // Grandchild arrives before its parent (same batch reorder).
        filter.on_event(start(3, 2), &mut out);
        filter.on_event(stop(3), &mut out);
        assert!(out.is_empty());
        filter.on_event(start(2, 1), &mut out);
        assert_eq!(pids(&out), vec![2, 3, 3]);
    }

    #[test]
    fn dedups_snapshot_and_live_starts() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out);
        filter.on_event(start(2, 1), &mut out); // duplicate
        filter.on_event(stop(2), &mut out);
        filter.on_event(stop(2), &mut out); // duplicate
        assert_eq!(pids(&out), vec![2, 2]);
    }

    #[test]
    fn dedups_snapshot_start_for_root_and_adopts_existing_children() {
        // The root's own start arrives via the source snapshot while it was
        // already registered; pre-existing children have a known parent and
        // are adopted.
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(1, 99), &mut out); // snapshot start for root itself
        assert!(out.is_empty());
        filter.on_event(start(2, 1), &mut out);
        assert_eq!(pids(&out), vec![2]);
    }

    #[test]
    fn start_after_stop_means_pid_reuse() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out);
        filter.on_event(stop(2), &mut out);
        filter.on_event(start(2, 1), &mut out); // recycled pid
        filter.on_event(stop(2), &mut out);
        assert_eq!(pids(&out), vec![2, 2, 2, 2]);
    }

    #[test]
    fn stopped_parent_adopts_delayed_children_until_pid_reuse() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out);
        filter.on_event(stop(2), &mut out);
        // A child forked before pid 2 exited can arrive after its stop.
        filter.on_event(start(3, 2), &mut out);
        // Pid 2 is recycled by an unrelated process: new children are not
        // adopted into the tree.
        filter.on_event(start(2, 99), &mut out);
        filter.on_event(start(4, 2), &mut out);
        filter.on_event(stop(4), &mut out);
        assert_eq!(emitted(&out), vec![(2, true), (2, false), (3, true),]);
        assert!(filter.live.contains(&3));
        assert!(!filter.live.contains(&4));
    }

    #[test]
    fn recycled_root_is_never_adopted_again() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out);
        filter.on_event(stop(1), &mut out);
        // Root pid recycled by an unrelated process and its child.
        filter.on_event(start(1, 99), &mut out);
        filter.on_event(start(3, 1), &mut out);
        filter.on_event(stop(1), &mut out);
        assert_eq!(emitted(&out), vec![(2, true), (1, false)]);
        assert!(!filter.live.contains(&1));
        assert!(!filter.live.contains(&3));
    }

    #[test]
    fn stale_pending_from_recycled_pid_is_not_replayed() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        // Unrelated process 50 starts, forks 51, then stops.
        filter.on_event(start(50, 900), &mut out);
        filter.on_event(start(51, 50), &mut out);
        filter.on_event(stop(50), &mut out);
        // Pid 50 is recycled as a child of the root; old child 51 must not be
        // replayed as its descendant.
        filter.on_event(start(50, 1), &mut out);
        assert_eq!(emitted(&out), vec![(50, true)]);
        assert!(filter.live.contains(&50));
        assert!(!filter.live.contains(&51));
        assert!(filter.parked.is_empty());
    }

    #[test]
    fn unrelated_parent_stop_reclaims_pending_descendants() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        // Parent 50 was already running before filtering started; only its
        // child start is seen while its own start was never observed.
        filter.on_event(start(60, 50), &mut out);
        assert_eq!(filter.pending_len, 1);
        assert_eq!(filter.parked.get(&60), Some(&50));
        filter.on_event(stop(50), &mut out);
        assert!(filter.pending.is_empty());
        assert!(filter.parked.is_empty());
        assert_eq!(filter.pending_len, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn forget_rejects_a_stale_pid_and_its_parked_children() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        filter.on_event(start(2, 1), &mut out);
        filter.forget(2);
        // A recycled process with the forgotten pid must not adopt children.
        filter.on_event(start(3, 2), &mut out);
        filter.on_event(stop(2), &mut out);
        assert_eq!(pids(&out), vec![2]);
        assert!(!filter.live.contains(&2));
        assert!(filter.pending.is_empty());
    }

    #[test]
    fn pending_entries_are_bounded() {
        let mut filter = TreeFilter::new(1);
        let mut out = Vec::new();
        let cap = u32::try_from(MAX_PENDING_EVENTS).unwrap();
        for i in 0..(cap * 2) {
            let parent = 500_000 + i;
            filter.on_event(start(100_000 + i, parent), &mut out);
        }
        assert!(out.is_empty());
        assert_eq!(filter.pending_len, MAX_PENDING_EVENTS);
        assert_eq!(filter.pending.len(), MAX_PENDING_EVENTS);
        assert_eq!(filter.order.len(), MAX_PENDING_EVENTS);
        // The oldest unrelated parents were evicted, newer ones are retained.
        assert!(!filter.pending.contains_key(&500_000));
        assert!(filter.pending.contains_key(&(500_000 + cap * 2 - 1)));
    }
}
