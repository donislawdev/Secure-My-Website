//! How fast the paths of a list are asked: one at a time on a site that answers quickly,
//! and a few at once on a slow one, which would otherwise use up the time of the list.

use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// The most requests of one list on their way at once, fewer than a browser sends to
/// load a page.
const AT_ONCE: usize = 4;

/// How long an answer may take before the next path is asked too. A site that slow gets
/// no more than four new requests a second, fewer than a quick one that is asked for one
/// path at a time.
pub(super) const PATIENCE: Duration = Duration::from_millis(250);

/// What `ask` answers for each number below `count`, in order, up to the first answer
/// that `ends` the list. After that one nothing new is asked, and what was on its way is
/// dropped. `sent` is called after each answer.
pub(super) fn ask_each<T: Send>(
    count: usize,
    patience: Duration,
    ask: impl Fn(usize) -> T + Sync,
    ends: impl Fn(&T) -> bool,
    sent: &mut dyn FnMut(),
) -> Vec<T> {
    let mut answers: Vec<Option<T>> = Vec::new();
    let mut ended = false;
    let (tell, told) = mpsc::channel();
    thread::scope(|scope| {
        let mut waiting = 0;
        let mut last = Instant::now();
        loop {
            let more = !ended && answers.len() < count && waiting < AT_ONCE;
            if more && (waiting == 0 || last.elapsed() >= patience) {
                let (at, tell, ask) = (answers.len(), tell.clone(), &ask);
                scope.spawn(move || {
                    let answer = catch_unwind(AssertUnwindSafe(|| ask(at)));
                    // The receiver outlives every request, so it always hears this.
                    let _ = tell.send((at, answer));
                });
                answers.push(None);
                waiting += 1;
                last = Instant::now();
                continue;
            }
            if waiting == 0 {
                break;
            }
            let time = if more {
                patience.saturating_sub(last.elapsed())
            } else {
                Duration::MAX
            };
            if let Ok((at, answer)) = told.recv_timeout(time) {
                let answer = answer.unwrap_or_else(|panic| resume_unwind(panic));
                waiting -= 1;
                ended |= ends(&answer);
                answers[at] = Some(answer);
                sent();
            }
        }
    });
    let mut answers: Vec<T> = answers.into_iter().flatten().collect();
    if let Some(last) = answers.iter().position(ends) {
        answers.truncate(last + 1);
    }
    answers
}

#[cfg(test)]
mod tests {
    use super::{AT_ONCE, ask_each};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        thread::sleep,
        time::Duration,
    };

    /// The answers, how many paths were asked, the most at once and how often `sent` ran.
    fn asked(
        patience: Duration,
        answer: impl Fn(usize) -> (Duration, bool) + Sync,
    ) -> (Vec<usize>, usize, usize, usize) {
        let (now, most, all) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let mut sent = 0;
        let answers = ask_each(
            20,
            patience,
            |at| {
                all.fetch_add(1, Ordering::SeqCst);
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let (time, ends) = answer(at);
                sleep(time);
                now.fetch_sub(1, Ordering::SeqCst);
                (at, ends)
            },
            |(_, ends)| *ends,
            &mut || sent += 1,
        );
        (
            answers.into_iter().map(|(at, _)| at).collect(),
            all.into_inner(),
            most.into_inner(),
            sent,
        )
    }

    #[test]
    fn a_slow_site_gets_a_few_requests_at_once_and_a_quick_one_gets_one() {
        let slow = |_| (Duration::from_millis(40), false);
        let in_order: Vec<_> = (0..20).collect();
        assert_eq!(
            asked(Duration::ZERO, slow),
            (in_order.clone(), 20, AT_ONCE, 20)
        );
        // Nobody runs out of patience here, as with answers that come at once.
        assert_eq!(asked(Duration::MAX, slow), (in_order, 20, 1, 20));
    }

    #[test]
    fn nothing_new_is_asked_after_an_answer_that_ends_the_list() {
        // The second answer ends the list while three others are on their way.
        let answer = |at| {
            (
                Duration::from_millis(if at == 1 { 20 } else { 200 }),
                at == 1,
            )
        };
        let (answers, all, _, sent) = asked(Duration::ZERO, answer);
        assert_eq!(answers, [0, 1]);
        assert!(all <= AT_ONCE, "{all} asked");
        assert_eq!(sent, all);
        let (answers, all, ..) = asked(Duration::MAX, |at| (Duration::ZERO, at == 4));
        assert_eq!((answers.len(), all), (5, 5));
    }

    #[test]
    #[should_panic(expected = "a planted mistake")]
    fn a_mistake_in_one_request_is_not_waited_for_without_end() {
        asked(Duration::ZERO, |at| {
            assert!(at != 2, "a planted mistake");
            (Duration::ZERO, false)
        });
    }
}
