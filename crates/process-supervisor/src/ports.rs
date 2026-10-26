use crate::{ChannelEnd, ChannelReport, ProcessReport, ProcessStop};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CHUNK_BYTES: usize = 1024;

pub(crate) struct InputPort<T> {
    port: Option<T>,
    bytes: Box<[u8]>,
    accepted: usize,
    invoked: bool,
    flushed: bool,
    flushed_through: Option<usize>,
    complete: bool,
    write_failed: bool,
    flush_failed: bool,
}

impl<T: AsyncWrite + Unpin> InputPort<T> {
    pub(crate) fn new(port: T, bytes: Box<[u8]>) -> Self {
        Self {
            port: Some(port),
            bytes,
            accepted: 0,
            invoked: false,
            flushed: false,
            flushed_through: None,
            complete: false,
            write_failed: false,
            flush_failed: false,
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, stopping: bool) -> Option<ProcessStop> {
        self.poll_until(cx, stopping, self.bytes.len())
    }

    pub(crate) fn planned_len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn accepted_len(&self) -> usize {
        self.accepted
    }

    pub(crate) fn flushed_through(&self, boundary: usize) -> bool {
        self.flushed_through.is_some_and(|end| end >= boundary)
    }

    pub(crate) fn poll_until(
        &mut self,
        cx: &mut Context<'_>,
        stopping: bool,
        admitted: usize,
    ) -> Option<ProcessStop> {
        debug_assert!(admitted <= self.bytes.len());
        let port = self.port.as_mut()?;
        if !stopping && self.accepted < admitted {
            let end = admitted.min(self.accepted + CHUNK_BYTES);
            self.invoked = true;
            match Pin::new(port).poll_write(cx, &self.bytes[self.accepted..end]) {
                Poll::Ready(Ok(n)) if n > 0 && n <= end - self.accepted => {
                    self.accepted += n;
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(_) => {
                    self.write_failed = true;
                    self.port.take();
                    self.bytes.fill(0);
                    return Some(ProcessStop::InputWriteFailed);
                }
                Poll::Pending => {}
            }
            return None;
        }
        // On Windows poll_write may only copy into Tokio's blocking buffer.
        // Retain the port and source until flush resolves, including after STOP.
        if self.flushed_through == Some(self.accepted) {
            if stopping || self.accepted == self.bytes.len() {
                self.flushed = true;
                self.complete = self.accepted == self.bytes.len();
                self.port.take();
                self.bytes.fill(0);
            }
            return None;
        }
        match Pin::new(port).poll_flush(cx) {
            Poll::Ready(result) => {
                if result.is_ok() {
                    self.flushed_through = Some(self.accepted);
                    if !stopping && self.accepted < self.bytes.len() {
                        cx.waker().wake_by_ref();
                        return None;
                    }
                }
                self.flushed = result.is_ok();
                self.flush_failed = result.is_err();
                self.complete = self.flushed && self.accepted == self.bytes.len();
                self.port.take();
                self.bytes.fill(0);
                if result.is_err() {
                    return Some(ProcessStop::InputFlushFailed);
                }
            }
            Poll::Pending => {}
        }
        None
    }

    pub(crate) fn project(&self, report: &mut ProcessReport) {
        report.write_invoked = self.invoked;
        report.accepted_input_bytes = self.accepted;
        report.flush_confirmed = self.flushed;
        report.input_complete = self.complete;
        report.stdin_closed = self.port.is_none();
        report.input_write_failed = self.write_failed;
        report.input_flush_failed = self.flush_failed;
    }
}

pub(crate) enum ReadStep {
    Pending,
    Data,
    Eof,
    Failed,
    Limited,
}

pub(crate) struct ReadPort<T> {
    port: Option<T>,
    scratch: [u8; CHUNK_BYTES],
    chunk_bytes: usize,
    limit_bytes: usize,
    report: ChannelReport,
}

impl<T: AsyncRead + Unpin> ReadPort<T> {
    pub(crate) fn new(port: T, limit_bytes: usize) -> Self {
        Self {
            port: Some(port),
            scratch: [0; CHUNK_BYTES],
            chunk_bytes: 0,
            limit_bytes,
            report: ChannelReport::initial(),
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> ReadStep {
        let Some(port) = self.port.as_mut() else {
            return ReadStep::Pending;
        };
        // One extra byte distinguishes an exact limit followed by EOF from excess.
        let capacity = CHUNK_BYTES.min(self.limit_bytes - self.report.observed_bytes + 1);
        let mut buffer = ReadBuf::new(&mut self.scratch[..capacity]);
        match Pin::new(port).poll_read(cx, &mut buffer) {
            Poll::Pending => ReadStep::Pending,
            Poll::Ready(Err(_)) => {
                self.report.end = ChannelEnd::Failed;
                self.port.take();
                ReadStep::Failed
            }
            Poll::Ready(Ok(())) => {
                self.chunk_bytes = buffer.filled().len();
                self.report.observed_bytes += self.chunk_bytes;
                if self.chunk_bytes == 0 {
                    self.report.end = ChannelEnd::Eof;
                    self.port.take();
                    ReadStep::Eof
                } else if self.report.observed_bytes > self.limit_bytes {
                    self.report.end = ChannelEnd::LimitClosed;
                    self.port.take();
                    ReadStep::Limited
                } else {
                    cx.waker().wake_by_ref();
                    ReadStep::Data
                }
            }
        }
    }

    pub(crate) fn chunk(&self) -> &[u8] {
        &self.scratch[..self.chunk_bytes]
    }
    pub(crate) fn chunk_start(&self) -> usize {
        self.report.observed_bytes - self.chunk_bytes
    }
    pub(crate) fn clear_chunk(&mut self) {
        self.scratch.fill(0);
        self.chunk_bytes = 0;
    }
    pub(crate) fn report(&self) -> ChannelReport {
        self.report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io;
    use std::rc::Rc;
    use std::task::Waker;

    struct PendingWrite {
        ready: Rc<Cell<bool>>,
        writes: Rc<Cell<usize>>,
        drops: Rc<Cell<usize>>,
        fail: bool,
    }

    impl Drop for PendingWrite {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    impl AsyncWrite for PendingWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.set(self.writes.get() + 1);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.ready.get() {
                return Poll::Pending;
            }
            Poll::Ready(if self.fail {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            })
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("shutdown must not replace flush confirmation")
        }
    }

    #[test]
    fn second_pending_flush_retains_the_same_buffer_until_stop_settles() {
        let ready = Rc::new(Cell::new(true));
        let writes = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        let peer = PendingWrite {
            ready: ready.clone(),
            writes: writes.clone(),
            drops: drops.clone(),
            fail: false,
        };
        let mut input = InputPort::new(peer, Box::from(&b"A\0B\0"[..]));
        let mut cx = Context::from_waker(Waker::noop());
        input.poll_until(&mut cx, false, 2);
        input.poll_until(&mut cx, false, 2);
        ready.set(false);
        input.poll_until(&mut cx, false, 4);
        input.poll(&mut cx, true);
        assert_eq!(drops.get(), 0);
        assert_eq!(&*input.bytes, b"A\0B\0");
        assert!(input.flushed_through(2) && !input.flushed_through(4));
        ready.set(true);
        input.poll(&mut cx, true);
        let mut report = ProcessReport::initial();
        input.project(&mut report);
        assert!(report.stdin_closed && report.input_complete && report.flush_confirmed);
        assert_eq!(writes.get(), 2);
        assert_eq!(drops.get(), 1);
        assert_eq!(&*input.bytes, &[0; 4]);
    }

    #[test]
    fn first_flush_keeps_the_port_and_stop_discards_the_unsent_second_step() {
        let ready = Rc::new(Cell::new(true));
        let writes = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        let peer = PendingWrite {
            ready,
            writes: writes.clone(),
            drops: drops.clone(),
            fail: false,
        };
        let mut input = InputPort::new(peer, Box::from(&b"A\0B\0"[..]));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(input.poll_until(&mut cx, false, 2), None);
        assert!(!input.flushed_through(2));
        assert_eq!(input.poll_until(&mut cx, false, 2), None);
        assert!(input.flushed_through(2));
        let mut report = ProcessReport::initial();
        input.project(&mut report);
        assert!(!report.stdin_closed && !report.flush_confirmed && !report.input_complete);
        assert_eq!(drops.get(), 0);
        assert_eq!(input.poll(&mut cx, true), None);
        input.project(&mut report);
        assert!(report.stdin_closed && report.flush_confirmed && !report.input_complete);
        assert_eq!(report.accepted_input_bytes, 2);
        assert_eq!(writes.get(), 1);
        assert_eq!(drops.get(), 1);
        assert_eq!(&*input.bytes, &[0; 4]);
    }

    #[test]
    fn stop_retains_pending_write_until_flush_resolves() {
        for fail in [false, true] {
            let ready = Rc::new(Cell::new(false));
            let writes = Rc::new(Cell::new(0));
            let drops = Rc::new(Cell::new(0));
            let peer = PendingWrite {
                ready: ready.clone(),
                writes: writes.clone(),
                drops: drops.clone(),
                fail,
            };
            let mut input = InputPort::new(peer, Box::from(&b"command"[..]));
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(input.poll(&mut cx, false), None);
            assert_eq!(input.poll(&mut cx, true), None);
            let mut report = ProcessReport::initial();
            input.project(&mut report);
            assert_eq!(report.accepted_input_bytes, 7);
            assert!(!report.flush_confirmed && !report.stdin_closed);
            assert_eq!(drops.get(), 0);
            assert_eq!(
                &*input.bytes, b"command",
                "source retained while effect is pending"
            );
            ready.set(true);
            assert_eq!(
                input.poll(&mut cx, true),
                fail.then_some(ProcessStop::InputFlushFailed)
            );
            input.project(&mut report);
            assert!(report.stdin_closed);
            assert_eq!(report.flush_confirmed, !fail);
            assert_eq!(report.input_flush_failed, fail);
            assert_eq!(writes.get(), 1, "STOP never submits another write");
            assert_eq!(drops.get(), 1);
        }
    }
}
