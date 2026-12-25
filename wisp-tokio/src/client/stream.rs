use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::sync::PollSender;

use wisp_core::{CloseReason, Frame, Packet, StreamType};

use super::driver::{FlowState, StreamEvent, Window};
use super::{close_reason_error, Shared};
use crate::error::{Error, Result};
use crate::ws::{data_message, frame_message, Outgoing};

/// Largest DATA payload a single `poll_write` sends. Bigger writes are split across packets.
pub const MAX_DATA_PAYLOAD: usize = 64 * 1024;

/// One wisp stream. Implements `AsyncRead` and `AsyncWrite` like a socket, and also exposes
/// packet level [`send_packet`](WispStream::send_packet) and [`recv_packet`](WispStream::recv_packet),
/// which keep datagram boundaries on UDP streams.
///
/// TCP writes respect the server's CONTINUE window and wait when it is used up. Shutting down
/// the write side or dropping the stream sends CLOSE, since wisp has no half-close.
pub struct WispStream {
    stream_id: u32,
    token: u64,
    stream_type: StreamType,
    events: mpsc::UnboundedReceiver<StreamEvent>,
    /// Unread part of the last DATA payload.
    read_buf: Bytes,
    /// Payloads taken off `events` early, while looking for a close reason. Read before anything
    /// else in there.
    pending: VecDeque<Bytes>,
    read_state: ReadState,
    flow: Arc<FlowState>,
    sender: PollSender<Outgoing>,
    ctrl_tx: mpsc::UnboundedSender<Outgoing>,
    shared: Arc<Shared>,
    locally_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Open,
    /// The server closed the stream.
    Closed(CloseReason),
    ConnectionLost,
    /// Closed from this side, and everything the server had sent before that has been read.
    LocallyClosed,
}

impl WispStream {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        stream_id: u32,
        token: u64,
        stream_type: StreamType,
        events: mpsc::UnboundedReceiver<StreamEvent>,
        flow: Arc<FlowState>,
        out_tx: mpsc::Sender<Outgoing>,
        ctrl_tx: mpsc::UnboundedSender<Outgoing>,
        shared: Arc<Shared>,
    ) -> Self {
        WispStream {
            stream_id,
            token,
            stream_type,
            events,
            read_buf: Bytes::new(),
            pending: VecDeque::new(),
            read_state: ReadState::Open,
            flow,
            sender: PollSender::new(out_tx),
            ctrl_tx,
            shared,
            locally_closed: false,
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn stream_type(&self) -> StreamType {
        self.stream_type
    }

    /// Packets this stream may still send before it has to wait for a CONTINUE. `None` for UDP.
    pub fn send_window(&self) -> Option<u32> {
        self.flow.remaining()
    }

    /// The reason the server closed this stream, once it has.
    pub fn close_reason(&self) -> Option<CloseReason> {
        match self.read_state {
            ReadState::Closed(reason) => Some(reason),
            _ => None,
        }
    }

    /// Sends `payload` as exactly one DATA packet, waiting for window space on TCP streams.
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<()> {
        std::future::poll_fn(|cx| self.poll_send_data(cx, payload, usize::MAX)).await?;
        Ok(())
    }

    /// The next DATA payload from the server, bypassing the `AsyncRead` buffer. `Ok(None)` once
    /// the server closed the stream voluntarily, or it was closed from this side.
    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        if !self.read_buf.is_empty() {
            return Ok(Some(std::mem::take(&mut self.read_buf).into()));
        }
        if let Some(payload) = std::future::poll_fn(|cx| self.poll_payload(cx)).await {
            return Ok(Some(payload.into()));
        }
        match self.read_state {
            ReadState::Closed(CloseReason::Voluntary) | ReadState::LocallyClosed => Ok(None),
            ReadState::Closed(reason) => Err(Error::StreamClosed(reason)),
            ReadState::ConnectionLost | ReadState::Open => Err(Error::MuxClosed),
        }
    }

    /// The next DATA payload, or `None` once there are no more, with `read_state` saying why.
    fn poll_payload(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        if let Some(payload) = self.pending.pop_front() {
            return Poll::Ready(Some(payload));
        }
        if self.read_state != ReadState::Open {
            return Poll::Ready(None);
        }
        self.read_state = match ready!(self.events.poll_recv(cx)) {
            Some(StreamEvent::Data(payload)) => return Poll::Ready(Some(payload)),
            Some(StreamEvent::Closed(reason)) => ReadState::Closed(reason),
            Some(StreamEvent::ConnectionLost) => ReadState::ConnectionLost,
            // closing the stream drops the sending half of `events`
            None if self.locally_closed => ReadState::LocallyClosed,
            None => ReadState::ConnectionLost,
        };
        Poll::Ready(None)
    }

    /// Closes the stream with `reason`. Later writes fail; reads still return anything the server
    /// had already sent.
    pub async fn close(&mut self, reason: CloseReason) -> Result<()> {
        std::future::poll_fn(|cx| self.poll_close_with(cx, reason)).await?;
        Ok(())
    }

    fn write_error(&self) -> io::Error {
        match self.read_state {
            ReadState::Closed(reason) => close_reason_error(reason),
            ReadState::ConnectionLost => io::Error::new(io::ErrorKind::ConnectionAborted, Error::MuxClosed),
            ReadState::Open | ReadState::LocallyClosed => io::Error::new(io::ErrorKind::BrokenPipe, "wisp stream is closed"),
        }
    }

    fn poll_send_data(&mut self, cx: &mut Context<'_>, buf: &[u8], max_len: usize) -> Poll<io::Result<usize>> {
        if self.locally_closed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "wisp stream is closed")));
        }
        match self.flow.check(cx.waker()) {
            Window::Open => {}
            Window::Exhausted => return Poll::Pending,
            Window::Closed => {
                // pull the close reason off the event queue so the error says why
                self.drain_close_event();
                return Poll::Ready(Err(self.write_error()));
            }
        }
        if ready!(self.sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, Error::MuxClosed)));
        }
        let len = buf.len().min(max_len);
        let message = data_message(self.stream_id, &buf[..len]);
        // take the window slot before the packet is queued. taking it after races the server:
        // its CONTINUE for this very packet can arrive and reset the window first, and the late
        // decrement then leaves the window one short for good, which eventually stalls writes.
        self.flow.consume();
        if self.sender.send_item(Outgoing::Message(message)).is_err() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, Error::MuxClosed)));
        }
        Poll::Ready(Ok(len))
    }

    /// Looks for a pending close without waiting, buffering any data found on the way.
    fn drain_close_event(&mut self) {
        while self.read_state == ReadState::Open {
            match self.events.try_recv() {
                Ok(StreamEvent::Data(payload)) => self.pending.push_back(payload),
                Ok(StreamEvent::Closed(reason)) => self.read_state = ReadState::Closed(reason),
                Ok(StreamEvent::ConnectionLost) => self.read_state = ReadState::ConnectionLost,
                Err(_) => break,
            }
        }
    }

    fn poll_close_with(&mut self, cx: &mut Context<'_>, reason: CloseReason) -> Poll<io::Result<()>> {
        if self.locally_closed {
            return Poll::Ready(Ok(()));
        }
        // wait for queue space before removing the stream. the other way around, the next poll
        // would find it gone, take that for a close by the server and never send CLOSE
        let reserved = ready!(self.sender.poll_reserve(cx)).is_ok();
        // nothing to tell the server if it already closed the stream
        let removed = self.shared.remove_stream(self.stream_id, self.token);
        if reserved && removed {
            let close = Frame::new(self.stream_id, Packet::Close { reason });
            let _ = self.sender.send_item(Outgoing::Message(frame_message(&close)));
        } else {
            // don't sit on a queue slot that will never be used
            self.sender.abort_send();
        }
        self.locally_closed = true;
        self.flow.close();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for WispStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_buf.is_empty() {
                let len = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf[..len]);
                this.read_buf.advance(len);
                return Poll::Ready(Ok(()));
            }

            if let Some(payload) = ready!(this.poll_payload(cx)) {
                // may be empty, which must not be mistaken for EOF
                this.read_buf = payload;
                continue;
            }
            return Poll::Ready(match this.read_state {
                // the upstream socket reached EOF, or this side closed the stream
                ReadState::Closed(CloseReason::Voluntary) | ReadState::LocallyClosed => Ok(()),
                ReadState::Closed(reason) => Err(close_reason_error(reason)),
                ReadState::ConnectionLost | ReadState::Open => {
                    Err(io::Error::new(io::ErrorKind::ConnectionAborted, Error::MuxClosed))
                }
            });
        }
    }
}

impl AsyncWrite for WispStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.poll_send_data(cx, buf, MAX_DATA_PAYLOAD)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // frames are handed to the connection task as soon as they are written
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_close_with(cx, CloseReason::Voluntary)
    }
}

impl Drop for WispStream {
    fn drop(&mut self) {
        if self.locally_closed {
            return;
        }
        if self.shared.remove_stream(self.stream_id, self.token) {
            let close = Frame::new(
                self.stream_id,
                Packet::Close {
                    reason: CloseReason::Voluntary,
                },
            );
            let close = Outgoing::Message(frame_message(&close));
            // the CLOSE has to stay behind the data already written, so it goes through the same
            // queue. drop cannot wait for room there, but a task can
            self.sender.abort_send();
            let Some(sender) = self.sender.get_ref() else {
                return;
            };
            if let Err(TrySendError::Full(close)) = sender.try_send(close) {
                match tokio::runtime::Handle::try_current() {
                    Ok(runtime) => {
                        let sender = sender.clone();
                        runtime.spawn(async move { sender.send(close).await });
                    }
                    // dropped outside the runtime: better early than never
                    Err(_) => {
                        let _ = self.ctrl_tx.send(close);
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for WispStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WispStream")
            .field("stream_id", &self.stream_id)
            .field("stream_type", &self.stream_type)
            .field("send_window", &self.send_window())
            .field("read_state", &self.read_state)
            .finish()
    }
}
