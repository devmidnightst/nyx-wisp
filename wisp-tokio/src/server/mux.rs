use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::{CancellationToken, DropGuard};

use wisp_core::flow_control::ServerFlowControl;
use wisp_core::{CloseReason, Frame, Packet, PacketType, StreamType};

use super::destination::resolve;
use super::MuxOptions;
use crate::ws::{data_message, frame_message, split_data, write_loop, Outgoing};

// frames produced by stream tasks queue here before hitting the websocket. bounded so a slow
// websocket pushes back on the upstream sockets instead of buffering without limit.
const OUTBOUND_CAPACITY: usize = 256;

/// How much one upstream TCP read may return. Each read becomes one DATA frame.
const TCP_READ_SIZE: usize = 64 * 1024;

/// CLOSE replies the reader may have waiting for the writer. Only a client that keeps causing
/// them without reading any gets here, and it is disconnected.
const MAX_PENDING_REPLIES: usize = 16 * 1024;

/// Longest hostname getaddrinfo can do anything with.
const MAX_HOSTNAME_LEN: usize = 255;

/// Once the client has closed a stream, how long its upstream may go without accepting any of
/// the data still queued for it before the rest is thrown away.
const DRAIN_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Charged for every queued packet on top of its payload, so that empty packets aren't free.
const PACKET_OVERHEAD: usize = 64;

/// Counts the bytes one connection has queued for its upstream sockets.
struct Budget {
    used: AtomicUsize,
    limit: usize,
}

/// A payload waiting for an upstream socket. Gives its bytes back to the budget when dropped.
struct Queued {
    payload: Bytes,
    cost: usize,
    budget: Arc<Budget>,
}

impl Queued {
    /// `None` when the connection has no budget left.
    fn new(payload: Bytes, budget: &Arc<Budget>) -> Option<Queued> {
        let cost = payload.len() + PACKET_OVERHEAD;
        // constructed first so that going over the limit gives the bytes back right away
        let used = budget.used.fetch_add(cost, Ordering::Relaxed);
        let queued = Queued {
            payload,
            cost,
            budget: budget.clone(),
        };
        (used.saturating_add(cost) <= budget.limit).then_some(queued)
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.cost, Ordering::Relaxed);
    }
}

struct StreamHandle {
    // distinguishes this stream from a later one that reuses the same stream id
    generation: u64,
    stream_type: StreamType,
    to_socket: mpsc::Sender<Queued>,
    // tells the stream's task that the stream is gone, whichever way it left the map
    _closed: DropGuard,
}

// only ever locked for map operations, never across an await
type StreamMap = Arc<Mutex<HashMap<u32, StreamHandle>>>;

/// Closes every stream when the connection ends, including when its future is just dropped. The
/// stream tasks hold the map themselves, so it would never go away on its own.
struct CloseStreamsOnDrop(StreamMap);

impl Drop for CloseStreamsOnDrop {
    fn drop(&mut self) {
        self.0.lock().unwrap().clear();
    }
}

struct StreamContext {
    stream_id: u32,
    generation: u64,
    streams: StreamMap,
    out_tx: mpsc::Sender<Outgoing>,
    /// Cancelled once the stream is no longer open.
    closed: CancellationToken,
    /// This stream's share of the connection's stream limit.
    permit: Arc<OwnedSemaphorePermit>,
}

impl StreamContext {
    /// Sends a frame that belongs to the open stream. Once the stream is closed the frame is
    /// dropped instead: its id may already belong to a new stream.
    async fn send(&self, message: Message) {
        if !self.closed.is_cancelled() {
            // an error means the websocket is gone, which also cancels `closed`
            let _ = self.out_tx.send(Outgoing::Message(message)).await;
        }
    }

    async fn send_continue(&self, buffer_remaining: u32) {
        let frame = Frame::new(self.stream_id, Packet::Continue { buffer_remaining });
        self.send(frame_message(&frame)).await;
    }

    // removes the stream if it is still ours and, when the close came from the socket side,
    // tells the client. nothing is sent if the client already closed the stream itself.
    async fn finish(self, reason: Option<CloseReason>) {
        let removed = {
            let mut guard = self.streams.lock().unwrap();
            if guard
                .get(&self.stream_id)
                .is_some_and(|handle| handle.generation == self.generation)
            {
                guard.remove(&self.stream_id);
                true
            } else {
                false
            }
        };
        if let (true, Some(reason)) = (removed, reason) {
            let _ = self.out_tx.send(close_message(self.stream_id, reason)).await;
        }
    }
}

pub(crate) async fn run<S>(ws: WebSocketStream<S>, options: MuxOptions)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // replies generated directly by the reader, which must never block on its own output
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Outgoing>();
    let (out_tx, mut out_rx) = mpsc::channel::<Outgoing>(OUTBOUND_CAPACITY);
    let (mut sink, mut incoming) = ws.split();

    let mut router = Router {
        streams: StreamMap::default(),
        next_generation: 0,
        ctrl_tx,
        reply_slots: Arc::new(Semaphore::new(MAX_PENDING_REPLIES)),
        out_tx,
        stream_slots: Arc::new(Semaphore::new(options.max_streams.min(Semaphore::MAX_PERMITS))),
        budget: Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: options.max_buffered_bytes,
        }),
        options,
    };
    let _close_streams = CloseStreamsOnDrop(router.streams.clone());

    let reader = async {
        while let Some(Ok(message)) = incoming.next().await {
            let Message::Binary(bytes) = message else {
                continue;
            };
            // DATA is by far the most common frame, so it skips the general decoder and keeps
            // its payload in the buffer it arrived in
            let result = match split_data(bytes) {
                Ok((stream_id, payload)) => router.route_data(stream_id, payload),
                Err(bytes) => router.handle_other(&bytes),
            };
            if result.is_err() {
                break;
            }
        }
    };

    // reading and writing run side by side: see write_loop for why they must not take turns
    tokio::select! {
        _ = reader => {}
        _ = write_loop(&mut sink, &mut ctrl_rx, &mut out_rx) => {}
    }
}

fn close_message(stream_id: u32, reason: CloseReason) -> Outgoing {
    Outgoing::Message(frame_message(&Frame::new(stream_id, Packet::Close { reason })))
}

/// Capacity of a stream's client-to-socket queue. One CONTINUE window, plus a second one when
/// stream open confirmation is on: the confirmation's CONTINUE can reach the client while packets
/// it sent under the initial window are still in flight, so up to two windows can be outstanding.
fn queue_capacity(options: &MuxOptions) -> usize {
    // tokio's bounded channel panics above usize::MAX >> 3 permits
    const MAX_CAPACITY: usize = usize::MAX >> 4;
    let window = options.buffer_size as usize;
    let capacity = if options.stream_confirmation {
        window.saturating_mul(2)
    } else {
        window
    };
    capacity.clamp(1, MAX_CAPACITY)
}

/// The client let too many replies pile up and has to be disconnected.
#[derive(Debug)]
struct TooManyReplies;

/// Handles what the client sends. Never waits.
struct Router {
    streams: StreamMap,
    next_generation: u64,
    ctrl_tx: mpsc::UnboundedSender<Outgoing>,
    reply_slots: Arc<Semaphore>,
    out_tx: mpsc::Sender<Outgoing>,
    stream_slots: Arc<Semaphore>,
    budget: Arc<Budget>,
    options: MuxOptions,
}

impl Router {
    fn reply_close(&self, stream_id: u32, reason: CloseReason) -> Result<(), TooManyReplies> {
        let slot = self.reply_slots.clone().try_acquire_owned().map_err(|_| TooManyReplies)?;
        let message = frame_message(&Frame::new(stream_id, Packet::Close { reason }));
        let _ = self.ctrl_tx.send(Outgoing::Reply(message, slot));
        Ok(())
    }

    /// Handles any frame that is not DATA.
    fn handle_other(&mut self, bytes: &[u8]) -> Result<(), TooManyReplies> {
        let frame = match Frame::decode(bytes) {
            Ok(frame) => frame,
            Err(_) => {
                // the client is waiting for an answer to a CONNECT, even to one that makes no sense
                if let [kind, a, b, c, d, ..] = *bytes {
                    let stream_id = u32::from_le_bytes([a, b, c, d]);
                    if kind == PacketType::Connect.as_u8()
                        && stream_id != 0
                        && !self.streams.lock().unwrap().contains_key(&stream_id)
                    {
                        return self.reply_close(stream_id, CloseReason::InvalidInfo);
                    }
                }
                return Ok(());
            }
        };
        if frame.stream_id == 0 {
            return Ok(());
        }
        match frame.packet {
            Packet::Connect {
                stream_type,
                destination_port,
                destination_hostname,
            } => self.open_stream(frame.stream_id, stream_type, destination_hostname, destination_port),
            Packet::Close { .. } => {
                self.streams.lock().unwrap().remove(&frame.stream_id);
                Ok(())
            }
            Packet::Data { .. } | Packet::Continue { .. } | Packet::Info { .. } => Ok(()),
        }
    }

    fn open_stream(
        &mut self,
        stream_id: u32,
        stream_type: StreamType,
        hostname: String,
        port: u16,
    ) -> Result<(), TooManyReplies> {
        let mut streams = self.streams.lock().unwrap();
        let Entry::Vacant(entry) = streams.entry(stream_id) else {
            return Ok(());
        };
        if hostname.is_empty()
            || hostname.len() > MAX_HOSTNAME_LEN
            || port == 0
            || (stream_type == StreamType::Udp && !self.options.udp)
        {
            return self.reply_close(stream_id, CloseReason::InvalidInfo);
        }
        let Ok(permit) = self.stream_slots.clone().try_acquire_owned() else {
            return self.reply_close(stream_id, CloseReason::Throttled);
        };

        // the stream is registered before the upstream connect finishes, so DATA the client
        // sends early (the spec allows this) is queued instead of dropped, and a slow connect
        // no longer stalls every other stream on this websocket
        let (to_socket, to_socket_rx) = mpsc::channel(queue_capacity(&self.options));
        self.next_generation += 1;
        let closed = CancellationToken::new();
        entry.insert(StreamHandle {
            generation: self.next_generation,
            stream_type,
            to_socket,
            _closed: closed.clone().drop_guard(),
        });
        drop(streams);

        let ctx = StreamContext {
            stream_id,
            generation: self.next_generation,
            streams: self.streams.clone(),
            out_tx: self.out_tx.clone(),
            closed,
            permit: Arc::new(permit),
        };
        match stream_type {
            StreamType::Tcp => tokio::spawn(run_tcp_stream(ctx, hostname, port, to_socket_rx, self.options)),
            StreamType::Udp => tokio::spawn(run_udp_stream(ctx, hostname, port, to_socket_rx, self.options)),
        };
        Ok(())
    }

    fn route_data(&self, stream_id: u32, payload: Bytes) -> Result<(), TooManyReplies> {
        let mut streams = self.streams.lock().unwrap();
        let Some(handle) = streams.get(&stream_id) else {
            return Ok(());
        };
        if let Some(queued) = Queued::new(payload, &self.budget) {
            match handle.to_socket.try_send(queued) {
                Ok(()) | Err(TrySendError::Closed(_)) => return Ok(()),
                Err(TrySendError::Full(_)) => {}
            }
        }
        // udp is lossy anyway, drop the datagram rather than buffer without limit
        if handle.stream_type == StreamType::Udp {
            return Ok(());
        }
        // the queue holds every packet the client may have outstanding, so a full queue means it
        // ignored flow control. otherwise the connection as a whole has too much buffered.
        streams.remove(&stream_id);
        self.reply_close(stream_id, CloseReason::Throttled)
    }
}

fn close_reason_for_connect_error(err: &io::Error) -> CloseReason {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => CloseReason::ConnectionRefused,
        io::ErrorKind::TimedOut => CloseReason::ConnectionTimedOut,
        _ => CloseReason::HostUnreachable,
    }
}

/// The reason for an error on a socket that was already connected.
fn close_reason_for_io_error(err: &io::Error) -> CloseReason {
    match err.kind() {
        io::ErrorKind::TimedOut => CloseReason::TcpTimedOut,
        _ => CloseReason::NetworkError,
    }
}

/// Runs `connect` until it finishes, `limit` passes, or the client closes the stream with nothing
/// queued on it. `None` means the last one. Data sent before the close still gets delivered.
async fn connect_unless_closed<T>(
    ctx: &StreamContext,
    to_socket_rx: &mpsc::Receiver<Queued>,
    limit: Duration,
    connect: impl std::future::Future<Output = Result<T, CloseReason>>,
) -> Option<Result<T, CloseReason>> {
    let abandoned = async {
        ctx.closed.cancelled().await;
        if !to_socket_rx.is_empty() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        result = tokio::time::timeout(limit, connect) => {
            Some(result.unwrap_or(Err(CloseReason::ConnectionTimedOut)))
        }
        _ = abandoned => None,
    }
}

/// Writes all of `payload`. Takes as long as the upstream needs while the stream is open, but once
/// it is closed an upstream that stops accepting data is given up on.
async fn write_payload(
    socket: &mut (impl AsyncWrite + Unpin),
    payload: &mut Bytes,
    closed: &CancellationToken,
) -> io::Result<()> {
    while !payload.is_empty() {
        let written = tokio::select! {
            biased;
            written = socket.write(payload) => written?,
            _ = async {
                closed.cancelled().await;
                tokio::time::sleep(DRAIN_STALL_TIMEOUT).await;
            } => return Err(io::ErrorKind::TimedOut.into()),
        };
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        payload.advance(written);
    }
    Ok(())
}

async fn run_tcp_stream(
    ctx: StreamContext,
    hostname: String,
    port: u16,
    mut to_socket_rx: mpsc::Receiver<Queued>,
    options: MuxOptions,
) {
    let connect = async {
        let addrs = resolve(hostname, port, options.allow_private_destinations, &ctx.permit).await?;
        TcpStream::connect(&addrs[..])
            .await
            .map_err(|err| close_reason_for_connect_error(&err))
    };
    let socket = match connect_unless_closed(&ctx, &to_socket_rx, options.connect_timeout, connect).await {
        Some(Ok(socket)) => socket,
        Some(Err(reason)) => return ctx.finish(Some(reason)).await,
        None => return,
    };
    // proxied traffic is already batched by whoever produced it, don't add Nagle delay on top
    let _ = socket.set_nodelay(true);

    // stream open confirmation: tell the client the socket is up. nothing has been written yet,
    // so whatever the client sent early is still queued and comes off the window it gets back.
    if options.stream_confirmation {
        let queued = u32::try_from(to_socket_rx.len()).unwrap_or(u32::MAX);
        ctx.send_continue(options.buffer_size.saturating_sub(queued)).await;
    }

    let (mut read_half, mut write_half) = socket.into_split();

    // client -> upstream. counted as packets are written out, not as they arrive, so CONTINUE
    // only goes out once the buffer has actually drained. ends once the stream is closed and
    // everything the client sent before that is written.
    let upload = async {
        let mut flow = ServerFlowControl::new(options.buffer_size);
        while let Some(mut queued) = to_socket_rx.recv().await {
            if let Err(err) = write_payload(&mut write_half, &mut queued.payload, &ctx.closed).await {
                return Some(close_reason_for_io_error(&err));
            }
            drop(queued);
            if flow.on_data_received() {
                ctx.send_continue(flow.buffer_size()).await;
            }
        }
        None
    };

    // upstream -> client. each read lands straight in a buffer that already holds the frame
    // header, so the payload is never copied again on its way to the websocket. keeps reading
    // after the stream is closed, so an upstream that writes can still take the rest of the upload.
    let download = async {
        loop {
            let mut frame = Vec::with_capacity(5 + TCP_READ_SIZE);
            frame.extend_from_slice(&Frame::data_header(ctx.stream_id));
            match read_half.read_buf(&mut frame).await {
                Ok(0) => return Some(CloseReason::Voluntary),
                Err(err) => return Some(close_reason_for_io_error(&err)),
                Ok(n) => {
                    // don't keep a 64 KiB allocation queued for a handful of bytes
                    if n < TCP_READ_SIZE / 4 {
                        frame.shrink_to_fit();
                    }
                    ctx.send(Message::Binary(frame.into())).await;
                }
            }
        }
    };

    // the two directions run independently: a write waiting on a slow upstream must not stop
    // this stream from reading, or both ends can end up waiting on each other forever
    let reason = tokio::select! {
        reason = upload => reason,
        reason = download => reason,
    };

    ctx.finish(reason).await;
}

/// A UDP socket connected to the first of `addrs` this machine has a route to.
async fn udp_connect(addrs: &[SocketAddr]) -> Result<UdpSocket, CloseReason> {
    for addr in addrs {
        // bind in the same address family as the destination so ipv6 targets work
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        };
        if let Ok(socket) = UdpSocket::bind(bind_addr).await {
            if socket.connect(addr).await.is_ok() {
                return Ok(socket);
            }
        }
    }
    Err(CloseReason::HostUnreachable)
}

async fn run_udp_stream(
    ctx: StreamContext,
    hostname: String,
    port: u16,
    mut to_socket_rx: mpsc::Receiver<Queued>,
    options: MuxOptions,
) {
    let connect = async {
        let addrs = resolve(hostname, port, options.allow_private_destinations, &ctx.permit).await?;
        udp_connect(&addrs).await
    };
    let socket = match connect_unless_closed(&ctx, &to_socket_rx, options.connect_timeout, connect).await {
        Some(Ok(socket)) => socket,
        Some(Err(reason)) => return ctx.finish(Some(reason)).await,
        None => return,
    };

    let upload = async {
        while let Some(queued) = to_socket_rx.recv().await {
            let _ = socket.send(&queued.payload).await;
        }
        None
    };

    let download = async {
        let mut read_buf = vec![0u8; 64 * 1024];
        loop {
            match socket.recv(&mut read_buf).await {
                Ok(n) => ctx.send(data_message(ctx.stream_id, &read_buf[..n])).await,
                Err(_) => return Some(CloseReason::NetworkError),
            }
        }
    };

    let reason = tokio::select! {
        reason = upload => reason,
        reason = download => reason,
    };

    ctx.finish(reason).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(buffer_size: u32, stream_confirmation: bool) -> MuxOptions {
        MuxOptions {
            buffer_size,
            udp: true,
            stream_confirmation,
            allow_private_destinations: true,
            max_streams: 16,
            max_buffered_bytes: 1 << 20,
            connect_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn queue_holds_one_window_without_confirmation() {
        assert_eq!(queue_capacity(&options(128, false)), 128);
    }

    #[test]
    fn queue_holds_two_windows_with_confirmation() {
        assert_eq!(queue_capacity(&options(128, true)), 256);
    }

    #[test]
    fn queue_capacity_is_clamped() {
        assert_eq!(queue_capacity(&options(0, false)), 1);
        assert!(queue_capacity(&options(u32::MAX, true)) <= usize::MAX >> 4);
    }

    #[test]
    fn io_errors_map_to_close_reasons() {
        use std::io::{Error, ErrorKind};
        let connect = |kind| close_reason_for_connect_error(&Error::from(kind));
        assert_eq!(connect(ErrorKind::ConnectionRefused), CloseReason::ConnectionRefused);
        assert_eq!(connect(ErrorKind::TimedOut), CloseReason::ConnectionTimedOut);
        assert_eq!(connect(ErrorKind::Other), CloseReason::HostUnreachable);

        let established = |kind| close_reason_for_io_error(&Error::from(kind));
        assert_eq!(established(ErrorKind::TimedOut), CloseReason::TcpTimedOut);
        assert_eq!(established(ErrorKind::ConnectionReset), CloseReason::NetworkError);
    }

    #[test]
    fn budget_is_returned_when_packets_are_dropped_or_refused() {
        let budget = Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: 100 + PACKET_OVERHEAD,
        });
        let first = Queued::new(Bytes::from(vec![0; 100]), &budget).unwrap();
        assert!(Queued::new(Bytes::new(), &budget).is_none());
        assert_eq!(budget.used.load(Ordering::Relaxed), 100 + PACKET_OVERHEAD);
        drop(first);
        assert_eq!(budget.used.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_upstream_is_only_given_up_on_after_the_stream_closes() {
        // nobody reads the other end, so a write bigger than the pipe never finishes
        let (mut socket, _other_end) = tokio::io::duplex(8);
        let closed = CancellationToken::new();
        let mut payload = Bytes::from(vec![0; 64]);
        let hour = Duration::from_secs(3600);
        let write = write_payload(&mut socket, &mut payload, &closed);
        assert!(tokio::time::timeout(hour, write).await.is_err());

        closed.cancel();
        let write = write_payload(&mut socket, &mut payload, &closed);
        let err = tokio::time::timeout(hour, write).await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
