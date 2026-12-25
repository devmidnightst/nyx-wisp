//! runs the library's server and client against each other over real sockets

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use wisp_core::{CloseReason, Frame, Packet, WispVersion};
use wisp_tokio::client::{self, ClientConfig, ClientMux, KeyCredentials, PasswordCredentials, WispStream};
use wisp_tokio::server::{self, KeyAuth, PasswordAuth, ServerConfig};
use wisp_tokio::Error;

const WAIT: Duration = Duration::from_secs(10);

/// the default config, but allowed to reach the test servers on loopback
fn local_config() -> ServerConfig {
    ServerConfig {
        allow_private_destinations: true,
        ..ServerConfig::default()
    }
}

async fn start_server(config: ServerConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(config);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(async move {
                let _ = server::accept(socket, config).await;
            });
        }
    });
    addr
}

async fn connect(addr: SocketAddr, config: ClientConfig) -> Result<ClientMux, Error> {
    let request = client::request(&format!("ws://{addr}/")).unwrap();
    let (ws, _) =
        tokio_tungstenite::connect_async_with_config(request, Some(wisp_tokio::websocket_config()), false).await?;
    ClientMux::new(ws, config).await
}

async fn default_pair() -> ClientMux {
    let addr = start_server(local_config()).await;
    connect(addr, ClientConfig::default()).await.unwrap()
}

async fn tcp_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

async fn udp_echo_server() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    port
}

fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// writes `data` and reads the same amount back concurrently, so a full window can't deadlock
async fn echo_through(mux: &ClientMux, port: u16, data: Vec<u8>) -> Vec<u8> {
    let stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let len = data.len();
    let writer = tokio::spawn(async move {
        write.write_all(&data).await.unwrap();
        write
    });
    let mut received = vec![0u8; len];
    timeout(WAIT, read.read_exact(&mut received))
        .await
        .expect("echo timed out")
        .unwrap();
    writer.await.unwrap();
    received
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[tokio::test]
async fn handshake_reports_server_info() {
    let addr = start_server(ServerConfig {
        buffer_size: 42,
        motd: Some("welcome".into()),
        ..local_config()
    })
    .await;
    let mux = connect(addr, ClientConfig::default()).await.unwrap();
    let info = mux.info();
    assert_eq!(info.version, WispVersion::V2);
    assert_eq!(info.buffer_size, 42);
    assert_eq!(info.motd.as_deref(), Some("welcome"));
    assert!(info.udp);
    assert!(info.stream_confirmation);
}

#[tokio::test]
async fn features_are_only_negotiated_when_both_sides_support_them() {
    let addr = start_server(local_config()).await;
    let mux = connect(
        addr,
        ClientConfig {
            udp: false,
            stream_confirmation: false,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();
    assert!(!mux.info().udp);
    assert!(!mux.info().stream_confirmation);

    let addr = start_server(ServerConfig {
        udp: false,
        stream_confirmation: false,
        ..local_config()
    })
    .await;
    let mux = connect(addr, ClientConfig::default()).await.unwrap();
    assert!(!mux.info().udp);
    assert!(!mux.info().stream_confirmation);
}

#[tokio::test]
async fn tcp_stream_round_trip() {
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let data = b"hello over wisp".to_vec();
    assert_eq!(echo_through(&mux, port, data.clone()).await, data);
}

#[tokio::test]
async fn large_transfer_respects_a_tiny_window() {
    let addr = start_server(ServerConfig {
        buffer_size: 2,
        ..local_config()
    })
    .await;
    let port = tcp_echo_server().await;
    for stream_confirmation in [true, false] {
        let mux = connect(
            addr,
            ClientConfig {
                stream_confirmation,
                ..ClientConfig::default()
            },
        )
        .await
        .unwrap();
        let data = pattern(4 * 1024 * 1024);
        assert_eq!(echo_through(&mux, port, data.clone()).await, data);
    }
}

#[tokio::test]
async fn many_concurrent_streams() {
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let mut tasks = Vec::new();
    for i in 0..64u32 {
        let mux = mux.clone();
        tasks.push(tokio::spawn(async move {
            let data = format!("stream number {i}").repeat(100).into_bytes();
            assert_eq!(echo_through(&mux, port, data.clone()).await, data);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn confirmation_surfaces_connect_failures_from_open() {
    let mux = default_pair().await;
    match mux.open_tcp("127.0.0.1", closed_port()).await {
        Err(Error::StreamClosed(CloseReason::ConnectionRefused)) => {}
        other => panic!("expected a refused stream, got {other:?}"),
    }
    match mux.open_tcp("does-not-exist.invalid", 80).await {
        Err(Error::StreamClosed(CloseReason::HostUnreachable)) => {}
        other => panic!("expected an unreachable host, got {other:?}"),
    }
    assert_eq!(mux.stream_count(), 0);
}

#[tokio::test]
async fn without_confirmation_connect_failures_show_up_on_read() {
    let addr = start_server(local_config()).await;
    let mux = connect(
        addr,
        ClientConfig {
            stream_confirmation: false,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();
    let mut stream = mux.open_tcp("127.0.0.1", closed_port()).await.unwrap();
    let mut buf = [0u8; 8];
    let err = timeout(WAIT, stream.read(&mut buf)).await.unwrap().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(stream.close_reason(), Some(CloseReason::ConnectionRefused));
}

#[tokio::test]
async fn upstream_eof_reads_as_eof() {
    let mux = default_pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"bye").await.unwrap();
    });

    let mut stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let mut received = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut received)).await.unwrap().unwrap();
    assert_eq!(received, b"bye");
    assert_eq!(stream.close_reason(), Some(CloseReason::Voluntary));
    assert!(stream.write_all(b"too late").await.is_err());
}

#[tokio::test]
async fn dropping_a_stream_closes_the_upstream_socket() {
    let mux = default_pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let (mut upstream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(mux.stream_count(), 1);
    drop(stream);
    assert_eq!(mux.stream_count(), 0);

    let mut buf = [0u8; 8];
    let read = timeout(WAIT, upstream.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn shutdown_delivers_pending_data_before_closing() {
    let mux = default_pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        received
    });

    let mut stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let data = pattern(256 * 1024);
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(timeout(WAIT, received).await.unwrap().unwrap(), data);
}

#[tokio::test]
async fn udp_packets_keep_their_boundaries() {
    let mux = default_pair().await;
    let port = udp_echo_server().await;
    let mut stream = mux.open_udp("127.0.0.1", port).await.unwrap();
    assert_eq!(stream.send_window(), None);
    for payload in [&b"one"[..], b"two two", b"three three three"] {
        stream.send_packet(payload).await.unwrap();
        let echoed = timeout(WAIT, stream.recv_packet()).await.unwrap().unwrap();
        assert_eq!(echoed.as_deref(), Some(payload));
    }
}

#[tokio::test]
async fn udp_is_refused_when_the_server_disables_it() {
    let addr = start_server(ServerConfig {
        udp: false,
        ..local_config()
    })
    .await;
    let mux = connect(addr, ClientConfig::default()).await.unwrap();
    assert!(matches!(mux.open_udp("127.0.0.1", 53).await, Err(Error::UdpNotSupported)));
}

#[tokio::test]
async fn password_auth() {
    let addr = start_server(ServerConfig {
        password_auth: Some(PasswordAuth {
            username: "user".into(),
            password: "hunter2".into(),
            required: true,
        }),
        ..local_config()
    })
    .await;
    let creds = |password: &str| ClientConfig {
        password: Some(PasswordCredentials {
            username: "user".into(),
            password: password.into(),
        }),
        ..ClientConfig::default()
    };

    assert!(connect(addr, creds("hunter2")).await.is_ok());
    assert!(matches!(
        connect(addr, creds("wrong")).await,
        Err(Error::Rejected(CloseReason::AuthFailedCredentials))
    ));
    assert!(matches!(
        connect(addr, ClientConfig::default()).await,
        Err(Error::MissingCredentials)
    ));
}

#[tokio::test]
async fn key_auth() {
    let allowed = SigningKey::from_bytes(&[5; 32]);
    let addr = start_server(ServerConfig {
        key_auth: Some(KeyAuth {
            allowed_keys: vec![allowed.verifying_key()],
            required: true,
        }),
        ..local_config()
    })
    .await;
    let creds = |signing_key: SigningKey| ClientConfig {
        key: Some(KeyCredentials {
            username: "user".into(),
            signing_key,
        }),
        ..ClientConfig::default()
    };

    assert!(connect(addr, creds(allowed.clone())).await.is_ok());
    assert!(matches!(
        connect(addr, creds(SigningKey::from_bytes(&[6; 32]))).await,
        Err(Error::Rejected(CloseReason::AuthFailedSignature))
    ));
}

#[tokio::test]
async fn username_longer_than_255_bytes_is_rejected_locally() {
    let addr = start_server(local_config()).await;
    let config = ClientConfig {
        password: Some(PasswordCredentials {
            username: "x".repeat(256),
            password: "p".into(),
        }),
        ..ClientConfig::default()
    };
    assert!(matches!(connect(addr, config).await, Err(Error::UsernameTooLong)));
}

#[tokio::test]
async fn closing_the_mux_ends_its_streams() {
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let mut stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    mux.close();

    let mut buf = [0u8; 8];
    let err = timeout(WAIT, stream.read(&mut buf)).await.unwrap().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(mux.is_closed());
    assert!(matches!(mux.open_tcp("127.0.0.1", port).await, Err(Error::MuxClosed)));
}

#[tokio::test]
async fn silent_clients_are_dropped_after_the_handshake_timeout() {
    let addr = start_server(ServerConfig {
        handshake_timeout: Duration::from_millis(200),
        ..local_config()
    })
    .await;
    let request = client::request(&format!("ws://{addr}/")).unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    // the server's INFO arrives, then nothing we send, then the connection ends
    let first = timeout(WAIT, ws.next()).await.unwrap().unwrap().unwrap();
    assert!(matches!(
        Frame::decode(&first.into_data()).unwrap().packet,
        Packet::Info { .. }
    ));
    let ended = timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "server kept a silent client around past the handshake timeout");
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn v1_clients_are_served_without_an_info_exchange() {
    let addr = start_server(ServerConfig {
        buffer_size: 3,
        ..local_config()
    })
    .await;
    let port = tcp_echo_server().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/")).await.unwrap();

    let first = timeout(WAIT, ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(
        Frame::decode(&first.into_data()).unwrap(),
        Frame::new(0, Packet::Continue { buffer_remaining: 3 })
    );

    let connect = Frame::new(
        1,
        Packet::Connect {
            stream_type: wisp_core::StreamType::Tcp,
            destination_port: port,
            destination_hostname: "127.0.0.1".into(),
        },
    );
    ws.send(Message::Binary(connect.encode().into())).await.unwrap();
    ws.send(Message::Binary(Frame::new(1, Packet::Data { payload: b"v1".to_vec() }).encode().into()))
        .await
        .unwrap();
    let message = timeout(WAIT, ws.next()).await.unwrap().unwrap().unwrap();
    let frame = Frame::decode(&message.into_data()).unwrap();
    // v1 has no stream open confirmation, so the first thing back is the echo
    assert_eq!(frame, Frame::new(1, Packet::Data { payload: b"v1".to_vec() }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn big_two_way_transfer_does_not_deadlock() {
    // more data in flight than the kernel socket buffers can hold, in both directions at once.
    // a proxy that waits on a write before it reads again freezes here.
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let data = pattern(64 * 1024 * 1024);
    let echoed = timeout(Duration::from_secs(60), echo_through(&mux, port, data.clone()))
        .await
        .expect("two way transfer froze");
    assert!(echoed == data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_big_streams_at_once_do_not_deadlock() {
    // several saturated streams share one websocket in both directions. if either side stops
    // reading the websocket while it waits to write to it, both sides end up waiting forever.
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let mux = mux.clone();
        tasks.push(tokio::spawn(async move {
            let data: Vec<u8> = pattern(16 * 1024 * 1024).into_iter().map(|b| b ^ i).collect();
            let echoed = timeout(Duration::from_secs(60), echo_through(&mux, port, data.clone()))
                .await
                .expect("concurrent transfer froze");
            assert!(echoed == data);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn silent_servers_time_out() {
    let (client_io, _server_io) = tokio::io::duplex(1024);
    let ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let config = ClientConfig {
        handshake_timeout: Duration::from_millis(100),
        ..ClientConfig::default()
    };
    let result = timeout(WAIT, ClientMux::new(ws, config)).await.unwrap();
    assert!(matches!(result, Err(Error::HandshakeTimeout)));
}

/// a client connected to a server that finished the handshake and then reads nothing, over a
/// pipe small enough to fill up right away
async fn stalled_pair() -> (ClientMux, WebSocketStream<tokio::io::DuplexStream>) {
    let (client_io, server_io) = tokio::io::duplex(1024);
    let client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
    let info = Packet::Info {
        version: WispVersion::V2,
        extensions: vec![wisp_core::ExtensionMeta::new(1, vec![])],
    };
    for packet in [info, Packet::Continue { buffer_remaining: 8 }] {
        server.send(Message::Binary(Frame::new(0, packet).encode().into())).await.unwrap();
    }
    let mux = ClientMux::new(client, ClientConfig::default()).await.unwrap();
    server.next().await.unwrap().unwrap(); // the client's INFO
    (mux, server)
}

/// writes until everything between the client and the stalled server is full
async fn fill_up(stream: &mut WispStream) -> usize {
    let mut sent = 0;
    while timeout(Duration::from_millis(100), stream.send_packet(&[0; 1024])).await.is_ok() {
        sent += 1;
    }
    sent
}

#[tokio::test]
async fn dropping_a_stream_does_not_close_it_ahead_of_its_data() {
    let (mux, mut server) = stalled_pair().await;
    let mut stream = mux.open_udp("example.com", 53).await.unwrap();
    let sent = fill_up(&mut stream).await;
    drop(stream);

    let mut received = 0;
    loop {
        let message = timeout(WAIT, server.next()).await.unwrap().unwrap().unwrap();
        match Frame::decode(&message.into_data()).unwrap().packet {
            Packet::Data { .. } => received += 1,
            Packet::Close { .. } => break,
            _ => {}
        }
    }
    assert_eq!(received, sent);
}

#[tokio::test]
async fn close_is_still_sent_when_it_has_to_wait_for_the_queue() {
    let (mux, mut server) = stalled_pair().await;
    let mut stream = mux.open_udp("example.com", 53).await.unwrap();
    let id = stream.stream_id();
    let mut other = mux.open_udp("example.com", 53).await.unwrap();
    fill_up(&mut other).await;

    let closing = tokio::spawn(async move {
        stream.close(CloseReason::Voluntary).await.unwrap();
        stream
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let close = Frame::new(id, Packet::Close { reason: CloseReason::Voluntary }).encode();
    timeout(WAIT, async {
        while server.next().await.unwrap().unwrap().into_data() != close {}
    })
    .await
    .expect("CLOSE was never sent");
    closing.await.unwrap();
}

#[tokio::test]
async fn abandoned_opens_do_not_leak_a_stream() {
    let (mux, _server) = stalled_pair().await;
    let mut stream = mux.open_udp("example.com", 53).await.unwrap();
    fill_up(&mut stream).await;
    let open = timeout(Duration::from_millis(50), mux.open_udp("example.com", 53)).await;
    assert!(open.is_err(), "there should have been no room for the CONNECT");
    assert_eq!(mux.stream_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn close_works_on_a_peer_that_stopped_reading() {
    let (mux, _server) = stalled_pair().await;
    let mut stream = mux.open_udp("example.com", 53).await.unwrap();
    fill_up(&mut stream).await;
    mux.close();
    timeout(Duration::from_secs(60), mux.closed()).await.expect("close never finished");
    assert!(mux.is_closed());
}

#[tokio::test]
async fn closing_the_mux_sends_what_was_already_written() {
    let mux = default_pair().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        received
    });
    let mut stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let data = pattern(2 * 1024 * 1024);
    stream.write_all(&data).await.unwrap();
    mux.close();
    timeout(WAIT, mux.closed()).await.unwrap();
    assert!(timeout(WAIT, received).await.unwrap().unwrap() == data);
}

#[tokio::test]
async fn reading_after_shutdown_is_eof() {
    let mux = default_pair().await;
    let port = tcp_echo_server().await;
    let mut stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut rest)).await.unwrap().unwrap();
    assert!(mux.open_tcp("127.0.0.1", port).await.is_ok());
}

#[tokio::test]
async fn unread_packets_keep_their_boundaries_after_a_failed_write() {
    let (mux, mut server) = stalled_pair().await;
    let mut stream = mux.open_udp("example.com", 53).await.unwrap();
    let id = stream.stream_id();
    for packet in [
        Packet::Data { payload: b"one".to_vec() },
        Packet::Data { payload: b"two".to_vec() },
        Packet::Close { reason: CloseReason::Voluntary },
    ] {
        server.send(Message::Binary(Frame::new(id, packet).encode().into())).await.unwrap();
    }
    while mux.stream_count() > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(stream.send_packet(b"late").await.is_err());
    assert_eq!(stream.recv_packet().await.unwrap().unwrap(), b"one");
    assert_eq!(stream.recv_packet().await.unwrap().unwrap(), b"two");
    assert!(stream.recv_packet().await.unwrap().is_none());
}

#[tokio::test]
async fn aborting_the_server_task_closes_upstream_sockets() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        server::accept(socket, Arc::new(local_config())).await
    });
    let mux = connect(addr, ClientConfig::default()).await.unwrap();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let _stream = mux.open_tcp("127.0.0.1", port).await.unwrap();
    let (mut socket, _) = upstream.accept().await.unwrap();

    serving.abort();
    let read = timeout(WAIT, socket.read(&mut [0u8; 8])).await.expect("upstream socket leaked");
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[test]
fn debug_output_hides_passwords() {
    let client = PasswordCredentials {
        username: "user".into(),
        password: "hunter2".into(),
    };
    let server = PasswordAuth {
        username: "user".into(),
        password: "hunter2".into(),
        required: true,
    };
    assert!(!format!("{client:?} {server:?}").contains("hunter2"));
}
