//! end to end tests that run the real nyx-server binary and talk wisp to it over a websocket

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use wisp_core::extension::{extension_id, KeyAuthClient, KeyAuthServer, PasswordAuthClient, SIGNATURE_ALGORITHM_ED25519};
use wisp_core::{CloseReason, ExtensionMeta, Frame, Packet, StreamType, WispVersion};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const WAIT: Duration = Duration::from_secs(5);

struct Server {
    child: Child,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// starts a server that may reach the test servers on loopback
async fn start_server(args: &[&str]) -> Server {
    start_strict_server(&[&["--allow-private"], args].concat()).await
}

async fn start_strict_server(args: &[&str]) -> Server {
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nyx-server"))
        .arg("--bind")
        .arg(addr.to_string())
        .args(args)
        .stdout(Stdio::null())
        .spawn()
        .expect("failed to start nyx-server");
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return Server { child, addr };
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("nyx-server never started listening on {addr}");
}

async fn ws_connect(server: &Server, subprotocol: Option<&'static str>) -> Ws {
    let mut request = format!("ws://{}/", server.addr).into_client_request().unwrap();
    if let Some(subprotocol) = subprotocol {
        request
            .headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static(subprotocol));
    }
    let (ws, _) = timeout(WAIT, tokio_tungstenite::connect_async(request))
        .await
        .expect("websocket connect timed out")
        .expect("websocket connect failed");
    ws
}

async fn send(ws: &mut Ws, stream_id: u32, packet: Packet) {
    ws.send(Message::Binary(Frame::new(stream_id, packet).encode().into()))
        .await
        .unwrap();
}

async fn recv(ws: &mut Ws) -> Option<Frame> {
    loop {
        match timeout(WAIT, ws.next()).await.expect("timed out waiting for a frame") {
            Some(Ok(Message::Binary(bytes))) => return Some(Frame::decode(&bytes).unwrap()),
            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return None,
            Some(Ok(_)) => continue,
        }
    }
}

async fn recv_for(ws: &mut Ws, stream_id: u32) -> Packet {
    loop {
        let frame = recv(ws).await.expect("connection closed");
        if frame.stream_id == stream_id {
            return frame.packet;
        }
    }
}

async fn recv_server_info(ws: &mut Ws) -> Vec<ExtensionMeta> {
    let frame = recv(ws).await.expect("no server INFO");
    assert_eq!(frame.stream_id, 0);
    match frame.packet {
        Packet::Info { version, extensions } => {
            assert_eq!(version.major, 2);
            extensions
        }
        other => panic!("expected INFO, got {other:?}"),
    }
}

async fn send_client_info(ws: &mut Ws, extensions: Vec<ExtensionMeta>) {
    send(
        ws,
        0,
        Packet::Info {
            version: WispVersion::V2,
            extensions,
        },
    )
    .await;
}

/// runs the v2 handshake with the given client extensions and returns the server's reply on stream 0
async fn handshake(ws: &mut Ws, extensions: Vec<ExtensionMeta>) -> Packet {
    recv_server_info(ws).await;
    send_client_info(ws, extensions).await;
    let frame = recv(ws).await.expect("no handshake reply");
    assert_eq!(frame.stream_id, 0);
    frame.packet
}

async fn established(server: &Server) -> (Ws, u32) {
    let mut ws = ws_connect(server, Some("wisp-v2")).await;
    match handshake(&mut ws, vec![ExtensionMeta::new(extension_id::UDP, vec![])]).await {
        Packet::Continue { buffer_remaining } => (ws, buffer_remaining),
        other => panic!("handshake failed: {other:?}"),
    }
}

fn connect(stream_type: StreamType, addr: &str, port: u16) -> Packet {
    Packet::Connect {
        stream_type,
        destination_port: port,
        destination_hostname: addr.to_string(),
    }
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
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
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
    // bind then drop so nothing is listening there
    free_port()
}

#[tokio::test]
async fn server_echoes_requested_subprotocol() {
    let server = start_server(&[]).await;
    let mut request = format!("ws://{}/", server.addr).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("wisp-v2, other"));
    let (_, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(
        response.headers().get("sec-websocket-protocol").unwrap(),
        "wisp-v2"
    );
}

#[tokio::test]
async fn v2_handshake_sends_info_then_continue_with_buffer_size() {
    let server = start_server(&["--buffer-size", "7", "--motd", "hi there"]).await;
    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    let extensions = recv_server_info(&mut ws).await;
    assert!(extensions.iter().any(|ext| ext.id == extension_id::UDP));
    let motd = extensions
        .iter()
        .find(|ext| ext.id == extension_id::MOTD)
        .expect("motd extension missing");
    assert_eq!(motd.data, b"hi there");

    send_client_info(&mut ws, vec![]).await;
    let frame = recv(&mut ws).await.unwrap();
    assert_eq!(frame, Frame::new(0, Packet::Continue { buffer_remaining: 7 }));
}

#[tokio::test]
async fn v1_client_without_subprotocol_gets_continue_and_can_proxy() {
    let server = start_server(&["--buffer-size", "9"]).await;
    let echo = tcp_echo_server().await;
    let mut ws = ws_connect(&server, None).await;
    let frame = recv(&mut ws).await.unwrap();
    assert_eq!(frame, Frame::new(0, Packet::Continue { buffer_remaining: 9 }));

    send(&mut ws, 5, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 5, Packet::Data { payload: b"v1".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 5).await, Packet::Data { payload: b"v1".to_vec() });
}

#[tokio::test]
async fn tcp_stream_echoes_data_sent_before_connect_finishes() {
    let server = start_server(&["--buffer-size", "4"]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;

    // CONNECT and DATA go out back to back, without waiting for anything from the server
    send(&mut ws, 7, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    let mut sent = Vec::new();
    for i in 0..3u8 {
        let chunk = vec![b'a' + i; 500];
        sent.extend_from_slice(&chunk);
        send(&mut ws, 7, Packet::Data { payload: chunk }).await;
    }

    let mut got = Vec::new();
    while got.len() < sent.len() {
        match recv_for(&mut ws, 7).await {
            Packet::Data { payload } => got.extend_from_slice(&payload),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(got, sent);
}

#[tokio::test]
async fn continue_is_sent_after_a_full_window() {
    let server = start_server(&["--buffer-size", "3"]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, window) = established(&server).await;
    assert_eq!(window, 3);

    send(&mut ws, 1, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    for _ in 0..window {
        send(&mut ws, 1, Packet::Data { payload: b"x".to_vec() }).await;
    }

    let mut echoed = 0;
    let mut continues = Vec::new();
    while echoed < window as usize || continues.is_empty() {
        match recv_for(&mut ws, 1).await {
            Packet::Data { payload } => echoed += payload.len(),
            Packet::Continue { buffer_remaining } => continues.push(buffer_remaining),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(continues, vec![3]);
}

#[tokio::test]
async fn slow_connect_does_not_stall_other_streams() {
    let server = start_server(&[]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;

    // 10.255.255.1 is a non routable address, so this connect hangs until the server times it out
    send(&mut ws, 1, connect(StreamType::Tcp, "10.255.255.1", 80)).await;
    send(&mut ws, 2, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 2, Packet::Data { payload: b"quick".to_vec() }).await;

    let reply = timeout(Duration::from_secs(2), recv_for(&mut ws, 2))
        .await
        .expect("stream 2 was stalled behind stream 1's connect");
    assert_eq!(reply, Packet::Data { payload: b"quick".to_vec() });
}

#[tokio::test]
async fn stream_ids_can_be_reused_after_close() {
    let server = start_server(&[]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;

    send(&mut ws, 9, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 9, Packet::Data { payload: b"first".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 9).await, Packet::Data { payload: b"first".to_vec() });

    send(&mut ws, 9, Packet::Close { reason: CloseReason::Voluntary }).await;
    send(&mut ws, 9, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 9, Packet::Data { payload: b"again".to_vec() }).await;

    // the server must not echo a CLOSE for the old stream or tear down the new one
    assert_eq!(recv_for(&mut ws, 9).await, Packet::Data { payload: b"again".to_vec() });
}

#[tokio::test]
async fn refused_connect_reports_connection_refused() {
    let server = start_server(&[]).await;
    let (mut ws, _) = established(&server).await;
    send(&mut ws, 3, connect(StreamType::Tcp, "127.0.0.1", closed_port())).await;
    assert_eq!(
        recv_for(&mut ws, 3).await,
        Packet::Close { reason: CloseReason::ConnectionRefused }
    );
}

#[tokio::test]
async fn invalid_destination_reports_invalid_info() {
    let server = start_server(&[]).await;
    let (mut ws, _) = established(&server).await;

    send(&mut ws, 4, connect(StreamType::Tcp, "", 80)).await;
    assert_eq!(recv_for(&mut ws, 4).await, Packet::Close { reason: CloseReason::InvalidInfo });

    send(&mut ws, 5, connect(StreamType::Tcp, "127.0.0.1", 0)).await;
    assert_eq!(recv_for(&mut ws, 5).await, Packet::Close { reason: CloseReason::InvalidInfo });
}

#[tokio::test]
async fn unresolvable_host_reports_host_unreachable() {
    let server = start_server(&[]).await;
    let (mut ws, _) = established(&server).await;
    send(&mut ws, 6, connect(StreamType::Tcp, "does-not-exist.invalid", 80)).await;
    assert_eq!(
        recv_for(&mut ws, 6).await,
        Packet::Close { reason: CloseReason::HostUnreachable }
    );
}

#[tokio::test]
async fn upstream_eof_reports_voluntary_close() {
    let server = start_server(&[]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
    });

    let (mut ws, _) = established(&server).await;
    send(&mut ws, 8, connect(StreamType::Tcp, "127.0.0.1", port)).await;
    assert_eq!(recv_for(&mut ws, 8).await, Packet::Close { reason: CloseReason::Voluntary });
}

#[tokio::test]
async fn overrunning_the_window_gets_throttled() {
    let server = start_server(&["--buffer-size", "1"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // accept but never read, so writes back up once the kernel buffers fill
    tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let (mut ws, _) = established(&server).await;
    send(&mut ws, 2, connect(StreamType::Tcp, "127.0.0.1", port)).await;
    let big = vec![0u8; 1024 * 1024];
    let mut throttled = false;
    for _ in 0..64 {
        send(&mut ws, 2, Packet::Data { payload: big.clone() }).await;
    }
    while let Some(frame) = timeout(WAIT, recv(&mut ws)).await.ok().flatten() {
        if frame == Frame::new(2, Packet::Close { reason: CloseReason::Throttled }) {
            throttled = true;
            break;
        }
    }
    assert!(throttled, "a client ignoring CONTINUE should be closed with 0x49");
}

#[tokio::test]
async fn udp_stream_echoes_datagrams() {
    let server = start_server(&[]).await;
    let echo = udp_echo_server().await;
    let (mut ws, _) = established(&server).await;
    send(&mut ws, 11, connect(StreamType::Udp, "127.0.0.1", echo)).await;
    send(&mut ws, 11, Packet::Data { payload: b"dgram".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 11).await, Packet::Data { payload: b"dgram".to_vec() });
}

#[tokio::test]
async fn frames_on_unknown_streams_are_ignored() {
    let server = start_server(&[]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;

    send(&mut ws, 40, Packet::Data { payload: b"nobody home".to_vec() }).await;
    send(&mut ws, 41, Packet::Close { reason: CloseReason::Voluntary }).await;
    ws.send(Message::Binary(vec![0xff, 1, 2].into())).await.unwrap();

    // the connection must still work afterwards
    send(&mut ws, 42, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 42, Packet::Data { payload: b"alive".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 42).await, Packet::Data { payload: b"alive".to_vec() });
}

#[tokio::test]
async fn upstream_socket_closes_when_websocket_drops() {
    let server = start_server(&[]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (mut ws, _) = established(&server).await;
    send(&mut ws, 1, connect(StreamType::Tcp, "127.0.0.1", port)).await;
    let (mut upstream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();

    drop(ws);

    let mut buf = [0u8; 16];
    let read = timeout(WAIT, upstream.read(&mut buf))
        .await
        .expect("upstream socket was left open after the websocket went away");
    assert!(matches!(read, Ok(0) | Err(_)));
}

// auth

fn password_ext(username: &str, password: &str) -> ExtensionMeta {
    ExtensionMeta::new(
        extension_id::PASSWORD_AUTH,
        PasswordAuthClient {
            username: username.to_string(),
            password: password.to_string(),
        }
        .encode().unwrap(),
    )
}

fn key_ext(signing_key: &SigningKey, challenge: &[u8]) -> ExtensionMeta {
    let mut public_key_hash = [0u8; 32];
    public_key_hash.copy_from_slice(&Sha256::digest(signing_key.verifying_key().as_bytes()));
    ExtensionMeta::new(
        extension_id::KEY_AUTH,
        KeyAuthClient {
            username: String::new(),
            selected_algorithm: SIGNATURE_ALGORITHM_ED25519,
            public_key_hash,
            signature: signing_key.sign(challenge).to_bytes().to_vec(),
        }
        .encode().unwrap(),
    )
}

fn test_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pubkey_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().as_bytes())
}

async fn key_auth_handshake(ws: &mut Ws, key: &SigningKey, mut extra: Vec<ExtensionMeta>) -> Packet {
    let extensions = recv_server_info(ws).await;
    let meta = extensions
        .iter()
        .find(|ext| ext.id == extension_id::KEY_AUTH)
        .expect("server did not offer key auth");
    let server_msg = KeyAuthServer::decode(&meta.data).unwrap();
    assert_eq!(server_msg.supported_algorithms & SIGNATURE_ALGORITHM_ED25519, SIGNATURE_ALGORITHM_ED25519);
    extra.push(key_ext(key, &server_msg.challenge));
    send_client_info(ws, extra).await;
    recv(ws).await.expect("no handshake reply").packet
}

#[tokio::test]
async fn password_auth_accepts_and_rejects() {
    let server = start_server(&["--username", "user", "--password", "hunter2"]).await;

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert!(matches!(
        handshake(&mut ws, vec![password_ext("user", "hunter2")]).await,
        Packet::Continue { .. }
    ));

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert_eq!(
        handshake(&mut ws, vec![password_ext("user", "wrong")]).await,
        Packet::Close { reason: CloseReason::AuthFailedCredentials }
    );

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert_eq!(
        handshake(&mut ws, vec![]).await,
        Packet::Close { reason: CloseReason::AuthRequired }
    );
}

#[tokio::test]
async fn optional_password_auth_allows_anonymous_but_not_wrong_creds() {
    let server = start_server(&["--username", "user", "--password", "hunter2", "--password-optional"]).await;

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert!(matches!(handshake(&mut ws, vec![]).await, Packet::Continue { .. }));

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert_eq!(
        handshake(&mut ws, vec![password_ext("user", "nope")]).await,
        Packet::Close { reason: CloseReason::AuthFailedCredentials }
    );
}

#[tokio::test]
async fn key_auth_accepts_allowed_key_and_rejects_others() {
    let allowed = test_key(0x11);
    let server = start_server(&["--key-auth-pubkey", &pubkey_hex(&allowed)]).await;

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert!(matches!(
        key_auth_handshake(&mut ws, &allowed, vec![]).await,
        Packet::Continue { .. }
    ));

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert_eq!(
        key_auth_handshake(&mut ws, &test_key(0x22), vec![]).await,
        Packet::Close { reason: CloseReason::AuthFailedSignature }
    );
}

#[tokio::test]
async fn either_auth_method_is_enough_when_both_are_required() {
    let key = test_key(0x33);
    let pubkey = pubkey_hex(&key);
    let args = ["--username", "user", "--password", "pw", "--key-auth-pubkey", &pubkey];
    let server = start_server(&args).await;

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert!(matches!(
        key_auth_handshake(&mut ws, &key, vec![]).await,
        Packet::Continue { .. }
    ));

    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert!(matches!(
        handshake(&mut ws, vec![password_ext("user", "pw")]).await,
        Packet::Continue { .. }
    ));

    // a wrong password still fails even alongside a valid key
    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    assert_eq!(
        key_auth_handshake(&mut ws, &key, vec![password_ext("user", "bad")]).await,
        Packet::Close { reason: CloseReason::AuthFailedCredentials }
    );
}

#[tokio::test]
async fn v1_is_refused_when_auth_is_required() {
    let server = start_server(&["--username", "user", "--password", "pw"]).await;
    let mut ws = ws_connect(&server, None).await;
    assert_eq!(recv(&mut ws).await, None);
}

#[tokio::test]
// try_wait returning Some already reaps the child, clippy can't see that
#[allow(clippy::zombie_processes)]
async fn zero_buffer_size_is_rejected_at_startup() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nyx-server"))
        .args(["--bind", &format!("127.0.0.1:{}", free_port()), "--buffer-size", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("nyx-server started with --buffer-size 0 instead of refusing it");
}

// stream open confirmation

fn confirmation_ext() -> ExtensionMeta {
    ExtensionMeta::new(extension_id::STREAM_OPEN_CONFIRMATION, vec![])
}

async fn established_with(server: &Server, extensions: Vec<ExtensionMeta>) -> (Ws, u32) {
    let mut ws = ws_connect(server, Some("wisp-v2")).await;
    match handshake(&mut ws, extensions).await {
        Packet::Continue { buffer_remaining } => (ws, buffer_remaining),
        other => panic!("handshake failed: {other:?}"),
    }
}

#[tokio::test]
async fn server_advertises_stream_confirmation_by_default() {
    let server = start_server(&[]).await;
    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    let extensions = recv_server_info(&mut ws).await;
    assert!(extensions
        .iter()
        .any(|ext| ext.id == extension_id::STREAM_OPEN_CONFIRMATION));

    let server = start_server(&["--no-stream-confirmation", "--no-udp"]).await;
    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    let extensions = recv_server_info(&mut ws).await;
    assert!(extensions.is_empty(), "{extensions:?}");
}

#[tokio::test]
async fn confirmation_continue_arrives_before_any_data() {
    let server = start_server(&["--buffer-size", "4"]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, window) = established_with(&server, vec![confirmation_ext()]).await;
    assert_eq!(window, 4);

    send(&mut ws, 3, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    match recv_for(&mut ws, 3).await {
        Packet::Continue { buffer_remaining } => assert_eq!(buffer_remaining, 4),
        other => panic!("expected the confirmation CONTINUE, got {other:?}"),
    }
    send(&mut ws, 3, Packet::Data { payload: b"confirmed".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 3).await, Packet::Data { payload: b"confirmed".to_vec() });
}

#[tokio::test]
async fn confirmation_window_accounts_for_early_data() {
    let server = start_server(&["--buffer-size", "4"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (mut ws, _) = established_with(&server, vec![confirmation_ext()]).await;

    // three packets go out before the upstream connect can finish, because nothing accepts yet
    send(&mut ws, 5, connect(StreamType::Tcp, "127.0.0.1", port)).await;
    for _ in 0..3 {
        send(&mut ws, 5, Packet::Data { payload: b"early".to_vec() }).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut upstream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();

    match recv_for(&mut ws, 5).await {
        Packet::Continue { buffer_remaining } => {
            assert!(buffer_remaining <= 4, "window {buffer_remaining} is bigger than the buffer");
            assert!(buffer_remaining >= 1, "queued packets should not use up the whole window");
        }
        other => panic!("expected the confirmation CONTINUE, got {other:?}"),
    }

    let mut received = vec![0u8; 15];
    timeout(WAIT, upstream.read_exact(&mut received)).await.unwrap().unwrap();
    assert_eq!(received, b"earlyearlyearly");
}

#[tokio::test]
async fn failed_connect_gets_close_and_no_confirmation() {
    let server = start_server(&[]).await;
    let (mut ws, _) = established_with(&server, vec![confirmation_ext()]).await;
    send(&mut ws, 7, connect(StreamType::Tcp, "127.0.0.1", closed_port())).await;
    assert_eq!(
        recv_for(&mut ws, 7).await,
        Packet::Close { reason: CloseReason::ConnectionRefused }
    );
}

#[tokio::test]
async fn udp_streams_never_get_a_confirmation_continue() {
    let server = start_server(&[]).await;
    let echo = udp_echo_server().await;
    let (mut ws, _) = established_with(&server, vec![ExtensionMeta::new(extension_id::UDP, vec![]), confirmation_ext()]).await;
    send(&mut ws, 9, connect(StreamType::Udp, "127.0.0.1", echo)).await;
    send(&mut ws, 9, Packet::Data { payload: b"dgram".to_vec() }).await;
    // the spec forbids CONTINUE on udp streams, so the echo must be the first thing back
    assert_eq!(recv_for(&mut ws, 9).await, Packet::Data { payload: b"dgram".to_vec() });
}

#[tokio::test]
async fn no_udp_flag_refuses_udp_streams() {
    let server = start_server(&["--no-udp"]).await;
    let echo = udp_echo_server().await;
    let (mut ws, _) = established(&server).await;
    send(&mut ws, 2, connect(StreamType::Udp, "127.0.0.1", echo)).await;
    assert_eq!(recv_for(&mut ws, 2).await, Packet::Close { reason: CloseReason::InvalidInfo });
}

#[tokio::test]
async fn handshake_timeout_drops_silent_clients() {
    let server = start_server(&["--handshake-timeout", "1"]).await;
    let mut ws = ws_connect(&server, Some("wisp-v2")).await;
    recv_server_info(&mut ws).await;
    // never send INFO; the server gives up after a second
    let closed = timeout(Duration::from_secs(4), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the server kept waiting for a client that never sent INFO");
}

// tls

struct TlsFiles {
    dir: std::path::PathBuf,
    cert_pem: String,
}

impl TlsFiles {
    fn generate() -> TlsFiles {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("nyx-tls-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_pem = cert.cert.pem();
        std::fs::write(dir.join("cert.pem"), &cert_pem).unwrap();
        std::fs::write(dir.join("key.pem"), cert.key_pair.serialize_pem()).unwrap();
        TlsFiles { dir, cert_pem }
    }

    fn cert(&self) -> String {
        self.dir.join("cert.pem").display().to_string()
    }

    fn key(&self) -> String {
        self.dir.join("key.pem").display().to_string()
    }

    #[allow(deprecated)]
    fn connector(&self) -> tokio_tungstenite::Connector {
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::CertificateDer;
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.cert_pem.as_bytes()).unwrap())
            .unwrap();
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(config))
    }
}

impl Drop for TlsFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn tls_server_speaks_wisp_over_wss() {
    let files = TlsFiles::generate();
    let server = start_server(&["--tls-cert", &files.cert(), "--tls-key", &files.key()]).await;
    let echo = tcp_echo_server().await;

    let mut request = format!("wss://localhost:{}/", server.addr.port())
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("wisp-v2"));
    let (mut ws, _) = timeout(
        WAIT,
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(files.connector())),
    )
    .await
    .unwrap()
    .unwrap();

    assert!(matches!(handshake(&mut ws, vec![]).await, Packet::Continue { .. }));
    send(&mut ws, 1, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 1, Packet::Data { payload: b"encrypted".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 1).await, Packet::Data { payload: b"encrypted".to_vec() });
}

#[tokio::test]
async fn tls_server_rejects_plain_websockets() {
    let files = TlsFiles::generate();
    let server = start_server(&["--tls-cert", &files.cert(), "--tls-key", &files.key()]).await;
    let request = format!("ws://{}/", server.addr).into_client_request().unwrap();
    let result = timeout(WAIT, tokio_tungstenite::connect_async(request)).await.unwrap();
    assert!(result.is_err());
}

#[tokio::test]
async fn tls_flags_must_be_given_together() {
    let files = TlsFiles::generate();
    let status = Command::new(env!("CARGO_BIN_EXE_nyx-server"))
        .args(["--tls-cert", &files.cert()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}

#[tokio::test]
async fn bad_tls_files_are_rejected_at_startup() {
    let files = TlsFiles::generate();
    // the certificate is not a valid key
    let status = Command::new(env!("CARGO_BIN_EXE_nyx-server"))
        .args(["--bind", &format!("127.0.0.1:{}", free_port())])
        .args(["--tls-cert", &files.cert(), "--tls-key", &files.cert()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}

// limits and hardening

/// a plain TCP connection that never sends anything has to be dropped by the server
async fn assert_silent_socket_is_dropped(server: &Server) {
    let mut socket = TcpStream::connect(server.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = timeout(Duration::from_secs(4), socket.read(&mut buf))
        .await
        .expect("the server kept a silent socket open");
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn silent_sockets_are_dropped_before_the_upgrade() {
    let server = start_server(&["--handshake-timeout", "1"]).await;
    assert_silent_socket_is_dropped(&server).await;
}

#[tokio::test]
async fn silent_sockets_are_dropped_before_the_tls_handshake() {
    let files = TlsFiles::generate();
    let args = ["--handshake-timeout", "1", "--tls-cert", &files.cert(), "--tls-key", &files.key()];
    let server = start_server(&args).await;
    assert_silent_socket_is_dropped(&server).await;
}

#[tokio::test]
async fn private_destinations_are_blocked_by_default() {
    let server = start_strict_server(&[]).await;
    let port = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;
    let targets = ["127.0.0.1", "localhost", "0.0.0.0", "::1", "::ffff:127.0.0.1", "169.254.169.254"];
    for (id, target) in (1..).zip(targets) {
        for stream_type in [StreamType::Tcp, StreamType::Udp] {
            send(&mut ws, id, connect(stream_type, target, port)).await;
            assert_eq!(
                recv_for(&mut ws, id).await,
                Packet::Close { reason: CloseReason::Blocked },
                "{target} {stream_type:?}"
            );
        }
    }
}

#[tokio::test]
async fn malformed_connects_get_an_answer() {
    let server = start_server(&[]).await;
    let (mut ws, _) = established(&server).await;
    // an unknown stream type, a hostname that is not utf-8, and one that is far too long
    let mut too_long = vec![1, 3, 0, 0, 0, 1, 80, 0];
    too_long.extend([b'a'; 300]);
    for (id, bytes) in [
        (1, vec![1, 1, 0, 0, 0, 9, 80, 0, b'x']),
        (2, vec![1, 2, 0, 0, 0, 1, 80, 0, 0xff]),
        (3, too_long),
    ] {
        ws.send(Message::Binary(bytes.into())).await.unwrap();
        assert_eq!(recv_for(&mut ws, id).await, Packet::Close { reason: CloseReason::InvalidInfo });
    }
}

#[tokio::test]
async fn streams_over_the_limit_are_throttled_until_one_closes() {
    let server = start_server(&["--max-streams", "2"]).await;
    let echo = tcp_echo_server().await;
    let (mut ws, _) = established(&server).await;
    for id in [1, 2] {
        send(&mut ws, id, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
        send(&mut ws, id, Packet::Data { payload: b"x".to_vec() }).await;
        assert_eq!(recv_for(&mut ws, id).await, Packet::Data { payload: b"x".to_vec() });
    }
    send(&mut ws, 3, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    assert_eq!(recv_for(&mut ws, 3).await, Packet::Close { reason: CloseReason::Throttled });

    send(&mut ws, 1, Packet::Close { reason: CloseReason::Voluntary }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    send(&mut ws, 4, connect(StreamType::Tcp, "127.0.0.1", echo)).await;
    send(&mut ws, 4, Packet::Data { payload: b"y".to_vec() }).await;
    assert_eq!(recv_for(&mut ws, 4).await, Packet::Data { payload: b"y".to_vec() });
}

#[tokio::test]
async fn too_much_buffered_data_gets_throttled_within_the_window() {
    let server = start_server(&["--max-buffered", "1"]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (mut ws, _) = established(&server).await;
    send(&mut ws, 1, connect(StreamType::Tcp, "127.0.0.1", port)).await;
    // accepted but never read. 64 packets are well within the window, but far more than 1 MiB
    let (_upstream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    for _ in 0..64 {
        send(&mut ws, 1, Packet::Data { payload: vec![0; 1 << 20] }).await;
    }
    assert_eq!(recv_for(&mut ws, 1).await, Packet::Close { reason: CloseReason::Throttled });
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn running_out_of_file_descriptors_does_not_stop_the_server() {
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let child = Command::new("sh")
        .args(["-c", "ulimit -n 24; exec \"$0\" --bind \"$1\""])
        .args([env!("CARGO_BIN_EXE_nyx-server"), &addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server { child, addr };
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut sockets = Vec::new();
    for _ in 0..40 {
        sockets.push(TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(server.child.try_wait().unwrap().is_none(), "the server exited");
    drop(sockets);
    established(&server).await;
}
