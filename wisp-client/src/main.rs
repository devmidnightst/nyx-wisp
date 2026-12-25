mod cli;

use std::path::Path;
use std::sync::Arc;

use clap::Parser;
use ed25519_dalek::SigningKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use tokio::io::AsyncWriteExt;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::{ClientConfig as TlsConfig, RootCertStore};
use tokio_tungstenite::Connector;

use cli::Args;
use wisp_core::StreamType;
use wisp_tokio::client::{self, ClientConfig, ClientMux, KeyCredentials, PasswordCredentials};

#[tokio::main]
async fn main() {
    let code = match run(Args::parse()).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("nyx-client: {err}");
            1
        }
    };
    // returning would wait for tokio's stdin thread, which sits in a read that can't be cancelled
    // until the user presses enter
    std::process::exit(code)
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let (stream_type, host, port) = match (&args.tcp, &args.udp) {
        (Some(target), None) => {
            let (host, port) = parse_target(target)?;
            (StreamType::Tcp, host, port)
        }
        (None, Some(target)) => {
            let (host, port) = parse_target(target)?;
            (StreamType::Udp, host, port)
        }
        _ => return Err("exactly one of --tcp or --udp must be given".into()),
    };

    let config = client_config(&args)?;
    let connector = Connector::Rustls(Arc::new(tls_config(args.ca_cert.as_deref())?));
    let request = client::request(&args.url)?;
    let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
        request,
        Some(wisp_tokio::websocket_config()),
        false,
        Some(connector),
    ).await?;

    let mux = ClientMux::new(ws, config).await?;
    if let Some(motd) = &mux.info().motd {
        eprintln!("motd: {}", printable(motd));
    }

    let stream = mux.open(stream_type, host, port).await?;

    let (mut from_stream, mut to_stream) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    // wisp has no half-close, so stdin reaching EOF closes the whole stream
    let upload = async {
        match tokio::io::copy(&mut stdin, &mut to_stream).await {
            Ok(_) => {
                let _ = to_stream.shutdown().await;
            }
            // the stream was closed from the other end. what it sent before that is still being
            // printed, and the download reports the reason once it gets there
            Err(_) => std::future::pending().await,
        }
    };
    let result = tokio::select! {
        _ = upload => Ok(()),
        result = tokio::io::copy(&mut from_stream, &mut stdout) => result.map(drop),
    };
    let flushed = stdout.flush().await;
    mux.close();
    // the process must not exit before what was just written has been sent
    mux.closed().await;

    result.map_err(|err| format!("stream closed: {err}"))?;
    Ok(flushed?)
}

/// Text from the server with control characters escaped, so it can't mess with the terminal.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && c != '\n' && c != '\t' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn client_config(args: &Args) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let password = match (&args.username, &args.password) {
        (Some(username), Some(password)) => Some(PasswordCredentials {
            username: username.clone(),
            password: password.clone(),
        }),
        _ => None,
    };

    let key = match &args.key_auth_privkey {
        Some(hex_seed) => {
            let bytes = hex::decode(hex_seed)?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "--key-auth-privkey must be 32 bytes, hex encoded")?;
            Some(KeyCredentials {
                username: args.username.clone().unwrap_or_default(),
                signing_key: SigningKey::from_bytes(&seed),
            })
        }
        None => None,
    };

    Ok(ClientConfig {
        password,
        key,
        ..ClientConfig::default()
    })
}

/// Web PKI roots, plus `ca_cert` when given (for self-signed or private CAs).
#[allow(deprecated)] // ring lacks post-quantum key exchange, it is not broken
fn tls_config(ca_cert: Option<&Path>) -> Result<TlsConfig, Box<dyn std::error::Error>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_cert {
        let certs = CertificateDer::pem_file_iter(path)
            .map_err(|err| format!("reading {}: {err}", path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("parsing {}: {err}", path.display()))?;
        if certs.is_empty() {
            return Err(format!("{} contains no certificates", path.display()).into());
        }
        for cert in certs {
            roots.add(cert)?;
        }
    }
    Ok(TlsConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn parse_target(target: &str) -> Result<(String, u16), Box<dyn std::error::Error>> {
    let (host, port) = target.rsplit_once(':').ok_or("target must be in host:port form")?;
    let port: u16 = port.parse()?;
    // allow [::1]:80 style ipv6 targets, the brackets are not part of the hostname
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_splits_host_and_port() {
        assert_eq!(parse_target("example.com:80").unwrap(), ("example.com".to_string(), 80));
        assert_eq!(parse_target("[::1]:443").unwrap(), ("::1".to_string(), 443));
        assert_eq!(parse_target("::1:53").unwrap(), ("::1".to_string(), 53));
    }

    #[test]
    fn parse_target_rejects_bad_input() {
        assert!(parse_target("example.com").is_err());
        assert!(parse_target("example.com:http").is_err());
        assert!(parse_target("example.com:70000").is_err());
    }

    #[test]
    fn printable_escapes_terminal_control_sequences() {
        assert_eq!(printable("héllo\n\tthere"), "héllo\n\tthere");
        assert_eq!(printable("\u{1b}]0;x\u{7}\r"), "\\u{1b}]0;x\\u{7}\\r");
    }

    #[test]
    fn tls_config_rejects_a_missing_ca_file() {
        assert!(tls_config(Some(Path::new("/definitely/not/here.pem"))).is_err());
    }
}
