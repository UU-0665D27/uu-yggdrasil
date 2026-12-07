//! Отправить TCP-сообщение через yggdrasil-оверлей и ждать ответ.
//!
//! ```text
//! cargo run --example send_overlay -- <peer_uri> <target_hex> <port> [message] [wait_secs]
//! ```
//!
//! Пример подключается к публичному пиру, открывает in-app TCP-соединение
//! к целевому ключу через `Yggdrasil::tcp_connect_key` и печатает всё, что
//! придёт в ответ, пока удалённая сторона не закроет соединение или не
//! истечёт `wait_secs` (по умолчанию 180 секунд).
//!
//! Path-lookup запускается внутри `tcp_connect_key`: первый SYN ставится
//! в очередь pathfinder'а и уходит, как только маршрут до ключа найден.

use ed25519_dalek::VerifyingKey;
use std::{env, error::Error, io::Write as _, net::Ipv6Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time::{Instant, sleep, timeout},
};
use uu_yggdrasil::{Yggdrasil, YggdrasilConfig, address::addr_for_key, config};

const CONNECT_ATTEMPTS: u32 = 3;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    uu_yggdrasil::init_tracing();
    let mut args = env::args().skip(1);
    let peer_uri = args
        .next()
        .ok_or("usage: peer_uri target_hex port [message] [wait_secs]")?;
    let target_hex = args.next().ok_or("missing target key")?;
    let port: u16 = args.next().ok_or("missing target port")?.parse()?;
    let message = args
        .next()
        .unwrap_or_else(|| "hello from uu-yggdrasil (Rust port)".to_owned());
    let wait_secs: u64 = args.next().map_or(Ok(180), |value| value.parse())?;

    let target = parse_key(&target_hex)?;
    let target_ip = Ipv6Addr::from(addr_for_key(target.as_bytes()));

    let node = Yggdrasil::new(YggdrasilConfig::default()).await?;
    eprintln!(
        "local:  {} ({})",
        node.address(),
        config::hex(node.public_key().as_bytes())
    );
    eprintln!("target: {target_ip}:{port} ({target_hex})");

    let peer = node.peer_uri(&peer_uri).await?;
    eprintln!(
        "peer:   {} via {} (origin {})",
        config::hex(peer.key.as_bytes()),
        peer.address,
        peer.origin
    );

    // `tcp_connect_key` сам инициирует path-lookup. Первая попытка может
    // истечь, пока маршрут ещё ищется, поэтому даём несколько попыток.
    let mut attempts = 0;
    let mut stream = loop {
        attempts += 1;
        match node.tcp_connect_key(target, port).await {
            Ok(stream) => break stream,
            Err(error) if attempts < CONNECT_ATTEMPTS => {
                eprintln!("connect attempt {attempts} failed: {error}; retrying");
                sleep(Duration::from_secs(1)).await;
            }
            Err(error) => return Err(error.into()),
        }
    };
    eprintln!("path:   connected after {attempts} attempt(s)");

    stream.write_all(message.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    eprintln!("sent:   {message}");
    eprintln!("waiting up to {wait_secs}s for a reply...");

    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            eprintln!("wait:   timeout");
            break;
        }
        match timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                eprintln!("wait:   remote closed");
                break;
            }
            Ok(Ok(count)) => {
                print!("{}", String::from_utf8_lossy(&buf[..count]));
                let _ = std::io::stdout().flush();
            }
            Ok(Err(error)) => {
                eprintln!("wait:   read error: {error}");
                break;
            }
            Err(_) => {
                eprintln!("wait:   timeout");
                break;
            }
        }
    }

    node.close();
    Ok(())
}

fn parse_key(value: &str) -> Result<VerifyingKey, Box<dyn Error>> {
    let value = value.trim();
    if value.len() != 64 {
        return Err("target key must be 64 hex characters".into());
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| "target key is not valid hex")?;
    }
    Ok(VerifyingKey::from_bytes(&bytes)?)
}
