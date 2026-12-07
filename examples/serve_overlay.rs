//! Поднять узел, подключиться к пиру и ждать входящих сессий.
//!
//! ```text
//! cargo run --example serve_overlay -- <peer_uri> [seconds] [node_info_target_hex] [advertise_uri]
//! ```
//!
//! Если задан `node_info_target_hex`, пример сначала сам запрашивает
//! `node_info` у этого узла (это же создаёт с ним сессию), печатает
//! результат и продолжает работать. Удобно, чтобы проверить входящий
//! `getNodeInfo` со стороны другого узла.
//!
//! Если задан `advertise_uri`, узел включает `uu.autopeering`, слушает
//! этот адрес и публикует его в своём `node_info`.

use ed25519_dalek::VerifyingKey;
use std::{env, error::Error, time::Duration};
use tokio::time::sleep;
use uu_yggdrasil::{UuNodeInfo, Yggdrasil, YggdrasilConfig, config};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    uu_yggdrasil::init_tracing();
    let mut args = env::args().skip(1);
    let peer_uri = args
        .next()
        .ok_or("usage: peer_uri [seconds] [target_hex] [advertise_uri]")?;
    let seconds: u64 = args.next().map_or(Ok(1800), |value| value.parse())?;
    let target = args
        .next()
        .filter(|value| value != "-")
        .map(|value| parse_key(&value))
        .transpose()?;
    let advertise = args.next();

    let mut config = YggdrasilConfig::default();
    if let Some(uri) = &advertise {
        config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: vec![uri.clone()],
            include_peers: true,
        };
    }
    let node = Yggdrasil::new(config).await?;
    if let Some(uri) = &advertise {
        match node.listen_uri(uri).await {
            Ok(bound) => eprintln!("listener: {uri} -> {bound}"),
            Err(error) => eprintln!("listener: {uri} failed: {error}"),
        }
    }
    let peer = node.peer_uri(&peer_uri).await?;
    eprintln!(
        "peer:  {} via {} (origin {})",
        config::hex(peer.key.as_bytes()),
        peer.address,
        peer.origin
    );
    eprintln!(
        "local: {} key={}",
        node.address(),
        config::hex(node.public_key().as_bytes())
    );

    if let Some(target) = target {
        match node.node_info_for(target).await {
            Ok(info) => eprintln!("node_info {}: {info}", config::hex(target.as_bytes())),
            Err(error) => eprintln!(
                "node_info {} failed: {error}",
                config::hex(target.as_bytes())
            ),
        }
    }

    eprintln!("serving for {seconds}s...");
    sleep(Duration::from_secs(seconds)).await;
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
