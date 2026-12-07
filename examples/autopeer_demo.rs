//! Демонстрация autopeering: два узла + локальный uu-rendezvous.
//!
//! ```text
//! cargo run --example autopeer_demo -- [public_peer_uri] [seconds]
//! ```
//!
//! `A` и `B` подключаются к публичному пиру. `A` дополнительно подключается
//! к локальному узлу `R`, который публикует в `uu.autopeering` адрес `B`.
//! Фоновый autopeering у `A` читает `node_info` у `R` и сам подключается к `B`.
//!
//! `R` нужен потому, что публичный Go-пир раздел `uu` не публикует:
//! без источника адресов двум узлам неоткуда узнать друг о друге.

use ed25519_dalek::VerifyingKey;
use std::{
    env,
    error::Error,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::time::sleep;
use uu_yggdrasil::{NodeInfoConfig, PeerOrigin, UuNodeInfo, Yggdrasil, YggdrasilConfig, config};

const RENDEZVOUS_PORT: u16 = 18001;
const A_PORT: u16 = 18002;
const B_PORT: u16 = 18003;
const AUTOPEER_INTERVAL: Duration = Duration::from_secs(2);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    uu_yggdrasil::init_tracing();
    let mut args = env::args().skip(1);
    let public_peer = args
        .next()
        .unwrap_or_else(|| "tcp://37.186.113.100:1514".to_owned());
    let seconds: u64 = args.next().map_or(Ok(900), |value| value.parse())?;

    // B — цель autopeering. Свой uu-список пуст: его читают другие.
    let (b, b_addr) = spawn_node(B_PORT, uu_node_info(Vec::new())).await?;
    let b_uri = uri(&b, b_addr);
    // A — узел, который должен найти B через autopeering.
    let (a, a_addr) = spawn_node(A_PORT, uu_node_info(Vec::new())).await?;
    // R — локальный uu-rendezvous. Публикует адрес B.
    let (r, r_addr) = spawn_node(RENDEZVOUS_PORT, uu_node_info(vec![b_uri])).await?;
    let r_uri = uri(&r, r_addr);

    // Оба тестовых узла — к публичному пиру.
    for (name, node) in [("A", &a), ("B", &b)] {
        log_peer(name, node, &public_peer, "public peer").await?;
    }
    // A -> R: bootstrap для чтения uu-списка.
    log_peer("A", &a, &r_uri, "rendezvous").await?;

    eprintln!(
        "A: key={} addr={a_addr}",
        config::hex(a.public_key().as_bytes())
    );
    eprintln!(
        "B: key={} addr={b_addr}",
        config::hex(b.public_key().as_bytes())
    );
    eprintln!(
        "R: key={} addr={r_addr}",
        config::hex(r.public_key().as_bytes())
    );

    if !wait_for_autopeer(&a, &b, seconds).await {
        eprintln!("A: autopeering link to B was not established");
    }
    a.close();
    b.close();
    r.close();
    Ok(())
}

async fn spawn_node(port: u16, uu: UuNodeInfo) -> Result<(Yggdrasil, SocketAddr), Box<dyn Error>> {
    let config = YggdrasilConfig {
        autopeer_interval: Some(AUTOPEER_INTERVAL),
        node_info: NodeInfoConfig {
            uu,
            ..NodeInfoConfig::default()
        },
        ..YggdrasilConfig::default()
    };
    let node = Yggdrasil::new(config).await?;
    let addr = node
        .listen_tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await?;
    Ok((node, addr))
}

const fn uu_node_info(autopeering: Vec<String>) -> UuNodeInfo {
    UuNodeInfo {
        enabled: true,
        autopeering,
        include_peers: true,
    }
}

fn uri(node: &Yggdrasil, addr: SocketAddr) -> String {
    format!(
        "tcp://{addr}?key={}",
        config::hex(node.public_key().as_bytes())
    )
}

async fn log_peer(
    name: &str,
    node: &Yggdrasil,
    uri: &str,
    label: &str,
) -> Result<(), Box<dyn Error>> {
    let peer = node.peer_uri(uri).await?;
    eprintln!(
        "{name}: {label} {} via {} (origin {})",
        config::hex(peer.key.as_bytes()),
        peer.address,
        peer.origin
    );
    Ok(())
}

async fn wait_for_autopeer(a: &Yggdrasil, b: &Yggdrasil, seconds: u64) -> bool {
    let b_key = b.public_key();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut reported = false;
    while tokio::time::Instant::now() < deadline {
        let origins = a.peer_origins();
        if !reported
            && origins
                .iter()
                .any(|(key, origin)| *key == b_key && *origin == PeerOrigin::Autopeer)
        {
            reported = true;
            eprintln!("A: autopeering link to B established");
        }
        eprintln!("A peers: {:?}", format_origins(&origins));
        if reported {
            eprintln!("B peers: {:?}", format_origins(&b.peer_origins()));
        }
        sleep(Duration::from_secs(5)).await;
    }
    reported
}

fn format_origins(origins: &[(VerifyingKey, PeerOrigin)]) -> Vec<(String, &'static str)> {
    origins
        .iter()
        .map(|(key, origin)| (config::hex(key.as_bytes()), origin.as_str()))
        .collect()
}
