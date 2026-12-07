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
use std::{env, error::Error, net::Ipv4Addr, time::Duration};
use tokio::time::sleep;
use uu_yggdrasil::{PeerOrigin, UuNodeInfo, Yggdrasil, YggdrasilConfig, config};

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

    // B — цель autopeering. Слушает заранее известный порт.
    // Свой uu-список пуст: его читают другие, а публиковать нечего.
    let mut b_config = uu_config();
    b_config.node_info.uu = UuNodeInfo {
        enabled: true,
        autopeering: Vec::new(),
    };
    let b = Yggdrasil::new(b_config).await?;
    let b_addr = b
        .listen_tcp(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, B_PORT)))
        .await?;
    let b_uri = format!(
        "tcp://{b_addr}?key={}",
        config::hex(b.public_key().as_bytes())
    );

    // A — узел, который должен найти B через autopeering.
    let mut a_config = uu_config();
    a_config.node_info.uu = UuNodeInfo {
        enabled: true,
        autopeering: Vec::new(),
    };
    let a = Yggdrasil::new(a_config).await?;
    let a_addr = a
        .listen_tcp(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, A_PORT)))
        .await?;

    // R — локальный uu-rendezvous. Публикует адрес B.
    let mut r_config = uu_config();
    r_config.node_info.uu = UuNodeInfo {
        enabled: true,
        autopeering: vec![b_uri],
    };
    let r = Yggdrasil::new(r_config).await?;
    let r_addr = r
        .listen_tcp(std::net::SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            RENDEZVOUS_PORT,
        )))
        .await?;
    let r_uri = format!(
        "tcp://{r_addr}?key={}",
        config::hex(r.public_key().as_bytes())
    );

    // Оба тестовых узла — к публичному пиру.
    for (name, node) in [("A", &a), ("B", &b)] {
        let peer = node.peer_uri(&public_peer).await?;
        eprintln!(
            "{name}: public peer {} via {} (origin {})",
            config::hex(peer.key.as_bytes()),
            peer.address,
            peer.origin
        );
    }

    // A -> R: bootstrap для чтения uu-списка.
    let peer = a.peer_uri(&r_uri).await?;
    eprintln!(
        "A: rendezvous {} via {} (origin {})",
        config::hex(peer.key.as_bytes()),
        peer.address,
        peer.origin
    );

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

    if !reported {
        eprintln!("A: autopeering link to B was not established");
    }
    a.close();
    b.close();
    r.close();
    Ok(())
}

fn uu_config() -> YggdrasilConfig {
    YggdrasilConfig {
        autopeer_interval: Some(AUTOPEER_INTERVAL),
        ..YggdrasilConfig::default()
    }
}

fn format_origins(origins: &[(VerifyingKey, PeerOrigin)]) -> Vec<(String, &'static str)> {
    origins
        .iter()
        .map(|(key, origin)| (config::hex(key.as_bytes()), origin.as_str()))
        .collect()
}
