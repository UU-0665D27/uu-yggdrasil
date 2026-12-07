//! Аналог `misc/run-schannel-netns` из `yggdrasil-go`.
//!
//! ```text
//!   1      5
//!    \    /
//!     3--4
//!    /    \
//!   2      6
//! ```
//!
//! В Go-сценарии линки 4<->5 (100 mbit) и 4<->6 (10 mbit) различаются
//! пропускной способностью, а узлы живут в отдельных network namespace.
//! Здесь TUN, root и namespaces не нужны: все линки поднимаются на loopback,
//! а разница выражена `priority` (1 — быстрый, 10 — медленный).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time::{Instant, sleep, timeout},
};
use uu_yggdrasil::{YggTcpListener, Yggdrasil, YggdrasilConfig, config};

const LINK_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const FAST_PRIORITY: u8 = 1;
const SLOW_PRIORITY: u8 = 10;
const PORT_5: u16 = 24_700;
const PORT_6: u16 = 24_701;

/// Рёбра s-channel: (откуда, куда, priority). Медленный линк — 4->6.
const EDGES: [(usize, usize, u8); 5] = [
    (0, 2, 0),             // 1-3
    (1, 2, 0),             // 2-3
    (2, 3, 0),             // 3-4
    (3, 4, FAST_PRIORITY), // 4-5, как 100 mbit
    (3, 5, SLOW_PRIORITY), // 4-6, как 10 mbit
];

/// Сколько линков должно быть у каждого узла.
const EXPECTED_LINKS: [usize; 6] = [1, 1, 3, 3, 1, 1];

async fn listen_loopback(node: &Yggdrasil) -> SocketAddr {
    node.listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("listen on loopback")
}

async fn wait_for_links(node: &Yggdrasil, expected: usize) {
    let deadline = Instant::now() + LINK_TIMEOUT;
    loop {
        let links = node.node().peer_count();
        if links == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected {expected} links, got {links}"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

fn uri(addr: SocketAddr, key: &uu_yggdrasil::ironwood::network::PublicKey, priority: u8) -> String {
    format!(
        "tcp://{addr}?key={}&priority={priority}",
        config::hex(key.as_bytes())
    )
}

async fn echo_once(mut listener: YggTcpListener) {
    let (mut stream, _, _) = listener
        .accept_with_key()
        .await
        .expect("accept echo connection");
    let mut buf = [0u8; 64];
    let count = stream.read(&mut buf).await.expect("read echo request");
    stream
        .write_all(&buf[..count])
        .await
        .expect("write echo reply");
}

async fn roundtrip(node: &Yggdrasil, dest: std::net::Ipv6Addr, port: u16, payload: &[u8]) {
    let mut stream = node
        .tcp_connect_ip(dest, port)
        .await
        .expect("connect over overlay");
    stream.write_all(payload).await.expect("write request");
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.expect("read reply");
    assert_eq!(buf, payload);
}

#[tokio::test]
async fn s_channel_branches_carry_traffic_independently() {
    let mut nodes = Vec::with_capacity(6);
    for _ in 0..6 {
        let node = Yggdrasil::new(YggdrasilConfig::default())
            .await
            .expect("node");
        let addr = listen_loopback(&node).await;
        nodes.push((node, addr));
    }

    // Собираем s-channel: у 4-5 быстрый линк, у 4-6 медленный.
    for (from, to, priority) in EDGES {
        let uri = uri(nodes[to].1, &nodes[to].0.public_key(), priority);
        nodes[from].0.peer_uri(&uri).await.expect("establish link");
    }

    for (index, (node, _)) in nodes.iter().enumerate() {
        wait_for_links(node, EXPECTED_LINKS[index]).await;
    }

    // Две ветки работают одновременно: 1 -> 3 -> 4 -> 6 (медленная)
    // и 2 -> 3 -> 4 -> 5 (быстрая). Затор на одной не должен ломать другую.
    let listener5 = nodes[4].0.tcp_listen(PORT_5).await.expect("echo on 5");
    let listener6 = nodes[5].0.tcp_listen(PORT_6).await.expect("echo on 6");
    let server5 = tokio::spawn(echo_once(listener5));
    let server6 = tokio::spawn(echo_once(listener6));

    timeout(IO_TIMEOUT, async {
        tokio::join!(
            roundtrip(&nodes[0].0, nodes[5].0.address(), PORT_6, b"branch-1-3-4-6"),
            roundtrip(&nodes[1].0, nodes[4].0.address(), PORT_5, b"branch-2-3-4-5"),
        );
    })
    .await
    .expect("s-channel branches did not finish");
    server5.await.expect("echo task on 5");
    server6.await.expect("echo task on 6");

    // Протокольный обмен через всю цепочку 1 -> 3 -> 4 -> 6.
    let info = timeout(
        IO_TIMEOUT,
        nodes[0].0.node_info_for(nodes[5].0.public_key()),
    )
    .await
    .expect("node info timeout")
    .expect("node info");
    assert!(info.get("buildname").is_some());

    for (node, _) in &nodes {
        node.close();
    }
}
