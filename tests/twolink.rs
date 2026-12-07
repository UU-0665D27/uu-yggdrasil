//! Аналог `misc/run-twolink-test` из `yggdrasil-go`: два узла связаны двумя
//! независимыми TCP-линками.
//!
//! В Go-сценарии линки различаются пропускной способностью (10 и 100 mbit) и
//! проложены через два network namespace. Здесь TUN, root и namespaces не
//! нужны: линки поднимаются на loopback, а разница выражена `priority`
//! (10 — медленный, 1 — быстрый), как в Go-конфиге.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time::{Instant, sleep, timeout},
};
use uu_yggdrasil::{Yggdrasil, YggdrasilConfig, config};

const LINK_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SLOW_PRIORITY: u8 = 10;
const FAST_PRIORITY: u8 = 1;
const INPROC_PORT: u16 = 24_600;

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

#[tokio::test]
async fn two_tcp_links_carry_overlay_traffic() {
    let a = Yggdrasil::new(YggdrasilConfig::default())
        .await
        .expect("node a");
    let b = Yggdrasil::new(YggdrasilConfig::default())
        .await
        .expect("node b");

    let a_addr = listen_loopback(&a).await;
    let b_addr = listen_loopback(&b).await;

    // Как в Go-конфиге: один линк медленный, другой быстрый. Узлы соединяются
    // навстречу друг другу, поэтому у каждого есть исходящий и входящий линк.
    let slow = a
        .peer_uri(&uri(b_addr, &b.public_key(), SLOW_PRIORITY))
        .await
        .expect("slow link");
    assert_eq!(slow.key, b.public_key());
    assert_eq!(slow.priority, SLOW_PRIORITY);

    let fast = b
        .peer_uri(&uri(a_addr, &a.public_key(), FAST_PRIORITY))
        .await
        .expect("fast link");
    assert_eq!(fast.key, a.public_key());
    assert_eq!(fast.priority, FAST_PRIORITY);

    // Один ключ держит две сессии: обе стороны видят по два линка.
    wait_for_links(&a, 2).await;
    wait_for_links(&b, 2).await;
    assert_eq!(a.node().peer_keys(), vec![b.public_key()]);
    assert_eq!(b.node().peer_keys(), vec![a.public_key()]);

    // Overlay-TCP между узлами работает поверх двух линков.
    let mut listener = a.tcp_listen(INPROC_PORT).await.expect("tcp listener");
    let mut client = timeout(IO_TIMEOUT, b.tcp_connect_ip(a.address(), INPROC_PORT))
        .await
        .expect("connect timeout")
        .expect("connect over overlay");
    let (mut server, _, peer_key) = timeout(IO_TIMEOUT, listener.accept_with_key())
        .await
        .expect("accept timeout")
        .expect("accept over overlay");
    assert_eq!(peer_key, Some(b.public_key()));

    client.write_all(b"twolink").await.expect("client write");
    let mut buf = [0u8; 7];
    timeout(IO_TIMEOUT, server.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("server read");
    assert_eq!(&buf, b"twolink");

    server.write_all(b"pong").await.expect("server write");
    let mut buf = [0u8; 4];
    timeout(IO_TIMEOUT, client.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("client read");
    assert_eq!(&buf, b"pong");

    // Протокольный обмен (nodeinfo) тоже проходит через эту топологию.
    let info = timeout(IO_TIMEOUT, b.node_info_for(a.public_key()))
        .await
        .expect("node info timeout")
        .expect("node info");
    assert!(info.get("buildname").is_some());

    a.close();
    b.close();
}
