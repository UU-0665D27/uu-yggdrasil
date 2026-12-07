//! Два узла в одном процессе: TCP-линк, in-app TCP/UDP и `node_info`.
//!
//! Запуск:
//!
//! ```text
//! cargo run --example two_nodes
//! ```
//!
//! TUN и root не нужны: TCP/UDP работают внутри процесса, а линк между
//! узлами идёт по loopback.

use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time::timeout,
};
use uu_yggdrasil::{PeerOrigin, UuNodeInfo, Yggdrasil, YggdrasilConfig, config};

/// Обычный TCP-порт, на котором узел B ждёт пиров.
const PEER_PORT: u16 = 17_992;
/// Порты внутри yggdrasil: ОС их не занимает.
const TCP_PORT: u16 = 4000;
const UDP_PORT: u16 = 4001;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // 1. Создаём два узла со случайными ключами. По умолчанию TUN выключен,
    //    multicast не запускается, а TCP/UDP-порты внутри узла свободны.
    let a = Yggdrasil::new(YggdrasilConfig::default()).await?;

    // В node_info узла B публикуем наш раздел `uu.autopeering` — адрес, по
    // которому другие узлы могут подключиться. Go-версия этот раздел
    // игнорирует, для неё это просто незнакомое поле JSON.
    let mut b_config = YggdrasilConfig::default();
    b_config.node_info.uu = UuNodeInfo {
        enabled: true,
        autopeering: vec![format!("tcp://127.0.0.1:{PEER_PORT}")],
        include_peers: false,
    };
    let b = Yggdrasil::new(b_config).await?;

    println!(
        "A: address={} key={}",
        a.address(),
        config::hex(a.public_key().as_bytes())
    );
    println!(
        "B: address={} key={}",
        b.address(),
        config::hex(b.public_key().as_bytes())
    );

    // 2. B слушает обычный TCP для входящих пиров. Номер порта можно взять
    //    из конфига; здесь он фиксирован, чтобы он же попал в autopeering.
    let peer_addr = b
        .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PEER_PORT))
        .await?;
    println!("B peer listener: {peer_addr}");

    // 3. A подключается к B по URI. `key=` сверяет публичный ключ во время
    //    handshake, `priority=` задаёт приоритет линка (меньше — лучше).
    let peer_uri = format!(
        "tcp://{peer_addr}?key={}&priority=1",
        config::hex(b.public_key().as_bytes())
    );
    let peer = a.peer_uri(&peer_uri).await?;
    println!(
        "A connected to {} via {} (priority {}, origin {})",
        config::hex(peer.key.as_bytes()),
        peer.address,
        peer.priority,
        peer.origin
    );

    // Причина подключения хранится в узле. Её можно спросить по ключу пира...
    assert_eq!(a.peer_origin(b.public_key()), Some(PeerOrigin::Explicit));
    // ...или получить список всех текущих пиров вместе с причинами.
    for (key, origin) in a.peer_origins() {
        println!("A peer {} -> {origin}", config::hex(key.as_bytes()));
    }

    // 4. A поднимает TCP-сервер внутри yggdrasil. Это не системный порт:
    //    к нему можно подключиться только через overlay.
    let mut listener = a.tcp_listen(TCP_PORT).await?;
    let echo = tokio::spawn(async move {
        let (mut stream, peer, key) = listener.accept_with_key().await?;
        let mut buf = [0u8; 128];
        let count = stream.read(&mut buf).await?;
        stream.write_all(&buf[..count]).await?;
        Ok::<_, std::io::Error>((peer, key, count))
    });

    // 5. B подключается к A по IPv6-адресу оверлея. `tcp_connect_ip`
    //    сам делает path-lookup; если ключ уже известен, есть
    //    `tcp_connect_key`.
    let mut client = timeout(IO_TIMEOUT, b.tcp_connect_ip(a.address(), TCP_PORT)).await??;
    client.write_all(b"hello over yggdrasil").await?;
    let mut reply = vec![0u8; b"hello over yggdrasil".len()];
    timeout(IO_TIMEOUT, client.read_exact(&mut reply)).await??;
    assert_eq!(reply, b"hello over yggdrasil");

    let (peer, key, _) = echo.await??;
    println!(
        "TCP echo: peer={peer}, key={}",
        key.map_or_else(|| "unknown".to_owned(), |key| config::hex(key.as_bytes()))
    );

    // 6. UDP между узлами. `udp_bind` — слушающий сокет, `udp_connect_ip` —
    //    connected-сокет с адресом по умолчанию.
    let mut udp_server = a.udp_bind(UDP_PORT).await?;
    let udp_client = b.udp_connect_ip(a.address(), UDP_PORT).await?;
    udp_client.send(b"udp ping").await?;

    let mut buf = [0u8; 64];
    let (count, from, key) = timeout(IO_TIMEOUT, udp_server.recv_from_key(&mut buf)).await??;
    assert_eq!(&buf[..count], b"udp ping");
    println!(
        "UDP from {from}, key={}",
        key.map_or_else(|| "unknown".to_owned(), |key| config::hex(key.as_bytes()))
    );

    // 7. Запрашиваем node_info у B и разбираем наше расширение. В ответе
    //    также будут buildname/buildversion/buildplatform/buildarch.
    let info = a.node_info_for(b.public_key()).await?;
    println!("B node_info: {info}");
    let uu = UuNodeInfo::from_node_info(&info);
    assert_eq!(uu.autopeering, vec![format!("tcp://127.0.0.1:{PEER_PORT}")]);

    // 8. Закрываем узлы: останавливаются линки, in-process сокеты и задачи.
    a.close();
    b.close();
    Ok(())
}
