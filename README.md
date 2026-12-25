# uu-yggdrasil

Rust-порт ядра Yggdrasil/Ironwood, совместимый по wire-протоколу с
`yggdrasil-go` 0.5.16 (коммит `acedffb`), `Arceliar/ironwood` `92de31e0` и
wire protocol 0.5. Дополнительно учтены применимые исправления `ygg-rs`
до `0325a5f` (`v0.3.3`).

Узел можно использовать как библиотеку: TCP/UDP-приложения работают
внутри yggdrasil-оверлея без TUN и без root. TUN остаётся отдельной
опцией для системных приложений.

## Возможности

- IPv6-overlay и маршрутизация Ironwood.
- Линки `tcp://`, `ws://`, `wss://`; multicast-обнаружение пиров,
  совместимое с `yggdrasil-go`.
- QUIC поверх yggdrasil-пакетов (`Yggdrasil::quic`).
- In-app TCP/UDP: `tcp_listen`, `tcp_connect_ip`, `tcp_connect_key`,
  `udp_bind`, `udp_connect_ip`, `udp_connect_key`.
- `node_info` с `build*`-полями, опциональным `peers` и нашим
  расширением `uu.autopeering`.
- TUN — независимая опция (`YggdrasilConfig::tun`).
- Чистый Rust: TLS через `rustls-pure`, без системного OpenSSL и без
  C/CMake-тулчейна.

## Синхронизация с upstream

Текущая база совместимости:

- `yggdrasil-go` `0.5.16` (`acedffb`, диапазон `c26760b..acedffb`);
- `Arceliar/ironwood` `92de31e0fe098c4f99f5569795200e9850d55c64` (включая
  PR #54–#58: выбор родителя/ancestry, tree distance и port 0, отказ
  low-order/неканонических ключей, приоритеты нескольких линков, устаревшие
  координаты, смена порта родителя, порядок path-notify);
- применимые исправления `ygg-rs` до `0325a5f` (`v0.3.3`).

Из `yggdrasil-go` 0.5.16 перенесены проверка длины pinned `key=`
(`a4dcd44`), регистрация пира только после handshake (`20272a9`), отмена и
освобождение QUIC/WS listener'ов (`381f507`), порядок правил multicast
(`e396fa8`), отмена multicast listener'ов при остановке (`7bdeef4`),
остановка TUN-задач при закрытии канала/устройства (`1b276f9`), а также
исправления гонок и утечек ссылок/эфемерных контекстов (`2875a88`,
`cdc123b`, `a69e21a`, `6137d5b`, `d987034`, `c3a16d8`).

Из `ygg-rs` учтены: таймауты TLS/WebSocket handshake на dial и accept
(`d9255d1`), QUIC handshake/open timeout и отмена при shutdown (`e8a0109`),
`?sni=` для `wss://` (`ddbaecf`), порядок multicast-правил, остановка
listener'ов и handshake-таймауты, строгий `allowed_public_keys` и
предупреждение о misplaced-опциях (`7cd3016`), routing-исправления
(`7b6781c`), отказ low-order ключей (`ff374e3`), локальный `getNodeInfo`
для собственного ключа (`a7b3c3a`).

Не переносились как Go/`ygg-rs`-специфичные: карта `_links` с типом
ссылки, `kick`/backoff, `findSuitableIP` с Android source-binding,
JSON admin-сокет с лимитом 1 MiB/таймаутом 10 с, пул TUN-буферов и Linux
`setupFD`/`CreateUnmonitoredTUNFromFD`, а также лимит QUIC
`max_concurrent_bidi_streams(1)` — этот порт намеренно поддерживает
несколько stream'ов в одном QUIC-соединении. Для QUIC применены таймауты
handshake, открытия потока и ожидания первого входящего потока, проверка
ключа и отмена при shutdown; `?sni=` к `connect(&PublicKey)` неприменим.

## Подключение

```toml
[dependencies]
uu-yggdrasil = { path = "." }
tokio = { version = "1", features = ["full"] }
```

## Подробный пример

Полный запускаемый пример лежит в `examples/two_nodes.rs`:

```text
cargo run --example two_nodes
```

Он поднимает два узла в одном процессе, соединяет их TCP-линком,
проводит TCP- и UDP-трафик внутри оверлея и читает `node_info`
с расширением `uu.autopeering`.

```rust
//! Два узла в одном процессе: TCP-линк, in-app TCP/UDP и `node_info`.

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
```

### Что происходит по шагам

1. `YggdrasilConfig::default()` создаёт случайный ed25519-ключ, выключает
   TUN и multicast и не занимает системных портов.
2. `listen_tcp` открывает обычный TCP-листенер для пиров. Именно его адрес
   имеет смысл публиковать в `uu.autopeering`.
3. `peer_uri` подключается к пиру. Параметр `key=` защищает от подмены
   ключа, `priority=` влияет на выбор линка маршрутизатором.
4. `tcp_listen` создаёт TCP-сервер внутри оверлея. Порт живёт только в
   процессе, ОС его не видит.
5. `tcp_connect_ip` ищет ключ по IPv6-адресу и открывает соединение через
   пользовательский TCP-стек. `tcp_connect_key` делает то же без lookup.
6. `udp_bind`/`udp_connect_ip` дают UDP-сокеты внутри оверлея.
   `recv_from_key` возвращает ещё и публичный ключ отправителя.
7. `node_info_for` запрашивает у пира его `node_info`.
   `UuNodeInfo::from_node_info` разбирает раздел `uu`.
8. `close()` останавливает задачи узла. `Drop` делает то же самое
   автоматически.

## Конфиг и бинарники

Сгенерировать конфиг:

```text
cargo run -- -g yggdrasil.toml
```

Среди прочего генератор пишет настройки автопиринга и снимка пиров:

```toml
autopeer_interval = 30  # секунды; 0 выключает фоновый autopeering

[node_info.uu]
autopeering = []
enabled = true
include_peers = false
```

- `[node_info.uu]` — наше расширение `node_info`. Секция включает его;
  `enabled = false` выключает эмиссию раздела, не убирая настройки.
- `autopeering` — адреса, которые узел предлагает другим для подключения
  (например, `["tcp://example.com:17992"]`).
- `include_peers = true` — публиковать в `uu.peers` снимок прямых пиров.
- `autopeer_interval` в корне — как часто опрашивать чужие
  `uu.autopeering`; `0` выключает задачу.

Глобальные опции `allowed_public_keys` и `node_info_privacy` должны
находиться в корне TOML/JSON, **не** внутри `[node_info]`:

```toml
node_info_privacy = false
allowed_public_keys = ["<64 hex-символа>", "..."]
```

- `allowed_public_keys` (Go-алиас `AllowedPublicKeys`) ограничивает только
  входящие подключения на обычных TCP/WS-listener'ах: пустой список
  разрешает всех, непустой пропускает только перечисленные ключи.
  Исходящие подключения и multicast-пиры не фильтруются (аналог
  `ListenLocal` в `yggdrasil-go`). Некорректный hex, длина не 32 байта и
  weak/low-order ключ — фатальная ошибка загрузки/запуска, а не молчаливый
  пропуск.
- `node_info_privacy = true` убирает из `node_info` поля `build*`.
- Если одна из этих опций оказалась внутри `[node_info]`, узел пишет
  предупреждение: как глобальная опция она не действует и остаётся видимой
  другим узлам в `node_info`. Старые шаблоны конфига ошибочно печатали их
  ниже заголовка `[node_info]`.

Правила `[[multicast_interfaces]]` применяются по порядку: первое
совпадение glob-шаблона `filter` с именем интерфейса выигрывает. Правило с
`beacon = false` и `listen = false` исключает интерфейс и не даёт
примениться более общему правилу ниже, например:

```toml
[[multicast_interfaces]]
filter = "docker*"
beacon = false
listen = false

[[multicast_interfaces]]
filter = "*"
beacon = true
listen = true
```

При остановке multicast его listener'ы отменяются и закрываются; TLS и
`meta`-handshake ограничены таймаутами.

Запустить демон (TUN создаётся только если включён в конфиге; для in-app
сети он не нужен):

```text
cargo run --bin daemon -- --config yggdrasil.toml
```

Бинарники:

| Бинарник  | Назначение                                                     |
|-----------|----------------------------------------------------------------|
| `daemon`  | узел с TUN (если включён), пирами и listen-адресами             |
| `control` | узел без TUN с TCP-консолью внутри оверлея (порт 4466)          |
| `echo`    | TCP+UDP echo внутри оверлея на порту 4455                       |
| `probe`   | отладочный пробник: TCP-пир → pathfinder → IPv6/TCP SYN         |

TUN отключается в конфиге:

```toml
if_name = "none"
# или:
tun = false
```

Флага `--no-tun` нет. `if_name = "none"`/`"disabled"`/`"off"` и
`tun = false` выключают TUN, не затрагивая in-app TCP/UDP.

Конфиг понимает как snake_case, так и Go-имена (`PrivateKey`, `Peers`,
`Listen`, `NodeInfo`, `MulticastInterfaces`).

## Autopeering

`uu.autopeering` — наше расширение. В `node_info` оно выглядит так:

```json
{
  "uu": {
    "autopeering": [
      "tcp://example.com:17992",
      "ws://example.com:443"
    ]
  }
}
```

Включается в TOML-конфиге:

```toml
[node_info.uu]
autopeering = ["tcp://example.com:17992", "ws://example.com:443"]
include_peers = false
```

или программно:

```rust
let mut config = YggdrasilConfig::default();
config.node_info.uu = UuNodeInfo {
    enabled: true,
    autopeering: vec!["tcp://example.com:17992".to_owned()],
    include_peers: false,
};
```

- В TOML наличие секции `[node_info.uu]` включает расширение; явный
  `enabled = false` оставляет настройки, но не публикует раздел.
- `enabled` управляет только эмиссией раздела и в JSON не попадает.
- `UuNodeInfo::from_node_info` разбирает раздел из `node_info` пира.
- `yggdrasil-go` раздел `uu` не знает и просто сохраняет/игнорирует как
  произвольное поле JSON.
- Адреса, в query которых есть непустой `password=`, **не публикуются**:
  пароль обычно означает приватный хост, и палить его адрес нельзя.
  Фильтр применяется при эмиссии `node_info`, в конфиге адрес остаётся.
- Правило приватности общее для `uu.autopeering` и `uu.peers`: URI с
  непустым `password=` никогда не публикуется наружу (пустой `password=` не
  считается паролем). Исходные значения в конфиге сохраняются как заданы.

### `uu.peers`

Переключатель `UuNodeInfo::include_peers` добавляет в `uu` список
текущих прямых пиров:

```json
{
  "uu": {
    "autopeering": ["tcp://example.com:17992"],
    "peers": [
      {
        "key": "2a038bfc…",
        "uri": "tcp://peer.example.net:1514?key=2a038bfc…",
        "origin": "explicit"
      }
    ]
  }
}
```

- `peers` — только прямые линки (как `peer_keys`), без транзитных узлов.
- `uri` — URI, по которому **мы** подключились к пиру, без пароля.
  Публикуется не IPv6-адрес в overlay, а реальный транспортный адрес.
- Для `peer_uri` это исходный URI без пароля; для `peer_tcp` и multicast
  URI синтезируется как `tcp://ip:port?key=<hex>` (IPv6-литерал — в
  квадратных скобках).
- Для входящих соединений `uri` отсутствует: listen-адрес подключившегося
  узла нам неизвестен. Его можно взять из `uu.autopeering` самого узла.
- **URI с непустым `password=` не публикуется вообще** — ни в
  `uu.autopeering`, ни здесь. Пароль в URI обычно означает приватный хост;
  публиковать его адрес нельзя. В конфиге исходный URI сохраняется, а для
  такого пира в `peers` остаются только `key` и `origin`.
- `origin` — `explicit`, `multicast` или `autopeer`; если причина
  неизвестна, поле отсутствует.
- При `include_peers = false` (по умолчанию) поля `peers` в JSON нет.
- `UuNodeInfo::from_node_info` разбирает только `autopeering`;
  `peers` — диагностическое поле для внешних наблюдателей.

```rust
config.node_info.uu = UuNodeInfo {
    enabled: true,
    autopeering: vec!["tcp://example.com:17992".to_owned()],
    include_peers: true,
};
```

Фоновый autopeering включается, если `YggdrasilConfig::autopeer_interval`
не `None` (по умолчанию — 30 секунд). Раз в интервал узел:

1. выбирает случайного подключённого пира;
2. запрашивает у него `node_info`;
3. если в ответе есть `uu.autopeering`, подключается к тем адресам,
   с которыми ещё нет соединения.

```rust
let mut config = YggdrasilConfig::default();
config.autopeer_interval = Some(std::time::Duration::from_secs(30));
// выключить фоновый опрос:
// config.autopeer_interval = None;
```

## Причина подключения

Для каждого пира узел помнит, почему соединение появилось:

| `PeerOrigin` | Когда выставляется |
|--------------|--------------------|
| `Explicit`   | конфиг, список пиров, `peer_uri`/`peer_tcp`, а также входящее соединение на явно открытый listen-порт |
| `Multicast`  | пир найден multicast-рассылкой |
| `Autopeer`   | адрес взят из `uu.autopeering` другого узла |

```rust
use uu_yggdrasil::{PeerOrigin, config};

match node.peer_origin(peer_key) {
    Some(PeerOrigin::Explicit) => println!("подключён явно"),
    Some(PeerOrigin::Multicast) => println!("найден multicast"),
    Some(PeerOrigin::Autopeer) => println!("найден autopeering'ом"),
    None => println!("пир сейчас не подключён"),
}

for (key, origin) in node.peer_origins() {     // только текущие пиры
    println!("{}: {origin}", config::hex(key.as_bytes()));
}
```

`PeerInfo`, который возвращают `peer_uri`/`peer_tcp`, тоже содержит
`origin`. В консоли `control` команда `peers` печатает
`<hex-ключ> <origin>`.

## TUN и in-app сеть

Это две независимые вещи:

- **in-app TCP/UDP** — пользовательский стек внутри узла. Работает без
  TUN и без root, порты не занимаются в ОС.
- **TUN** — системный интерфейс для приложений, которые ходят по IPv6
  через ядро ОС. Создаётся только при `YggdrasilConfig::tun = Some(...)`
  или при включённом TUN в конфиге.

## Проверки

```text
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```

Интеграционные тесты топологий без TUN и без network namespaces:

- `tests/twolink.rs` — два узла, два TCP-линка с разными `priority`,
  overlay TCP echo и `node_info`.
- `tests/schannel.rs` — шесть узлов, s-channel-топология, одновременный
  трафик по двум веткам.

## Заметки

- Wire-совместимость важнее локальных упрощений: правки в `src/ironwood/`
  должны сохранять совместимость с upstream-коммитами из `src/cli.rs`
  (`yggdrasil-go` `0.5.16`/`acedffb`, `ironwood` `92de31e0`, baseline
  `ygg-rs` `0.3.3`/`0325a5f`, wire 0.5).
- В проекте намеренно две версии rustls: stable 0.23 для multicast/WS и
  git 0.24-dev для QUIC. Объединять нельзя; провайдер stable —
  `rustls-pure`, TLS 1.3 only, без webpki/root store.
- TLS-подлинность строится на самоподписанном ed25519-сертификате:
  CN — hex-ключ узла, ключ сверяется с ключом источника пакетов.
- TCP/WS/WSS-соединение, WebSocket и TLS-handshake, а также `meta`-handshake
  ограничены таймаутами (10 с); QUIC handshake и ожидание первого потока —
  5 с. При `close()` accept-циклы, QUIC-соединения и TUN-задачи отменяются,
  сокеты закрываются, а метаданные завершившихся сессий удаляются без гонки
  с переподключением (поколение сессии).
- Правило приватности: URI с непустым `password=` никогда не публикуется в
  `uu.autopeering` или `uu.peers`; в конфиге исходные значения сохраняются.
- `RUST_LOG` управляет `tracing`; фактический уровень по умолчанию в коде —
  `trace`.
