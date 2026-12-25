# TODO

## 1. Переписать `yggquic` во внутренний модуль `uu-yggdrasil`

**Статус:** реализовано в `src/quic/`; осталась документация примера
для `yggmail`-подобного сервера.

**Исходник для переноса:**
`/home/u_uu/Documents/o/code/go/ygg/yggquic`

**Зачем:**
нужен QUIC поверх Yggdrasil без TUN для отдельного проекта —
почтового сервера в духе
`/home/u_uu/Documents/o/code/go/ygg/yggmail`.

> Путь к `yggmail`: `/home/u_uu/Documents/o/code/go/ygg/yggmail`

### Что переносим

Go-пакет `yggquic` предоставляет:

- `YggdrasilTransport`, работающий поверх `net.PacketConn` ядра Yggdrasil;
- QUIC-транспорт (`quic-go`) без TUN и без IPv6-сокетов ОС;
- TLS-сертификат, привязанный к ed25519-ключу узла:
  - `CommonName` = hex публичного ключа;
  - самоподписанный сертификат;
  - `InsecureSkipVerify`, но с отдельной проверкой peer certificate;
- проверку, что публичный ключ из сертификата совпадает с адресом
  источника QUIC-пакетов;
- кэш QUIC-соединений по ключу узла;
- повторное использование одного QUIC-соединения для нескольких stream'ов;
- входящие stream'ы через `Accept()`;
- исходящие через `DialContext("yggdrasil", <hex public key>)`;
- защиту от одновременных dial'ов к одному узлу;
- замену старого соединения новым входящим.

### Как встроить в `uu-yggdrasil`

Предлагаемое расположение:

```text
src/quic/mod.rs   публичный API, endpoint, connection cache, accept/dial
src/quic/tls.rs   сертификат и проверка ключа peer'а
```

Фактический API:

```rust
let transport = node.quic()?;
let connection = transport.connect(&peer_key).await?;
let mut stream = connection.open_bi().await?;
stream.write_all(b"...").await?;

// На другой стороне:
let mut transport = node.quic()?;
let mut stream = transport.accept().await?;
let peer = stream.peer_key();
```

- `Yggdrasil::quic()` создаёт endpoint поверх того же `Ironwood`;
- `YggdrasilQuic::connect(&PublicKey)` переиспользует соединение;
- `YggdrasilQuic::accept()` возвращает входящий `QuicStream`;
- `QuicConnection::open_bi()` открывает stream в существующем соединении;
- `QuicStream` реализует `AsyncRead`/`AsyncWrite` и отдаёт ключ пира.

Требования:

- не использовать TUN;
- работать с существующим `Ironwood`/`Yggdrasil` packet API;
- сохранить совместимость с текущими TCP/UDP/inproc API;
- публичный ключ peer'а должен быть доступен приложению;
- ошибки — через `std::io::Error`/собственный `thiserror`-тип, без `panic`;
- не отключать фичи зависимостей и не добавлять `panic = "abort"`;
- проходить `cargo clippy --all-targets --all-features -- -D warnings`.

### Выбор QUIC-крейта

Используется `quinn` 0.12 из форка `iadev09/quinn` (ветка
`rustls-0.24-upgrade`, зафиксирована по `rev`):

- реализует `AsyncUdpSocket`, поэтому работает поверх `Ironwood`
  без системного UDP-сокета;
- даёт доступ к TLS-сертификату и post-handshake identity;
- поддерживает несколько stream'ов в одном соединении;
- активно сопровождается и имеет совместимую лицензию.

Зависимости QUIC остаются git-зависимостями: crates.io `quinn` 0.11 требует
rustls 0.23, который отклоняет SNI из hex-ключа, присылаемую `yggquic`, а
опубликованный `rustls` 0.24.0-dev.3 отстаёт от API, на который опирается
форк `quinn`. Поэтому `quinn`, `rustls` и `rustls-ring` зафиксированы по
ревизиям; `rustls-ring` обязан быть из того же коммита, что и `rustls`.

QUIC-адреса синтетические: IPv6-адрес выводится из публичного ключа,
порт фиксирован (`4433`) и не имеет сетевого смысла. Path MTU Discovery
отключён (`may_fragment() == false`), размер датаграмм ограничен буфером
транспорта.

### Этапы

- [x] Изучить `yggquic.go`, `yggquic_test.go` и API `yggmail`.
- [x] Проверить, какие операции с пакетами уже доступны через
      `Yggdrasil::node()`/`Ironwood`.
- [x] Выбрать QUIC-крейт и зафиксировать решение в этом файле.
- [x] Сделать адаптер `AsyncDatagram`/`PacketConn` поверх Yggdrasil.
- [x] Реализовать TLS-сертификат из ed25519-ключа узла.
- [x] Реализовать проверку peer key против source key пакетов.
- [x] Реализовать connection cache, accept loop и stream accept loop.
- [x] Реализовать `connect` с защитой от параллельных dial'ов.
- [x] Добавить unit-тесты с двумя узлами в одном процессе.
- [x] Добавить интеграционный тест QUIC echo/stream между двумя узлами.
- [x] Проверить сценарий в network namespaces без root/sudo.
- [ ] Задокументировать пример использования для `yggmail`-подобного сервера.

### Критерии готовности

- два узла устанавливают QUIC-соединение по публичному ключу;
- несколько stream'ов идут через одно соединение;
- входящий и исходящий трафик сообщает корректный публичный ключ peer'а;
- подмена сертификата/ключа отклоняется;
- нет TUN и root-прав;
- тесты и clippy зелёные.

---

## 2. Текущие задачи по `uu-yggdrasil`

### Синхронизация с upstream (0.5.16 / ironwood 92de31e0 / ygg-rs 0.3.3)

Выполнена синхронизация с `yggdrasil-go` `0.5.16` (`acedffb`, диапазон
`c26760b..acedffb`), `Arceliar/ironwood`
`92de31e0fe098c4f99f5569795200e9850d55c64` (PR #54–#58) и применимыми
исправлениями `ygg-rs` до `0325a5f` (`v0.3.3`). Подробный чеклист и
обоснования неприменимости Go-специфичных пунктов — в `ROADMAP.md`.

- [x] Маршрутизация/pathfinder: приоритеты линков в `lookup`, `port_changed`
  для `best_parent`, notify/broken для себя, порядок `seq`, проверка
  low-order/неканонических ключей.
- [x] Пиры/листенеры: проверка длины и валидности pinned `key=`,
  регистрация только после `meta`-handshake, таймауты TCP/WS/TLS и
  `meta`-handshake (10 с), отмена accept-циклов и handshake по shutdown,
  очистка метаданных завершившихся сессий с защитой от гонки переподключения
  (поколение сессии), самоподключение отклоняется.
- [x] `allowed_public_keys`: корневая опция TOML/JSON/`YggdrasilConfig`;
  malformed hex/длина/weak-ключ — фатальная ошибка; фильтрует входящие
  обычные TCP/WS-listener'ы, но не multicast; misplaced внутри `[node_info]`
  логируется предупреждением.
- [x] `multicast`: первое совпавшее glob-правило выигрывает (включая
  `beacon = false && listen = false` как исключение); listener'ы
  отменяются при `close()`, TLS accept и `meta`-handshake с таймаутами.
- [x] `quic`: таймауты handshake/ожидания первого входящего потока и
  открытия потока, отмена при shutdown, проверка ключа из сертификата,
  очистка кэша соединений. Лимит `max_concurrent_bidi_streams(1)` не
  применяется намеренно — порт поддерживает несколько stream'ов в одном
  соединении.
- [x] TUN: при закрытии/отключении устройства или канала отменяются все три
  задачи (reader/writer/ygg->TUN) и закрывается канал; in-app режим без TUN
  не затронут.
- [x] Приватность `node_info`: URI с непустым `password=` не публикуются в
  `uu.autopeering`/`uu.peers`; исходные значения в конфиге сохраняются.
  `uu.peers` содержит транспортный URI (`tcp://ip:port?key=...` для
  `peer_tcp`/multicast; у входящих соединений `uri` отсутствует).
- [x] Документация и константы: `src/cli.rs` (`0.5.16`/`acedffb`,
  `92de31e0`, `0325a5f`), `README.md`, `AGENTS.md`, `ROADMAP.md`.
- Не переносились как Go/`ygg-rs`-специфичные: Go-карта `_links` с типом
  ссылки/backoff/`kick`, `findSuitableIP`/Android source-binding, JSON
  admin-сокет (в порте есть overlay `control`/debug API), пул TUN-буферов
  и `setupFD`/`CreateUnmonitoredTUNFromFD`.

- [x] RTT по каждому `SigReq`, а не по соединению.
- [x] Публичный ключ источника для inproc TCP:
      `YggTcpListener::accept_with_key`, `YggTcpStream::peer_key`.
- [x] Публичный ключ источника для inproc UDP:
      `YggUdpSocket::recv_from_key`.
- [x] Rootless-сценарии в `misc/`:
      `run-twolink-test` и `run-schannel-netns`.
- [x] Проверить сценарии через `unshare -Urnm`, без sudo.
- [x] Rust-аналог twolink без netns/root: `tests/twolink.rs` — два узла,
      два TCP-линка с разными `priority`, overlay TCP echo и nodeinfo.
- [x] Rust-аналог s-channel без netns/root: `tests/schannel.rs` — шесть
      узлов, две ветки с разными `priority`, одновременный трафик по обеим.
- [x] Multicast-обнаружение пиров, совместимое с yggdrasil-go и
      Yggdrasil-ng: `ff02::114:9001`, версия `0.5`, TLS + `meta`-handshake.
      Включается секцией `[[multicast_interfaces]]`, пустой список выключает.

---

## 3. Автопиринг (наше расширение)

Go-версия этого раздела не знает и просто игнорирует его в `node_info`.

Формат на проводе:

```json
{"uu": {"autopeering": ["tcp://host:1234", "ws://host:443"]}}
```

Объект можно собрать в коде:

```rust
config.node_info.uu = UuNodeInfo {
    enabled: true,
    autopeering: vec!["tcp://host:1234".to_owned()],
    include_peers: false,
};
```

или задать в TOML (секция включает расширение, `enabled` по умолчанию `true`):

```toml
[node_info.uu]
autopeering = ["tcp://host:1234", "ws://host:443"]
include_peers = false
```

`include_peers = true` добавляет в `uu` массив `peers` с текущими
прямыми пирами (`key`, `uri`, `origin`).

Интервал фонового autopeering задаётся в корне конфига:

```toml
autopeer_interval = 30  # секунды; 0 выключает
```

Сделано:

- [x] Типизированный `UuNodeInfo` с boolean-переключателем `enabled`.
- [x] Эмиссия раздела `uu` в `node_info`, когда `enabled == true`.
- [x] Разбор `uu.autopeering` из `node_info` пира
      (`UuNodeInfo::from_node_info`).
- [x] Тесты: сериализация, выключенный режим, разбор, передача между узлами.
- [x] Фоновый случайный опрос: раз в `autopeer_interval` (по умолчанию 30 с)
      выбирается случайный пир, у него запрашивается `node_info`, и адреса из
      `uu.autopeering` подключаются, если соединения ещё нет.
- [x] Дедупликация: `connected_uris` (URI → ключ) и проверка `peer_keys`.
- [x] Причина подключения: `PeerOrigin::{Explicit, Multicast, Autopeer}`,
      `PeerInfo::origin`, `Yggdrasil::peer_origin`/`peer_origins`.
      В CLI `control` команда `peers` печатает `<hex-ключ> <origin>`.
- [x] Переключатель `UuNodeInfo::include_peers`: `uu.peers` перечисляет
      прямых пиров с `key`, `uri` и `origin`. URI с паролем не публикуется
      ни в `uu.autopeering`, ни в `uu.peers`; входящие линки остаются без `uri`.
- [x] Настройка через файл: `[node_info.uu]` (`enabled`, `autopeering`,
      `include_peers`) и `autopeer_interval` в корне; `-g` генерирует обе
      секции.

Дальше:

- [ ] Backoff для неудачных попыток автоподключения.
- [ ] Решить, скрывать ли адреса при `node_info_privacy`.
- [ ] Ограничить размер списка и валидировать схемы URI.

---

## Правила работы

- Не коммитить без отдельного запроса.
- Не удалять и не ломать существующие публичные API без необходимости.
- Сохранять стиль и структуру surrounding code.
