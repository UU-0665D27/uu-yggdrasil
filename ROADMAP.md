# ROADMAP: синхронизация с yggdrasil-go 0.5.16 и актуальным ygg-rs

Этот файл — рабочий чеклист текущей синхронизации. Не коммитить без явного запроса.
Не трогать существующие несвязанные изменения: staged `.gitignore`, `.cargo/config.toml`,
`build.sh`, Windows cross-build правки, `Cargo.toml`/`Cargo.lock`, `B`, `ygg-go/`, `ygg-rs/`.

Цели синхронизации:
- `yggdrasil-go` `0.5.16`, коммит `acedffb` (диапазон `c26760b..acedffb`).
- `Arceliar/ironwood` `92de31e0fe098c4f99f5569795200e9850d55c64` (включая PR #54–#58).
- применимые исправления из `ygg-rs` до `0325a5f` (`v0.3.3`), в частности
  `d9255d1`, `e8a0109`, `ddbaecf`, `7cd3016`, `7b6781c`.

## Зафиксированные решения по применимости

- `yggdrasil-go` 0.5.16 не имеет Go-подобной карты `_links` с `linkState`/backoff:
  в этом порте связи — это сессии `Ironwood`/`Peers` и отдельные задачи. Поэтому
  `linkType` в ключе карты, `kick`/сброс отрицательного backoff и очистка
  `linkState` дубликатов напрямую неприменимы. Применимые аналоги: отмена
  accept-циклов и handshake-задач по shutdown/`CancellationToken`, очистка
  метаданных (`peer_origins`/`peer_uris`/`connected_uris`) при завершении сессии
  с защитой от гонки переподключения через поколение сессии, отказ входящих
  соединений по `allowed_public_keys` (для обычных listen, но не multicast —
  аналог `ListenLocal`).
- `findSuitableIP` и Android source-binding — Go-специфичный код выбора
  локального адреса; в текущей архитектуре соединения идут через
  `tokio::net::TcpStream`/`tokio_rustls`, поэтому не переносится.
- Admin-сокет JSON (`admin.rs` в `ygg-rs`) в порте отсутствует; есть только
  overlay-консоль `src/bin/control.rs` и proto-debug-запросы. Лимит ~1 MiB и
  таймаут 10 с admin-сокета неприменимы; fallback `getNodeInfo`/debug-запросов
  на себя уже реализован в `node_info_for`/`debug_remote_*`.
- TUN использует крейт `tun` и `split()` + каналы, без Go-пула буферов и без
  `setupFD`/`F_DUPFD_CLOEXEC`/`CreateUnmonitoredTUNFromFD`; recycling буферов и
  Linux `setupFD` неприменимы. Задачи TUN завершаются при `close()` через abort
  и закрытие устройства.
- QUIC в этом порте — самостоятельный connection/session API
  (`connect(&PublicKey)` + `open_bi`), а не один stream на QUIC-соединение как
  в `yggdrasil-go`/`ygg-rs`. Поэтому лимит `max_concurrent_bidi_streams(1)`
  конфликтует с зафиксированным требованием «несколько stream'ов через одно
  соединение» и не применяется; применимы таймауты handshake/open_bi, таймаут
  ожидания первого входящего stream, отмена при shutdown и проверка ключа.
  `?sni=` к QUIC-API неприменим: `connect()` принимает ключ, а не URI; SNI для
  `wss://` уже поддержан в `PeerUri`.
- `allowed_public_keys` добавляется в TOML/JSON и `YggdrasilConfig`; malformed
  hex/длина/слабый ключ — ошибка загрузки/запуска, пустой список разрешает всех.
  Генератор конфига печатает поле в корне (не внутри `[node_info]`); misplaced
  `allowed_public_keys`/`node_info_privacy` внутри `[node_info]` логируются
  предупреждением и не трактуются как глобальные опции.
- `multicast`-правила интерфейсов: первое совпадение по glob выигрывает, включая
  правило с `beacon = false && listen = false`, которое исключает интерфейс и
  не даёт примениться более широкому правилу ниже. TLS accept в multicast
  оборачивается таймаутом; дочерние listen-токены отменяются при `close()`.

## 1. Ironwood: маршрутизация и pathfinder

- [x] `src/ironwood/network/router/mod.rs` — `lookup()`: для каждого peer key сначала
  отфильтровать ссылки до минимального `prio` этого пира, затем сравнивать кандидатов.
  Нельзя давать дешёвой резервной ссылке выигрывать у другой ноды из-за порядка обхода.
- [x] `src/ironwood/network/router/mod.rs` — `fix()`: определять `port_changed` для
  текущего `best_parent` (сравнить `responses[best_parent].port` с портом своего
  `RouterInfo`) и при смене порта запускать re-announce/refresh.
- [x] `src/ironwood/network/pathfinder.rs` — `handle_notify_inner()`: сначала проверять
  `notify.dest == self_key`; только чужие notify пересылать через lookup. Свои notify
  не должны уходить обратно из-за устаревших координат.
- [x] `src/ironwood/network/pathfinder.rs` — при валидном notify с тем же путём, но
  большим `seq`, обновлять сохранённый `info.seq` (только для рабочего пути), чтобы
  запоздавший старый notify не заменил рабочий путь; для сломанного пути тот же путь
  с новым `seq` должен снимать `broken`.
- [x] `src/ironwood/network/pathfinder.rs` — `handle_broken_inner()`: сначала проверять
  `broken.source == self_key`; чужие broken пересылать только через lookup.
- [x] Проверить `Router::handle_traffic` и обработку отложенного трафика на устаревшие
  координаты и доставку самому себе без лишнего lookup (доставка себе уже выполняется
  до lookup; test добавлен).
- [x] Проверить, что все проверки подписей (`public_key_verify` / handshake / link)
  отвергают low-order и неканонические ключи: проверка добавлена в
  `public_key_verify`, `Crypto::verify` и `SignedPacketConn::unpack_len`.
- [x] Добавить/портировать тесты на: порядок приоритетов ссылок, `port_changed`,
  notify/broken для себя с устаревшими координатами, продвижение `seq`, доставку
  трафика себе и пересылку чужого трафика.

## 2. yggdrasil-go 0.5.16: ссылки, пиры, листенеры

- [x] `src/yggdrasil.rs` — Go-карта ссылок с `linkType`/`kick`/backoff неприменима
  (см. решения выше); вместо неё сделаны поколения сессий, очистка метаданных
  через `Drop`-guard (включая отмену задач при `close()`), отмена listener'ов и
  удаление дубликатов/устаревших сессий без гонки с переподключением.
- [x] `src/yggdrasil.rs` — `?key=` в pinned URI должен быть ровно 32 байта;
  некорректный/weak ключ отвергается (`PeerUri::parse`, `rejects_malformed_peer_keys`,
  `rejects_weak_peer_key`).
- [x] `src/yggdrasil.rs` — ручной kick/переподключение сбрасывает отрицательный backoff;
  контексты эфемерных пиров не должны накапливаться. Прямого backoff в порте нет;
  повторное подключение по URI/паролю очищает старый URI (`SessionUriAction::Clear`),
  старые поколения не воскрешают метаданные, а завершённые сессии удаляются.
- [x] Семантика peer up/callback: пир считается up только после завершения handshake;
  регистрация выполняется в `connect_peer`/`spawn_peer_session` после handshake,
  входящие self/low-order/allowed-list проверки идут до регистрации, `node_info` и
  подсчёт пиров используют зарегистрированных пиров.
- [x] `src/quic/mod.rs`, `src/ws.rs`, TCP/listener-код — корректная отмена accept/listener
  при shutdown и отменяемые ожидания/каналы, без утечки задач: accept-циклы TCP/WS/
  multicast/QUIC используют `CancellationToken`, transient accept-ошибки повторяются
  с select по shutdown, асинхронный reader в `spawn_peer` отменяем и закрывает сокет,
  QUIC `accept` отменяется при закрытии узла; добавлены тесты таймаутов и shutdown.
- [x] Проверить применимость `findSuitableIP` с cancellation и Android source-binding;
  не переносится: Go-специфичный выбор локального адреса в текущей архитектуре
  `tokio::net::TcpStream`/`tokio_rustls` отсутствует.

## 3. multicast, CONNECT/QUIC/WS и конфиг

- [x] `src/multicast.rs` — правила интерфейсов применяются по порядку, первое совпадение
  выигрывает (включая правило `!beacon && !listen`, исключающее интерфейс);
  тесты `disabled_rule_excludes_interface`, `first_matching_rule_wins`. `close()`
  отменяет родительский токен и дочерние listener/handshake-токены; `AnnounceNow`
  в порте нет (беконы идут из `monitor_loop`), deadlock-пути отсутствуют;
  TLS accept и `meta`-handshake ограничены `CONNECT_TIMEOUT`, accept-ошибки
  повторяются с отменой.
- [x] Проверить `multicast_interfaces` и шаблон конфига: генератор печатает
  `filter = "*"`, `beacon`/`listen`/`port`/`priority`/`password`; правила и
  приоритеты ссылок соответствуют upstream-семантике первого совпадения.
- [x] `src/config/mod.rs` — `allowed_public_keys`: malformed hex/длина/weak/low-order
  ключ — ошибка, а не молчаливый пропуск; misplaced-опции шаблона внутри
  `[node_info]` детектируются и логируются; генерация печатает корневой
  `allowed_public_keys`, `[node_info.uu]` и `autopeer_interval`; `enabled = false`
  сохраняет настройки без эмиссии, `autopeer_interval = 0` → `None`; `[node_info]`
  с `[node_info.uu]` сохраняет пользовательские поля.
- [x] `src/ws.rs` — таймауты TLS/WebSocket handshake на dial и accept реализованы
  на уровне вызывающего кода (`CONNECT_TIMEOUT` вокруг `ws::client`/`ws::server`,
  TLS и `meta`-handshake); сам `ws.rs` остаётся таймаут-агностичным.
- [x] `src/quic/mod.rs` — таймауты QUIC handshake/открытия потока, ожидания первого
  входящего потока, отмена listener'а/соединений при shutdown, проверка ключа и
  очистка кэша; `max_concurrent_bidi_streams(1)` и `?sni=` не применяются (см.
  решения выше — порт поддерживает несколько stream'ов и `connect(&PublicKey)`).
- [x] Проверить admin/control API-эквиваленты: JSON admin-сокета в порте нет
  (только overlay `control`/proto-debug); fallback `getNodeInfo`/debug на себя
  реализован в `node_info_for`/`debug_remote_*`; лимит 1 MiB и таймаут 10 с к
  отсутствующему admin-сокету неприменимы (у debug-запросов свой таймаут).
- [x] Проверить TUN-часть: recycling буферов и Linux `setupFD`/
  `CreateUnmonitoredTUNFromFD` неприменимы (крейт `tun`, `split()` + канал).
  Добавлен общий `CancellationToken` для трёх задач: при EOF/ошибке TUN, разрыве
  канала или ошибке writer отменяются reader/writer/ygg->TUN, канал закрывается;
  не-TUN in-app режим не затронут.

## 4. Проверки

- [x] Точечные тесты новых исправлений (routing/pathfinder, ключи, allowed_public_keys,
  сессии/metadata cleanup, multicast-правила, QUIC shutdown/timeout, config-парсинг).
- [x] `cargo test --all-targets` — 137 lib + 2 integration + 1+1/doctests, 0 ошибок.
- [x] `cargo clippy --all-targets --all-features -- -D warnings` — чисто, без новых
  `unwrap`/`expect` в прод-коде; `#[allow]` только точечно с причиной.
- [x] Проверка генерации конфига: `[node_info.uu]`, `autopeer_interval`,
  `enabled = false`, `autopeer_interval = 0`, malformed `allowed_public_keys`
  (покрыто тестами `src/config/mod.rs` и ручным `-g`).
- [x] `cargo doc --no-deps`/doctests — 4 doctest пройдены, rustdoc собран.
- [x] `./build.sh` и пересборка трёх release-целей после правок:
  `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `x86_64-pc-windows-gnu`
  (все три `--all-targets` release-сборки завершились успешно, offline).

## 5. Документация и константы

- [x] `src/cli.rs` — константы/help совместимости: yggdrasil-go `0.5.16` (`acedffb`),
  ironwood `92de31e0`, wire-версия 0.5, baseline `ygg-rs` `0.3.3` (`0325a5f`);
  `src/lib.rs` обновлён.
- [x] `README.md`, `TODO.md`, `AGENTS.md` (подробно, по-русски) — перечислены
  синхронизированные коммиты: `yggdrasil-go` `c26760b..acedffb` / `v0.5.16`,
  `Arceliar/ironwood` `92de31e0` (PR #54–#58), применимые `ygg-rs` коммиты до
  `0325a5f`; устаревшие упоминания `0.5.15` устранены (в ROADMAP осталась только
  историческая расшифровка диапазона).
- [x] Зафиксировано правило приватности: URI с непустым `password=` никогда не
  публикуются в `uu.autopeering`/`uu.peers`; в конфиге исходные значения сохраняются.
- [x] Описан `uu.peers` (URI подключения, а не overlay IPv6; для `peer_tcp`/multicast
  синтезируется `tcp://ip:port?key=...`; входящие ссылки без `uri`) и `uu`-расширение.

## 6. Финальная проверка

- [x] `git status`/`git diff`: изменения относятся только к синхронизации; несвязанные
  staged/unstaged/untracked файлы (`.gitignore`, `.cargo/config.toml`, `Cargo.toml`/
  `Cargo.lock`, `build.sh`, Windows cross-build правки, `B`, `ygg-go/`, `ygg-rs/`)
  сохранены.
- [x] Коммиты не создавались (без явного запроса).
