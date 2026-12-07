//! Высокоуровневый API: пиры, overlay TCP/UDP и `node_info`.
//!
//! Низкоуровневый [`crate::ironwood`] работает с IPv6-пакетами и ключами.
//! Этот модуль добавляет то, что обычно нужно приложению:
//!
//! * подключение к пирам по URI/адресу ([`Yggdrasil::peer_uri`],
//!   [`Yggdrasil::peer_tcp`]);
//! * TCP/UDP внутри yggdrasil прямо в процессе, без TUN и портов ОС
//!   ([`Yggdrasil::tcp_connect_ip`], [`Yggdrasil::tcp_connect_key`],
//!   [`Yggdrasil::udp_connect_ip`], [`Yggdrasil::udp_connect_key`],
//!   [`Yggdrasil::tcp_listen`], [`Yggdrasil::udp_bind`]);
//! * `node_info` (JSON) и запрос `node_info` у другого узла.
//!
//! Соединения и слушатели ([`Yggdrasil::tcp_connect_ip`] и остальные) работают
//! через пользовательский TCP/IP-стек:
//! IPv6-пакеты разбираются внутри процесса, а порт существует только в
//! yggdrasil. TUN — отдельная, независимая опция ([`YggdrasilConfig::tun`]):
//! она создаёт системный интерфейс и не требуется для этого API.
//!
//! ```no_run
//! use std::net::Ipv6Addr;
//! use uu_yggdrasil::{YggdrasilConfig, new};
//!
//! # async fn run() -> std::io::Result<()> {
//! let mut config = YggdrasilConfig::default();
//! config.node_info.include_peers = true;
//! let yggdrasil = new(config).await?;
//!
//! yggdrasil
//!     .peer_uri("tcp://127.0.0.1:7992?key=<64 hex>&priority=10")
//!     .await?;
//! let stream = yggdrasil
//!     .tcp_connect_ip("200::1".parse::<Ipv6Addr>().unwrap(), 80)
//!     .await?;
//! let info = yggdrasil.node_info();
//! # let _ = (stream, info);
//! # Ok(())
//! # }
//! ```
//!
//! ## Autopeering и раздел `uu`
//!
//! В `yggdrasil-go` нет обмена адресами пиров: `getPeers` отдаёт только
//! ключи. Поэтому в `node_info` добавлен необязательный раздел `uu`
//! ([`UuNodeInfo`]), который Go-узлы просто игнорируют как неизвестное поле.
//! Формат:
//!
//! ```json
//! {
//!   "uu": {
//!     "autopeering": ["tcp://example.com:17992"],
//!     "peers": [
//!       {
//!         "key": "2a038bfc…",
//!         "uri": "tcp://peer.example.net:1514?key=2a038bfc…",
//!         "origin": "explicit"
//!       }
//!     ]
//!   }
//! }
//! ```
//!
//! * `autopeering` — адреса, которые узел предлагает другим для подключения.
//!   Их читает фоновая задача autopeering, включаемая через
//!   [`YggdrasilConfig::autopeer_interval`].
//! * `peers` — снимок прямых пиров для диагностики и внешних наблюдателей;
//!   включается [`UuNodeInfo::include_peers`]. Поле `uri` — реальный
//!   транспортный URI, по которому **мы** подключились, а не overlay-IPv6.
//!
//! Причина каждого соединения ([`PeerOrigin`]) хранится только локально:
//! она доступна через [`Yggdrasil::peer_origin`] и
//! [`Yggdrasil::peer_origins`], печатается в CLI `control`, но никогда не
//! передаётся в `node_info`.
//!
//! Приватность: URI с непустым `password=` не публикуются ни в
//! `uu.autopeering`, ни в `uu.peers` — за паролем может стоять приватный
//! хост. У входящих соединений `uri` отсутствует: listen-адрес удалённого
//! узла нам неизвестен, его можно взять из `uu.autopeering` самого узла.

use crate::address::{Address, addr_for_key, addr_get_key};
use crate::config::MulticastInterfaceConfig;
use crate::inproc::{Engine, YggTcpListener, YggTcpStream, YggUdpSocket};
use crate::ironwood::{
    network::{Config, Ironwood, PublicKey, handshake_async, public_key_from_bytes, spawn_conn},
    types::{
        addr::KeyAddr,
        packetconn::{PacketConn as _, PacketConnBase},
    },
};
use crate::ws;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fmt::Write as _,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    process::Command,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const NODE_INFO_TIMEOUT: Duration = Duration::from_secs(6);
/// Сколько адресов из одного `uu.autopeering` пробовать за один опрос.
const AUTOPEER_MAX_ADDRESSES: usize = 8;
const MAX_NODE_INFO: usize = 16_384;
const MAX_BUFFERED_PACKETS: usize = 64;
const TUN_BUF_SIZE: usize = 65_575;

const TYPE_SESSION_PROTO: u8 = 2;
const TYPE_NODE_INFO_REQUEST: u8 = 1;
const TYPE_NODE_INFO_RESPONSE: u8 = 2;
const TYPE_PROTO_DEBUG: u8 = 255;

const TYPE_DEBUG_GET_SELF_REQUEST: u8 = 1;
const TYPE_DEBUG_GET_SELF_RESPONSE: u8 = 2;
const TYPE_DEBUG_GET_PEERS_REQUEST: u8 = 3;
const TYPE_DEBUG_GET_PEERS_RESPONSE: u8 = 4;
const TYPE_DEBUG_GET_TREE_REQUEST: u8 = 5;
const TYPE_DEBUG_GET_TREE_RESPONSE: u8 = 6;

const DEBUG_REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
/// Заголовок ответа: `TYPE_PROTO_DEBUG` + подтип.
const DEBUG_RESPONSE_OVERHEAD: usize = 2;
/// Префикс `TYPE_SESSION_PROTO`, который добавляет [`Ironwood::send_proto`].
const SESSION_PROTO_OVERHEAD: usize = 1;

type PendingDebug = Mutex<HashMap<(PublicKey, DebugRequest), oneshot::Sender<Vec<u8>>>>;

/// Вид удалённого служебного запроса.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DebugRequest {
    SelfInfo,
    Peers,
    Tree,
}

impl DebugRequest {
    const fn request_type(self) -> u8 {
        match self {
            Self::SelfInfo => TYPE_DEBUG_GET_SELF_REQUEST,
            Self::Peers => TYPE_DEBUG_GET_PEERS_REQUEST,
            Self::Tree => TYPE_DEBUG_GET_TREE_REQUEST,
        }
    }

    const fn response_type(self) -> u8 {
        match self {
            Self::SelfInfo => TYPE_DEBUG_GET_SELF_RESPONSE,
            Self::Peers => TYPE_DEBUG_GET_PEERS_RESPONSE,
            Self::Tree => TYPE_DEBUG_GET_TREE_RESPONSE,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::SelfInfo => "getSelf",
            Self::Peers => "getPeers",
            Self::Tree => "getTree",
        }
    }
}

/// Настройки TUN.
///
/// TUN — независимая опция: она создаёт системный интерфейс для приложений,
/// которые ходят по IPv6 через ОС. `tcp_connect_*`, [`Yggdrasil::tcp_listen`]
/// и [`Yggdrasil::udp_bind`] работают без него.
/// Если `YggdrasilConfig::tun == None`, интерфейс не создаётся.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Имя интерфейса (до 15 символов).
    pub name: String,
    /// MTU интерфейса. Yggdrasil обычно использует 65535.
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "yggdrasil0".to_owned(),
            mtu: 65_535,
        }
    }
}

/// Наше расширение `node_info`: необязательный раздел `uu`.
///
/// `yggdrasil-go` не знает этот раздел и сохраняет его как произвольное поле
/// JSON, поэтому расширение не ломает совместимость по проводу. Раздел
/// появляется в `node_info` только при [`enabled`](Self::enabled) = `true`.
///
/// # Формат
///
/// ```json
/// {
///   "uu": {
///     "autopeering": ["tcp://example.com:17992"],
///     "peers": [
///       {
///         "key": "2a038bfc…",
///         "uri": "tcp://peer.example.net:1514?key=2a038bfc…",
///         "origin": "explicit"
///       }
///     ]
///   }
/// }
/// ```
///
/// * [`autopeering`](Self::autopeering) — адреса, по которым другие узлы
///   могут подключиться к этому узлу.
/// * `peers` — диагностический снимок прямых пиров; включается
///   [`include_peers`](Self::include_peers). `uri` — транспортный URI, по
///   которому мы подключились, а не overlay-IPv6.
///
/// # Приватность
///
/// Адреса и URI с непустым `password=` не публикуются вообще: пароль обычно
/// означает приватный хост. В `uu.autopeering` они отфильтровываются при
/// эмиссии `node_info`; в `uu.peers` для такого пира остаются только `key` и
/// `origin`. Сам конфиг при этом не меняется.
///
/// # Пример
///
/// ```rust,no_run
/// use uu_yggdrasil::{UuNodeInfo, YggdrasilConfig};
///
/// let mut config = YggdrasilConfig::default();
/// config.node_info.uu = UuNodeInfo {
///     enabled: true,
///     autopeering: vec!["tcp://example.com:17992".to_owned()],
///     include_peers: true,
/// };
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct UuNodeInfo {
    /// Публиковать раздел `uu` в `node_info`.
    ///
    /// В JSON не сериализуется и не влияет на приём чужого `uu`: для разбора
    /// используйте [`UuNodeInfo::from_node_info`]. По умолчанию `false`,
    /// поэтому обычный узел ведёт себя как `yggdrasil-go`.
    #[serde(skip)]
    pub enabled: bool,
    /// URI, по которым другие узлы могут подключиться к этому узлу.
    ///
    /// Поддерживаются схемы `tcp://`, `ws://` и `wss://`; query может
    /// содержать `key`, `priority`, `password` и `sni`. Обычно сюда кладут
    /// адреса своих listener'ов ([`Yggdrasil::listen_uri`]).
    ///
    /// Входящий autopeering пробует не более восьми адресов из одного
    /// `node_info` за цикл. Адреса с непустым `password=` в `node_info` не
    /// попадают, но остаются в конфиге и используются локально.
    pub autopeering: Vec<String>,
    /// Публиковать в `uu` массив `peers` — снимок прямых пиров.
    ///
    /// Каждый элемент содержит:
    ///
    /// * `key` — hex-ключ пира;
    /// * `uri` — URI, по которому **мы** подключились (если известен и не
    ///   содержит пароль);
    /// * `origin` — [`PeerOrigin`] (`explicit`, `multicast`, `autopeer`),
    ///   если причина записана.
    ///
    /// В список попадают только прямые соединения, без транзитных узлов. Для
    /// входящих соединений `uri` отсутствует: listen-адрес подключившегося
    /// узла неизвестен. URI с непустым `password=` не публикуется.
    ///
    /// По умолчанию `false`. Поле диагностическое: autopeering читает только
    /// [`autopeering`](Self::autopeering) и `peers` не использует.
    #[serde(skip)]
    pub include_peers: bool,
}

impl UuNodeInfo {
    /// Извлечь раздел `uu` из JSON `node_info` удалённого узла.
    ///
    /// Если раздел присутствует и корректно разбирается, возвращается
    /// структура с [`enabled`](Self::enabled) = `true`. Отсутствующий,
    /// некорректный или не-объектный раздел даёт [`Default`], то есть
    /// выключенное расширение.
    ///
    /// Разбирается только [`autopeering`](Self::autopeering): `peers` —
    /// диагностическое поле и здесь игнорируется. Неизвестные поля JSON
    /// пропускаются, поэтому добавление новых полей не ломает старые версии.
    #[must_use]
    pub fn from_node_info(info: &Value) -> Self {
        let Some(value) = info.get("uu") else {
            return Self::default();
        };
        let Ok(mut uu) = serde_json::from_value::<Self>(value.clone()) else {
            return Self::default();
        };
        uu.enabled = true;
        uu
    }
}

/// Настройки `node_info`, которые узел отдаёт другим узлам.
///
/// `node_info` — JSON-объект, который узел возвращает на запрос
/// `getNodeInfo`. Он совместим с `yggdrasil-go`, а сверху добавлены
/// необязательные поля: диагностический `peers` и раздел [`uu`](Self::uu).
///
/// Пример сформированного объекта:
///
/// ```json
/// {
///   "buildname": "uu-yggdrasil",
///   "buildversion": "0.1.0",
///   "buildplatform": "linux",
///   "buildarch": "x86_64",
///   "peers": [{"key": "2a03…", "address": "200:d97c:…"}],
///   "uu": {"autopeering": ["tcp://example.com:17992"]}
/// }
/// ```
///
/// Настройки не отправляются сами по себе: `node_info` собирается при каждом
/// запросе в [`Yggdrasil::node_info`], поэтому изменения полей подхватываются
/// без перезапуска.
///
/// [`fields`](Self::fields), [`privacy`](Self::privacy) и
/// [`include_peers`](Self::include_peers) заполняются загрузчиком TOML/JSON
/// (`node_info`, `node_info_privacy`, `node_info_include_peers`). Раздел
/// [`uu`](Self::uu) настраивается только программно: в файлах конфигурации
/// его нет.
#[derive(Debug, Clone, Default)]
pub struct NodeInfoConfig {
    /// Произвольные поля JSON верхнего уровня.
    ///
    /// Копируются в ответ как есть и перекрываются стандартными полями
    /// (`buildname` и т.д.), если имена совпадают. Удобно для собственных
    /// метаданных, которые не конфликтуют с Yggdrasil.
    pub fields: Map<String, Value>,
    /// Не добавлять `buildname`/`buildversion`/`buildplatform`/`buildarch`.
    ///
    /// Используйте, если не хотите раскрывать версию и платформу узла.
    /// Поле [`fields`](Self::fields) и раздел [`uu`](Self::uu) при этом
    /// публикуются как обычно.
    pub privacy: bool,
    /// Добавлять в ответ `peers` — ключи и overlay-адреса текущих пиров.
    ///
    /// Это поле верхнего уровня, совместимое с `yggdrasil-go`. В отличие от
    /// [`UuNodeInfo::include_peers`], здесь нет причины подключения и
    /// транспортного URI. Для диагностики предпочтительнее `uu.peers`:
    /// он не раскрывает overlay-адреса, но показывает реальный путь.
    pub include_peers: bool,
    /// Наше расширение `uu`: адреса для autopeering и снимок пиров.
    ///
    /// По умолчанию выключено ([`UuNodeInfo::enabled`] = `false`), поэтому
    /// узел ведёт себя как обычный `yggdrasil-go`.
    pub uu: UuNodeInfo,
}

/// Конфигурация высокоуровневого узла.
///
/// Собирается через [`Default`] и поля, затем передаётся в
/// [`Yggdrasil::new`]. Все поля публичные, поэтому можно либо менять их
/// напрямую, либо использовать вспомогательные методы вроде
/// [`with_tun`](Self::with_tun).
///
/// Минимальный узел без TUN, multicast и autopeering:
///
/// ```rust,no_run
/// use uu_yggdrasil::YggdrasilConfig;
///
/// # async fn run() -> std::io::Result<()> {
/// let mut config = YggdrasilConfig::default();
/// config.multicast_interfaces.clear();
/// config.autopeer_interval = None;
/// let node = uu_yggdrasil::new(config).await?;
/// # let _ = node;
/// # Ok(())
/// # }
/// ```
///
/// [`Default`] генерирует случайный ed25519-ключ, не создаёт TUN, не
/// запускает multicast (пустой список интерфейсов) и включает autopeering
/// с интервалом 30 секунд.
pub struct YggdrasilConfig {
    /// Долговременный ed25519-ключ узла.
    ///
    /// Из него выводятся публичный ключ и overlay-IPv6-адрес. Для стабильного
    /// адреса между запусками сохраните ключ и подставьте его сюда; иначе
    /// [`Default`] каждый раз создаёт новый.
    pub private_key: SigningKey,
    /// Параметры ironwood: таймауты, bloom-фильтры, буферы и т.п.
    ///
    /// Обычно достаточно [`Default`]. Меняйте осторожно: значения влияют на
    /// совместимость и поведение маршрутизации.
    pub network: Config,
    /// Создать системный TUN-интерфейс.
    ///
    /// TUN нужен только приложениям, которые ходят по IPv6 через ОС. Всё
    /// API [`Yggdrasil::tcp_connect_key`], [`Yggdrasil::tcp_listen`],
    /// [`Yggdrasil::udp_bind`] работает без него. `None` (по умолчанию)
    /// означает «TUN не создавать». Для создания интерфейса нужны
    /// `root`/`CAP_NET_ADMIN`.
    pub tun: Option<TunConfig>,
    /// Содержимое `node_info`, которое узел отдаёт другим.
    ///
    /// См. [`NodeInfoConfig`]. Здесь же включается расширение `uu`.
    pub node_info: NodeInfoConfig,
    /// Интерфейсы для multicast-обнаружения пиров в локальной сети.
    ///
    /// Пустой список (по умолчанию для библиотеки) выключает обнаружение.
    /// Загрузчик конфига включает его, если секция не задана. Формат
    /// интерфейсов и фильтры описаны в [`MulticastInterfaceConfig`].
    pub multicast_interfaces: Vec<MulticastInterfaceConfig>,
    /// Интервал фонового опроса `node_info` пиров для autopeering.
    ///
    /// `None` выключает autopeering. При `Some(interval)` раз в интервал
    /// выбирается случайный **прямой** подключённый пир, у него
    /// запрашивается `node_info` и из `uu.autopeering` берутся адреса.
    /// К каждому адресу выполняется подключение, если соединения с этим
    /// узлом ещё нет; на цикл пробуется не более восьми адресов.
    ///
    /// Autopeering — наше расширение: `yggdrasil-go` раздел `uu` не
    /// публикует, поэтому от публичных Go-пиров новые адреса не приходят.
    /// Для работы нужен хотя бы один узел, публикующий `uu.autopeering`,
    /// например такой же `uu-yggdrasil`. Ошибки опроса и подключения не
    /// фатальны и только логируются на уровне `debug`.
    ///
    /// [`Default`] выставляет 30 секунд. Для отключения задайте `None`.
    pub autopeer_interval: Option<Duration>,
}

impl YggdrasilConfig {
    /// Включить TUN с настройками по умолчанию.
    #[must_use]
    pub fn with_tun(mut self) -> Self {
        self.tun = Some(TunConfig::default());
        self
    }
}

impl Default for YggdrasilConfig {
    fn default() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("getrandom failed");
        Self {
            private_key: SigningKey::from_bytes(&seed),
            network: Config::default(),
            tun: None,
            node_info: NodeInfoConfig::default(),
            // Библиотечный default не занимает порты и не шлёт multicast.
            // Загрузчик конфига включает обнаружение, если секции нет.
            multicast_interfaces: Vec::new(),
            autopeer_interval: Some(Duration::from_secs(30)),
        }
    }
}

/// Причина, по которой установлено соединение с пиром.
///
/// Значение хранится только локально и никогда не уходит в `node_info`.
/// Доступно через [`Yggdrasil::peer_origin`] и [`Yggdrasil::peer_origins`],
/// печатается в CLI `control` рядом с ключом пира.
///
/// Сериализуется в нижнем регистре (`explicit`, `multicast`, `autopeer`),
/// поэтому подходит и для собственных логов/метрик.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerOrigin {
    /// Явно задан: конфиг, список пиров, `peer_uri`/`peer_tcp` или
    /// входящее соединение на обычном TCP/WS-listener'е пиров.
    ///
    /// Для входящих соединений мы не знаем, каким способом удалённый узел
    /// нас нашёл, поэтому причина отражает только наш listener, а не его
    /// стратегию. Входящие через multicast помечаются отдельно
    /// ([`PeerOrigin::Multicast`]).
    Explicit,
    /// Найден multicast-обнаружением в локальной сети.
    ///
    /// Ставится для исходящих соединений к узлам, найденным beacon-пакетами
    /// на `ff02::114`, и для входящих после проверки `meta`-handshake.
    Multicast,
    /// Найден через `uu.autopeering` другого узла.
    ///
    /// Ставится только фоновой задачей autopeering
    /// ([`YggdrasilConfig::autopeer_interval`]).
    Autopeer,
}

impl PeerOrigin {
    /// Строковое имя причины для логов и CLI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Multicast => "multicast",
            Self::Autopeer => "autopeer",
        }
    }
}

impl std::fmt::Display for PeerOrigin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Информация о подключённом пире.
///
/// Возвращается методами [`Yggdrasil::peer_uri`] и [`Yggdrasil::peer_tcp`]
/// после успешного handshake. Содержит данные только что установленного
/// соединения; для уже существующего пира используйте
/// [`Yggdrasil::peer_origin`] и [`Yggdrasil::node_info_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    /// Публичный ed25519-ключ пира, проверенный handshake'ом.
    ///
    /// Если URI содержал `key=`, ключ сверен с ним; иначе принят тот, что
    /// прислал пир.
    pub key: PublicKey,
    /// Транспортный адрес, к которому мы подключились.
    ///
    /// Это адрес TCP-соединения (для WS/WSS — адрес нижележащего сокета),
    /// а не overlay-IPv6-адрес пира и не адрес его listener'а.
    pub address: SocketAddr,
    /// Приоритет соединения `0..=255` из URI или `priority=`.
    ///
    /// Ноль означает «без приоритета». Значение передаётся в handshake и
    /// используется ironwood для выбора линка.
    pub priority: u8,
    /// Почему мы подключились к этому пиру.
    ///
    /// [`PeerOrigin::Explicit`] для [`Yggdrasil::peer_uri`]/
    /// [`Yggdrasil::peer_tcp`], [`PeerOrigin::Autopeer`] для фонового
    /// autopeering'а. Остальные причины появляются только у соединений,
    /// установленных не через эти методы.
    pub origin: PeerOrigin,
}

/// Высокоуровневый узел yggdrasil.
pub struct Yggdrasil {
    inner: Arc<Inner>,
}

/// Создать узел (сокращение для [`Yggdrasil::new`]).
///
/// # Errors
/// См. [`Yggdrasil::new`].
pub async fn new(config: YggdrasilConfig) -> io::Result<Yggdrasil> {
    Yggdrasil::new(config).await
}

pub(crate) struct Inner {
    node: Arc<Ironwood>,
    secret: SigningKey,
    key: PublicKey,
    address: Address,
    node_info: NodeInfoConfig,
    addr_to_key: Arc<RwLock<HashMap<Address, PublicKey>>>,
    inproc: Mutex<Option<Engine>>,
    pending_packets: Mutex<HashMap<Address, Vec<Vec<u8>>>>,
    last_lookup: Mutex<HashMap<Address, Instant>>,
    lookup_notify: Notify,
    pending_info: Mutex<HashMap<PublicKey, Vec<oneshot::Sender<Value>>>>,
    pending_debug: PendingDebug,
    /// URI → ключ узла, к которому уже подключились. Нужен autopeering'у,
    /// чтобы не открывать второй линк туда, где соединение уже есть.
    connected_uris: Mutex<HashMap<String, PublicKey>>,
    /// Причина подключения для каждого известного пира.
    peer_origins: Mutex<HashMap<PublicKey, PeerOrigin>>,
    /// URI, по которому мы подключились к пиру (без пароля). Для входящих
    /// соединений остаётся пустым: их listen-адрес нам неизвестен.
    peer_uris: Mutex<HashMap<PublicKey, String>>,
    multicast: Mutex<Option<crate::multicast::Multicast>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    shutdown: CancellationToken,
}

impl Inner {
    pub(crate) const fn node(&self) -> &Arc<Ironwood> {
        &self.node
    }

    pub(crate) const fn secret(&self) -> &SigningKey {
        &self.secret
    }

    pub(crate) const fn key(&self) -> PublicKey {
        self.key
    }

    pub(crate) const fn address(&self) -> Address {
        self.address
    }

    pub(crate) const fn addr_to_key(&self) -> &Arc<RwLock<HashMap<Address, PublicKey>>> {
        &self.addr_to_key
    }

    pub(crate) const fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }
}

impl Yggdrasil {
    /// Создать узел.
    ///
    /// Последовательность инициализации:
    ///
    /// 1. Из [`YggdrasilConfig::private_key`] выводятся публичный ключ и
    ///    overlay-адрес.
    /// 2. Поднимается ядро ironwood с [`YggdrasilConfig::network`].
    /// 3. Запускаются фоновые задачи: обслуживание router/pathfinder,
    ///    разрешение адресов, приём proto-сообщений.
    /// 4. Если задан [`YggdrasilConfig::tun`], создаётся системный
    ///    интерфейс (нужны `root`/`CAP_NET_ADMIN`).
    /// 5. Если [`YggdrasilConfig::multicast_interfaces`] не пуст,
    ///    запускается multicast-обнаружение. Ошибка запуска не фатальна:
    ///    пишется `warn`, узел продолжает работать.
    /// 6. Если [`YggdrasilConfig::autopeer_interval`] задан, запускается
    ///    фоновая задача autopeering.
    ///
    /// TUN, multicast и autopeering независимы: любой можно выключить,
    /// остальные продолжат работать.
    ///
    /// # Errors
    /// Ошибка создания TUN, настройки адреса/маршрута или инициализации ядра.
    /// При ошибке TUN уже запущенные задачи и ядро корректно останавливаются.
    #[allow(
        clippy::too_many_lines,
        clippy::unused_async,
        clippy::unused_async_trait_impl
    )]
    pub async fn new(mut config: YggdrasilConfig) -> io::Result<Self> {
        let key = config.private_key.verifying_key();
        let address = addr_for_key(key.as_bytes());

        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<PublicKey>();
        let old_notify = Arc::clone(&config.network.path_notify);
        config.network.path_notify = Arc::new(move |k| {
            let _ = notify_tx.send(*k);
            old_notify(k);
        });

        debug!(
            key = %hex(key.as_bytes()),
            address = %Ipv6Addr::from(address),
            "yggdrasil: node starting"
        );
        let node = Ironwood::new(&config.private_key, config.network)
            .map_err(|e| io::Error::other(format!("ironwood init: {e:?}")))?;

        let inner = Arc::new(Inner {
            node: Arc::clone(&node),
            secret: config.private_key.clone(),
            key,
            address,
            node_info: config.node_info,
            addr_to_key: Arc::new(RwLock::new(HashMap::new())),
            inproc: Mutex::new(None),
            pending_packets: Mutex::new(HashMap::new()),
            last_lookup: Mutex::new(HashMap::new()),
            lookup_notify: Notify::new(),
            pending_info: Mutex::new(HashMap::new()),
            pending_debug: Mutex::new(HashMap::new()),
            connected_uris: Mutex::new(HashMap::new()),
            peer_origins: Mutex::new(HashMap::new()),
            peer_uris: Mutex::new(HashMap::new()),
            multicast: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            shutdown: CancellationToken::new(),
        });

        // Периодическое обслуживание router/pathfinder/session.
        {
            let node = Arc::clone(&node);
            let shutdown = inner.shutdown.clone();
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = sleep(Duration::from_millis(100)) => node.do_maintenance(),
                    }
                }
            });
            inner.push_task(task);
        }

        // Полные ключи из path-notify: addr -> key, затем разбудить
        // ожидающих и отправить пакеты, стоявшие в очереди.
        {
            let task_inner = Arc::clone(&inner);
            let task = tokio::spawn(async move {
                while let Some(key) = notify_rx.recv().await {
                    let addr = addr_for_key(key.as_bytes());
                    task_inner
                        .addr_to_key
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(addr, key);
                    task_inner.lookup_notify.notify_waiters();
                    task_inner.flush_buffered(addr).await;
                }
            });
            inner.push_task(task);
        }

        // Входящие протокольные сообщения: node_info и удалённая диагностика.
        {
            let task_inner = Arc::clone(&inner);
            let task = tokio::spawn(async move {
                while let Some((from, payload)) = task_inner.node.recv_proto().await {
                    task_inner.handle_proto(from, &payload).await;
                }
            });
            inner.push_task(task);
        }

        if let Some(tun_config) = config.tun
            && let Err(error) = inner.start_tun(&tun_config)
        {
            inner.shutdown.cancel();
            let _ = node.close();
            let tasks = inner
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain(..)
                .collect::<Vec<_>>();
            for task in tasks {
                task.abort();
            }
            return Err(error);
        }

        if !config.multicast_interfaces.is_empty() {
            match crate::multicast::start(&inner, config.multicast_interfaces) {
                Ok(multicast) => {
                    *inner
                        .multicast
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(multicast);
                }
                Err(error) => {
                    tracing::warn!(%error, "multicast: failed to start");
                }
            }
        }

        if let Some(interval) = config.autopeer_interval {
            let task_inner = Arc::clone(&inner);
            let shutdown = inner.shutdown.clone();
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = sleep(interval) => task_inner.autopeer_once().await,
                    }
                }
            });
            inner.push_task(task);
        }

        Ok(Self { inner })
    }

    /// Низкоуровневый узел ironwood.
    ///
    /// Нужен для собственных протоколов поверх IPv6: отправки пакетов,
    /// работы с сессиями и path-lookup. Высокоуровневые методы этого типа
    /// используют тот же `Arc<Ironwood>`, поэтому изменения видны обоим.
    /// Не закрывайте возвращённый узел вручную, пока жив [`Yggdrasil`].
    #[must_use]
    pub fn node(&self) -> Arc<Ironwood> {
        Arc::clone(&self.inner.node)
    }

    /// Локальный публичный ed25519-ключ.
    ///
    /// Именно он идентифицирует узел в сети; overlay-адрес выводится из него
    /// через [`addr_for_key`].
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.inner.key
    }

    /// Локальный IPv6-адрес в yggdrasil-сети.
    ///
    /// Детерминированно выводится из [`Self::public_key`], поэтому одинаков
    /// между запусками при том же ключе. Это адрес внутри overlay, а не
    /// транспортный адрес listener'а.
    #[must_use]
    pub fn address(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.inner.address)
    }

    /// Причина, по которой узел сейчас соединён с `key`.
    ///
    /// `None`, если пир не подключён (даже если причина когда-то
    /// записывалась) или если причина не сохранилась. Значение ставится при
    /// установке соединения: [`PeerOrigin::Explicit`] для ручных подключений
    /// и входящих, [`PeerOrigin::Multicast`] для обнаруженных в локальной
    /// сети, [`PeerOrigin::Autopeer`] для найденных через `uu.autopeering`.
    ///
    /// Причина локальна и в `node_info` не передаётся.
    #[must_use]
    pub fn peer_origin(&self, key: PublicKey) -> Option<PeerOrigin> {
        if !self.inner.node.peer_keys().contains(&key) {
            return None;
        }
        self.inner
            .peer_origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .copied()
    }

    /// Причины подключения всех текущих пиров.
    ///
    /// Возвращаются только подключённые пиры, для которых причина известна.
    /// Список отсортирован по ключу, поэтому пригоден для стабильного вывода
    /// в CLI и логах. Снимок делается под коротким lock'ом; во время вызова
    /// соединения могут меняться.
    #[must_use]
    pub fn peer_origins(&self) -> Vec<(PublicKey, PeerOrigin)> {
        let origins = self
            .inner
            .peer_origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .node
            .peer_keys()
            .into_iter()
            .filter_map(|key| origins.get(&key).copied().map(|origin| (key, origin)))
            .collect()
    }

    /// Подключиться к пиру по URI и запомнить URI для `uu.peers`.
    ///
    /// Поддерживаются схемы:
    ///
    /// * `tcp://host:port` — обычный TCP;
    /// * `ws://host:port/path` — WebSocket без TLS;
    /// * `wss://host:port/path` — WebSocket поверх TLS (проверка цепочки не
    ///   выполняется, ключ сверяется handshake'ом).
    ///
    /// Query-параметры:
    ///
    /// * `key=<64 hex>` — ожидаемый публичный ключ. Если задан и не совпал с
    ///   ключом из handshake, соединение отклоняется.
    /// * `password=<...>` — пароль `meta`-handshake. Такой URI считается
    ///   приватным и **не публикуется** в `uu.peers`/`uu.autopeering`.
    /// * `priority=<0..255>` — приоритет линка, по умолчанию `0`.
    /// * `sni=<name>` — имя для TLS (только `wss://`).
    ///
    /// `host` может быть именем DNS или литералом (IPv6 — в квадратных
    /// скобках). Если задан `key`, соединение всё равно устанавливается по
    /// адресу из URI, а не по ключу.
    ///
    /// После успешного handshake URI (без пароля) запоминается и попадает в
    /// `uu.peers`, если включён [`UuNodeInfo::include_peers`]; см.
    /// [`Yggdrasil::node_info`].
    ///
    /// # Errors
    /// Некорректный URI, неподдерживаемая схема, ошибка DNS/соединения,
    /// таймаут (10 секунд), TLS/WebSocket или handshake, несовпадение ключа.
    pub async fn peer_uri(&self, uri: &str) -> io::Result<PeerInfo> {
        self.inner.connect_uri(uri, PeerOrigin::Explicit).await
    }

    /// Подключиться к TCP-пиру по голому адресу, без URI.
    ///
    /// Пароль не используется, приоритет `0`, ожидаемый ключ не задан:
    /// принимается ключ из handshake. Для `uu.peers` синтезируется URI
    /// `tcp://ip:port?key=<hex>`; IPv6-литерал берётся в квадратные скобки.
    ///
    /// Если нужен пароль, приоритет, WebSocket или проверка ключа,
    /// используйте [`Self::peer_uri`].
    ///
    /// # Errors
    /// Ошибка TCP-соединения, таймаут (10 секунд) или handshake.
    pub async fn peer_tcp<I: Into<IpAddr>>(&self, ip: I, port: u16) -> io::Result<PeerInfo> {
        self.inner
            .connect_peer(
                SocketAddr::new(ip.into(), port),
                None,
                &[],
                0,
                PeerOrigin::Explicit,
            )
            .await
    }

    /// Слушать входящие подключения пиров по URI.
    ///
    /// Поддерживаются:
    ///
    /// * `tcp://host:port` — TCP-listener;
    /// * `ws://host:port/path` — WebSocket-listener;
    ///
    /// с query `password=<...>` и `priority=<0..255>`.
    ///
    /// `wss://`-listener **не поддерживается** (как и в `yggdrasil-go`):
    /// TLS обычно терминирует reverse proxy, а не сам узел. Используйте
    /// `ws://` за прокси с TLS.
    ///
    /// Порт `0` означает эфемерный порт; фактический адрес возвращается.
    /// Входящие соединения получают [`PeerOrigin::Explicit`]. Их транспортный
    /// URI в `uu.peers` не попадает: listen-адрес удалённого узла по
    /// `meta`-handshake неизвестен.
    ///
    /// # Errors
    /// Некорректный URI, неподдерживаемая схема (`wss://`), ошибка
    /// DNS или bind/listen.
    pub async fn listen_uri(&self, uri: &str) -> io::Result<SocketAddr> {
        let parsed = PeerUri::parse(uri)?;
        let addr = resolve_first(&parsed.host, parsed.port).await?;
        match parsed.scheme {
            PeerScheme::Tcp => {
                self.listen_tcp_options(addr, &parsed.password, parsed.priority)
                    .await
            }
            PeerScheme::Ws => {
                self.listen_ws_options(addr, &parsed.password, parsed.priority)
                    .await
            }
            PeerScheme::Wss => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WSS listener is not supported; use WS behind a TLS reverse proxy",
            )),
        }
    }

    /// Слушать входящие TCP-подключения пиров без пароля.
    ///
    /// Возвращает фактический локальный адрес, что удобно при порте `0`.
    /// Это listener для **пиров** (транспорт Yggdrasil), а не для
    /// приложений: прикладные порты внутри overlay открываются через
    /// [`Self::tcp_listen`].
    ///
    /// # Errors
    /// Ошибка bind/listen.
    pub async fn listen_tcp(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        self.listen_tcp_options(addr, &[], 0).await
    }

    /// Слушать входящие WebSocket-подключения пиров без TLS и пароля.
    ///
    /// Возвращает фактический локальный адрес. Для TLS используйте
    /// reverse proxy и [`Self::listen_uri`] с `ws://`, либо [`Self::listen_ws`]
    /// за прокси. `wss://`-listener намеренно не поддерживается.
    ///
    /// # Errors
    /// Ошибка bind/listen.
    pub async fn listen_ws(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        self.listen_ws_options(addr, &[], 0).await
    }

    async fn listen_tcp_options(
        &self,
        addr: SocketAddr,
        password: &[u8],
        priority: u8,
    ) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let inner = Arc::clone(&self.inner);
        let password = password.to_vec();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                let task_inner = Arc::clone(&inner);
                let secret = task_inner.secret.clone();
                let password = password.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    let Ok(Ok(meta)) = timeout(
                        CONNECT_TIMEOUT,
                        handshake_async(&mut stream, &secret, &password, priority),
                    )
                    .await
                    else {
                        return;
                    };
                    if meta.public_key == task_inner.key() {
                        return;
                    }
                    task_inner.record_peer_origin(meta.public_key, PeerOrigin::Explicit);
                    let _ = spawn_conn(
                        Arc::clone(&task_inner.node),
                        meta.public_key,
                        Box::new(stream),
                        priority,
                    )
                    .await;
                });
            }
        });
        self.inner.push_task(task);
        Ok(local)
    }

    async fn listen_ws_options(
        &self,
        addr: SocketAddr,
        password: &[u8],
        priority: u8,
    ) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let inner = Arc::clone(&self.inner);
        let password = password.to_vec();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let task_inner = Arc::clone(&inner);
                let secret = task_inner.secret.clone();
                let password = password.clone();
                tokio::spawn(async move {
                    let _ = stream.set_nodelay(true);
                    let Ok(Ok(mut websocket)) = timeout(CONNECT_TIMEOUT, ws::server(stream)).await
                    else {
                        return;
                    };
                    let Ok(Ok(meta)) = timeout(
                        CONNECT_TIMEOUT,
                        handshake_async(&mut websocket, &secret, &password, priority),
                    )
                    .await
                    else {
                        return;
                    };
                    if meta.public_key == task_inner.key() {
                        return;
                    }
                    task_inner.record_peer_origin(meta.public_key, PeerOrigin::Explicit);
                    let _ = spawn_conn(
                        Arc::clone(&task_inner.node),
                        meta.public_key,
                        Box::new(websocket),
                        priority,
                    )
                    .await;
                });
            }
        });
        self.inner.push_task(task);
        Ok(local)
    }

    /// Слушать TCP-порт внутри yggdrasil, не занимая порт ОС.
    ///
    /// Это пользовательский TCP/IP-стек: клиенты из yggdrasil подключаются к
    /// этому порту обычным TCP, а приложение получает [`YggTcpStream`].
    /// Работает независимо от того, создан ли системный TUN-интерфейс.
    ///
    /// # Errors
    /// Порт `0` или порт уже занят внутри этого узла.
    pub async fn tcp_listen(&self, port: u16) -> io::Result<YggTcpListener> {
        debug!(port, address = %self.address(), "yggdrasil: TCP listen");
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP port must not be zero",
            ));
        }
        self.inner.start_inproc().tcp_listen(port).await
    }

    /// Подключиться по TCP по IPv6-адресу.
    ///
    /// Выполняет path-lookup адреса, затем открывает соединение через
    /// пользовательский стек (без TUN). Если ключ узла уже известен,
    /// используйте [`Self::tcp_connect_key`].
    ///
    /// # Errors
    /// IPv4-адрес, порт `0`, lookup или таймаут установки соединения.
    pub async fn tcp_connect_ip<I: Into<IpAddr>>(
        &self,
        ip: I,
        port: u16,
    ) -> io::Result<YggTcpStream> {
        let ip = match ip.into() {
            IpAddr::V6(ip) => ip,
            IpAddr::V4(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "yggdrasil uses IPv6 addresses",
                ));
            }
        };
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP port must not be zero",
            ));
        }
        let key = self.inner.ensure_key(ip).await?;
        debug!(
            dest = %ip,
            port,
            key = %hex(key.as_bytes()),
            "yggdrasil: TCP connect by address"
        );
        self.inner
            .start_inproc()
            .tcp_connect(ip, port, Some(key))
            .await
    }

    /// Подключиться по TCP по публичному ключу узла.
    ///
    /// Адрес назначения вычисляется из ключа, path-lookup не нужен.
    ///
    /// # Errors
    /// Порт `0`, таймаут установки соединения или разрыв.
    pub async fn tcp_connect_key(&self, key: PublicKey, port: u16) -> io::Result<YggTcpStream> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP port must not be zero",
            ));
        }
        let ip = self.inner.map_key(key);
        debug!(
            dest = %ip,
            port,
            key = %hex(key.as_bytes()),
            "yggdrasil: TCP connect by key"
        );
        self.inner
            .start_inproc()
            .tcp_connect(ip, port, Some(key))
            .await
    }

    /// Слушать UDP-порт внутри yggdrasil, не занимая порт ОС.
    ///
    /// # Errors
    /// Порт `0` или порт уже занят внутри этого узла.
    pub async fn udp_bind(&self, port: u16) -> io::Result<YggUdpSocket> {
        debug!(port, address = %self.address(), "yggdrasil: UDP bind");
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP port must not be zero",
            ));
        }
        self.inner
            .start_inproc()
            .udp_bind(port, Arc::clone(&self.inner))
            .await
    }

    /// Открыть connected UDP-сокет по IPv6-адресу.
    ///
    /// Выполняет path-lookup адреса и возвращает [`YggUdpSocket`] с адресом по
    /// умолчанию: [`YggUdpSocket::send`]/[`YggUdpSocket::recv`] работают без
    /// явной адресации. Стек in-process, TUN не нужен.
    ///
    /// # Errors
    /// IPv4-адрес, порт `0` или адрес не найден path-lookup'ом.
    pub async fn udp_connect_ip<I: Into<IpAddr>>(
        &self,
        ip: I,
        port: u16,
    ) -> io::Result<YggUdpSocket> {
        let ip = match ip.into() {
            IpAddr::V6(ip) => ip,
            IpAddr::V4(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "yggdrasil uses IPv6 addresses",
                ));
            }
        };
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP port must not be zero",
            ));
        }
        self.inner.ensure_key(ip).await?;
        self.inner
            .start_inproc()
            .udp_connect(ip, port, Arc::clone(&self.inner))
            .await
    }

    /// Открыть connected UDP-сокет по публичному ключу узла.
    ///
    /// Адрес назначения вычисляется из ключа, path-lookup не нужен.
    ///
    /// # Errors
    /// Порт `0` или пользовательский стек остановлен.
    pub async fn udp_connect_key(&self, key: PublicKey, port: u16) -> io::Result<YggUdpSocket> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP port must not be zero",
            ));
        }
        let ip = self.inner.map_key(key);
        self.inner
            .start_inproc()
            .udp_connect(ip, port, Arc::clone(&self.inner))
            .await
    }

    /// Создать QUIC-транспорт поверх yggdrasil-сети.
    ///
    /// Транспорт использует тот же узел, что и [`Self::tcp_listen`]/[`Self::udp_bind`],
    /// но не занимает порт ОС.
    ///
    /// # Errors
    /// Ошибка создания TLS-сертификата или QUIC-endpoint'а.
    pub fn quic(&self) -> io::Result<crate::quic::YggdrasilQuic> {
        crate::quic::YggdrasilQuic::new(&self.inner)
    }

    /// Собрать `node_info` этого узла.
    ///
    /// JSON генерируется на каждый вызов из [`NodeInfoConfig`], поэтому
    /// отражает текущее состояние:
    ///
    /// * [`NodeInfoConfig::privacy`] убирает поля `build*`;
    /// * [`NodeInfoConfig::include_peers`] добавляет верхнеуровневый `peers`
    ///   с ключами и overlay-адресами;
    /// * [`UuNodeInfo::include_peers`] добавляет `uu.peers` с ключом,
    ///   транспортным URI (если известен и без пароля) и причиной;
    /// * URI из `uu.autopeering` с непустым `password=` отфильтровываются.
    ///
    /// Тот же объект узел возвращает на запрос `getNodeInfo`.
    #[must_use]
    pub fn node_info(&self) -> Value {
        self.inner.node_info_json()
    }

    /// Запросить `node_info` у другого узла по его публичному ключу.
    ///
    /// Запрос идёт через overlay (proto-сообщение), прямой линк не обязателен:
    /// достаточно, чтобы ключ был достижим. Для собственного ключа сразу
    /// возвращается локальный [`Self::node_info`].
    ///
    /// Запрос повторяется раз в секунду до общего таймаута, потому что
    /// пакет может потеряться, пока сессия ещё не установлена.
    ///
    /// # Errors
    /// Таймаут (6 секунд), ошибка отправки или некорректный JSON.
    pub async fn node_info_for(&self, key: PublicKey) -> io::Result<Value> {
        self.inner.request_node_info(key).await
    }

    /// Запросить у удалённого узла `getSelf` (`debug_remoteGetSelf`).
    ///
    /// # Errors
    /// Таймаут (6 секунд), ошибка отправки или некорректный JSON.
    pub async fn debug_remote_get_self(&self, key: PublicKey) -> io::Result<Value> {
        if key == self.inner.key {
            return Ok(self.inner.debug_self_json());
        }
        let data = self
            .inner
            .request_debug(key, DebugRequest::SelfInfo)
            .await?;
        serde_json::from_slice(&data)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// Запросить у удалённого узла список пиров (`debug_remoteGetPeers`).
    ///
    /// # Errors
    /// Таймаут (6 секунд), ошибка отправки или некорректный ответ.
    pub async fn debug_remote_get_peers(&self, key: PublicKey) -> io::Result<Vec<PublicKey>> {
        if key == self.inner.key {
            return Ok(self.inner.node.peer_keys());
        }
        let data = self.inner.request_debug(key, DebugRequest::Peers).await?;
        Ok(decode_debug_keys(&data))
    }

    /// Запросить у удалённого узла ключи дерева (`debug_remoteGetTree`).
    ///
    /// # Errors
    /// Таймаут (6 секунд), ошибка отправки или некорректный ответ.
    pub async fn debug_remote_get_tree(&self, key: PublicKey) -> io::Result<Vec<PublicKey>> {
        if key == self.inner.key {
            return Ok(self.inner.node.tree_keys());
        }
        let data = self.inner.request_debug(key, DebugRequest::Tree).await?;
        Ok(decode_debug_keys(&data))
    }

    /// Закрыть узел и остановить фоновые задачи.
    ///
    /// Отменяет [`CancellationToken`], останавливает multicast, закрывает
    /// ironwood и прерывает все задачи, зарегистрированные через `push_task`.
    /// Вызывается автоматически из [`Drop`], повторный вызов безопасен.
    /// После закрытия API узла использовать нельзя.
    pub fn close(&self) {
        self.inner.shutdown.cancel();
        let multicast = self
            .inner
            .multicast
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(multicast) = multicast {
            multicast.close();
        }
        let _ = self.inner.node.close();
        for task in self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }
}

impl Drop for Yggdrasil {
    fn drop(&mut self) {
        self.close();
    }
}

impl Inner {
    /// Разобрать URI, установить транспорт и handshake.
    ///
    /// После успеха URI (без пароля) сохраняется в `peer_uris` для
    /// [`node_info_json`](Self::node_info_json). Если URI содержит пароль,
    /// ранее сохранённый URI удаляется: за паролем может стоять приватный
    /// хост, и старый публичный адрес больше не актуален.
    async fn connect_uri(&self, uri: &str, origin: PeerOrigin) -> io::Result<PeerInfo> {
        let parsed = PeerUri::parse(uri)?;
        let addr = resolve_first(&parsed.host, parsed.port).await?;
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer connect timed out"))??;
        stream.set_nodelay(true)?;

        let info = match parsed.scheme {
            PeerScheme::Tcp => {
                self.connect_stream(
                    stream,
                    addr,
                    parsed.key,
                    &parsed.password,
                    parsed.priority,
                    origin,
                )
                .await?
            }
            PeerScheme::Ws => {
                let websocket = timeout(CONNECT_TIMEOUT, ws::client(stream, &parsed.request_uri()))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "ws handshake timed out")
                    })??;
                self.connect_stream(
                    websocket,
                    addr,
                    parsed.key,
                    &parsed.password,
                    parsed.priority,
                    origin,
                )
                .await?
            }
            PeerScheme::Wss => {
                let tls = timeout(
                    CONNECT_TIMEOUT,
                    ws::tls_connect(stream, parsed.sni.as_deref().unwrap_or(&parsed.host)),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "wss TLS timed out"))??;
                let websocket = timeout(CONNECT_TIMEOUT, ws::client(tls, &parsed.request_uri()))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "wss handshake timed out")
                    })??;
                self.connect_stream(
                    websocket,
                    addr,
                    parsed.key,
                    &parsed.password,
                    parsed.priority,
                    origin,
                )
                .await?
            }
        };
        // URI с паролем не публикуем: за ним может стоять приватный хост.
        if parsed.password.is_empty() {
            self.record_peer_uri(info.key, parsed.connection_uri(info.key));
        } else {
            self.forget_peer_uri(info.key);
        }
        Ok(info)
    }

    /// Подключиться по голому `SocketAddr` (без строки URI).
    ///
    /// Используется [`super::Yggdrasil::peer_tcp`] и multicast'ом. Для
    /// публикации в `uu.peers` URI синтезируется как
    /// `tcp://ip:port?key=<hex>`; при непустом пароле URI не сохраняется.
    async fn connect_peer(
        &self,
        addr: SocketAddr,
        expected: Option<PublicKey>,
        password: &[u8],
        priority: u8,
        origin: PeerOrigin,
    ) -> io::Result<PeerInfo> {
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer connect timed out"))??;
        stream.set_nodelay(true)?;
        let info = self
            .connect_stream(stream, addr, expected, password, priority, origin)
            .await?;
        if password.is_empty() {
            self.record_peer_uri(info.key, tcp_uri(addr, info.key));
        } else {
            self.forget_peer_uri(info.key);
        }
        Ok(info)
    }

    /// Выполнить `meta`-handshake поверх готового транспорта и запустить
    /// session-loop.
    ///
    /// Проверяет `expected`, если он задан, записывает [`PeerOrigin`] и
    /// дожидается регистрации пира в ironwood (до одной секунды), чтобы
    /// вызывающий код сразу видел соединение в [`Yggdrasil::peer_origins`].
    /// URI здесь не сохраняется: это делает вызывающая сторона, которая
    /// знает исходную строку.
    async fn connect_stream<S>(
        &self,
        mut stream: S,
        addr: SocketAddr,
        expected: Option<PublicKey>,
        password: &[u8],
        priority: u8,
        origin: PeerOrigin,
    ) -> io::Result<PeerInfo>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let meta = timeout(
            CONNECT_TIMEOUT,
            handshake_async(&mut stream, &self.secret, password, priority),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer handshake timed out"))??;
        if let Some(expected) = expected
            && expected != meta.public_key
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer public key does not match URI",
            ));
        }
        self.record_peer_origin(meta.public_key, origin);
        let info = PeerInfo {
            key: meta.public_key,
            address: addr,
            priority,
            origin,
        };
        let node = Arc::clone(&self.node);
        let key = meta.public_key;
        let task = tokio::spawn(async move {
            let _ = spawn_conn(node, key, Box::new(stream), priority).await;
        });
        self.push_task(task);
        // Дать session-loop зарегистрировать пира до возврата из API.
        for _ in 0..100 {
            if self.node.peer_keys().contains(&key) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        Ok(info)
    }

    fn push_task(&self, task: JoinHandle<()>) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }

    /// Запомнить причину подключения к пиру.
    pub(crate) fn record_peer_origin(&self, key: PublicKey, origin: PeerOrigin) {
        self.peer_origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, origin);
    }

    /// Запомнить URI, по которому мы подключились к пиру.
    pub(crate) fn record_peer_uri(&self, key: PublicKey, uri: String) {
        self.peer_uris
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, uri);
    }

    /// Убрать URI пира, например при переподключении через пароль.
    pub(crate) fn forget_peer_uri(&self, key: PublicKey) {
        self.peer_uris
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }

    /// Запросить `node_info` у пира. Используется публичным API и
    /// фоновой autopeering-задачей.
    async fn request_node_info(&self, key: PublicKey) -> io::Result<Value> {
        if key == self.key {
            return Ok(self.node_info_json());
        }
        let (tx, mut rx) = oneshot::channel();
        {
            let mut pending = self
                .pending_info
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let waiters = pending.entry(key).or_default();
            waiters.retain(|waiter| !waiter.is_closed());
            waiters.push(tx);
            drop(pending);
        }
        let deadline = Instant::now() + NODE_INFO_TIMEOUT;
        loop {
            if let Err(e) = self.node.send_proto(key, &[TYPE_NODE_INFO_REQUEST]).await {
                drop(rx);
                self.prune_pending_info(key);
                return Err(io::Error::other(format!("send node_info request: {e}")));
            }
            let retry_at = (Instant::now() + Duration::from_secs(1)).min(deadline);
            match timeout_at(retry_at, &mut rx).await {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(_)) => {
                    return Err(io::Error::other("node_info response channel closed"));
                }
                Err(_) if Instant::now() >= deadline => {
                    drop(rx);
                    self.prune_pending_info(key);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for node_info response",
                    ));
                }
                Err(_) => {}
            }
        }
    }

    /// Убрать закрытые ожидания `node_info`; пустую запись удалить.
    fn prune_pending_info(&self, key: PublicKey) {
        let mut pending = self
            .pending_info
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(waiters) = pending.get_mut(&key) else {
            return;
        };
        waiters.retain(|waiter| !waiter.is_closed());
        if waiters.is_empty() {
            pending.remove(&key);
        }
    }

    /// Один цикл autopeering.
    ///
    /// Алгоритм:
    ///
    /// 1. Если прямых пиров нет — выйти.
    /// 2. Выбрать случайного прямого пира (равномерно по `peer_keys`).
    /// 3. Запросить у него `node_info` через [`Self::request_node_info`].
    /// 4. Разобрать [`UuNodeInfo`]; без корректного `uu` выйти.
    /// 5. Для первых восьми адресов `uu.autopeering` вызвать
    ///    [`Self::autopeer_connect`].
    ///
    /// Опрашиваются только **прямые** пиры. Публичный Go-узел без `uu` не
    /// может свести два узла друг с другом, но это и не нужно: расширение
    /// работает только между узлами, которые его поддерживают. Ошибки
    /// (таймаут `node_info`, неудачное подключение) не фатальны и пишутся в
    /// `debug`.
    async fn autopeer_once(&self) {
        let peers = self.node.peer_keys();
        if peers.is_empty() {
            return;
        }
        let peer = peers[random_index(peers.len())];
        let info = match self.request_node_info(peer).await {
            Ok(info) => info,
            Err(error) => {
                debug!(
                    peer = %hex(peer.as_bytes()),
                    %error,
                    "autopeer: node_info request failed"
                );
                return;
            }
        };
        let uu = UuNodeInfo::from_node_info(&info);
        if !uu.enabled {
            return;
        }
        for uri in uu.autopeering.into_iter().take(AUTOPEER_MAX_ADDRESSES) {
            self.autopeer_connect(&uri).await;
        }
    }

    /// Подключиться к адресу из чужого `uu.autopeering`.
    ///
    /// Дубликаты отсекаются двумя способами:
    ///
    /// * по `connected_uris` — если этот URI уже приводил к ключу, а ключ
    ///   всё ещё подключён;
    /// * по `key=` в URI — если ключ уже есть среди пиров, даже если URI
    ///   новый.
    ///
    /// При успехе URI → ключ сохраняется в `connected_uris`, а
    /// [`Self::connect_uri`] записывает URI в `peer_uris` для `uu.peers`.
    /// Приоритет подключения — [`PeerOrigin::Autopeer`].
    async fn autopeer_connect(&self, uri: &str) {
        let known = self
            .connected_uris
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(uri)
            .copied();
        if let Some(key) = known
            && self.node.peer_keys().contains(&key)
        {
            return;
        }
        if let Ok(parsed) = PeerUri::parse(uri)
            && let Some(key) = parsed.key
            && self.node.peer_keys().contains(&key)
        {
            return;
        }
        match self.connect_uri(uri, PeerOrigin::Autopeer).await {
            Ok(info) => {
                self.connected_uris
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(uri.to_owned(), info.key);
                debug!(
                    uri,
                    key = %hex(info.key.as_bytes()),
                    "autopeer: connected"
                );
            }
            Err(error) => {
                debug!(uri, %error, "autopeer: connection failed");
            }
        }
    }

    /// Собрать `node_info` из конфига и текущего состояния узла.
    ///
    /// Порядок важен для перекрытия полей:
    ///
    /// 1. Пользовательские [`NodeInfoConfig::fields`] копируются как есть.
    /// 2. Если [`NodeInfoConfig::privacy`] выключен, добавляются `build*`;
    ///    они перекрывают одноимённые пользовательские поля.
    /// 3. Если [`UuNodeInfo::enabled`], собирается раздел `uu`. Из
    ///    `autopeering` выкидываются URI с непустым `password=`, чтобы не
    ///    публиковать адрес приватного хоста. При `include_peers` в `uu`
    ///    добавляется снимок прямых пиров с `key`, `uri` (если известен) и
    ///    `origin` (если причина записана).
    /// 4. Если [`NodeInfoConfig::include_peers`], добавляется
    ///    верхнеуровневый `peers` только с `key` и overlay-адресом.
    ///
    /// Верхнеуровневый `peers` и `uu.peers` независимы: первый совместим с
    /// `yggdrasil-go`, второй — наше диагностическое расширение.
    fn node_info_json(&self) -> Value {
        let mut obj = self.node_info.fields.clone();
        if !self.node_info.privacy {
            obj.insert("buildname".to_owned(), json!(env!("CARGO_PKG_NAME")));
            obj.insert("buildversion".to_owned(), json!(env!("CARGO_PKG_VERSION")));
            obj.insert("buildplatform".to_owned(), json!(std::env::consts::OS));
            obj.insert("buildarch".to_owned(), json!(std::env::consts::ARCH));
        }
        if self.node_info.uu.enabled {
            // Адреса с паролем не публикуем: за ними может стоять приватный хост.
            let mut info = self.node_info.uu.clone();
            info.autopeering.retain(|uri| !uri_has_password(uri));
            if let Ok(mut uu) = serde_json::to_value(&info) {
                if info.include_peers
                    && let Some(map) = uu.as_object_mut()
                {
                    let origins = self
                        .peer_origins
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let uris = self
                        .peer_uris
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let peers: Vec<Value> = self
                        .node
                        .peer_keys()
                        .into_iter()
                        .map(|key| {
                            let mut peer = Map::new();
                            peer.insert("key".to_owned(), json!(hex(key.as_bytes())));
                            if let Some(uri) = uris.get(&key) {
                                peer.insert("uri".to_owned(), json!(uri));
                            }
                            if let Some(origin) = origins.get(&key) {
                                peer.insert("origin".to_owned(), json!(origin.as_str()));
                            }
                            Value::Object(peer)
                        })
                        .collect();
                    map.insert("peers".to_owned(), Value::Array(peers));
                }
                obj.insert("uu".to_owned(), uu);
            }
        }
        if self.node_info.include_peers {
            let peers: Vec<Value> = self
                .node
                .peer_keys()
                .into_iter()
                .map(|key| {
                    json!({
                        "key": hex(key.as_bytes()),
                        "address": Ipv6Addr::from(addr_for_key(key.as_bytes())).to_string(),
                    })
                })
                .collect();
            obj.insert("peers".to_owned(), Value::Array(peers));
        }
        Value::Object(obj)
    }

    /// Обработать входящее протокольное сообщение.
    async fn handle_proto(&self, from: PublicKey, payload: &[u8]) {
        if payload.first() != Some(&TYPE_SESSION_PROTO) || payload.len() < 2 {
            return;
        }
        trace!(
            from = %hex(from.as_bytes()),
            kind = payload[1],
            bytes = payload.len(),
            "proto: message received"
        );
        match payload[1] {
            TYPE_NODE_INFO_REQUEST => self.handle_node_info_request(from).await,
            TYPE_NODE_INFO_RESPONSE => {
                trace!(
                    from = %hex(from.as_bytes()),
                    "proto: node_info response received"
                );
                let Ok(value) = serde_json::from_slice::<Value>(&payload[2..]) else {
                    return;
                };
                let waiters = self
                    .pending_info
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&from);
                if let Some(waiters) = waiters {
                    for waiter in waiters {
                        let _ = waiter.send(value.clone());
                    }
                }
            }
            TYPE_PROTO_DEBUG => {
                let Some(&debug_type) = payload.get(2) else {
                    return;
                };
                let data = payload.get(3..).unwrap_or_default();
                self.handle_debug(from, debug_type, data).await;
            }
            other => {
                trace!(
                    from = %hex(from.as_bytes()),
                    kind = other,
                    "proto: unknown message type"
                );
            }
        }
    }

    async fn handle_node_info_request(&self, from: PublicKey) {
        trace!(
            from = %hex(from.as_bytes()),
            "proto: node_info request received"
        );
        let Ok(info) = serde_json::to_vec(&self.node_info_json()) else {
            debug!(
                from = %hex(from.as_bytes()),
                "proto: failed to serialize node_info"
            );
            return;
        };
        if info.len() > MAX_NODE_INFO {
            debug!(
                from = %hex(from.as_bytes()),
                bytes = info.len(),
                "proto: node_info response too large"
            );
            return;
        }
        let mut data = Vec::with_capacity(info.len() + 1);
        data.push(TYPE_NODE_INFO_RESPONSE);
        data.extend_from_slice(&info);
        if let Err(error) = self.node.send_proto(from, &data).await {
            debug!(
                from = %hex(from.as_bytes()),
                %error,
                "proto: failed to send node_info response"
            );
        }
    }

    /// Обработать удалённый служебный запрос или ответ.
    async fn handle_debug(&self, from: PublicKey, debug_type: u8, data: &[u8]) {
        match debug_type {
            TYPE_DEBUG_GET_SELF_REQUEST => {
                debug!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::SelfInfo.name(),
                    "remote service request"
                );
                let info = self.debug_self_json();
                match serde_json::to_vec(&info) {
                    Ok(json) => {
                        self.send_debug_response(from, DebugRequest::SelfInfo, &json)
                            .await;
                    }
                    Err(error) => {
                        debug!(
                            from = %hex(from.as_bytes()),
                            %error,
                            "proto: failed to serialize getSelf response"
                        );
                    }
                }
            }
            TYPE_DEBUG_GET_PEERS_REQUEST => {
                debug!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::Peers.name(),
                    "remote service request"
                );
                let keys = self.node.peer_keys();
                let bytes = self.encode_debug_keys(&keys);
                self.send_debug_response(from, DebugRequest::Peers, &bytes)
                    .await;
            }
            TYPE_DEBUG_GET_TREE_REQUEST => {
                debug!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::Tree.name(),
                    "remote service request"
                );
                let keys = self.node.tree_keys();
                let bytes = self.encode_debug_keys(&keys);
                self.send_debug_response(from, DebugRequest::Tree, &bytes)
                    .await;
            }
            TYPE_DEBUG_GET_SELF_RESPONSE => {
                trace!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::SelfInfo.name(),
                    "proto: debug response received"
                );
                self.resolve_debug(from, DebugRequest::SelfInfo, data.to_vec());
            }
            TYPE_DEBUG_GET_PEERS_RESPONSE => {
                trace!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::Peers.name(),
                    "proto: debug response received"
                );
                self.resolve_debug(from, DebugRequest::Peers, data.to_vec());
            }
            TYPE_DEBUG_GET_TREE_RESPONSE => {
                trace!(
                    from = %hex(from.as_bytes()),
                    request = DebugRequest::Tree.name(),
                    "proto: debug response received"
                );
                self.resolve_debug(from, DebugRequest::Tree, data.to_vec());
            }
            other => {
                trace!(
                    from = %hex(from.as_bytes()),
                    kind = other,
                    "proto: unknown debug message type"
                );
            }
        }
    }

    fn debug_self_json(&self) -> Value {
        json!({
            "key": hex(self.key.as_bytes()),
            "routing_entries": self.node.info_count().to_string(),
        })
    }

    /// Уложить ключи в ответ, не превышая MTU сессии.
    fn encode_debug_keys(&self, keys: &[PublicKey]) -> Vec<u8> {
        let mtu = usize::try_from(self.node.mtu()).unwrap_or(usize::MAX);
        let available = mtu
            .saturating_sub(SESSION_PROTO_OVERHEAD)
            .saturating_sub(DEBUG_RESPONSE_OVERHEAD);
        let max_keys = available / 32;
        let mut out = Vec::with_capacity(keys.len().min(max_keys) * 32);
        for key in keys.iter().take(max_keys) {
            out.extend_from_slice(key.as_bytes());
        }
        out
    }

    async fn send_debug_response(&self, to: PublicKey, request: DebugRequest, data: &[u8]) {
        let mut msg = Vec::with_capacity(data.len() + DEBUG_RESPONSE_OVERHEAD);
        msg.push(TYPE_PROTO_DEBUG);
        msg.push(request.response_type());
        msg.extend_from_slice(data);
        if let Err(error) = self.node.send_proto(to, &msg).await {
            debug!(
                to = %hex(to.as_bytes()),
                request = request.name(),
                %error,
                "proto: failed to send debug response"
            );
        }
    }

    fn resolve_debug(&self, from: PublicKey, request: DebugRequest, data: Vec<u8>) {
        let tx = self
            .pending_debug
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(from, request));
        if let Some(tx) = tx {
            let _ = tx.send(data);
        } else {
            trace!(
                from = %hex(from.as_bytes()),
                request = request.name(),
                "proto: unsolicited debug response"
            );
        }
    }

    async fn request_debug(&self, key: PublicKey, request: DebugRequest) -> io::Result<Vec<u8>> {
        let (tx, mut rx) = oneshot::channel();
        self.pending_debug
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((key, request), tx);

        let deadline = Instant::now() + DEBUG_REQUEST_TIMEOUT;
        loop {
            if let Err(error) = self
                .node
                .send_proto(key, &[TYPE_PROTO_DEBUG, request.request_type()])
                .await
            {
                self.remove_pending_debug(key, request);
                return Err(io::Error::other(format!(
                    "send {} request: {error}",
                    request.name()
                )));
            }
            let retry_at = (Instant::now() + Duration::from_secs(1)).min(deadline);
            match timeout_at(retry_at, &mut rx).await {
                Ok(Ok(data)) => return Ok(data),
                Ok(Err(_)) => {
                    return Err(io::Error::other(format!(
                        "{} response channel closed",
                        request.name()
                    )));
                }
                Err(_) if Instant::now() >= deadline => {
                    self.remove_pending_debug(key, request);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("timed out waiting for {} response", request.name()),
                    ));
                }
                Err(_) => {}
            }
        }
    }

    fn remove_pending_debug(&self, key: PublicKey, request: DebugRequest) {
        self.pending_debug
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(key, request));
    }

    fn start_inproc(&self) -> Engine {
        let mut current = self
            .inproc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(engine) = current.as_ref() {
            return engine.clone();
        }
        debug!(address = %Ipv6Addr::from(self.address), "yggdrasil: starting in-process stack");
        let (engine, tasks) = Engine::start(
            Arc::clone(&self.node),
            self.address,
            Arc::clone(&self.addr_to_key),
            self.shutdown.clone(),
        );
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(tasks);
        *current = Some(engine.clone());
        drop(current);
        engine
    }

    fn map_key(&self, key: PublicKey) -> Ipv6Addr {
        let addr = addr_for_key(key.as_bytes());
        self.addr_to_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(addr, key);
        Ipv6Addr::from(addr)
    }

    pub(crate) async fn ensure_key(&self, ip: Ipv6Addr) -> io::Result<PublicKey> {
        let addr: Address = ip.octets();
        let mapped = self
            .addr_to_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&addr)
            .copied();
        if let Some(key) = mapped {
            trace!(
                ip = %ip,
                key = %hex(key.as_bytes()),
                "yggdrasil: address already mapped"
            );
            return Ok(key);
        }
        debug!(ip = %ip, "yggdrasil: path lookup for address");
        let partial = addr_get_key(&addr);
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        loop {
            self.node.send_lookup_partial(&partial);
            let notified = self.lookup_notify.notified();
            let mapped = self
                .addr_to_key
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&addr)
                .copied();
            if let Some(key) = mapped {
                debug!(
                    ip = %ip,
                    key = %hex(key.as_bytes()),
                    "yggdrasil: address resolved"
                );
                return Ok(key);
            }
            trace!(ip = %ip, "yggdrasil: address not resolved yet, retrying lookup");
            let retry_at = (Instant::now() + Duration::from_millis(500)).min(deadline);
            if timeout_at(retry_at, notified).await.is_err() && Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for yggdrasil key lookup",
                ));
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn start_tun(self: &Arc<Self>, config: &TunConfig) -> io::Result<()> {
        let mut tun_config = tun::Configuration::default();
        tun_config
            .tun_name(&config.name)
            .mtu(config.mtu)
            .layer(tun::Layer::L3)
            .up();
        let device = tun::create_as_async(&tun_config)
            .map_err(|e| io::Error::other(format!("create TUN: {e}")))?;

        let cidr = format!("{}/7", Ipv6Addr::from(self.address));
        run_ip(&["-6", "addr", "replace", &cidr, "dev", &config.name])?;
        run_ip(&[
            "link",
            "set",
            "dev",
            &config.name,
            "up",
            "mtu",
            &config.mtu.to_string(),
        ])?;

        let (writer, reader) = device.split()?;
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);

        // TUN -> yggdrasil.
        {
            let inner = Arc::clone(self);
            let mut reader = reader;
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; TUN_BUF_SIZE];
                loop {
                    let n = match reader.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if n < 40 || buf[0] >> 4 != 6 {
                        continue;
                    }
                    let Ok(addr) = Address::try_from(&buf[24..40]) else {
                        continue;
                    };
                    // Локальный/служебный трафик не отправляем в overlay.
                    if addr == inner.address || addr[0] == 0xfe || addr[0] == 0xff {
                        continue;
                    }
                    let key = inner
                        .addr_to_key
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&addr)
                        .copied();
                    if let Some(key) = key {
                        inner.send_packet(key, &buf[..n]).await;
                    } else {
                        let should_lookup = {
                            let mut last = inner
                                .last_lookup
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let now = Instant::now();
                            let send = last
                                .get(&addr)
                                .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(1));
                            if send {
                                last.insert(addr, now);
                            }
                            send
                        };
                        {
                            let mut pending = inner
                                .pending_packets
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            {
                                let queue = pending.entry(addr).or_default();
                                if queue.len() >= MAX_BUFFERED_PACKETS {
                                    queue.remove(0);
                                }
                                queue.push(buf[..n].to_vec());
                            }
                            drop(pending);
                        }
                        if should_lookup {
                            inner.node.send_lookup_partial(&addr_get_key(&addr));
                        }
                    }
                }
            });
            self.push_task(task);
        }

        // yggdrasil -> TUN.
        {
            let inner = Arc::clone(self);
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; TUN_BUF_SIZE];
                loop {
                    let Ok((n, _)) = inner.node.recv_from(&mut buf).await else {
                        break;
                    };
                    if n > 1 && buf[0] == 1 && tx.send(buf[1..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            self.push_task(task);
        }

        // writer
        {
            let mut writer = writer;
            let task = tokio::spawn(async move {
                while let Some(packet) = rx.recv().await {
                    if writer.write_all(&packet).await.is_err() {
                        break;
                    }
                }
            });
            self.push_task(task);
        }

        Ok(())
    }

    async fn send_packet(&self, key: PublicKey, packet: &[u8]) {
        let mut payload = Vec::with_capacity(packet.len() + 1);
        payload.push(1);
        payload.extend_from_slice(packet);
        let _ = self.node.send_to(&payload, &KeyAddr(key)).await;
    }

    async fn flush_buffered(&self, addr: Address) {
        let key = self
            .addr_to_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&addr)
            .copied();
        let Some(key) = key else {
            return;
        };
        let packets = self
            .pending_packets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&addr)
            .unwrap_or_default();
        for packet in packets {
            self.send_packet(key, &packet).await;
        }
    }
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    let output = Command::new("ip").args(args).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn decode_debug_keys(data: &[u8]) -> Vec<PublicKey> {
    let (chunks, _) = data.as_chunks::<32>();
    chunks
        .iter()
        .filter_map(|chunk| PublicKey::from_bytes(chunk).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Транспорт, заданный схемой peer-URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerScheme {
    /// `tcp://` — обычный TCP.
    Tcp,
    /// `ws://` — WebSocket без TLS.
    Ws,
    /// `wss://` — WebSocket поверх TLS (только для исходящих соединений).
    Wss,
}

impl PeerScheme {
    /// Разобрать схему без учёта регистра.
    ///
    /// URI без схемы трактуется как `tcp://` вызывающей стороной, поэтому
    /// сюда попадает уже выделенная схема.
    fn parse(scheme: &str) -> io::Result<Self> {
        match scheme.to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "ws" => Ok(Self::Ws),
            "wss" => Ok(Self::Wss),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported peer scheme: {scheme}"),
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }
}

/// Разобранный peer-URI.
///
/// Поддерживаемый вид:
///
/// ```text
/// [scheme://]host:port[/path][?key=<hex>][&password=<...>][&priority=N][&sni=name]
/// ```
///
/// * схема по умолчанию — `tcp`;
/// * `host` — DNS-имя или литерал; IPv6-литерал должен быть в `[...]`;
/// * userinfo (`user@host`) отбрасывается;
/// * неизвестные query-параметры игнорируются;
/// * фрагмент (`#...`) отбрасывается.
///
/// Для WebSocket-подключения исходная query сохраняется в [`Self::query`] и
/// передаётся в HTTP-запрос; [`Self::request_uri`] собирает её заново.
/// [`Self::password`] в запрос не входит: пароль уходит только в
/// `meta`-handshake.
#[derive(Debug)]
struct PeerUri {
    /// Транспорт (`tcp`, `ws`, `wss`).
    scheme: PeerScheme,
    /// Хост без квадратных скобок.
    host: String,
    /// TCP-порт.
    port: u16,
    /// Путь WebSocket (`/...`), для TCP обычно пустой.
    path: String,
    /// Исходная query-строка без `?`, для WebSocket-запроса.
    query: String,
    /// Ожидаемый ключ из `key=`.
    key: Option<PublicKey>,
    /// Пароль из `password=` для `meta`-handshake (пустой — без пароля).
    password: Vec<u8>,
    /// Приоритет линка из `priority=`, по умолчанию `0`.
    priority: u8,
    /// SNI для `wss://` из `sni=`.
    sni: Option<String>,
}

impl PeerUri {
    /// Разобрать URI в компоненты.
    ///
    /// # Errors
    /// Пустой URI, неизвестная схема, отсутствующий/некорректный порт или
    /// хост, битый `key`, `priority` вне `u8` или невалидный публичный ключ.
    fn parse(uri: &str) -> io::Result<Self> {
        let uri = uri.trim();
        if uri.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "peer URI must not be empty",
            ));
        }
        let (scheme, rest) = match uri.split_once("://") {
            Some((scheme, rest)) => (PeerScheme::parse(scheme)?, rest),
            None => (PeerScheme::Tcp, uri),
        };
        let rest = rest.split('#').next().unwrap_or(rest);
        let (authority_and_path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (authority, path) = match authority_and_path.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (authority_and_path, String::new()),
        };
        let authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (host, tail) = stripped
                .split_once(']')
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad IPv6 peer URI"))?;
            let port = tail.strip_prefix(':').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "peer URI has no port")
            })?;
            (host.to_owned(), port.to_owned())
        } else {
            let (host, port) = authority.rsplit_once(':').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "peer URI has no port")
            })?;
            (host.to_owned(), port.to_owned())
        };
        let port = port
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad peer port"))?;
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "peer URI has no host",
            ));
        }

        let mut key = None;
        let mut password = Vec::new();
        let mut priority = 0;
        let mut sni = None;
        for item in query.split('&').filter(|item| !item.is_empty()) {
            let (name, value) = item.split_once('=').unwrap_or((item, ""));
            match name {
                "key" => {
                    let bytes = unhex(value).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "bad peer key")
                    })?;
                    key = Some(public_key_from_bytes(&bytes).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid or weak peer key")
                    })?);
                }
                "password" => password = value.as_bytes().to_vec(),
                "priority" => {
                    priority = value.parse().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "bad peer priority")
                    })?;
                }
                "sni" if !value.is_empty() => sni = Some(value.to_owned()),
                _ => {}
            }
        }
        Ok(Self {
            scheme,
            host,
            port,
            path,
            query: query.to_owned(),
            key,
            password,
            priority,
            sni,
        })
    }

    /// URI для публикации в `uu.peers`.
    ///
    /// В отличие от исходной строки здесь:
    ///
    /// * нет `password` (вызывающая сторона и так не публикует такие URI);
    /// * `key` заменён на фактический ключ из handshake;
    /// * сохраняются `priority` (если не `0`) и `sni` (если задан);
    /// * IPv6-хост оборачивается в квадратные скобки.
    ///
    /// Схема, хост, порт и путь остаются такими, какими были в URI
    /// подключения, а не в URI listener'а пира.
    fn connection_uri(&self, key: PublicKey) -> String {
        use std::fmt::Write as _;

        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut query = format!("key={}", hex(key.as_bytes()));
        if self.priority != 0 {
            let _ = write!(query, "&priority={}", self.priority);
        }
        if let Some(sni) = &self.sni {
            let _ = write!(query, "&sni={sni}");
        }
        format!(
            "{}://{host}:{}{}?{query}",
            self.scheme.as_str(),
            self.port,
            self.path
        )
    }

    /// URI для HTTP-запроса WebSocket.
    ///
    /// Пустой путь заменяется на `/`, исходная query сохраняется как есть
    /// (включая `key`, `password`, `priority`). Используется только для
    /// `ws://`/`wss://`; TCP эту строку не видит.
    fn request_uri(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        let query = if self.query.is_empty() {
            String::new()
        } else {
            format!("?{}", self.query)
        };
        format!(
            "{}://{host}:{}{path}{query}",
            self.scheme.as_str(),
            self.port
        )
    }
}

/// Синтезировать `tcp://`-URI для пира, подключённого по голому адресу.
///
/// Используется [`Yggdrasil::peer_tcp`] и multicast'ом, где исходной строки
/// URI нет. Формат: `tcp://ip:port?key=<hex>`, IPv6-литерал — в скобках.
/// Пароль сюда не входит: такие подключения публикуются только при пустом
/// пароле (решает вызывающая сторона).
pub(crate) fn tcp_uri(addr: SocketAddr, key: PublicKey) -> String {
    let host = match addr.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    format!("tcp://{host}:{}?key={}", addr.port(), hex(key.as_bytes()))
}

/// Есть ли в query URI непустой параметр `password`.
///
/// Используется при эмиссии `node_info`, чтобы не публиковать адреса
/// приватных хостов. Пустой `password=` (например, `password=&key=...`)
/// приватным не считается: пароля фактически нет. Фрагмент после `#`
/// игнорируется.
fn uri_has_password(uri: &str) -> bool {
    let Some((_, query)) = uri.split_once('?') else {
        return false;
    };
    let query = query.split('#').next().unwrap_or(query);
    query.split('&').any(|item| {
        item.split_once('=')
            .is_some_and(|(name, value)| name == "password" && !value.is_empty())
    })
}

async fn resolve_first(host: &str, port: u16) -> io::Result<SocketAddr> {
    lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host did not resolve"))
}

/// Случайный индекс в `0..len`. Вызывать только при `len > 0`.
fn random_index(len: usize) -> usize {
    let Ok(value) = getrandom::u64() else {
        return 0;
    };
    let Ok(len) = u64::try_from(len) else {
        return 0;
    };
    usize::try_from(value % len).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_uri() {
        let uri = PeerUri::parse("tcp://example.com:7992?priority=7&password=secret").unwrap();
        assert_eq!(uri.host, "example.com");
        assert_eq!(uri.port, 7992);
        assert_eq!(uri.priority, 7);
        assert_eq!(uri.password, b"secret");
        assert!(uri.key.is_none());
    }

    #[test]
    fn parses_ipv6_uri_and_key() {
        let key = SigningKey::from_bytes(&[3u8; 32]).verifying_key();
        let uri = PeerUri::parse(&format!("tcp://[::1]:1?key={}", hex(key.as_bytes()))).unwrap();
        assert_eq!(uri.host, "::1");
        assert_eq!(uri.port, 1);
        assert_eq!(uri.key, Some(key));
    }

    #[test]
    fn parses_ws_and_wss_uris() {
        let ws = PeerUri::parse("ws://example.com:80/ygg?priority=3").unwrap();
        assert_eq!(ws.scheme, PeerScheme::Ws);
        assert_eq!(ws.path, "/ygg");
        assert_eq!(ws.request_uri(), "ws://example.com:80/ygg?priority=3");

        let wss = PeerUri::parse("wss://[::1]:443/?sni=peer.example").unwrap();
        assert_eq!(wss.scheme, PeerScheme::Wss);
        assert_eq!(wss.sni.as_deref(), Some("peer.example"));
        assert_eq!(wss.request_uri(), "wss://[::1]:443/?sni=peer.example");
    }

    #[test]
    fn rejects_unsupported_scheme() {
        assert_eq!(
            PeerUri::parse("tls://example.com:1").unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn rejects_weak_peer_key() {
        let error = PeerUri::parse(
            "tcp://example.com:1?key=26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("weak"));
    }

    #[test]
    fn hex_roundtrip() {
        let key = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert_eq!(unhex(&hex(key.as_bytes())), Some(*key.as_bytes()));
    }

    #[test]
    fn node_info_has_build_fields_and_optional_peers() {
        let config = YggdrasilConfig::default();
        let info = NodeInfoConfig {
            fields: Map::new(),
            privacy: false,
            include_peers: true,
            uu: UuNodeInfo::default(),
        };
        let inner = Inner {
            node: Ironwood::new(&config.private_key, Config::default()).unwrap(),
            secret: config.private_key.clone(),
            key: config.private_key.verifying_key(),
            address: addr_for_key(config.private_key.verifying_key().as_bytes()),
            node_info: info,
            addr_to_key: Arc::new(RwLock::new(HashMap::new())),
            inproc: Mutex::new(None),
            pending_packets: Mutex::new(HashMap::new()),
            last_lookup: Mutex::new(HashMap::new()),
            lookup_notify: Notify::new(),
            pending_info: Mutex::new(HashMap::new()),
            pending_debug: Mutex::new(HashMap::new()),
            connected_uris: Mutex::new(HashMap::new()),
            peer_origins: Mutex::new(HashMap::new()),
            peer_uris: Mutex::new(HashMap::new()),
            multicast: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            shutdown: CancellationToken::new(),
        };
        let value = inner.node_info_json();
        assert!(value.get("buildname").is_some());
        assert_eq!(value.get("peers"), Some(&Value::Array(Vec::new())));
    }

    #[test]
    fn node_info_privacy_omits_build_fields() {
        let config = YggdrasilConfig::default();
        let inner = Inner {
            node: Ironwood::new(&config.private_key, Config::default()).unwrap(),
            secret: config.private_key.clone(),
            key: config.private_key.verifying_key(),
            address: addr_for_key(config.private_key.verifying_key().as_bytes()),
            node_info: NodeInfoConfig {
                fields: Map::new(),
                privacy: true,
                include_peers: false,
                uu: UuNodeInfo::default(),
            },
            addr_to_key: Arc::new(RwLock::new(HashMap::new())),
            inproc: Mutex::new(None),
            pending_packets: Mutex::new(HashMap::new()),
            last_lookup: Mutex::new(HashMap::new()),
            lookup_notify: Notify::new(),
            pending_info: Mutex::new(HashMap::new()),
            pending_debug: Mutex::new(HashMap::new()),
            connected_uris: Mutex::new(HashMap::new()),
            peer_origins: Mutex::new(HashMap::new()),
            peer_uris: Mutex::new(HashMap::new()),
            multicast: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            shutdown: CancellationToken::new(),
        };
        let value = inner.node_info_json();
        assert!(value.get("buildname").is_none());
        assert!(value.get("peers").is_none());
    }

    fn inner_with_node_info(node_info: NodeInfoConfig) -> Inner {
        let config = YggdrasilConfig::default();
        Inner {
            node: Ironwood::new(&config.private_key, Config::default()).unwrap(),
            secret: config.private_key.clone(),
            key: config.private_key.verifying_key(),
            address: addr_for_key(config.private_key.verifying_key().as_bytes()),
            node_info,
            addr_to_key: Arc::new(RwLock::new(HashMap::new())),
            inproc: Mutex::new(None),
            pending_packets: Mutex::new(HashMap::new()),
            last_lookup: Mutex::new(HashMap::new()),
            lookup_notify: Notify::new(),
            pending_info: Mutex::new(HashMap::new()),
            pending_debug: Mutex::new(HashMap::new()),
            connected_uris: Mutex::new(HashMap::new()),
            peer_origins: Mutex::new(HashMap::new()),
            peer_uris: Mutex::new(HashMap::new()),
            multicast: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            shutdown: CancellationToken::new(),
        }
    }

    #[test]
    fn node_info_emits_uu_autopeering() {
        let inner = inner_with_node_info(NodeInfoConfig {
            uu: UuNodeInfo {
                enabled: true,
                autopeering: vec!["tcp://127.0.0.1:1234".to_owned()],
                include_peers: false,
            },
            ..NodeInfoConfig::default()
        });
        let value = inner.node_info_json();
        assert_eq!(
            value.get("uu"),
            Some(&json!({"autopeering": ["tcp://127.0.0.1:1234"]}))
        );
    }

    #[test]
    fn node_info_omits_uu_when_disabled() {
        let inner = inner_with_node_info(NodeInfoConfig {
            uu: UuNodeInfo {
                enabled: false,
                autopeering: vec!["tcp://127.0.0.1:1234".to_owned()],
                include_peers: false,
            },
            ..NodeInfoConfig::default()
        });
        assert!(inner.node_info_json().get("uu").is_none());
    }

    #[test]
    fn uu_node_info_is_parsed_from_peer_json() {
        let value = json!({"uu": {"autopeering": ["tcp://127.0.0.1:1234"]}});
        let parsed = UuNodeInfo::from_node_info(&value);
        assert!(parsed.enabled);
        assert_eq!(parsed.autopeering, vec!["tcp://127.0.0.1:1234"]);

        let missing = UuNodeInfo::from_node_info(&json!({"buildname": "x"}));
        assert!(!missing.enabled);
        assert_eq!(missing.autopeering, Vec::<String>::new());

        let invalid = UuNodeInfo::from_node_info(&json!({"uu": "not-an-object"}));
        assert!(!invalid.enabled);
        assert_eq!(invalid.autopeering, Vec::<String>::new());
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicU16, Ordering},
    };

    fn inproc_port() -> u16 {
        static NEXT: AtomicU16 = AtomicU16::new(21_000);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    async fn connect_pair() -> (Yggdrasil, Yggdrasil) {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let addr = a
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        b.peer_tcp(addr.ip(), addr.port()).await.unwrap();
        (a, b)
    }

    async fn wait_for_peer(node: &Yggdrasil, key: PublicKey) {
        for _ in 0..500 {
            if node.node().peer_keys().contains(&key) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(
            node.node().peer_keys().contains(&key),
            "peer was not registered"
        );
    }

    #[tokio::test]
    async fn ws_peer_connects_through_listen_uri() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let address = b.listen_uri("ws://127.0.0.1:0").await.expect("ws listener");
        let peer = a
            .peer_uri(&format!("ws://127.0.0.1:{}/", address.port()))
            .await
            .expect("ws peer");
        assert_eq!(peer.key, b.public_key());
        assert!(a.node().peer_keys().contains(&b.public_key()));
        assert!(b.node().peer_keys().contains(&a.public_key()));
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn direct_traffic_is_delivered_locally() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let addr = a
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        b.peer_tcp(addr.ip(), addr.port()).await.unwrap();

        let payload = [1u8, 0x60, 0, 0, 0, 0];
        b.node()
            .send_to(&payload, &KeyAddr(a.public_key()))
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let (n, from) = timeout(Duration::from_secs(5), a.node().recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from.as_key(), &b.public_key());
        assert_eq!(&buf[..n], &payload);
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn partial_key_lookup_resolves_full_key() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let addr = b
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        a.peer_tcp(addr.ip(), addr.port()).await.unwrap();
        let key = a.inner.ensure_key(b.address()).await.expect("lookup");
        assert_eq!(key, b.public_key());
        assert!(a.node().has_path(&b.public_key()));
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn node_info_between_two_nodes() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let mut b_config = YggdrasilConfig::default();
        b_config.node_info.include_peers = true;
        b_config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: vec!["tcp://127.0.0.1:1234".to_owned()],
            include_peers: false,
        };
        let b = Yggdrasil::new(b_config).await.unwrap();
        let addr = b
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let peer = a.peer_tcp(addr.ip(), addr.port()).await.expect("peer_tcp");
        assert_eq!(peer.key, b.public_key());
        let info = a
            .node_info_for(b.public_key())
            .await
            .expect("node_info_for");
        assert!(info.get("buildname").is_some());
        let peers = info.get("peers").and_then(Value::as_array).expect("peers");
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].get("key"),
            Some(&json!(hex(a.public_key().as_bytes())))
        );
        let uu = UuNodeInfo::from_node_info(&info);
        assert_eq!(uu.autopeering, vec!["tcp://127.0.0.1:1234"]);
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn node_info_uu_peers_lists_direct_peers() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let a_addr = a
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let mut b_config = YggdrasilConfig::default();
        b_config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: Vec::new(),
            include_peers: true,
        };
        let b = Yggdrasil::new(b_config).await.unwrap();
        b.peer_tcp(a_addr.ip(), a_addr.port())
            .await
            .expect("peer_tcp");

        let info = a
            .node_info_for(b.public_key())
            .await
            .expect("node_info_for");
        let peers = info
            .pointer("/uu/peers")
            .and_then(Value::as_array)
            .expect("uu.peers");
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].get("key"),
            Some(&json!(hex(a.public_key().as_bytes())))
        );
        assert_eq!(
            peers[0].get("uri"),
            Some(&json!(format!(
                "tcp://{a_addr}?key={}",
                hex(a.public_key().as_bytes())
            )))
        );
        assert_eq!(peers[0].get("origin"), Some(&json!("explicit")));
        assert!(peers[0].get("address").is_none());

        // Выключенный переключатель не добавляет `peers` в `uu`.
        let mut c_config = YggdrasilConfig::default();
        c_config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: Vec::new(),
            include_peers: false,
        };
        let c = Yggdrasil::new(c_config).await.unwrap();
        assert!(c.node_info().pointer("/uu/peers").is_none());

        a.close();
        b.close();
        c.close();
    }

    #[tokio::test]
    async fn node_info_uu_peers_omits_password_uris() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let a_addr = a
            .listen_uri("tcp://127.0.0.1:0?password=secret")
            .await
            .unwrap();
        let mut b_config = YggdrasilConfig::default();
        b_config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: vec![
                "tcp://public.example:1".to_owned(),
                "tcp://private.example:2?password=secret".to_owned(),
            ],
            include_peers: true,
        };
        let b = Yggdrasil::new(b_config).await.unwrap();
        let uri = format!(
            "tcp://{a_addr}?key={}&password=secret",
            hex(a.public_key().as_bytes())
        );
        b.peer_uri(&uri).await.expect("peer_uri");

        let info = a
            .node_info_for(b.public_key())
            .await
            .expect("node_info_for");
        let peers = info
            .pointer("/uu/peers")
            .and_then(Value::as_array)
            .expect("uu.peers");
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].get("key"),
            Some(&json!(hex(a.public_key().as_bytes())))
        );
        // URI с паролем не публикуется: за ним может стоять приватный хост.
        assert!(peers[0].get("uri").is_none());
        assert_eq!(
            info.pointer("/uu/autopeering"),
            Some(&json!(["tcp://public.example:1"]))
        );

        a.close();
        b.close();
    }

    #[tokio::test]
    async fn explicit_connection_reports_origin() {
        let (a, b) = connect_pair().await;
        assert_eq!(a.peer_origin(b.public_key()), Some(PeerOrigin::Explicit));
        assert_eq!(b.peer_origin(a.public_key()), Some(PeerOrigin::Explicit));
        assert_eq!(
            a.peer_origins(),
            vec![(b.public_key(), PeerOrigin::Explicit)]
        );

        let c = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        assert_eq!(a.peer_origin(c.public_key()), None);

        a.close();
        b.close();
        c.close();
    }

    #[tokio::test]
    async fn autopeer_connects_to_address_from_peer_node_info() {
        let c = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let c_addr = c
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let c_uri = format!("tcp://{c_addr}?key={}", hex(c.public_key().as_bytes()));

        let mut b_config = YggdrasilConfig::default();
        b_config.node_info.uu = UuNodeInfo {
            enabled: true,
            autopeering: vec![c_uri],
            include_peers: false,
        };
        let b = Yggdrasil::new(b_config).await.unwrap();
        let b_addr = b
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();

        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        a.peer_tcp(b_addr.ip(), b_addr.port()).await.unwrap();
        assert!(!a.node().peer_keys().contains(&c.public_key()));

        a.inner.autopeer_once().await;
        assert!(a.node().peer_keys().contains(&c.public_key()));
        assert_eq!(a.peer_origin(c.public_key()), Some(PeerOrigin::Autopeer));
        assert_eq!(a.peer_origin(b.public_key()), Some(PeerOrigin::Explicit));
        wait_for_peer(&c, a.public_key()).await;

        // Повторный опрос не должен плодить второй линк на тот же узел.
        let links = a.node().peer_count();
        a.inner.autopeer_once().await;
        assert_eq!(a.node().peer_count(), links);

        a.close();
        b.close();
        c.close();
    }

    #[tokio::test]
    async fn autopeer_ignores_peers_without_uu_section() {
        let c = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let _c_addr = c
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();

        // B знает адрес C, но не публикует раздел `uu`.
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b_addr = b
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();

        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        a.peer_tcp(b_addr.ip(), b_addr.port()).await.unwrap();

        a.inner.autopeer_once().await;
        assert!(!a.node().peer_keys().contains(&c.public_key()));
        assert_eq!(a.node().peer_count(), 1);

        a.close();
        b.close();
        c.close();
    }

    #[tokio::test]
    async fn remote_debug_queries_between_two_nodes() {
        let a = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let b = Yggdrasil::new(YggdrasilConfig::default()).await.unwrap();
        let addr = b
            .listen_tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let peer = a.peer_tcp(addr.ip(), addr.port()).await.expect("peer_tcp");
        assert_eq!(peer.key, b.public_key());

        let self_info = timeout(
            Duration::from_secs(10),
            a.debug_remote_get_self(b.public_key()),
        )
        .await
        .expect("getSelf timeout")
        .expect("getSelf");
        assert_eq!(
            self_info.get("key").and_then(Value::as_str),
            Some(hex(b.public_key().as_bytes()).as_str())
        );

        let peers = timeout(
            Duration::from_secs(10),
            a.debug_remote_get_peers(b.public_key()),
        )
        .await
        .expect("getPeers timeout")
        .expect("getPeers");
        assert_eq!(peers, vec![a.public_key()]);

        let tree = timeout(
            Duration::from_secs(10),
            a.debug_remote_get_tree(b.public_key()),
        )
        .await
        .expect("getTree timeout")
        .expect("getTree");
        assert!(tree.contains(&a.public_key()));
        assert!(tree.contains(&b.public_key()));

        a.close();
        b.close();
    }

    #[tokio::test]
    async fn inproc_tcp_echo_without_tun() {
        let (a, b) = connect_pair().await;
        let port = inproc_port();
        let mut listener = a.tcp_listen(port).await.expect("tcp_listen");
        assert_eq!(
            listener.local_addr(),
            SocketAddr::new(IpAddr::V6(a.address()), port)
        );
        let mut client = timeout(Duration::from_secs(5), b.tcp_connect_ip(a.address(), port))
            .await
            .expect("connect timeout")
            .expect("connect");
        assert_eq!(client.peer_key(), Some(a.public_key()));
        let (mut server, peer, peer_key) =
            timeout(Duration::from_secs(5), listener.accept_with_key())
                .await
                .expect("accept timeout")
                .expect("accept");
        assert_eq!(peer, client.local_addr());
        assert_eq!(peer_key, Some(b.public_key()));
        assert_eq!(server.peer_key(), Some(b.public_key()));
        assert_eq!(server.peer_addr().ip(), IpAddr::V6(b.address()));

        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(5), server.read_exact(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf, b"ping");

        server.write_all(b"pong").await.unwrap();
        timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf, b"pong");
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn inproc_udp_datagrams_without_tun() {
        let (a, b) = connect_pair().await;
        let a_port = inproc_port();
        let b_port = inproc_port();
        let mut a_socket = a.udp_bind(a_port).await.expect("udp_bind a");
        let mut b_socket = b.udp_bind(b_port).await.expect("udp_bind b");
        let dest = SocketAddr::new(IpAddr::V6(a.address()), a_port);
        assert_eq!(b_socket.send_to(b"hello", dest).await.unwrap(), 5);

        let mut buf = [0u8; 32];
        let (n, from, from_key) = timeout(Duration::from_secs(5), a_socket.recv_from_key(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(from, SocketAddr::new(IpAddr::V6(b.address()), b_port));
        assert_eq!(from_key, Some(b.public_key()));

        a_socket.send_to(b"world", from).await.unwrap();
        let (n, from, from_key) = timeout(Duration::from_secs(5), b_socket.recv_from_key(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"world");
        assert_eq!(from, dest);
        assert_eq!(from_key, Some(a.public_key()));
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn inproc_tcp_connect_by_key() {
        let (a, b) = connect_pair().await;
        let port = inproc_port();
        let mut listener = a.tcp_listen(port).await.expect("tcp_listen");
        let mut client = timeout(
            Duration::from_secs(5),
            b.tcp_connect_key(a.public_key(), port),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        assert_eq!(client.peer_key(), Some(a.public_key()));
        let (mut server, _peer, _key) = timeout(Duration::from_secs(5), listener.accept_with_key())
            .await
            .expect("accept timeout")
            .expect("accept");

        client.write_all(b"key").await.unwrap();
        let mut buf = [0u8; 3];
        timeout(Duration::from_secs(5), server.read_exact(&mut buf))
            .await
            .expect("read timeout")
            .unwrap();
        assert_eq!(&buf, b"key");
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn inproc_udp_connect_by_ip() {
        let (a, b) = connect_pair().await;
        let a_port = inproc_port();
        let mut server = a.udp_bind(a_port).await.expect("udp_bind");
        let mut client = b
            .udp_connect_ip(a.address(), a_port)
            .await
            .expect("udp_connect_ip");
        assert_eq!(
            client.peer_addr(),
            Some(SocketAddr::new(IpAddr::V6(a.address()), a_port))
        );

        client.send(b"ip").await.unwrap();
        let mut buf = [0u8; 8];
        let (n, from) = timeout(Duration::from_secs(5), server.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"ip");

        server.send_to(b"ok", from).await.unwrap();
        let n = timeout(Duration::from_secs(5), client.recv(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"ok");
        a.close();
        b.close();
    }

    #[tokio::test]
    async fn inproc_udp_connect_by_key() {
        let (a, b) = connect_pair().await;
        let a_port = inproc_port();
        let mut server = a.udp_bind(a_port).await.expect("udp_bind");
        let client = b
            .udp_connect_key(a.public_key(), a_port)
            .await
            .expect("udp_connect_key");

        client.send(b"key").await.unwrap();
        let mut buf = [0u8; 8];
        let (n, _from) = timeout(Duration::from_secs(5), server.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"key");
        a.close();
        b.close();
    }
}
