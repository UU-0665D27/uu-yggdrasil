//! Rust-порт ядра Yggdrasil/Ironwood, совместимый по wire-протоколу с
//! `yggdrasil-go` 0.5.16 (`acedffb`), `Arceliar/ironwood` `92de31e0` и
//! wire-протоколу 0.5; учтены применимые исправления `ygg-rs` до `0325a5f`.
//!
//! Крейт даёт полноценный узел Yggdrasil внутри процесса: подключение к
//! пирам, маршрутизацию IPv6-пакетов, `node_info` и прикладной TCP/UDP поверх
//! overlay без TUN. Всё, что нужно обычному приложению, собрано в
//! [`yggdrasil::Yggdrasil`] и [`yggdrasil::YggdrasilConfig`]; низкоуровневое
//! ядро доступно через [`ironwood`].
//!
//! # Как устроен крейт
//!
//! * [`yggdrasil`] — фасад узла: конфиг, пиры, `node_info`, TUN, autopeering.
//!   С него стоит начинать.
//! * [`ironwood`] — порт Arceliar/ironwood: router, pathfinder, wire-формат,
//!   шифрованные сессии. Правки здесь должны сохранять совместимость с
//!   upstream.
//! * [`inproc`] — пользовательский TCP/IP-стек: прикладные TCP/UDP внутри
//!   overlay без системного TUN и без портов ОС.
//! * [`multicast`] — обнаружение пиров в локальной сети (`ff02::114`,
//!   UDP 9001), совместимое с `yggdrasil-go`.
//! * [`quic`] — QUIC поверх packet API (порт yggquic), без TUN.
//! * [`config`] — загрузка TOML/JSON, ключи и настройки multicast.
//! * [`address`] — вывод overlay-IPv6-адреса из публичного ключа.
//! * [`cli`] — общий `clap` и константы совместимости с upstream.
//! * [`uu`] — runtime-помощники для бинарников: поддержание соединения с
//!   пиром и переподключение.
//!
//! Само расширение `node_info` (`uu.autopeering`, `uu.peers`) описано в
//! [`yggdrasil::UuNodeInfo`], а не в модуле [`uu`].
//!
//! # Быстрый старт
//!
//! ```rust,no_run
//! use uu_yggdrasil::{YggdrasilConfig, new};
//!
//! # async fn run() -> std::io::Result<()> {
//! let mut config = YggdrasilConfig::default();
//! config.multicast_interfaces.clear();
//! config.autopeer_interval = None;
//! let node = new(config).await?;
//!
//! // Подключиться к пиру по URI и открыть порт 3000 внутри overlay.
//! node.peer_uri("tcp://example.com:17992").await?;
//! let mut listener = node.tcp_listen(3000).await?;
//! let (mut stream, _from) = listener.accept().await?;
//! # let _ = &mut stream;
//! # node.close();
//! # Ok(())
//! # }
//! ```
//!
//! # Autopeering
//!
//! Помимо стандартных механизмов есть расширение `uu`: узел публикует в
//! `node_info` адреса, по которым к нему можно подключиться, а фоновая задача
//! периодически опрашивает прямых пиров и подключается к новым адресам.
//! Подробности — в [`yggdrasil::UuNodeInfo`] и
//! [`yggdrasil::YggdrasilConfig::autopeer_interval`].
//!
//! # Совместимость
//!
//! * Wire-протокол совпадает с `yggdrasil-go`; расширение `uu` — обычное
//!   неизвестное поле JSON, которое Go-узлы игнорируют.
//! * TUN — независимая опция. [`inproc`] и [`quic`] работают без него.
//! * TLS 1.3 only, самоподписанный ed25519-сертификат; цепочка не
//!   проверяется, ключ сверяется с ключом источника пакетов.

pub mod address;
pub mod cli;
pub mod config;
pub mod inproc;
pub mod ironwood;
pub mod multicast;
pub mod quic;
pub mod uu;
mod ws;
pub mod yggdrasil;

pub use config::MulticastInterfaceConfig;
pub use inproc::{YggTcpListener, YggTcpStream, YggUdpSocket};
pub use quic::{QuicConnection, QuicStream, YggdrasilQuic};
pub use yggdrasil::{
    NodeInfoConfig, PeerInfo, PeerOrigin, TunConfig, UuNodeInfo, Yggdrasil, YggdrasilConfig, new,
};

/// Инициализировать `tracing` для бинарников и примеров.
///
/// Уровень задаётся переменной `RUST_LOG`. Если она не задана, используется
/// `trace` — самый подробный уровень. Для обычной работы задайте, например,
/// `RUST_LOG=uu_yggdrasil=info`.
///
/// Повторный вызов безопасен: если глобальный subscriber уже установлен,
/// ошибка игнорируется.
pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("trace"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}
