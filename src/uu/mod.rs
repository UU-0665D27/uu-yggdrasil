//! Общие runtime-помощники для бинарников и примеров.
//!
//! Здесь нет сетевой логики: только бесконечные циклы поддержания
//! соединений, которые удобно запускать через `tokio::spawn`.

use crate::{Yggdrasil, config::hex, ironwood::network::PublicKey};
use std::{sync::Arc, time::Duration};
use tokio::time::sleep;
use tracing::debug;

/// Пауза перед повторной попыткой после ошибки подключения.
const PEER_RETRY_DELAY: Duration = Duration::from_secs(5);
/// Как часто проверять, жив ли уже установленный линк.
const PEER_CHECK_DELAY: Duration = Duration::from_secs(1);
/// Пауза после успешного подключения, чтобы дать ironwood зарегистрировать
/// пира и стабилизировать сессию.
const PEER_SETTLE_DELAY: Duration = Duration::from_secs(2);

/// Поддерживать соединение с пиром по URI.
///
/// Функция работает вечно и рассчитана на `tokio::spawn`. Алгоритм:
///
/// 1. Проверять раз в секунду, что ключ подключённого пира всё ещё есть в
///    `peer_keys`.
/// 2. Если линк пропал, снова вызвать [`Yggdrasil::peer_uri`] с тем же URI.
/// 3. После успеха запомнить ключ и выждать две секунды; после ошибки
///    выждать пять секунд и повторить.
///
/// Для остановки достаточно закрыть [`Yggdrasil`] или прервать задачу:
/// отдельного сигнала завершения нет. Ошибки печатаются в stderr, успешное
/// подключение — в `debug`.
pub async fn maintain_peer(node: Arc<Yggdrasil>, uri: String) {
    let mut connected: Option<PublicKey> = None;
    loop {
        let alive = connected.is_some_and(|key| node.node().peer_keys().contains(&key));
        if alive {
            sleep(PEER_CHECK_DELAY).await;
            continue;
        }
        if connected.is_some() {
            eprintln!("peer {uri}: disconnected, reconnecting");
            connected = None;
        }

        match node.peer_uri(&uri).await {
            Ok(info) => {
                debug!(
                    "peer {uri}: connected to {} at {}",
                    hex(info.key.as_bytes()),
                    info.address
                );
                connected = Some(info.key);
                sleep(PEER_SETTLE_DELAY).await;
            }
            Err(error) => {
                eprintln!("peer {uri}: {error}");
                sleep(PEER_RETRY_DELAY).await;
            }
        }
    }
}
