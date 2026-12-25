//! Загрузка и генерация конфигурации узла.
//!
//! Поддерживаются TOML и JSON. TOML — основной формат (как у
//! yggdrasil-совместимых демонов), JSON оставлен для совместимости.

use crate::{
    NodeInfoConfig, TunConfig, YggdrasilConfig,
    config::tun::TunSetting,
    ironwood::network::{PublicKey, public_key_from_bytes},
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    error::Error,
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    path::Path,
    time::Duration,
};
pub mod tun;

/// Разобранный конфиг: готовый узел плюс пиры и listen-адреса.
pub struct LoadedConfig {
    pub yggdrasil: YggdrasilConfig,
    pub peers: Vec<String>,
    /// Нормализованные URI слушателей: `tcp://...`, `ws://...`.
    pub listen: Vec<String>,
}

/// Настройки multicast-обнаружения для одной группы интерфейсов.
///
/// Поля совпадают с Yggdrasil/Go: `filter` (историческое имя `regex`)
/// сопоставляется с именем интерфейса как glob-шаблон. Первое совпадение
/// выигрывает.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MulticastInterfaceConfig {
    /// Glob-шаблон имени интерфейса (`*` — все интерфейсы).
    #[serde(alias = "Regex", alias = "regex")]
    pub filter: String,
    /// Отправлять beacon-пакеты.
    #[serde(alias = "Beacon")]
    pub beacon: bool,
    /// Слушать beacon-пакеты и подключаться к найденным узлам.
    #[serde(alias = "Listen")]
    pub listen: bool,
    /// TCP-порт TLS-listener'а (`0` — выбрать свободный).
    #[serde(alias = "Port")]
    pub port: u16,
    /// Приоритет обнаруженных пиров.
    #[serde(alias = "Priority")]
    pub priority: u8,
    /// Пароль для beacon-хэша и handshake.
    #[serde(alias = "Password")]
    pub password: String,
}

impl Default for MulticastInterfaceConfig {
    fn default() -> Self {
        Self {
            filter: "*".to_owned(),
            beacon: true,
            listen: true,
            port: 0,
            priority: 0,
            password: String::new(),
        }
    }
}

/// Настройки multicast по умолчанию: включены на всех подходящих интерфейсах.
#[must_use]
pub fn default_multicast_interfaces() -> Vec<MulticastInterfaceConfig> {
    vec![MulticastInterfaceConfig::default()]
}

/// Файловое представление нашего раздела [`crate::UuNodeInfo`].
///
/// В TOML/JSON это `[node_info.uu]`. Само наличие секции включает расширение
/// (`enabled = true` по умолчанию), даже если `enabled` не задан явно.
///
/// Поля:
///
/// * `enabled` — публиковать ли раздел `uu` в `node_info`;
/// * `autopeering` — URI, которые узел предлагает другим для подключения;
/// * `include_peers` — добавлять ли в `uu` снимок прямых пиров.
///
/// Значение по умолчанию: секция включена, список адресов пуст, снимок
/// пиров выключен.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
struct UuConfigFile {
    enabled: bool,
    autopeering: Vec<String>,
    include_peers: bool,
}

impl Default for UuConfigFile {
    fn default() -> Self {
        Self {
            enabled: true,
            autopeering: Vec::new(),
            include_peers: false,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FileConfig {
    #[serde(alias = "PrivateKey")]
    private_key: Option<String>,
    #[serde(alias = "Peers")]
    peers: Vec<String>,
    #[serde(alias = "Listen")]
    listen: Vec<String>,
    #[serde(alias = "MulticastInterfaces")]
    multicast_interfaces: Option<Vec<MulticastInterfaceConfig>>,

    #[serde(alias = "tun_enabled")]
    tun_enabled: bool,
    #[serde(alias = "Tun", alias = "TUN")]
    tun: Option<TunSetting>,
    #[serde(alias = "IfName")]
    if_name: Option<String>,
    #[serde(alias = "IfMTU")]
    if_mtu: Option<u16>,

    #[serde(alias = "NodeInfo")]
    node_info: Option<Value>,
    #[serde(alias = "NodeInfoPrivacy")]
    node_info_privacy: Option<bool>,
    #[serde(alias = "AllowedPublicKeys")]
    allowed_public_keys: Vec<String>,
    #[serde(alias = "IncludePeers")]
    include_peers: Option<bool>,
    /// Интервал autopeering в секундах; `0` выключает фоновую задачу.
    /// Отсутствие поля означает значение по умолчанию (30 секунд).
    #[serde(alias = "AutopeerInterval")]
    autopeer_interval: Option<u64>,
}

/// Структура, из которой сериализуется TOML-конфиг по умолчанию.
///
/// Отдельная от `FileConfig` потому, что при загрузке нужно отличать
/// отсутствующие поля от значений по умолчанию, а при генерации нужен
/// полный набор полей. `Default` задаёт значения, которые попадут в файл.
#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ConfigFile {
    pub private_key: String,
    pub peers: Vec<String>,
    pub listen: Vec<String>,
    pub if_name: String,
    pub if_mtu: u16,
    pub node_info_privacy: bool,
    /// Список разрешённых входящих ключей в hex (пустой — разрешить всех).
    pub allowed_public_keys: Vec<String>,
    /// Интервал фонового autopeering в секундах; `0` выключает задачу.
    pub autopeer_interval: u64,
    pub multicast_interfaces: Vec<MulticastInterfaceConfig>,
    pub node_info: serde_json::Map<String, Value>,
}

impl Default for ConfigFile {
    fn default() -> Self {
        let mut node_info = serde_json::Map::new();
        if let Ok(uu) = serde_json::to_value(UuConfigFile::default()) {
            node_info.insert("uu".to_owned(), uu);
        }
        Self {
            private_key: String::new(),
            peers: Vec::new(),
            listen: vec!["tcp://0.0.0.0:0".to_owned()],
            if_name: TunConfig::default().name,
            if_mtu: TunConfig::default().mtu,
            node_info_privacy: false,
            allowed_public_keys: Vec::new(),
            autopeer_interval: 30,
            multicast_interfaces: default_multicast_interfaces(),
            node_info,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RemoteControl {
    #[serde(alias = "enabled")]
    pub enabled: bool,
    /// Порт TCP-консоли внутри yggdrasil; 0 — не запускать консоль.
    #[serde(alias = "port")]
    pub port: u16,
}

/// Загрузить конфиг из TOML или JSON.
///
/// `allow_tun` выключает TUN независимо от файла (режим echo).
/// `default_tun` включает TUN, если в конфиге про него ничего нет.
///
/// # Errors
/// Ошибка чтения/разбора файла, ключа или listen-адреса.
pub fn load_config(path: &Path) -> Result<LoadedConfig, Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    let file = parse_file_config(&text, path)?;

    let mut yggdrasil = YggdrasilConfig::default();
    if let Some(key) = file.private_key.as_deref() {
        yggdrasil.private_key = parse_private_key(key)?;
    }
    yggdrasil.tun = build_tun(&file);
    yggdrasil.allowed_public_keys = parse_allowed_public_keys(&file.allowed_public_keys)?;
    for option in misplaced_node_info_options(file.node_info.as_ref()) {
        tracing::warn!(
            option,
            "config option is inside [node_info] and has no effect as a global option, and is visible to other nodes; move it above [node_info]"
        );
    }
    yggdrasil.multicast_interfaces = file
        .multicast_interfaces
        .unwrap_or_else(default_multicast_interfaces);
    yggdrasil.node_info = build_node_info(
        file.node_info.as_ref(),
        file.node_info_privacy,
        file.include_peers,
    )?;
    apply_autopeer_interval(&mut yggdrasil, file.autopeer_interval);

    let peers = file
        .peers
        .iter()
        .map(|uri| normalize_peer_uri(uri))
        .collect::<Result<Vec<_>, _>>()?;

    let listen = file
        .listen
        .iter()
        .map(|uri| normalize_listen_uri(uri))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LoadedConfig {
        yggdrasil,
        peers,
        listen,
    })
}

/// Сгенерировать TOML-конфиг с новым случайным ключом.
///
/// # Errors
/// Ошибка системного генератора случайных чисел.
pub fn generate_toml() -> io::Result<String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = signing_key.verifying_key();

    let config = ConfigFile {
        private_key: format!("{}{}", hex(&seed), hex(public_key.as_bytes())),
        ..ConfigFile::default()
    };
    toml::to_string_pretty(&config).map_err(io::Error::other)
}

/// Напечатать сгенерированный конфиг или записать его в файл.
///
/// `None` или путь `-` означает stdout. При записи файл создаётся с правами
/// `0600` на Unix.
///
/// # Errors
/// Ошибка генерации или записи; при `no_replace` — файл уже существует.
pub fn generate_to(path: Option<&Path>, no_replace: bool) -> Result<(), Box<dyn Error>> {
    let text = generate_toml()?;
    let Some(path) = path else {
        print!("{text}");
        return Ok(());
    };
    if path == Path::new("-") {
        print!("{text}");
        return Ok(());
    }
    if no_replace && path.exists() {
        return Err(format!("{} already exists", path.display()).into());
    }
    write_private_file(path, text.as_bytes())?;
    eprintln!("generated {}", path.display());
    Ok(())
}

/// Hex-представление байтов.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_file_config(text: &str, path: &Path) -> Result<FileConfig, Box<dyn Error>> {
    let json = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
        || text.trim_start().starts_with('{');
    if json {
        serde_json::from_str(text).map_err(|error| format!("{}: {error}", path.display()).into())
    } else {
        toml::from_str(text).map_err(|error| format!("{}: {error}", path.display()).into())
    }
}

fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn parse_private_key(value: &str) -> Result<SigningKey, Box<dyn Error>> {
    let value = value.trim();
    // Go хранит 64 байта: seed || public key. Для подписи нужен только seed.
    let seed_hex = if value.len() == 128 {
        &value[..64]
    } else {
        value
    };
    if seed_hex.len() != 64 {
        return Err("private_key must be 32 or 64 bytes of hex".into());
    }
    let mut seed = [0u8; 32];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&seed_hex[index * 2..index * 2 + 2], 16)
            .map_err(|error| format!("bad private_key hex: {error}"))?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// Разобрать hex-строку ровно из 32 байт (64 hex-символа).
fn parse_hex_32(value: &str) -> Option<[u8; 32]> {
    if !value.is_ascii() || value.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    let bytes = value.as_bytes();
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = nibble(*bytes.get(index * 2)?)?;
        let low = nibble(*bytes.get(index * 2 + 1)?)?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

/// Разобрать `allowed_public_keys` из конфига.
///
/// Некорректный hex, длина не 32 байта и слабые/неканонические ключи — ошибка
/// загрузки: иначе опечатка в списке молча расширяла бы доступ.
fn parse_allowed_public_keys(entries: &[String]) -> Result<Vec<PublicKey>, Box<dyn Error>> {
    let mut keys = Vec::with_capacity(entries.len());
    for entry in entries {
        let trimmed = entry.trim();
        let bytes = parse_hex_32(trimmed).ok_or_else(|| {
            format!(
                "allowed_public_keys entry {entry:?} must be 64 hex characters (32 bytes)"
            )
        })?;
        let key = public_key_from_bytes(&bytes).ok_or_else(|| {
            format!(
                "allowed_public_keys entry {entry:?} is a weak or non-canonical public key"
            )
        })?;
        keys.push(key);
    }
    Ok(keys)
}

/// Глобальные опции, ошибочно оказавшиеся внутри `[node_info]`.
fn misplaced_node_info_options(raw: Option<&Value>) -> Vec<&'static str> {
    let Some(Value::Object(map)) = raw else {
        return Vec::new();
    };
    ["allowed_public_keys", "node_info_privacy"]
        .into_iter()
        .filter(|option| map.contains_key(*option))
        .collect()
}

fn normalize_peer_uri(uri: &str) -> Result<String, Box<dyn Error>> {
    let uri = uri.trim();
    if uri.is_empty() {
        return Err("peer URI must not be empty".into());
    }
    if uri.contains("://") {
        Ok(uri.to_owned())
    } else {
        Ok(format!("tcp://{uri}"))
    }
}

fn normalize_listen_uri(uri: &str) -> Result<String, Box<dyn Error>> {
    let uri = uri.trim();
    if uri.is_empty() {
        return Err("listen URI must not be empty".into());
    }
    if uri.contains("://") {
        Ok(uri.to_owned())
    } else {
        Ok(format!("tcp://{uri}"))
    }
}

fn build_tun(file: &FileConfig) -> Option<TunConfig> {
    if !file.tun_enabled {
        return None;
    }
    let fallback = TunConfig::default();
    let configured_name = file.if_name.as_deref();
    let configured_mtu = file.if_mtu.unwrap_or(fallback.mtu);

    match &file.tun {
        Some(TunSetting::Enabled(false)) => None,
        Some(TunSetting::Enabled(true)) => {
            let name = configured_name.map_or(fallback.name, normalize_tun_name);
            make_tun(&name, configured_mtu)
        }
        Some(TunSetting::Name(name)) => make_tun(name, configured_mtu),
        Some(TunSetting::Config(config)) => {
            let name = config
                .name
                .clone()
                .or_else(|| configured_name.map(ToOwned::to_owned))
                .unwrap_or(fallback.name);
            make_tun(&name, config.mtu.unwrap_or(configured_mtu))
        }
        None => make_tun(&fallback.name, configured_mtu),
    }
}

fn normalize_tun_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("auto") {
        TunConfig::default().name
    } else {
        name.to_owned()
    }
}

fn make_tun(name: &str, mtu: u16) -> Option<TunConfig> {
    let normalized = normalize_tun_name(name);
    if matches!(
        normalized.to_ascii_lowercase().as_str(),
        "none" | "disabled" | "off"
    ) {
        None
    } else {
        Some(TunConfig {
            name: normalized,
            mtu,
        })
    }
}

/// Применить `autopeer_interval` из файла к конфигу узла.
///
/// `None` означает «в файле не задано» и оставляет значение по умолчанию.
/// `Some(0)` выключает фоновую задачу, `Some(n)` задаёт интервал в секундах.
fn apply_autopeer_interval(config: &mut YggdrasilConfig, seconds: Option<u64>) {
    if let Some(seconds) = seconds {
        config.autopeer_interval = (seconds > 0).then(|| Duration::from_secs(seconds));
    }
}

/// Собрать [`NodeInfoConfig`] из файловой секции `[node_info]`.
///
/// Поддерживаются два стиля:
///
/// * Go-подобный: `[node_info]` содержит только произвольные поля;
/// * структурированный: есть `fields`, `privacy`, `include_peers` или
///   `uu`. Тогда эти ключи разбираются отдельно, а остальные верхнеуровневые
///   поля всё равно попадают в [`NodeInfoConfig::fields`].
///
/// Секция `[node_info.uu]` включает расширение (`enabled = true`, если не
/// задано иное) и заполняет [`UuNodeInfo`].
///
/// # Errors
/// Некорректные типы в `[node_info.uu]`: например, `autopeering` не массив
/// строк или `include_peers` не bool.
fn build_node_info(
    raw: Option<&Value>,
    privacy: Option<bool>,
    include_peers: Option<bool>,
) -> Result<NodeInfoConfig, Box<dyn Error>> {
    let mut node_info = NodeInfoConfig::default();
    if let Some(Value::Object(map)) = raw {
        let structured = map.contains_key("fields")
            || map.contains_key("privacy")
            || map.contains_key("include_peers")
            || map.contains_key("uu");
        if structured {
            for (name, value) in map {
                if !matches!(name.as_str(), "fields" | "privacy" | "include_peers" | "uu") {
                    node_info.fields.insert(name.clone(), value.clone());
                }
            }
            if let Some(Value::Object(fields)) = map.get("fields") {
                for (name, value) in fields {
                    node_info.fields.insert(name.clone(), value.clone());
                }
            }
            if let Some(value) = map.get("privacy").and_then(Value::as_bool) {
                node_info.privacy = value;
            }
            if let Some(value) = map.get("include_peers").and_then(Value::as_bool) {
                node_info.include_peers = value;
            }
            if let Some(uu) = map.get("uu") {
                let uu: UuConfigFile = serde_json::from_value(uu.clone())?;
                node_info.uu.enabled = uu.enabled;
                node_info.uu.autopeering = uu.autopeering;
                node_info.uu.include_peers = uu.include_peers;
            }
        } else {
            // Go-подобный NodeInfo без обёртки: это просто поля.
            node_info.fields.clone_from(map);
        }
    }
    if let Some(value) = privacy {
        node_info.privacy = value;
    }
    if let Some(value) = include_peers {
        node_info.include_peers = value;
    }
    Ok(node_info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_toml_is_loadable() {
        let text = generate_toml().expect("generate");
        let file = parse_file_config(&text, Path::new("generated.toml")).expect("parse");
        let key = parse_private_key(file.private_key.as_deref().expect("key")).expect("key");
        assert_eq!(file.listen, vec!["tcp://0.0.0.0:0"]);
        assert_eq!(file.if_mtu, Some(65_535));
        assert_eq!(
            hex(key.verifying_key().as_bytes()),
            file.private_key.as_deref().expect("key")[64..]
        );
        let multicast = file.multicast_interfaces.expect("multicast section");
        assert_eq!(multicast.len(), 1);
        assert_eq!(multicast[0].filter, "*");
        assert!(multicast[0].beacon);
        assert!(multicast[0].listen);

        assert_eq!(file.autopeer_interval, Some(30));
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(info.uu.enabled);
        assert_eq!(info.uu.autopeering, Vec::<String>::new());
        assert!(!info.uu.include_peers);
    }

    #[test]
    fn generated_toml_is_serialized_from_default_struct() {
        let text = generate_toml().expect("generate");
        let config: ConfigFile = toml::from_str(&text).expect("parse generated config");
        let defaults = ConfigFile::default();
        assert_eq!(config.peers, defaults.peers);
        assert_eq!(config.listen, defaults.listen);
        assert_eq!(config.if_name, defaults.if_name);
        assert_eq!(config.if_mtu, defaults.if_mtu);
        assert_eq!(
            config.multicast_interfaces[0].filter,
            defaults.multicast_interfaces[0].filter
        );
        assert_eq!(config.private_key.len(), 128);
    }

    #[test]
    fn go_style_multicast_aliases_are_parsed() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
listen = ["tcp://0.0.0.0:0"]

[[MulticastInterfaces]]
Regex = "wlan*"
Beacon = false
Listen = true
Port = 1234
Priority = 7
Password = "secret"
"#;
        let file = parse_file_config(text, Path::new("go.toml")).expect("parse");
        let multicast = file.multicast_interfaces.expect("multicast section");
        assert_eq!(multicast.len(), 1);
        assert_eq!(multicast[0].filter, "wlan*");
        assert!(!multicast[0].beacon);
        assert!(multicast[0].listen);
        assert_eq!(multicast[0].port, 1234);
        assert_eq!(multicast[0].priority, 7);
        assert_eq!(multicast[0].password, "secret");
    }

    #[test]
    fn missing_multicast_section_uses_defaults() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
listen = ["tcp://0.0.0.0:0"]
"#;
        let file = parse_file_config(text, Path::new("old.toml")).expect("parse");
        assert!(file.multicast_interfaces.is_none());
        let defaults = default_multicast_interfaces();
        assert_eq!(defaults.len(), 1);
        assert_eq!(defaults[0].filter, "*");
    }

    #[test]
    fn empty_multicast_section_disables_discovery() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
multicast_interfaces = []
"#;
        let file = parse_file_config(text, Path::new("disabled.toml")).expect("parse");
        assert!(
            file.multicast_interfaces
                .expect("multicast section")
                .is_empty()
        );
    }

    #[test]
    fn json_config_is_still_supported() {
        let text = r#"{
            "private_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "listen": ["127.0.0.1:0"],
            "tun": false
        }"#;
        let file = parse_file_config(text, Path::new("config.json")).expect("parse");
        assert_eq!(file.listen, vec!["127.0.0.1:0"]);
    }

    #[test]
    fn generated_toml_includes_autopeer_settings() {
        let text = generate_toml().expect("generate");
        assert!(text.contains("autopeer_interval = 30"));
        assert!(text.contains("[node_info.uu]"));
        assert!(text.contains("autopeering = []"));
        assert!(text.contains("include_peers = false"));
    }

    #[test]
    fn uu_section_enables_and_fills_extension() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[node_info.uu]
autopeering = ["tcp://example.com:17992", "ws://example.com:443"]
include_peers = true
"#;
        let file = parse_file_config(text, Path::new("uu.toml")).expect("parse");
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(info.uu.enabled);
        assert_eq!(
            info.uu.autopeering,
            vec!["tcp://example.com:17992", "ws://example.com:443"]
        );
        assert!(info.uu.include_peers);
    }

    #[test]
    fn uu_section_can_explicitly_disable_extension() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[node_info.uu]
enabled = false
autopeering = ["tcp://example.com:17992"]
"#;
        let file = parse_file_config(text, Path::new("uu.toml")).expect("parse");
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(!info.uu.enabled);
        assert_eq!(info.uu.autopeering, vec!["tcp://example.com:17992"]);
    }

    #[test]
    fn missing_uu_section_keeps_extension_disabled() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[node_info]
custom = "value"
"#;
        let file = parse_file_config(text, Path::new("old.toml")).expect("parse");
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(!info.uu.enabled);
        assert_eq!(info.uu.autopeering, Vec::<String>::new());
        assert_eq!(info.fields.get("custom"), Some(&serde_json::json!("value")));
    }

    #[test]
    fn structured_node_info_keeps_custom_fields() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[node_info]
privacy = true
custom = "value"

[node_info.uu]
autopeering = ["tcp://example.com:17992"]
"#;
        let file = parse_file_config(text, Path::new("mixed.toml")).expect("parse");
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(info.privacy);
        assert!(info.uu.enabled);
        assert_eq!(info.fields.get("custom"), Some(&serde_json::json!("value")));
        assert!(info.fields.get("uu").is_none());
    }

    #[test]
    fn generated_toml_has_root_level_allowed_public_keys() {
        let text = generate_toml().expect("generate");
        let roots = text
            .lines()
            .take_while(|line| !line.trim_start().starts_with('['))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(roots.contains("node_info_privacy = false"));
        assert!(roots.contains("allowed_public_keys = []"));
        assert!(text.contains("[node_info.uu]"));
        let file = parse_file_config(&text, Path::new("generated.toml")).expect("parse");
        assert_eq!(file.allowed_public_keys, Vec::<String>::new());
    }

    #[test]
    fn allowed_public_keys_are_parsed_and_validated() {
        let key = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let hex_key = hex(key.as_bytes());
        let parsed = parse_allowed_public_keys(std::slice::from_ref(&hex_key)).expect("valid key");
        assert_eq!(parsed, vec![key]);

        let uppercase = parse_allowed_public_keys(&[hex_key.to_uppercase()]).expect("uppercase hex");
        assert_eq!(uppercase, vec![key]);

        assert!(parse_allowed_public_keys(&["zz".repeat(32)]).is_err());
        assert!(parse_allowed_public_keys(&["abcd".to_owned()]).is_err());
        assert!(
            parse_allowed_public_keys(&[
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
                    .to_owned()
            ])
            .is_err()
        );

        let json = format!(
            r#"{{"private_key": "{}", "allowed_public_keys": ["{}"]}}"#,
            "aa".repeat(32),
            hex_key
        );
        let file = parse_file_config(&json, Path::new("config.json")).expect("json parse");
        assert_eq!(file.allowed_public_keys, vec![hex_key]);
    }

    #[test]
    fn misplaced_node_info_options_are_detected_not_global() {
        let text = r#"
private_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[node_info]
custom = "value"
node_info_privacy = true
allowed_public_keys = []
"#;
        let file = parse_file_config(text, Path::new("misplaced.toml")).expect("parse");
        assert!(file.node_info_privacy.is_none());
        assert_eq!(file.allowed_public_keys, Vec::<String>::new());
        assert_eq!(
            misplaced_node_info_options(file.node_info.as_ref()),
            vec!["allowed_public_keys", "node_info_privacy"]
        );
        let info = build_node_info(
            file.node_info.as_ref(),
            file.node_info_privacy,
            file.include_peers,
        )
        .expect("node_info");
        assert!(!info.privacy);
        assert_eq!(info.fields.get("custom"), Some(&serde_json::json!("value")));
    }

    #[test]
    fn autopeer_interval_zero_disables_task() {
        let mut config = YggdrasilConfig::default();
        apply_autopeer_interval(&mut config, Some(0));
        assert_eq!(config.autopeer_interval, None);
        apply_autopeer_interval(&mut config, Some(15));
        assert_eq!(config.autopeer_interval, Some(Duration::from_secs(15)));
        // Отсутствие поля в файле не трогает значение по умолчанию.
        apply_autopeer_interval(&mut config, None);
        assert_eq!(config.autopeer_interval, Some(Duration::from_secs(15)));
    }
}
