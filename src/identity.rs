use crate::{
    errors::{Result, ThalovantError},
    protocols::{HubDataPlaneEndpoints, HubProtocol, HubProtocolSettings},
};
use serde::Serialize;
use serde_json::{Map, Value};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    env, fmt, fs,
    path::{Path, PathBuf},
};

pub const DEFAULT_CONFIG_FILENAME: &str = "config.yaml";
/// The hub HTTP port used when an identity names none, the same in every Thalovant SDK.
pub const DEFAULT_PORT: u16 = 5679;

pub fn default_config_path() -> Result<PathBuf> {
    if let Ok(config_home) = env::var("XDG_CONFIG_HOME") {
        if !config_home.trim().is_empty() {
            return Ok(PathBuf::from(config_home)
                .join("thalovant")
                .join(DEFAULT_CONFIG_FILENAME));
        }
    }
    if cfg!(windows) {
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return Ok(PathBuf::from(appdata)
                    .join("Thalovant")
                    .join(DEFAULT_CONFIG_FILENAME));
            }
        }
    }
    let home = env::var("HOME").map_err(|_| {
        ThalovantError::InvalidIdentity("unable to resolve home directory".to_string())
    })?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("thalovant")
        .join(DEFAULT_CONFIG_FILENAME))
}

// `Debug` is hand-written (below) to redact `password` and `username` (the
// account access key); `Serialize` stays derived so the identity file and wire
// protocol keep the real values.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MqttBrokerCredentials {
    pub endpoint: String,
    pub username: String,
    pub password: String,
    pub topic_prefix: Option<String>,
    pub qos: u8,
    pub tls: bool,
}

impl MqttBrokerCredentials {
    pub fn from_value(value: Option<&Value>) -> Option<Self> {
        let object = value?.as_object()?;
        let endpoint = optional_string(object, "endpoint", &["broker_url", "brokerUrl"])
            .ok()
            .flatten()?;
        let username = optional_string(object, "username", &["broker_username", "brokerUsername"])
            .ok()
            .flatten()?;
        let password = optional_string(object, "password", &["broker_password", "brokerPassword"])
            .ok()
            .flatten()?;
        let topic_prefix = optional_string(object, "topic_prefix", &["topicPrefix"])
            .ok()
            .flatten();
        let qos = optional_u8(object, "qos").unwrap_or(1).min(1);
        let tls = optional_bool(object, "tls").unwrap_or_else(|| endpoint.starts_with("mqtts://"));
        Some(Self {
            endpoint,
            username,
            password,
            topic_prefix,
            qos,
            tls,
        })
    }

    pub fn as_value(&self, include_secrets: bool) -> Value {
        let mut data = Map::from_iter([
            ("endpoint".to_string(), Value::String(self.endpoint.clone())),
            ("tls".to_string(), Value::Bool(self.tls)),
        ]);
        if include_secrets {
            data.insert("username".to_string(), Value::String(self.username.clone()));
            data.insert("password".to_string(), Value::String(self.password.clone()));
            if let Some(topic_prefix) = self.topic_prefix.clone() {
                data.insert("topic_prefix".to_string(), Value::String(topic_prefix));
            }
            if self.qos != 1 {
                data.insert(
                    "qos".to_string(),
                    Value::Number(serde_json::Number::from(self.qos)),
                );
            }
        }
        Value::Object(data)
    }
}

impl fmt::Debug for MqttBrokerCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MqttBrokerCredentials")
            // An endpoint may embed `user:pass@` userinfo; strip it as the
            // non-secret serializer does.
            .field(
                "endpoint",
                &crate::protocols::redact_endpoint_credentials(&self.endpoint),
            )
            // The broker username is the account access key, which the identity's
            // own Debug redacts; keep them consistent so `{:?}` never exposes it.
            .field("username", &crate::redact::REDACTED)
            .field("password", &crate::redact::REDACTED)
            // Since the MQTT migration `topic_prefix` is
            // `hivemind/<hub-id>/<access-key>`, which embeds the access key too;
            // redact it so `{:?}` never exposes it.
            .field("topic_prefix", &crate::redact::REDACTED)
            .field("qos", &self.qos)
            .field("tls", &self.tls)
            .finish()
    }
}

// `Debug` is hand-written (below) to redact `access_key` and `password`;
// `Serialize` stays derived so identity-file persistence and the wire protocol
// keep emitting the real credential values.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Identity {
    pub access_key: String,
    pub password: String,
    pub site_id: String,
    pub default_master: String,
    pub default_port: u16,
    pub default_path: String,
    pub public_key: Option<String>,
    pub metadata: Map<String, Value>,
    pub name: Option<String>,
    pub data_plane_endpoints: HubDataPlaneEndpoints,
    pub protocols: HubProtocolSettings,
    pub mqtt: Option<MqttBrokerCredentials>,
}

impl Identity {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        assert_secure_identity_file(path)?;
        let raw = fs::read_to_string(path)?;
        Self::from_json(&raw)
    }

    pub fn from_config(profile: Option<&str>) -> Result<Self> {
        Self::from_config_file(default_config_path()?, profile)
    }

    pub fn from_config_file(path: impl AsRef<Path>, profile: Option<&str>) -> Result<Self> {
        let path = path.as_ref();
        assert_secure_config_file(path)?;
        let raw = fs::read_to_string(path)?;
        let value: Value = serde_yaml::from_str(&raw).map_err(|err| {
            ThalovantError::InvalidIdentity(format!(
                "Thalovant config file is not valid YAML: {err}"
            ))
        })?;
        let object = value.as_object().ok_or_else(|| {
            ThalovantError::InvalidIdentity(
                "Thalovant config file must contain a YAML object".to_string(),
            )
        })?;
        Self::from_value(Value::Object(
            identity_config_object(object, profile)?.clone(),
        ))
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        Self::from_value(serde_json::from_str(raw)?)
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            ThalovantError::InvalidIdentity("identity must be a JSON object".to_string())
        })?;
        let access_key = required_string(object, "access_key", &["accessKey", "key"])?;
        let password = required_string(object, "password", &["secret"])?;
        let site_id = required_string(object, "site_id", &["siteId", "site"])?;
        let default_master = required_string(
            object,
            "default_master",
            &["defaultMaster", "host", "master"],
        )?
        .trim_end_matches('/')
        .to_string();
        let default_port = optional_port(
            object,
            "default_port",
            &["defaultPort", "port", "hub_http_port"],
        )?
        .unwrap_or(DEFAULT_PORT);
        let default_path = normalize_path(optional_string(
            object,
            "default_path",
            &["defaultPath", "hub_http_path", "path", "uri_path"],
        )?);
        Ok(Self {
            access_key,
            password,
            site_id,
            default_master,
            default_port,
            default_path,
            public_key: optional_string(object, "public_key", &["publicKey"])?,
            metadata: object
                .get("metadata")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            name: optional_string(object, "name", &[])?,
            data_plane_endpoints: HubDataPlaneEndpoints::from_object(object),
            protocols: HubProtocolSettings::from_object(object),
            mqtt: MqttBrokerCredentials::from_value(object.get("mqtt")),
        })
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_prefix("THALOVANT_")
    }

    pub fn from_env_prefix(prefix: &str) -> Result<Self> {
        let mut object = Map::new();
        for (env_key, field) in [
            ("ACCESS_KEY", "access_key"),
            ("PASSWORD", "password"),
            ("SITE_ID", "site_id"),
            ("DEFAULT_MASTER", "default_master"),
            ("HUB_HTTP_HOST", "default_master"),
            // The other spelling, so that a blank HUB_HTTP_PORT does not hide it.
            ("DEFAULT_PORT", "defaultPort"),
            ("HUB_HTTP_PORT", "default_port"),
            ("DEFAULT_PATH", "default_path"),
            ("HUB_HTTP_PATH", "default_path"),
            ("HUB_HTTPS_HOST", "hub_https_host"),
            ("HUB_WSS_HOST", "hub_wss_host"),
            ("HUB_WEBSOCKET_HOST", "hub_websocket_host"),
            ("HUB_MQTT_HOST", "hub_mqtt_host"),
            ("MQTT_ENDPOINT", "mqtt_endpoint"),
            ("MQTT_USERNAME", "mqtt_username"),
            ("MQTT_PASSWORD", "mqtt_password"),
            ("MQTT_TOPIC_PREFIX", "mqtt_topic_prefix"),
            ("MQTT_QOS", "mqtt_qos"),
            ("PUBLIC_KEY", "public_key"),
            ("NAME", "name"),
        ] {
            if let Ok(value) = env::var(format!("{prefix}{env_key}")) {
                object.insert(field.to_string(), Value::String(value));
            }
        }
        let mut endpoints = Map::new();
        if let Some(value) = object
            .remove("hub_https_host")
            .or_else(|| object.get("default_master").cloned())
        {
            endpoints.insert("https".to_string(), value);
        }
        if let Some(value) = object
            .remove("hub_wss_host")
            .or_else(|| object.remove("hub_websocket_host"))
        {
            endpoints.insert("wss".to_string(), value);
        }
        if let Some(value) = object.remove("hub_mqtt_host") {
            endpoints.insert("mqtt".to_string(), value);
        }
        if !endpoints.is_empty() {
            object.insert("data_plane_endpoints".to_string(), Value::Object(endpoints));
        }
        let mqtt_endpoint = object.remove("mqtt_endpoint").or_else(|| {
            object
                .get("data_plane_endpoints")
                .and_then(Value::as_object)
                .and_then(|endpoints| endpoints.get("mqtt"))
                .cloned()
        });
        let mqtt_username = object.remove("mqtt_username");
        let mqtt_password = object.remove("mqtt_password");
        let mqtt_topic_prefix = object.remove("mqtt_topic_prefix");
        let mqtt_qos = object.remove("mqtt_qos");
        let mut mqtt = Map::new();
        if let Some(value) = mqtt_endpoint {
            mqtt.insert("endpoint".to_string(), value);
        }
        if let Some(value) = mqtt_username {
            mqtt.insert("username".to_string(), value);
        }
        if let Some(value) = mqtt_password {
            mqtt.insert("password".to_string(), value);
        }
        if let Some(value) = mqtt_topic_prefix {
            mqtt.insert("topic_prefix".to_string(), value);
        }
        if let Some(value) = mqtt_qos {
            mqtt.insert("qos".to_string(), value);
        }
        if !mqtt.is_empty() {
            object.insert("mqtt".to_string(), Value::Object(mqtt));
        }
        Self::from_value(Value::Object(object))
    }

    pub fn base_url(&self) -> String {
        self.data_plane_endpoints.http_base(
            &self.default_master,
            self.default_port,
            &self.default_path,
        )
    }

    /// The public data-plane endpoint for a protocol, when known.
    ///
    /// An identity with no explicit WSS endpoint whose `default_master` is
    /// itself a `wss://` or `ws://` URL (any case) uses it for WSS. The API's
    /// identify payload, which a setup-link claim writes to the identity file
    /// as it is, used to carry only `default_master`; reading no WSS endpoint
    /// from it put every such client on HTTPS polling. An explicit endpoint
    /// still wins, an `https://` master still gives none, and the master is
    /// never an MQTT endpoint. Whether WSS is used at all is still
    /// [`Identity::supports_protocol`]'s call, so a hub that disables it keeps
    /// HTTPS. The Python reference, Node, Kotlin, .NET and Swift read it the
    /// same way.
    pub fn endpoint_for(&self, protocol: HubProtocol) -> Option<String> {
        if protocol == HubProtocol::Https {
            return Some(self.base_url());
        }
        if let Some(endpoint) = self.data_plane_endpoints.endpoint_for(protocol) {
            return Some(endpoint.to_string());
        }
        if protocol == HubProtocol::Wss && is_websocket_url(&self.default_master) {
            return Some(self.default_master.clone());
        }
        None
    }

    pub fn enabled_protocols(&self) -> Vec<HubProtocol> {
        self.protocols.enabled_protocols()
    }

    pub fn supports_protocol(&self, protocol: HubProtocol) -> bool {
        self.protocols.is_enabled(protocol)
    }
}

fn is_websocket_url(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    lowered.starts_with("wss://") || lowered.starts_with("ws://")
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("access_key", &crate::redact::REDACTED)
            .field("password", &crate::redact::REDACTED)
            .field("site_id", &self.site_id)
            // Endpoints may embed `user:pass@` userinfo; strip it in this
            // non-secret view, matching `as_value(false)` / `as_map(true)`.
            .field(
                "default_master",
                &crate::protocols::redact_endpoint_credentials(&self.default_master),
            )
            .field("default_port", &self.default_port)
            .field("default_path", &self.default_path)
            .field("public_key", &self.public_key)
            // `metadata` is arbitrary caller data that may carry secret-keyed
            // entries (e.g. `auth_token`); redact those without touching Serialize.
            .field("metadata", &crate::redact::redact_map(&self.metadata))
            .field("name", &self.name)
            // Render endpoints through the userinfo-stripping projection.
            .field(
                "data_plane_endpoints",
                &self.data_plane_endpoints.as_map(true),
            )
            .field("protocols", &self.protocols)
            // MqttBrokerCredentials' own Debug redacts its password.
            .field("mqtt", &self.mqtt)
            .finish()
    }
}

fn required_string(
    object: &Map<String, Value>,
    key: &'static str,
    aliases: &[&str],
) -> Result<String> {
    optional_string(object, key, aliases)?.ok_or(ThalovantError::MissingIdentityField(key))
}

fn identity_config_object<'a>(
    object: &'a Map<String, Value>,
    profile: Option<&str>,
) -> Result<&'a Map<String, Value>> {
    if let Some(profiles) = object.get("profiles").and_then(Value::as_object) {
        let profile_name = profile
            .map(str::to_string)
            .or(optional_string(
                object,
                "profile",
                &["default_profile", "defaultProfile"],
            )?)
            .unwrap_or_else(|| "default".to_string());
        let selected = profiles
            .get(&profile_name)
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ThalovantError::InvalidIdentity(format!(
                    "missing Thalovant config profile: {profile_name}"
                ))
            })?;
        return profile_identity_object(selected);
    }
    profile_identity_object(object)
}

fn profile_identity_object(object: &Map<String, Value>) -> Result<&Map<String, Value>> {
    if let Some(identity) = object.get("identity").and_then(Value::as_object) {
        return Ok(identity);
    }
    Ok(object)
}

fn assert_secure_config_file(path: &Path) -> Result<()> {
    assert_secure_secret_file(path, "Thalovant config file")
}

fn assert_secure_identity_file(path: &Path) -> Result<()> {
    assert_secure_secret_file(path, "identity file")
}

pub(crate) fn assert_secure_secret_file(path: &Path, description: &str) -> Result<()> {
    let metadata = fs::metadata(path)?;
    #[cfg(not(unix))]
    let _ = (&metadata, description);
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ThalovantError::InvalidIdentity(format!(
                "{} is too permissive: {}. Run `chmod 600 {}`.",
                capitalize(description),
                path.display(),
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn optional_string(
    object: &Map<String, Value>,
    key: &str,
    aliases: &[&str],
) -> Result<Option<String>> {
    for candidate in std::iter::once(key).chain(aliases.iter().copied()) {
        if let Some(value) = object.get(candidate) {
            return match value {
                Value::String(raw) => {
                    let normalized = raw.trim();
                    Ok((!normalized.is_empty()).then(|| normalized.to_string()))
                }
                Value::Null => Ok(None),
                other => Ok(Some(other.to_string().trim_matches('"').to_string())),
            };
        }
    }
    Ok(None)
}

fn optional_port(object: &Map<String, Value>, key: &str, aliases: &[&str]) -> Result<Option<u16>> {
    // The first that is not blank: a blank one hides no other.
    for name in std::iter::once(key).chain(aliases.iter().copied()) {
        if let Some(raw) = optional_string(object, name, &[])? {
            return raw.parse::<u16>().map(Some).map_err(|_| {
                ThalovantError::InvalidIdentity(format!("invalid default_port: {raw}"))
            });
        }
    }
    Ok(None)
}

fn optional_bool(object: &Map<String, Value>, key: &str) -> Option<bool> {
    match object.get(key)? {
        Value::Bool(value) => Some(*value),
        Value::Number(value) => Some(value.as_i64().unwrap_or(0) != 0),
        Value::String(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn optional_u8(object: &Map<String, Value>, key: &str) -> Option<u8> {
    match object.get(key)? {
        Value::Number(value) => value.as_u64().and_then(|value| u8::try_from(value).ok()),
        Value::String(value) => value.trim().parse::<u8>().ok(),
        _ => None,
    }
}

fn normalize_path(path: Option<String>) -> String {
    let Some(path) = path else {
        return String::new();
    };
    let normalized = path.trim_matches('/');
    if normalized.is_empty() {
        String::new()
    } else {
        format!("/{normalized}")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_port_is_5679_and_every_spelling_is_read() {
        let base = serde_json::json!({
            "key": "key", "password": "password", "site": "site", "host": "http://hub.local"
        });
        let none = Identity::from_value(base.clone()).unwrap();
        assert_eq!(none.default_port, 5679);
        for name in ["default_port", "defaultPort", "port", "hub_http_port"] {
            let mut value = base.clone();
            value[name] = serde_json::json!(5681);
            assert_eq!(
                Identity::from_value(value).unwrap().default_port,
                5681,
                "{name}"
            );
        }
    }

    #[test]
    fn a_blank_port_hides_no_other_and_an_invalid_one_is_refused() {
        let base = serde_json::json!({
            "key": "key", "password": "password", "site": "site", "host": "http://hub.local"
        });
        let port = |fields: Value| {
            let mut value = base.clone();
            for (name, field) in fields.as_object().unwrap() {
                value[name] = field.clone();
            }
            Identity::from_value(value).map(|identity| identity.default_port)
        };
        for (fields, expected) in [
            (json!({"defaultPort": "", "port": 5681}), 5681),
            (json!({"default_port": "", "defaultPort": 5681}), 5681),
            (json!({"defaultPort": null, "port": 5681}), 5681),
            (json!({"defaultPort": "  ", "port": 5681}), 5681),
            (json!({"port": "\t", "hub_http_port": " 5681 "}), 5681),
            (json!({"defaultPort": "  "}), 5679),
        ] {
            assert_eq!(port(fields.clone()).unwrap(), expected, "{fields}");
        }
        let names = ["default_port", "defaultPort", "port", "hub_http_port"];
        for blank in [json!(null), json!(""), json!("  "), json!("\t")] {
            let all: Map<String, Value> = names
                .map(|name| (name.to_string(), blank.clone()))
                .into_iter()
                .collect();
            assert_eq!(port(Value::Object(all)).unwrap(), 5679, "{blank}");
        }
        for invalid in [json!("nope"), json!("56 81"), json!([]), json!({})] {
            for name in names {
                let mut fields = json!({"hub_http_port": 5681});
                fields[name] = invalid.clone();
                assert!(
                    matches!(port(fields), Err(ThalovantError::InvalidIdentity(_))),
                    "{name}: {invalid}"
                );
            }
        }
    }

    #[test]
    fn a_blank_port_variable_does_not_hide_the_other() {
        let prefix = format!("BLANK_PORT_{}_", std::process::id());
        for (name, value) in [
            ("ACCESS_KEY", "key"),
            ("PASSWORD", "password"),
            ("SITE_ID", "site"),
            ("DEFAULT_MASTER", "http://hub.local"),
            ("DEFAULT_PORT", "5681"),
            ("HUB_HTTP_PORT", ""),
        ] {
            env::set_var(format!("{prefix}{name}"), value);
        }
        let port = || Identity::from_env_prefix(&prefix).unwrap().default_port;
        assert_eq!(port(), 5681);
        env::set_var(format!("{prefix}HUB_HTTP_PORT"), "5682");
        assert_eq!(port(), 5682);
    }

    /// Only the printed form changes: the values are kept for the caller.
    #[test]
    fn printing_a_bootstrap_result_shows_no_url_userinfo() {
        let leaked = "wss://zoe.berube:synthetic-pass@hub.example.invalid:8443/hive";
        let selected = SelectedHubEndpoint {
            protocol: HubProtocol::Wss,
            endpoint: leaked.to_string(),
        };
        let result = BootstrapIdentityResult {
            identity: Identity::from_value(json!({
                "key": "key", "password": "password", "site": "site", "host": leaked
            }))
            .unwrap(),
            hub: json!({"endpoints": {"wss": leaked, "list": [leaked]}}),
            client: json!({"id": "client-1", "status": {"url": leaked}}),
            endpoint: Some(selected.clone()),
        };
        for text in [
            format!("{result:?}"),
            format!("{result:#?}"),
            format!("{selected:?}"),
        ] {
            assert!(!text.contains("synthetic-pass"), "{text}");
            assert!(!text.contains("zoe.berube"), "{text}");
            assert!(
                text.contains("wss://hub.example.invalid:8443/hive"),
                "{text}"
            );
        }
        assert_eq!(selected.endpoint, leaked);
        assert_eq!(result.hub["endpoints"]["wss"], leaked);
    }

    use super::*;
    use crate::{
        client::Client,
        control::BootstrapIdentityResult,
        protocols::{select_data_plane_endpoint, SelectedHubEndpoint},
        transport::{mqtt_topics_for_identity, RuntimeTransport},
    };
    use serde_json::{json, Value};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn temp_config_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "thalovant-{name}-{}.yaml",
            uuid::Uuid::new_v4().simple()
        ))
    }

    fn temp_identity_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "thalovant-{name}-{}.json",
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn normalizes_identity_aliases() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "cryptoKey": "crypto",
            "site": "site",
            "host": "https://hub.example.com/",
            "port": "443",
            "path": "/hivemind/public",
            "metadata": {"thalovant_owner_id": "owner-1"}
        }))
        .unwrap();
        assert_eq!(identity.access_key, "access");
        assert_eq!(identity.default_master, "https://hub.example.com");
        assert_eq!(identity.default_port, 443);
        assert_eq!(identity.default_path, "/hivemind/public");
        assert_eq!(
            identity.base_url(),
            "https://hub.example.com/hivemind/public"
        );
        assert_eq!(identity.metadata["thalovant_owner_id"], "owner-1");
    }

    #[test]
    fn identity_uses_protocol_aware_data_plane_endpoints() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "site": "site",
            "host": "wss://hub.example.com",
            "port": 443,
            "path": "/hivemind/public",
            "data_plane_endpoints": {
                "https": "https://api.example.com/hivemind/public",
                "wss": "wss://socket.example.com/hivemind/public",
                "mqtt": "mqtts://mqtt.example.com:8883"
            },
            "protocols": {
                "wss": {"enabled": true},
                "http": {"enabled": true},
                "mqtt": {"enabled": true}
            }
        }))
        .unwrap();

        assert_eq!(
            identity.base_url(),
            "https://api.example.com/hivemind/public"
        );
        assert_eq!(
            identity.endpoint_for(HubProtocol::Wss).as_deref(),
            Some("wss://socket.example.com/hivemind/public")
        );
        assert_eq!(
            identity.endpoint_for(HubProtocol::Mqtt).as_deref(),
            Some("mqtts://mqtt.example.com:8883")
        );
        assert_eq!(
            identity.enabled_protocols(),
            vec![HubProtocol::Wss, HubProtocol::Https, HubProtocol::Mqtt]
        );
        assert!(identity.supports_protocol(HubProtocol::Https));
    }

    #[test]
    fn identity_loads_mqtt_credentials_and_redacts_by_default() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "site": "site",
            "host": "wss://hub.example.com",
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "access",
                "password": "broker-password",
                "topic_prefix": "hivemind/hub/access"
            }
        }))
        .unwrap();

        let mqtt = identity.mqtt.as_ref().expect("mqtt credentials");
        assert_eq!(mqtt.endpoint, "mqtts://mqtt.example.com:8883");
        assert_eq!(mqtt.username, "access");
        assert_eq!(
            mqtt.as_value(false),
            json!({"endpoint": "mqtts://mqtt.example.com:8883", "tls": true})
        );
        assert_eq!(
            mqtt.as_value(true),
            json!({
                "endpoint": "mqtts://mqtt.example.com:8883",
                "tls": true,
                "username": "access",
                "password": "broker-password",
                "topic_prefix": "hivemind/hub/access"
            })
        );
    }

    #[test]
    fn identity_loads_private_json_file() {
        let path = temp_identity_path("identity");
        fs::write(
            &path,
            r#"{
                "access_key": "access",
                "password": "secret",
                "site_id": "site",
                "default_master": "https://hub.example.com",
                "default_port": 443
            }"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&path, permissions).unwrap();
        }

        let identity = Identity::from_file(&path).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(identity.access_key, "access");
        assert_eq!(identity.default_master, "https://hub.example.com");
    }

    #[cfg(unix)]
    #[test]
    fn identity_rejects_permissive_json_file() {
        let path = temp_identity_path("insecure");
        fs::write(
            &path,
            r#"{"access_key":"access","password":"secret","site_id":"site","default_master":"https://hub.example.com"}"#,
        )
        .unwrap();
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&path, permissions).unwrap();

        let error = Identity::from_file(&path).unwrap_err();
        let _ = fs::remove_file(&path);

        assert!(error.to_string().contains("too permissive"));
    }

    #[test]
    fn identity_loads_yaml_config_profile() {
        let path = temp_config_path("config");
        fs::write(
            &path,
            r#"
version: 1
profile: prod
profiles:
  prod:
    identity:
      access_key: access
      password: secret
      site_id: site
      default_master: https://hub.example.com
      default_port: 443
      mqtt:
        endpoint: mqtts://mqtt.example.com:8883
        username: access
        password: broker-password
        topic_prefix: hivemind/hub/access
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&path, permissions).unwrap();
        }

        let identity = Identity::from_config_file(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(identity.access_key, "access");
        assert_eq!(
            identity.mqtt.as_ref().map(|mqtt| mqtt.password.as_str()),
            Some("broker-password")
        );
    }

    #[cfg(unix)]
    #[test]
    fn identity_rejects_permissive_config_file() {
        let path = temp_config_path("insecure");
        fs::write(&path, "identity: {}\n").unwrap();
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&path, permissions).unwrap();

        let error = Identity::from_config_file(&path, None).unwrap_err();
        let _ = fs::remove_file(&path);

        assert!(error.to_string().contains("too permissive"));
    }

    #[test]
    fn data_plane_endpoints_can_be_derived_from_hub_resource() {
        let endpoints = HubDataPlaneEndpoints::from_hub(&json!({
            "domain": "jokes.thalovant.io",
            "spec": {
                "protocols": {
                    "wss": {"enabled": true},
                    "http": {"enabled": true},
                    "mqtt": {"enabled": false}
                }
            }
        }));

        assert_eq!(endpoints.wss.as_deref(), Some("wss://jokes.thalovant.io"));
        assert_eq!(
            endpoints.https.as_deref(),
            Some("https://jokes.thalovant.io")
        );
        assert_eq!(endpoints.mqtt, None);
    }

    #[test]
    fn selects_first_enabled_endpoint_from_preference() {
        let endpoints = HubDataPlaneEndpoints {
            https: Some("https://hub.example.com/public".to_string()),
            wss: Some("wss://hub.example.com/public".to_string()),
            mqtt: None,
        };
        let selected = select_data_plane_endpoint(
            &endpoints,
            &HubProtocolSettings {
                wss: true,
                http: true,
                mqtt: false,
            },
            &[HubProtocol::Mqtt, HubProtocol::Wss, HubProtocol::Https],
        )
        .unwrap();

        assert_eq!(selected.protocol, HubProtocol::Wss);
        assert_eq!(selected.endpoint, "wss://hub.example.com/public");
    }

    #[test]
    fn client_requires_mqtt_credentials_for_mqtt_runtime() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "site": "site",
            "host": "https://hub.example.com"
        }))
        .unwrap();

        assert!(Client::with_protocol(identity, HubProtocol::Mqtt).is_err());
    }

    #[test]
    fn client_selects_wss_and_mqtt_runtime_transports() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "crypto_key": "0123456789abcdef",
            "site": "site",
            "host": "https://hub.example.com",
            "data_plane_endpoints": {
                "https": "https://hub.example.com",
                "wss": "wss://hub.example.com",
                "mqtt": "mqtts://mqtt.example.com:8883"
            },
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "access",
                "password": "broker-password",
                "topic_prefix": "hivemind/hub/access"
            }
        }))
        .unwrap();

        assert!(Client::with_protocol(identity.clone(), HubProtocol::Wss).is_ok());
        assert!(Client::with_protocol(identity.clone(), HubProtocol::Mqtt).is_ok());
        let auto_client = Client::auto(identity.clone()).unwrap();
        assert!(matches!(auto_client.transport, RuntimeTransport::Wss(_)));
        assert_eq!(
            mqtt_topics_for_identity(&identity).unwrap(),
            crate::transport::MqttTopicSet {
                inbound: "hivemind/hub/access/in".to_string(),
                outbound: "hivemind/hub/access/out".to_string(),
                status: "hivemind/hub/access/status".to_string(),
            }
        );
    }

    #[test]
    fn client_falls_back_to_https_when_wss_endpoint_is_missing() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "site": "site",
            "host": "https://hub.example.com"
        }))
        .unwrap();

        let auto_client = Client::auto(identity).unwrap();
        assert!(matches!(auto_client.transport, RuntimeTransport::Http(_)));
    }

    /// What the API's identify payload carried, and what a setup-link claim
    /// writes to the identity file unchanged: the master URL and no
    /// data-plane endpoints.
    fn setup_link_identity(overrides: Value) -> Identity {
        let mut values = json!({
            "access_key": "client-access-key",
            "password": "client-password",
            "site_id": "stronghold",
            "default_master": "wss://daily-desk.thalovant.io",
            "default_port": 443
        });
        if let (Some(values), Some(overrides)) = (values.as_object_mut(), overrides.as_object()) {
            for (key, value) in overrides {
                values.insert(key.clone(), value.clone());
            }
        }
        Identity::from_value(values).unwrap()
    }

    #[test]
    fn a_wss_master_is_the_wss_endpoint_when_none_is_given() {
        let identity = setup_link_identity(json!({}));
        assert_eq!(
            identity.endpoint_for(HubProtocol::Wss).as_deref(),
            Some("wss://daily-desk.thalovant.io")
        );
        assert_eq!(
            identity.endpoint_for(HubProtocol::Https).as_deref(),
            Some("https://daily-desk.thalovant.io")
        );
    }

    #[test]
    fn a_ws_master_is_read_whatever_its_case() {
        let identity = setup_link_identity(json!({"default_master": "WS://hub.local"}));
        assert_eq!(
            identity.endpoint_for(HubProtocol::Wss).as_deref(),
            Some("WS://hub.local")
        );
    }

    #[test]
    fn an_explicit_wss_endpoint_still_wins_over_the_master() {
        let identity = setup_link_identity(json!({
            "data_plane_endpoints": {"wss": "wss://socket.example.com/hivemind/public"}
        }));
        assert_eq!(
            identity.endpoint_for(HubProtocol::Wss).as_deref(),
            Some("wss://socket.example.com/hivemind/public")
        );
    }

    #[test]
    fn an_http_master_gives_no_wss_endpoint() {
        for master in ["https://daily-desk.thalovant.io", "http://hub.local"] {
            let identity = setup_link_identity(json!({"default_master": master}));
            assert_eq!(identity.endpoint_for(HubProtocol::Wss), None, "{master}");
        }
    }

    #[test]
    fn the_master_is_not_an_mqtt_endpoint() {
        let identity = setup_link_identity(json!({}));
        assert_eq!(identity.endpoint_for(HubProtocol::Mqtt), None);
    }

    #[test]
    fn client_uses_wss_for_an_identity_from_a_setup_link() {
        // Reading no WSS endpoint from a setup-link identity put a desktop
        // satellite on HTTPS polling while its hub served WebSocket.
        let auto_client = Client::auto(setup_link_identity(json!({}))).unwrap();
        assert!(matches!(auto_client.transport, RuntimeTransport::Wss(_)));
    }

    #[test]
    fn client_keeps_https_when_the_hub_disables_wss() {
        let identity = setup_link_identity(json!({
            "protocols": {"wss": {"enabled": false}, "http": {"enabled": true}}
        }));
        let auto_client = Client::auto(identity).unwrap();
        assert!(matches!(auto_client.transport, RuntimeTransport::Http(_)));
    }

    #[test]
    fn bootstrap_summary_redacts_secrets_by_default() {
        let identity = Identity::from_value(json!({
            "key": "access",
            "password": "secret",
            "cryptoKey": "crypto",
            "site": "site",
            "host": "https://hub.example.com",
            "protocols": {"http": {"enabled": true}},
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "access",
                "password": "broker-password"
            }
        }))
        .unwrap();
        let result = BootstrapIdentityResult {
            identity,
            hub: json!({"id": "hub-1"}),
            client: json!({"id": "client-1"}),
            endpoint: Some(SelectedHubEndpoint {
                protocol: HubProtocol::Https,
                endpoint: "https://hub.example.com".to_string(),
            }),
        };

        assert!(result.as_value(false)["identity"]
            .get("access_key")
            .is_none());
        assert!(result.as_value(false)["identity"]["mqtt"]
            .get("password")
            .is_none());
        assert_eq!(
            result.as_value(true)["identity"]["access_key"],
            Value::String("access".to_string())
        );
        assert_eq!(
            result.as_value(true)["identity"]["mqtt"]["password"],
            Value::String("broker-password".to_string())
        );
    }

    #[test]
    fn identity_debug_redacts_secrets_but_serialize_roundtrips() {
        let identity = Identity::from_value(json!({
            "access_key": "ak-LIVE-SECRET",
            "password": "pw-LIVE-SECRET",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "default_port": 443,
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "ak-LIVE-SECRET",
                "password": "broker-LIVE-SECRET"
            }
        }))
        .unwrap();

        // `{:?}` must never leak a secret, but stays useful for non-secret fields.
        let debug = format!("{identity:?}");
        for secret in ["ak-LIVE-SECRET", "pw-LIVE-SECRET", "broker-LIVE-SECRET"] {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
        }
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("site"));

        // Serialize MUST keep the real values: identity-file persistence and the
        // wire protocol depend on it, so redaction must never touch Serialize.
        let serialized = serde_json::to_value(&identity).unwrap();
        assert_eq!(serialized["access_key"], "ak-LIVE-SECRET");
        assert_eq!(serialized["password"], "pw-LIVE-SECRET");
        assert_eq!(serialized["mqtt"]["password"], "broker-LIVE-SECRET");

        // ...and a Serialize -> parse round-trip recovers the same secrets.
        let restored = Identity::from_value(serialized).unwrap();
        assert_eq!(restored.access_key, "ak-LIVE-SECRET");
        assert_eq!(restored.password, "pw-LIVE-SECRET");
        assert_eq!(
            restored.mqtt.as_ref().map(|mqtt| mqtt.password.as_str()),
            Some("broker-LIVE-SECRET")
        );
    }

    #[test]
    fn mqtt_credentials_debug_redacts_password_but_serialize_keeps_it() {
        let mqtt = Identity::from_value(json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "access",
                "password": "broker-LIVE-SECRET"
            }
        }))
        .unwrap()
        .mqtt
        .expect("mqtt credentials");

        let debug = format!("{mqtt:?}");
        assert!(
            !debug.contains("broker-LIVE-SECRET"),
            "Debug leaked: {debug}"
        );
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("mqtts://mqtt.example.com:8883"));
        assert_eq!(
            serde_json::to_value(&mqtt).unwrap()["password"],
            "broker-LIVE-SECRET"
        );
    }

    #[test]
    fn mqtt_credentials_debug_redacts_topic_prefix_access_key() {
        // Since the MQTT migration `topic_prefix` is `hivemind/<hub-id>/<access-key>`,
        // so it embeds the account access key; `{:?}` must not leak it.
        let mqtt = Identity::from_value(json!({
            "access_key": "ACCESS-LIVE-SECRET",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "mqtt": {
                "endpoint": "mqtts://mqtt.example.com:8883",
                "username": "ACCESS-LIVE-SECRET",
                "password": "broker-secret",
                "topic_prefix": "hivemind/hub-1/ACCESS-LIVE-SECRET"
            }
        }))
        .unwrap()
        .mqtt
        .expect("mqtt credentials");

        let debug = format!("{mqtt:?}");
        assert!(
            !debug.contains("ACCESS-LIVE-SECRET"),
            "Debug leaked the access key via topic_prefix: {debug}"
        );
        assert!(
            !debug.contains("hivemind/hub-1"),
            "Debug leaked the raw topic_prefix: {debug}"
        );
        assert!(debug.contains("<redacted>"));

        // Serialize must keep the real topic_prefix (persistence/wire).
        assert_eq!(
            serde_json::to_value(&mqtt).unwrap()["topic_prefix"],
            "hivemind/hub-1/ACCESS-LIVE-SECRET"
        );
    }

    #[test]
    fn identity_debug_redacts_secret_keyed_metadata_but_serialize_keeps_it() {
        let identity = Identity::from_value(json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://hub.example.com",
            "metadata": {"thalovant_owner_id": "owner-1", "auth_token": "meta-LIVE-SECRET"}
        }))
        .unwrap();

        let debug = format!("{identity:?}");
        assert!(
            !debug.contains("meta-LIVE-SECRET"),
            "Debug leaked metadata secret: {debug}"
        );
        // Non-secret metadata stays visible for debuggability.
        assert!(debug.contains("owner-1"));

        // Serialize must keep the real metadata value (persistence/wire).
        assert_eq!(
            serde_json::to_value(&identity).unwrap()["metadata"]["auth_token"],
            "meta-LIVE-SECRET"
        );
    }

    #[test]
    fn identity_debug_strips_endpoint_userinfo() {
        let identity = Identity::from_value(json!({
            "access_key": "access",
            "password": "secret",
            "site_id": "site",
            "default_master": "https://user:pw-URL-SECRET@hub.example.com",
            "data_plane_endpoints": {
                "https": "https://user:pw-URL-SECRET@hub.example.com",
                "wss": "wss://user:pw-URL-SECRET@hub.example.com"
            },
            "mqtt": {
                "endpoint": "mqtts://user:pw-URL-SECRET@mqtt.example.com:8883",
                "username": "access",
                "password": "broker-secret"
            }
        }))
        .unwrap();

        let debug = format!("{identity:?}");
        assert!(
            !debug.contains("pw-URL-SECRET"),
            "Debug leaked endpoint userinfo: {debug}"
        );
        // The host stays visible for debuggability.
        assert!(debug.contains("hub.example.com"));

        // Serialize still emits the real endpoints (persistence/wire).
        assert_eq!(
            serde_json::to_value(&identity).unwrap()["default_master"],
            "https://user:pw-URL-SECRET@hub.example.com"
        );
    }
}
