use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HubProtocol {
    Wss,
    Https,
    Mqtt,
}

pub const DEFAULT_PROTOCOL_PREFERENCE: &[HubProtocol] =
    &[HubProtocol::Wss, HubProtocol::Https, HubProtocol::Mqtt];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedHubEndpoint {
    pub protocol: HubProtocol,
    pub endpoint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubProtocolSettings {
    pub wss: bool,
    pub http: bool,
    pub mqtt: bool,
}

impl Default for HubProtocolSettings {
    fn default() -> Self {
        Self {
            wss: true,
            http: false,
            mqtt: false,
        }
    }
}

impl HubProtocolSettings {
    pub fn from_value(value: &Value) -> Self {
        let Some(object) = value.as_object() else {
            return Self::default();
        };
        Self::from_object(object)
    }

    pub fn from_object(object: &Map<String, Value>) -> Self {
        let source = object
            .get("spec")
            .and_then(Value::as_object)
            .unwrap_or(object);
        let protocols = source.get("protocols").and_then(Value::as_object);
        let network = source.get("network").and_then(Value::as_object);
        Self {
            wss: enabled_value(first_value(protocols, network, &["wss", "websocket"]), true),
            http: enabled_value(first_value(protocols, network, &["http", "https"]), false),
            mqtt: enabled_value(first_value(protocols, network, &["mqtt"]), false),
        }
    }

    pub fn enabled_protocols(&self) -> Vec<HubProtocol> {
        let mut enabled = Vec::with_capacity(3);
        if self.wss {
            enabled.push(HubProtocol::Wss);
        }
        if self.http {
            enabled.push(HubProtocol::Https);
        }
        if self.mqtt {
            enabled.push(HubProtocol::Mqtt);
        }
        enabled
    }

    pub fn is_enabled(&self, protocol: HubProtocol) -> bool {
        match protocol {
            HubProtocol::Wss => self.wss,
            HubProtocol::Https => self.http,
            HubProtocol::Mqtt => self.mqtt,
        }
    }

    pub fn as_spec_value(&self) -> Value {
        json!({
            "wss": {"enabled": self.wss},
            "http": {"enabled": self.http},
            "mqtt": {"enabled": self.mqtt},
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubDataPlaneEndpoints {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mqtt: Option<String>,
}

impl HubDataPlaneEndpoints {
    pub fn from_value(value: &Value) -> Self {
        let Some(object) = value.as_object() else {
            return Self::default();
        };
        Self::from_object(object)
    }

    pub fn from_object(object: &Map<String, Value>) -> Self {
        let source = object
            .get("data_plane_endpoints")
            .or_else(|| object.get("dataPlaneEndpoints"))
            .or_else(|| object.get("endpoints"))
            .and_then(Value::as_object)
            .unwrap_or(object);
        Self {
            https: normalize_endpoint(first_string(source, &["https", "http"]).as_deref()),
            wss: normalize_endpoint(first_string(source, &["wss", "ws"]).as_deref()),
            mqtt: normalize_endpoint(first_string(source, &["mqtt", "mqtts"]).as_deref()),
        }
    }

    pub fn from_hub(value: &Value) -> Self {
        let mut endpoints = Self::from_value(value);
        let protocols = HubProtocolSettings::from_value(value);
        let domain = value
            .as_object()
            .and_then(|object| object.get("domain"))
            .and_then(string_value);
        if let Some(domain) = domain {
            if endpoints.https.is_none() && protocols.http {
                endpoints.https = endpoint_from_domain(&domain, HubProtocol::Https);
            }
            if endpoints.wss.is_none() && protocols.wss {
                endpoints.wss = endpoint_from_domain(&domain, HubProtocol::Wss);
            }
        }
        endpoints
    }

    pub fn endpoint_for(&self, protocol: HubProtocol) -> Option<&str> {
        match protocol {
            HubProtocol::Https => self.https.as_deref(),
            HubProtocol::Wss => self.wss.as_deref(),
            HubProtocol::Mqtt => self.mqtt.as_deref(),
        }
    }

    pub fn http_base(
        &self,
        fallback_master: &str,
        fallback_port: u16,
        fallback_path: &str,
    ) -> String {
        if let Some(https) = self.https.as_deref() {
            return endpoint_base(https, fallback_port, "");
        }
        let master = fallback_master
            .replacen("wss://", "https://", 1)
            .replacen("ws://", "http://", 1);
        endpoint_base(&master, fallback_port, fallback_path)
    }

    pub fn as_map(&self, redact_credentials: bool) -> Map<String, Value> {
        let mut data = Map::new();
        for (key, endpoint) in [
            ("https", self.https.as_deref()),
            ("wss", self.wss.as_deref()),
            ("mqtt", self.mqtt.as_deref()),
        ] {
            if let Some(endpoint) = endpoint {
                let value = if redact_credentials {
                    redact_endpoint_credentials(endpoint)
                } else {
                    endpoint.to_string()
                };
                data.insert(key.to_string(), Value::String(value));
            }
        }
        data
    }
}

pub fn select_data_plane_endpoint(
    endpoints: &HubDataPlaneEndpoints,
    protocols: &HubProtocolSettings,
    preferred_protocols: &[HubProtocol],
) -> Option<SelectedHubEndpoint> {
    let preferred = if preferred_protocols.is_empty() {
        DEFAULT_PROTOCOL_PREFERENCE
    } else {
        preferred_protocols
    };
    preferred.iter().find_map(|protocol| {
        if !protocols.is_enabled(*protocol) {
            return None;
        }
        endpoints
            .endpoint_for(*protocol)
            .map(|endpoint| SelectedHubEndpoint {
                protocol: *protocol,
                endpoint: endpoint.to_string(),
            })
    })
}

pub fn endpoint_from_domain(domain: &str, protocol: HubProtocol) -> Option<String> {
    let normalized = domain.trim().trim_end_matches('/');
    match protocol {
        HubProtocol::Wss => {
            if normalized.starts_with("wss://") || normalized.starts_with("ws://") {
                normalize_endpoint(Some(normalized))
            } else if normalized.starts_with("https://") || normalized.starts_with("http://") {
                normalize_endpoint(Some(&replace_any_prefix(
                    normalized,
                    &[("https://", "wss://"), ("http://", "wss://")],
                )))
            } else {
                normalize_endpoint(Some(&format!("wss://{normalized}")))
            }
        }
        HubProtocol::Https => {
            if normalized.starts_with("https://") || normalized.starts_with("http://") {
                normalize_endpoint(Some(&replace_any_prefix(
                    normalized,
                    &[("http://", "https://")],
                )))
            } else if normalized.starts_with("wss://") || normalized.starts_with("ws://") {
                normalize_endpoint(Some(&replace_any_prefix(
                    normalized,
                    &[("wss://", "https://"), ("ws://", "https://")],
                )))
            } else {
                normalize_endpoint(Some(&format!("https://{normalized}")))
            }
        }
        HubProtocol::Mqtt => None,
    }
}

pub fn endpoint_base(master: &str, default_port: u16, default_path: &str) -> String {
    if let Ok(mut url) = reqwest::Url::parse(master) {
        // Only a scheme with a port of its own hides one that was stated.
        let hides = url.port().is_none() && url.port_or_known_default().is_some();
        if url.port().is_none() && !(hides && states_port(master)) {
            let _ = url.set_port(Some(default_port));
        }
        url.set_path(&join_url_path(url.path(), default_path));
        url.set_query(None);
        url.set_fragment(None);
        return url.as_str().trim_end_matches('/').to_string();
    }
    format!(
        "{}:{}{}",
        master.trim_end_matches('/'),
        default_port,
        default_path
    )
}

/// Whether the `http`, `https`, `ws` or `wss` URL `master` names a port itself.
/// Read from its text: a parsed URL no longer shows one that is its scheme's
/// default (`https://host:443`).
fn states_port(master: &str) -> bool {
    // A URL reader skips these: `https://host:<TAB>/x` names no port.
    let read = master
        .trim_matches(|character| character <= ' ')
        .replace(['\t', '\r', '\n'], "");
    let Some(prefix) = url_prefix().find(&read) else {
        return false;
    };
    let rest = &read[prefix.end()..];
    let authority = &rest[..rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len())];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    // Past an IPv6 literal, whose own colons are no port.
    let after = host.rsplit(']').next().unwrap_or(host);
    after
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty())
}

fn first_value<'a>(
    primary: Option<&'a Map<String, Value>>,
    secondary: Option<&'a Map<String, Value>>,
    keys: &[&str],
) -> Option<&'a Value> {
    for source in [primary, secondary].into_iter().flatten() {
        for key in keys {
            if let Some(value) = source.get(*key) {
                return Some(value);
            }
        }
    }
    None
}

fn enabled_value(value: Option<&Value>, fallback: bool) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => fallback,
        },
        Some(Value::Object(object)) => enabled_value(object.get("enabled"), fallback),
        _ => fallback,
    }
}

fn first_string(object: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = object.get(*key).and_then(string_value) {
            return Some(value);
        }
    }
    None
}

fn string_value(value: &Value) -> Option<String> {
    match value {
        Value::String(raw) => {
            let normalized = raw.trim();
            (!normalized.is_empty()).then(|| normalized.to_string())
        }
        Value::Null => None,
        other => Some(other.to_string().trim_matches('"').to_string()),
    }
}

fn normalize_endpoint(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(raw).ok()?;
    match parsed.scheme() {
        "http" | "https" | "ws" | "wss" | "mqtt" | "mqtts" => {
            Some(raw.trim_end_matches('/').to_string())
        }
        _ => None,
    }
}

fn replace_any_prefix(value: &str, replacements: &[(&str, &str)]) -> String {
    for (prefix, replacement) in replacements {
        if let Some(rest) = value.strip_prefix(prefix) {
            return format!("{replacement}{rest}");
        }
    }
    value.to_string()
}

/// Strip any `user:pass@` userinfo from a URL-shaped endpoint. Used by both the
/// non-secret serializer (`as_map(true)`) and the redacting `Debug` impls so the
/// two views never disagree about what counts as a secret.
///
/// Only the userinfo (up to the authority's last `@`) is cut, read from the raw
/// text, so the host is kept as written: a port that is no number, an empty
/// host or a broken IPv6 literal does not make the value unparseable and so
/// unredacted, and nothing gains or loses a trailing slash. The authority
/// follows `scheme:` and one or more slashes or backslashes, or `//` with no
/// scheme, after any leading spaces and control characters, and a copy
/// without tabs and newlines is read too, as the WHATWG URL parser reads them
/// all. A value with no userinfo, or that is no URL (a path on a Windows
/// drive among them), is returned exactly as given. As
/// thalovant-python-sdk 0.14.2's `_redact_credentials` cuts it.
pub(crate) fn redact_endpoint_credentials(endpoint: &str) -> String {
    if let Some((from, to)) = userinfo_span(endpoint) {
        return format!("{}{}", &endpoint[..from], &endpoint[to..]);
    }
    if endpoint.contains(['\t', '\n', '\r']) {
        // Found in a copy without tabs and newlines, but cut from the original
        // text, so the rest (a newline in the path, a tab in the scheme) is
        // kept as written.
        let mut squeezed = String::with_capacity(endpoint.len());
        let mut origin: Vec<usize> = Vec::with_capacity(endpoint.len() + 1);
        for (at, character) in endpoint.char_indices() {
            if matches!(character, '\t' | '\n' | '\r') {
                continue;
            }
            squeezed.push(character);
            origin.extend((0..character.len_utf8()).map(|offset| at + offset));
        }
        origin.push(endpoint.len());
        if let Some((from, to)) = userinfo_span(&squeezed) {
            return format!("{}{}", &endpoint[..origin[from]], &endpoint[origin[to]..]);
        }
    }
    endpoint.to_string()
}

/// What precedes a URL's authority: after any leading spaces and control
/// characters (a URL reader trims them all), `scheme:` and
/// slashes or backslashes (none needed for a special scheme), or `//` with no scheme.
fn url_prefix() -> &'static regex::Regex {
    static PREFIX: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PREFIX.get_or_init(|| {
        regex::Regex::new(r"^[\x00-\x20]*(?:([A-Za-z][A-Za-z0-9+.\-]*):[/\\]*|//)")
            .expect("the URL prefix pattern compiles")
    })
}

/// The byte range of the `user:password@` of `value`'s authority (from the
/// authority's start to just after its last `@`), if it has one. A backslash
/// ends the authority only for a special scheme (`http`, `https`, `ws`, `wss`,
/// `ftp`, `file`, or none written), as the URL standard has it; for any other
/// (`mqtt://user:pw\@host`) it is part of the userinfo. `/`, `?` and `#` end it
/// for every scheme.
fn userinfo_span(value: &str) -> Option<(usize, usize)> {
    let captures = url_prefix().captures(value)?;
    let start = captures.get(0)?.end();
    let special = captures.get(1).is_none_or(|scheme| {
        matches!(
            scheme.as_str().to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss" | "ftp" | "file"
        )
    });
    // `C:\Users\me@corp` is a path on a Windows drive, not a URL: no scheme is
    // one letter, and only `c://` is read as one all the same.
    if captures
        .get(1)
        .is_some_and(|scheme| scheme.len() == 1 && !value[scheme.end()..].starts_with("://"))
    {
        return None;
    }
    // A special scheme needs no slash (`https:user:pw@host` is `https://user:pw@host` to
    // a URL reader); any other scheme needs at least one slash or backslash.
    if !special && captures.get(0)?.as_str().ends_with(':') {
        return None;
    }
    let rest = &value[start..];
    let end = rest
        .find(|character: char| {
            matches!(character, '/' | '?' | '#') || (special && character == '\\')
        })
        .unwrap_or(rest.len());
    let at = rest[..end].rfind('@')?;
    Some((start, start + at + 1))
}

fn join_url_path(base: &str, extra: &str) -> String {
    let path = [base.trim_matches('/'), extra.trim_matches('/')]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    if path.is_empty() {
        String::new()
    } else {
        format!("/{path}")
    }
}

#[cfg(test)]
mod stated_ports {
    use super::endpoint_base;

    #[test]
    fn a_port_the_url_states_is_kept_and_the_default_fills_in_only_when_none_is() {
        for (master, expected) in [
            // The scheme's own port, which a parsed URL does not show.
            ("https://hub.example.com:443", "https://hub.example.com/p"),
            ("HTTPS://hub.example.com:0443", "https://hub.example.com/p"),
            (
                "https://zoe:pw@hub.example.com:443/x",
                "https://zoe:pw@hub.example.com/x/p",
            ),
            ("http://hub.example.com:80", "http://hub.example.com/p"),
            ("https://[::1]:443", "https://[::1]/p"),
            (
                "https://hub.example.com:8443",
                "https://hub.example.com:8443/p",
            ),
            // None stated.
            ("https://hub.example.com", "https://hub.example.com:5679/p"),
            (
                "https://zoe:pw@hub.example.com/a:443",
                "https://zoe:pw@hub.example.com:5679/a:443/p",
            ),
            ("https://[::1]", "https://[::1]:5679/p"),
            // A URL reader skips tabs, line ends and what surrounds the URL.
            (
                "https://hub.example.com:\t/x",
                "https://hub.example.com:5679/x/p",
            ),
            (
                "https://hub.example.com: ",
                "https://hub.example.com:5679/p",
            ),
            ("https://hub.example.com:4\n43", "https://hub.example.com/p"),
            // Another scheme's backslash belongs to the password.
            (
                "mqtt://zoe:p\\w@hub.example.com",
                "mqtt://zoe:p%5Cw@hub.example.com:5679/p",
            ),
        ] {
            assert_eq!(endpoint_base(master, 5679, "/p"), expected, "{master}");
        }
    }
}

/// thalovant-python-sdk 0.14.2 (#124, #126): redaction cuts only the userinfo,
/// keeps the host as written, and reads the spellings lenient parsers accept.
#[cfg(test)]
mod parity_0_14_2 {
    use super::redact_endpoint_credentials;
    use crate::redact::strip_url_userinfo;

    #[test]
    fn redaction_cuts_only_the_userinfo_and_keeps_the_host_as_written() {
        for (given, expected) in [
            (
                "https://zoe:pw@host.example:99999/x",
                "https://host.example:99999/x",
            ),
            ("https://zoe:pw@:8443", "https://:8443"),
            ("https://zoe:pw@[::1/x", "https://[::1/x"),
            (
                "https://zoe:pw@[::1]:8443/x?q=a@b#f",
                "https://[::1]:8443/x?q=a@b#f",
            ),
            ("//zoe:pw@host.example/x", "//host.example/x"),
            ("wss://a@b:c@host.example/", "wss://host.example/"),
            ("wss://host.example", "wss://host.example"),
            ("wss://host.example/", "wss://host.example/"),
            (
                "wss://host.example/path?next=//x:y@z",
                "wss://host.example/path?next=//x:y@z",
            ),
            ("not a url, zoe@host", "not a url, zoe@host"),
            // The retry without tabs and newlines cuts only the userinfo: the
            // path's own newline and the scheme's tab stay as written.
            (
                "ht\ttps://zoe:pw@host.example/a\nb",
                "ht\ttps://host.example/a\nb",
            ),
            (
                "https://zoe:\tpw@host.example/a\nb",
                "https://host.example/a\nb",
            ),
            // A backslash ends the authority of a special scheme only.
            (
                r"https://zoe:pw@host.example\path@x",
                r"https://host.example\path@x",
            ),
            (r"mqtt://zoe:pw\@host.example/x", "mqtt://host.example/x"),
            (r"mqtts://zoe:pw\@host.example", "mqtts://host.example"),
            // A special scheme needs no slash; any other scheme still needs one.
            ("https:zoe:pw@host.example", "https:host.example"),
            (
                "WSS:zoe:pw@host.example:8443/x?q=1",
                "WSS:host.example:8443/x?q=1",
            ),
            ("mqtt:zoe@example.com", "mqtt:zoe@example.com"),
            ("https:host.example/a@b", "https:host.example/a@b"),
            ("", ""),
            // A URL reader trims leading control characters, so they hide nothing.
            (
                "\u{0}https://zoe:pw@host.example/x",
                "\u{0}https://host.example/x",
            ),
            (
                "\u{1}\u{1f} wss:zoe:pw@host.example/x",
                "\u{1}\u{1f} wss:host.example/x",
            ),
            // A path on a Windows drive is no URL.
            (r"C:\Users\zoe@corp", r"C:\Users\zoe@corp"),
            (r"d:\\zoe@corp\x", r"d:\\zoe@corp\x"),
            ("C:/zoe@corp/x", "C:/zoe@corp/x"),
            ("c://zoe:pw@host.example/x", "c://host.example/x"),
        ] {
            assert_eq!(redact_endpoint_credentials(given), expected, "{given}");
            assert_eq!(strip_url_userinfo(given), expected, "{given}");
        }
    }

    #[test]
    fn lenient_url_spellings_lose_their_credentials_too() {
        for given in [
            " https://zoe:sentinel-pw@host.example/x",
            "\thttps://zoe:sentinel-pw@host.example/x",
            "https:/zoe:sentinel-pw@host.example/x",
            "https:zoe:sentinel-pw@host.example/x",
            r"https:\\zoe:sentinel-pw@host.example/x",
            "HTTPS://zoe:sentinel-pw@host.example/x",
            "ht\ttps://zoe:sentinel-pw@host.example/x",
        ] {
            let shown = redact_endpoint_credentials(given);
            assert_eq!(strip_url_userinfo(given), shown, "{given:?}");
            assert!(!shown.contains("sentinel-pw"), "{given:?} -> {shown:?}");
            assert!(!shown.contains("zoe"), "{given:?} -> {shown:?}");
            assert!(shown.ends_with("host.example/x"), "{given:?} -> {shown:?}");
        }
    }
}
