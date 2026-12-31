//! MIoT spec resolution for lamps.
//!
//! siid/piid differ per model (e.g. philips.light.sread3 has brightness
//! at 2/3 and mode at 2/2, while yeelink.light.lamp1 has brightness at
//! 2/2 and color-temperature at 2/3), so nothing is hard-coded: the
//! model's spec is fetched from miot-spec.org and properties are matched
//! by the name segment of their URN (`on`, `brightness`,
//! `color-temperature`, `mode`).
//!
//! Lookup follows notes/kai-hayes-lamp-spec-1.md: first the instances
//! table (model -> type URN; URNs cannot be guessed, lamp1's even says
//! yeelight), then `instance?type=<URN>` for services/properties.
//! Resolved properties are cached in memory and on disk.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

const INSTANCES_URL: &str = "https://miot-spec.org/miot-spec-v2/instances?status=released";
const INSTANCE_URL: &str = "https://miot-spec.org/miot-spec-v2/instance";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropRef {
    pub siid: u32,
    pub piid: u32,
    /// URN name segment, e.g. "on" / "brightness" / "color-temperature".
    pub name: String,
    /// Access modes from the spec: "read" / "write" / "notify".
    pub access: Vec<String>,
    /// (min, max, step) when the spec declares a value-range.
    pub value_range: Option<(f64, f64, f64)>,
}

impl PropRef {
    pub fn writable(&self) -> bool {
        self.access.is_empty() || self.access.iter().any(|a| a == "write")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LampProps {
    pub on: Option<PropRef>,
    pub brightness: Option<PropRef>,
    pub color_temperature: Option<PropRef>,
    pub mode: Option<PropRef>,
}

/// Name segment of a MIoT URN:
/// `urn:miot-spec-v2:property:color-temperature:0000000f:...` ->
/// `color-temperature`.
fn urn_name(urn: &str) -> Option<&str> {
    urn.split(':').nth(3)
}

/// Parse a miot-spec.org instance JSON into lamp property references.
/// Properties in a `light` service win over same-named properties in
/// other services.
pub fn parse_lamp_props(spec: &serde_json::Value) -> LampProps {
    let mut found: HashMap<String, (bool, PropRef)> = HashMap::new();
    let services = spec
        .get("services")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for service in &services {
        let siid = match service.get("iid").and_then(|v| v.as_u64()) {
            Some(iid) => iid as u32,
            None => continue,
        };
        let is_light = service
            .get("type")
            .and_then(|v| v.as_str())
            .and_then(urn_name)
            == Some("light");
        let properties = service
            .get("properties")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for prop in &properties {
            let name = match prop.get("type").and_then(|v| v.as_str()).and_then(urn_name) {
                Some(name @ ("on" | "brightness" | "color-temperature" | "mode")) => name,
                _ => continue,
            };
            let piid = match prop.get("iid").and_then(|v| v.as_u64()) {
                Some(iid) => iid as u32,
                None => continue,
            };
            let access = prop
                .get("access")
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let value_range = prop
                .get("value-range")
                .and_then(|v| v.as_array())
                .and_then(|items| {
                    let nums: Vec<f64> =
                        items.iter().filter_map(|v| v.as_f64()).collect();
                    if nums.len() >= 2 {
                        Some((nums[0], nums[1], *nums.get(2).unwrap_or(&1.0)))
                    } else {
                        None
                    }
                });
            let candidate = PropRef {
                siid,
                piid,
                name: name.to_string(),
                access,
                value_range,
            };
            match found.get(name) {
                Some((existing_is_light, _)) if *existing_is_light && !is_light => {}
                _ => {
                    found.insert(name.to_string(), (is_light, candidate));
                }
            }
        }
    }
    let take = |name: &str| found.get(name).map(|(_, prop)| prop.clone());
    LampProps {
        on: take("on"),
        brightness: take("brightness"),
        color_temperature: take("color-temperature"),
        mode: take("mode"),
    }
}

pub struct SpecClient {
    http: reqwest::Client,
    cache_dir: PathBuf,
    memory: HashMap<String, LampProps>,
}

impl SpecClient {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            http: reqwest::Client::new(),
            cache_dir,
            memory: HashMap::new(),
        }
    }

    fn cache_file(&self, model: &str) -> PathBuf {
        let safe: String = model
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.cache_dir.join(format!("{safe}.json"))
    }

    /// Resolve lamp properties for a device model string such as
    /// `yeelink.light.lamp1`. Memory cache, then disk cache, then
    /// miot-spec.org.
    pub async fn lamp_props(&mut self, model: &str) -> Result<LampProps, String> {
        if let Some(props) = self.memory.get(model) {
            return Ok(props.clone());
        }
        let file = self.cache_file(model);
        if let Ok(text) = std::fs::read_to_string(&file) {
            if let Ok(props) = serde_json::from_str::<LampProps>(&text) {
                self.memory.insert(model.to_string(), props.clone());
                return Ok(props);
            }
        }
        let props = self.fetch_lamp_props(model).await?;
        if std::fs::create_dir_all(&self.cache_dir).is_ok() {
            if let Ok(text) = serde_json::to_string(&props) {
                let _ = std::fs::write(&file, text);
            }
        }
        self.memory.insert(model.to_string(), props.clone());
        Ok(props)
    }

    async fn fetch_lamp_props(&self, model: &str) -> Result<LampProps, String> {
        let instances: serde_json::Value = self
            .http
            .get(INSTANCES_URL)
            .send()
            .await
            .map_err(|e| format!("fetch miot instances: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse miot instances: {e}"))?;
        let urn = instances
            .get("instances")
            .and_then(|v| v.as_array())
            .and_then(|items| {
                items.iter().find(|item| {
                    item.get("model").and_then(|v| v.as_str()) == Some(model)
                })
            })
            .and_then(|item| item.get("type").and_then(|v| v.as_str()))
            .ok_or_else(|| format!("model {model} not found in miot-spec instances"))?
            .to_string();
        let spec: serde_json::Value = self
            .http
            .get(INSTANCE_URL)
            .query(&[("type", urn.as_str())])
            .send()
            .await
            .map_err(|e| format!("fetch miot instance {urn}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("parse miot instance {urn}: {e}"))?;
        Ok(parse_lamp_props(&spec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urn_name_segment() {
        assert_eq!(
            urn_name("urn:miot-spec-v2:property:color-temperature:0000000f:yeelink-lamp1:1"),
            Some("color-temperature")
        );
        assert_eq!(urn_name("nonsense"), None);
    }

    #[test]
    fn parses_yeelink_style_spec() {
        // Shape mirrors yeelink.light.lamp1: on 2/1, brightness 2/2,
        // color-temperature 2/3 (2700-6500K), mode 2/4 write-only.
        let spec = serde_json::json!({
            "services": [
                {"iid": 1, "type": "urn:miot-spec-v2:service:device-information:00007801:x:1",
                 "properties": [
                    {"iid": 1, "type": "urn:miot-spec-v2:property:manufacturer:00000001:x:1",
                     "access": ["read"]}
                 ]},
                {"iid": 2, "type": "urn:miot-spec-v2:service:light:00007802:x:1",
                 "properties": [
                    {"iid": 1, "type": "urn:miot-spec-v2:property:on:00000006:x:1",
                     "access": ["read", "write", "notify"]},
                    {"iid": 2, "type": "urn:miot-spec-v2:property:brightness:0000000d:x:1",
                     "access": ["read", "write", "notify"], "value-range": [1, 100, 1]},
                    {"iid": 3, "type": "urn:miot-spec-v2:property:color-temperature:0000000f:x:1",
                     "access": ["read", "write", "notify"], "value-range": [2700, 6500, 100]},
                    {"iid": 4, "type": "urn:miot-spec-v2:property:mode:00000008:x:1",
                     "access": ["write"]}
                 ]}
            ]
        });
        let props = parse_lamp_props(&spec);
        assert_eq!(props.on.unwrap().piid, 1);
        let brightness = props.brightness.unwrap();
        assert_eq!((brightness.siid, brightness.piid), (2, 2));
        let ct = props.color_temperature.unwrap();
        assert_eq!((ct.siid, ct.piid), (2, 3));
        assert_eq!(ct.value_range, Some((2700.0, 6500.0, 100.0)));
        assert!(props.mode.unwrap().writable());
    }

    #[test]
    fn parses_philips_sread3_style_spec() {
        // philips.light.sread3: on 2/1, mode 2/2, brightness 2/3, no
        // color-temperature. Proves piid is not assumed.
        let spec = serde_json::json!({
            "services": [
                {"iid": 2, "type": "urn:miot-spec-v2:service:light:00007802:x:1",
                 "properties": [
                    {"iid": 1, "type": "urn:miot-spec-v2:property:on:00000006:x:1",
                     "access": ["read", "write"]},
                    {"iid": 2, "type": "urn:miot-spec-v2:property:mode:00000008:x:1",
                     "access": ["read", "write"]},
                    {"iid": 3, "type": "urn:miot-spec-v2:property:brightness:0000000d:x:1",
                     "access": ["read", "write"], "value-range": [1, 100, 1]}
                 ]}
            ]
        });
        let props = parse_lamp_props(&spec);
        assert_eq!(props.brightness.unwrap().piid, 3);
        assert_eq!(props.mode.unwrap().piid, 2);
        assert!(props.color_temperature.is_none());
    }
}
