//! Yousj Mijia MCP server framework.
//!
//! Tools-only MCP server over stdio, built on the official rmcp SDK.
//! The Mi Home protocol functions at the bottom are stubs: the protocol
//! group replaces their bodies with the real cloud implementation.
//!
//! stdout carries the MCP protocol, so any logging must go to stderr.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::transport::stdio;
use rmcp::{schemars, tool, tool_router, ServiceExt};

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct DeviceParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct BrightnessParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// Brightness level, 1 to 100.
    brightness: u8,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct ColorTempParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// Color temperature in kelvin. The valid range depends on the lamp model.
    kelvin: u32,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct GetPropertyParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// MIoT service instance id.
    siid: u32,
    /// MIoT property instance id within the service.
    piid: u32,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
struct SetPropertyParams {
    /// Mi Home device id, as returned by list_devices.
    device_id: String,
    /// MIoT service instance id.
    siid: u32,
    /// MIoT property instance id within the service.
    piid: u32,
    /// New property value as a JSON string, e.g. "true", "50" or "\"auto\"".
    value_json: String,
}

#[derive(Clone)]
struct LampServer;

#[tool_router(server_handler)]
impl LampServer {
    #[tool(description = "Start QR-code login; scan the returned QR code with the Mi Home app to confirm")]
    async fn login_qr(&self) -> String {
        match mi_login_qr().await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "List Mi Home devices on the account")]
    async fn list_devices(&self) -> String {
        match mi_list_devices().await {
            Ok(devices) => devices,
            Err(error) => error,
        }
    }

    #[tool(description = "Turn a lamp on by device_id")]
    async fn lamp_on(&self, Parameters(params): Parameters<DeviceParams>) -> String {
        match mi_set_power(&params.device_id, true).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Turn a lamp off by device_id")]
    async fn lamp_off(&self, Parameters(params): Parameters<DeviceParams>) -> String {
        match mi_set_power(&params.device_id, false).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Set lamp brightness by device_id, 1 to 100")]
    async fn lamp_brightness(
        &self,
        Parameters(params): Parameters<BrightnessParams>,
    ) -> String {
        if !(1..=100).contains(&params.brightness) {
            return format!(
                "brightness must be between 1 and 100, got {}",
                params.brightness
            );
        }
        match mi_set_brightness(&params.device_id, params.brightness).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Set lamp color temperature by device_id, in kelvin")]
    async fn lamp_color_temp(
        &self,
        Parameters(params): Parameters<ColorTempParams>,
    ) -> String {
        match mi_set_color_temp(&params.device_id, params.kelvin).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Read a MIoT property by device_id, siid and piid")]
    async fn get_property(
        &self,
        Parameters(params): Parameters<GetPropertyParams>,
    ) -> String {
        match mi_get_property(&params.device_id, params.siid, params.piid).await {
            Ok(result) => result,
            Err(error) => error,
        }
    }

    #[tool(description = "Write a MIoT property by device_id, siid and piid; value_json is a JSON string")]
    async fn set_property(
        &self,
        Parameters(params): Parameters<SetPropertyParams>,
    ) -> String {
        match mi_set_property(
            &params.device_id,
            params.siid,
            params.piid,
            &params.value_json,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => error,
        }
    }
}

// Mi Home protocol stubs. The protocol group replaces these bodies with the
// real implementation; the tool layer above stays unchanged.

async fn mi_login_qr() -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_list_devices() -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_set_power(_device_id: &str, _on: bool) -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_set_brightness(_device_id: &str, _brightness: u8) -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_set_color_temp(_device_id: &str, _kelvin: u32) -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_get_property(
    _device_id: &str,
    _siid: u32,
    _piid: u32,
) -> Result<String, String> {
    Err("未接米家协议".to_string())
}

async fn mi_set_property(
    _device_id: &str,
    _siid: u32,
    _piid: u32,
    _value_json: &str,
) -> Result<String, String> {
    Err("未接米家协议".to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = LampServer.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
