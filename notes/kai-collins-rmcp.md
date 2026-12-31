# Kai Collins rmcp 框架（2026-12-31）

- 官方 SDK rmcp（modelcontextprotocol/rust-sdk），crates.io 3.17.1（2026-12-28，MCP 2026-07-28，兼容 2025-11-25），server 默认 feature，transport-io 为 stdio，Rust 1.88+
- Cargo：rmcp 3.17.1 features server,transport-io；tokio 1 macros,rt-multi-thread；serde 1 derive；anyhow 1；包名 mihome-mcp
- 骨架：DeviceParams/BrightnessParams(u8 校验1..=100)/ColorTempParams(kelvin u32)；协议口子 mi_list_devices/mi_set_power/mi_set_brightness/mi_set_color_temp 先 Err 未接；LampServer tool_router(server_handler)，五 tool list_devices/lamp_on/lamp_off/lamp_brightness/lamp_color_temp；main serve(stdio()).await + waiting().await，日志 stderr
- 未确认：未编译验证（无 cargo），API 照官方 README；tool 名=函数名为推断；色温范围看型号
