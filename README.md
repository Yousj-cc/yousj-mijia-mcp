# Yousj Mijia MCP

Rust 写的米家 MCP 服务。启动后调用 `login_qr`，用米家 App 扫一扫确认登录，之后即可列设备、控制台灯等设备。session 缓存在 `~/.yousj-mijia/session.json`（0600），下次启动不用再扫。

摄像机除外：云端穿不进家里局域网，实时画面需局域网主机，`list_devices` 会把摄像机过滤掉。

## 工具

- `login_qr`：生成扫码登录链接，后台等扫码确认并缓存 session
- `list_devices`：列设备（摄像机除外），30 分钟缓存
- `lamp_on` / `lamp_off` / `lamp_brightness`（1-100）/ `lamp_color_temp`（开尔文）：按型号 MIoT spec 解析 siid/piid，不硬编码
- `get_property` / `set_property`：按 device_id + siid + piid 直读直写

## 构建与运行

```bash
cargo build --release
./target/release/yousj-mijia-mcp   # stdio MCP 服务
```

环境变量 `YOUSJ_MIJIA_HOME` 可改状态目录（默认 `~/.yousj-mijia`）。

## 速度设计

单二进制、session 与设备清单本地缓存、连接池复用、显式命令立即发出不去抖；小米云端返回 `wait_second` 时按它硬冷却，不连刷。云端请求全局串行，最小间隔 350ms（经验值，未实测调优）。

## 出处说明

小米云端无官方文档。扫码登录、RC4+SHA1 签名加密、MIoT spec 查询的协议细节来自开源社区逆向实现（micloud、MiService、miot-spec.org 等），研究笔记在 `notes/`。本仓库代码为自写，协议方法为上游逆向成果，不冒充自研协议。

许可证：MIT + NO CLAUDE License (MITNC-1.0)
