# Yousj Mijia MCP

Rust 写的米家 MCP 服务。启动后调用 login_qr 弹出二维码，用米家 App 扫一扫确认登录，之后即可列设备、控制台灯等设备。

摄像机除外：云端穿不进家里局域网，实时画面需局域网主机。

速度设计：单二进制、令牌与设备清单本地缓存、连接复用、命令直达不绕路；小米云端节流时按 wait_second 冷却，不连刷。

许可证：MIT + NO CLAUDE License (MITNC-1.0)
