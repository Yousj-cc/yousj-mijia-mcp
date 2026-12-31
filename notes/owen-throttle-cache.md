# 节流与缓存策略（Owen 的 Muse 查，2026-12-31）

已知与未确认：小米云端账号 API 无公开文档、社区靠逆向，device_list 需 serviceToken 加 userId 并做 RC4 签名；新版接口在 api.mijia.tech，有 home_device_list、device_list_page、miotspec/prop/get、prop/set、action。登录侧 2FA 每天只有 3/5 次（视区域），不能把重登录当重试。小米官方 HA 集成靠云端 MQTT 推送、只在配置时全量查一次属性、不轮询；其 HTTP 层属性聚合单请求最多 150 个属性、200ms 聚合窗口（二手分析，数字以官方源码为准）。社区轮询经验：云端轮询最小 1 分钟，快变属性 10s、慢变 300s 分档。wait_second 在公开代码和 issue 里没搜到，推测是服务端下发的冷却秒数、类似 Retry-After，触发阈值、作用域、是否累计惩罚都未确认；我们实测的 wait_second 30 是唯一一手数据，建议存档那次完整响应。各接口 QPS 上限无公开数字，不编。

device_list 缓存：启动查一次落盘缓存，之后默认只读缓存；内存 TTL 30 分钟（经验值），过期先返回旧数据、后台单飞刷新，失败继续用旧的。强制刷新只在用户显式刷新、按名字找不到设备、prop 返回 did 不存在三种情况，刷新也过全局限流。鉴权错误只允许单飞重登录一次，失败报错给人处理。

prop 批量合并：prop/get 的 params 是 did/siid/piid 数组、可跨设备混批，prop/set 同理多一个 value，响应逐项带 code 要逐项查。get 在 200ms 窗口内合并去重，单批先设 50（经验值）。set 同属性只留最新值，150 到 300ms 去抖后批量发；返回 code=1 可能是已接收未确认，别立刻重发，延迟 1 到 2 秒用合并 get 读回。属性值缓存 2 到 5 秒，set 成功写穿更新。

Rust 设计：全局一个 CloudGate，所有云端请求必经，信号量并发 1 串行，记录 last_req 和 cooldown_until，最小间隔 300 到 500ms（经验值待实测）；每次先等到 max(cooldown_until, last_req 加 min_interval) 再发，响应带 wait_second 就把 cooldown_until 设为现在加 w 秒加 0 到 2 秒抖动，返回 Throttled 错误、不自动重试。devices 用 RwLock 存列表加时间戳并落盘，props 用 DashMap 存值加时间戳、TTL 2 到 5 秒，刷新用单飞锁。get 聚合器用 mpsc 收请求，200ms 或满 50 条 flush；set 用 DashMap 覆盖写，300ms 定时 flush。退避：wait_second 优先，网络错误指数退避 1、2、4 到 60 秒带抖动最多 3 次，鉴权错误单飞重登录一次，其余业务错误不重试。所有请求打结构化日志记时间、接口、条数、code、wait_second。

安全实测：先只加日志跑几天看 wait_second 上下文；再单变量阶梯测试，prop/get 一个属性间隔从 60s 逐档减半、每档至少 20 次，第一次出现 wait_second 立刻停并退回上一档留 2 倍余量；device_list 单独测、每小时 1 次起步；不并行多账号、不换 IP 绕节流、不在冷却期试探，测试前确认 auth 有效别烧 2FA。

结论：云端当稀缺资源用，device_list 落盘长缓存、prop 靠聚合加短缓存、全局串行限流、wait_second 当硬冷却，阈值靠实测不靠猜。CloudGate 和 get 聚合器 Rust 伪代码与出处链接待补。

出处链接：
- micloud 源码：https://github.com/Squachen/micloud/blob/v_0.6/micloud/micloud.py
- 新版 mijiaAPI：https://pkg.go.dev/gitcode.com/xingzjz/go-libs/miot/cloud
- 2FA 限额：https://github.com/piotrmachowski/xiaomi-cloud-tokens-extractor/blob/HEAD/README.md
- 小米官方 HA：https://github.com/XiaoMi/ha_xiaomi_home
- 聚合 150/200ms 二手：https://deepwiki.com/XiaoMi/ha_xiaomi_home/2.4-communication-system
- ioBroker 轮询 1 分钟：https://github.com/TA2k/ioBroker.mihome-cloud
- 分档轮询：https://github.com/al-one/hass-xiaomi-miot/issues/2387
- prop/get 批量：https://github.com/al-one/hass-xiaomi-miot/issues/161

CloudGate 伪代码要点：sem 信号量并发 1、last_req Mutex<Instant>、cooldown_until Mutex<Instant>、min_interval 300-500ms。call：sem.acquire；ready_at = max(cooldown_until, last_req+min_interval)，sleep_until；http_send；更新 last_req；响应带 wait_second=w 则 cooldown_until = now + w + 0-2000ms 抖动，返回 Throttled 不自动重试。get 聚合器伪代码待补。

get 聚合器伪代码要点：tx mpsc（job 带 keys + oneshot 回复）、cache Arc<DashMap<PropKey(did+siid+piid), 值+时间戳>> TTL 2-5s、gate Arc<CloudGate>。run 循环：等第一个 job，开 200ms 窗口收满 50 keys 或到期；去重，缓存新鲜直接回填；missing 每批 50 经 gate.call prop/get，逐项写 cache；oneshot 回复各 job。set 去抖：DashMap 覆盖写，300ms flush 一批 prop/set。
