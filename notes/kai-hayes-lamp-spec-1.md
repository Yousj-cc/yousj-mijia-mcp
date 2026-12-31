# 台灯 MIoT spec（Kai Hayes 的 Muse 查，2026-12-31，第一部分）

结论：不能写死一套 piid 通吃。采样型号开关都是 siid=2、piid=1，亮度大多 2/2，但 philips sread3 亮度是 2/3、模式是 2/2。Rust 侧按 spec 里 property URN 的名称段（on / brightness / color-temperature / mode）解析 siid/piid，不硬编码。记法 siid/piid，出处 miot-spec.org 官方 instance JSON，逐个实查。

yeelink.light.*：
- lamp1（米家台灯 MJTD01YL）：开关 2/1；亮度 2/2，1-100%；色温 2/3，2700-6500K；模式 2/4 只写，0阅读/1电脑/2夜读/3防蓝光/4高效工作/5烛光/6流光；延时关灯 spec 未列，未确认。
- lamp2（台灯 Pro MJTD02YL）：开关 2/1；亮度 2/2；色温 2/3，2500-4800K；模式 2/4 只写，0-4；延时未列，未确认。
- lamp4（商品名未确认）：开关 2/1；亮度 2/2；色温 2/3，2600-5000K；模式 2/4 只写，0-6；延时未列，未确认。
- lamp22（屏幕挂灯 1S MJGJD02YL）：开关 2/1；亮度 2/2；色温 2/3，2700-6500K；模式 2/5，5阅读/6办公/7休闲/8温暖/9电脑，另 2/4 来电默认状态；延时关灯 3/2 delay-time 1-60 分钟 + 3/4 delay-off-enable，还有 action siid=3 aiid=2 delay-off。
- lamp1/2/4 另有扩展 siid=3：brightness-delta 3/1、ct-delta 3/2（均只写）。lamp22 的 siid=3 是私有服务，含 scene-mode 3/9、番茄钟等。

## 第二部分

philips.light.*：
- sread1（智睿护眼台灯）：开关 2/1；亮度 2/2，1-100%；色温 spec 未列（固定白光）；模式、延时未列，未确认。
- sread2（EyeCare Gen2）：开关 2/1；亮度 2/2；色温未列；模式 2/3，0无/1儿童阅读/2成人阅读/3电脑；延时关灯 3/1 off-delay-time 0-60 分钟，另 3/2 夜灯、3/5 护眼。
- sread3（商品名未确认）：开关 2/1；亮度 2/3；色温未列；模式 2/2，0自定义/1儿童/2成人阅读/3手机电脑；3/1 dvalue 0-21600 秒疑似延时但 description 为空，语义未确认。
- mono1（智睿台灯）：开关 2/1；亮度 2/2；色温、模式、延时未列，未确认。
- downlight（智睿筒灯，非台灯作对照）：开关 2/1；亮度 2/2；色温 2/3，3000-5700K；模式 2/4，0无/1照明/2电视/3温暖/4夜灯；延时未列。

mijia 台灯系列：未确认到 mijia.light.* 的台灯型号（instances 里 mijia.light 多为 group 灯组）。常见米家台灯协议层就是 yeelink.light.lamp*；较新米家桌面学习灯的 model 字符串没查到可靠出处，标未确认，不要猜。

两个大坑：
1. spec 有不等于固件走 MIoT。sread1 等老设备是 legacy miIO（get_prop 按字符串属性名），MIoT spec 只登记开关+亮度，护眼/夜灯/延时在 legacy 属性里。lamp1/2/4 各固件是否支持 get_properties 未逐台确认。建议 MCP 做能力探测：先试 get_properties，失败回退 legacy。
2. lamp1/2/4 的 mode 只有 write 不可读，读状态时别把 2/4 放进 get_properties 批量请求，可能整批报错（未实机验证，未确认）。

## 查询方法

1. 型号清单接口 miot-spec.org/miot-spec-v2/instances?status=released 返回全部已发布型号的 model/version/type，按 model 过滤出 URN。同一 model 可能多 version，URN 尾巴可能带 :0000C802 后缀（如 lamp22），不能按规律拼 URN，必须查表；lamp1 的 URN 里甚至是 yeelight-lamp1 不是 yeelink。
2. 详情接口 miot-spec.org/miot-spec-v2/instance?type=URN（URN 需 URL 编码）返回 JSON：services 的 iid 是 siid，properties 的 iid 是 piid，actions 的 iid 是 aiid；property 带 format、access、unit、value-range/value-list，可直接生成 Rust 类型和校验。
3. 人读版可试 home.miot-spec.com/s/模型名（有公开引用），但未逐个型号确认跳转，程序以 instances+instance 两接口为准。

出处：各型号 instance JSON（miot-spec.org 实查）；接口佐证 docs.rs 的 mijia-spec crate 文档；lamp1=MJTD01YL 见 Home Assistant core PR 17699；lamp2=台灯 Pro 见 python-miio PR 1859；lamp22=MJGJD02YL 见 hass-xiaomi-miot issue 1043；sread1 legacy/固定白光见 PyPI 的 limelight-miio。
