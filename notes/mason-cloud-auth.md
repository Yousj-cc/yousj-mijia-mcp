# 小米云端 API 鉴权与签名（Mason 的 Muse 查，2026-12-31）

结论：api.io.mi.com 现在走 RC4 加密加 SHA1 签名，请求头 MIOT-ENCRYPT-ALGORITHM=ENCRYPT-RC4；老 HMAC-SHA256 明文签名是旧版，别混用。小米无官方文档，以下是开源实现逆向，未确认处已标。

鉴权三步，sid=xiaomiio：
1. GET 小米账号站 pass/serviceLogin，参数 sid=xiaomiio、_json=true，带 sdkVersion、deviceId cookie。响应以 &&&START&&& 开头，剥掉后 JSON，取 _sign、sid、qs、callback。
2. POST pass/serviceLoginAuth2，表单 user、hash（密码 MD5 大写 hex）、_sign、sid、qs、callback（sts.api.io.mi.com/sts）、_json=true。成功得 ssecurity、userId、cUserId、passToken、location。可能撞验证码或 notificationUrl 二步验证，预留分支。
3. GET location，从 Set-Cookie 取 serviceToken。之后请求带 cookie userId、serviceToken；yetAnotherServiceToken 同值、locale、timezone 是否必需未确认。ssecurity 和 serviceToken 是密钥级凭据，落盘加密、日志打码。区域 host：cn 为 api.io.mi.com，其他区为区域名加 api.io.mi.com，路径 /app/ 开头。

签名与加密五步。明文参数只有一个 data（紧凑 JSON），签名 path 去掉 /app 前缀：
1. nonce = base64(12 字节：前 8 随机 + 后 4 是当前分钟数 u32 大端)
2. signedNonce = base64(SHA256(b64decode(ssecurity) + b64decode(nonce)))，同时是 RC4 密钥（解码后 32 字节原始值）
3. rc4_hash__ = base64(SHA1("POST&path&data=明文JSON&signedNonce"))
4. data 和 rc4_hash__ 各自 RC4 加密后 base64，RC4 先丢弃前 1024 字节密钥流
5. signature = base64(SHA1("POST&path&data=密文&rc4_hash__=密文&signedNonce"))
表单保序 Vec：data 密文、rc4_hash__ 密文、signature、ssecurity、_nonce。请求头：MIOT-ENCRYPT-ALGORITHM=ENCRYPT-RC4、x-xiaomi-protocal-flag-cli=PROTOCAL-HTTP2、Content-Type=application/x-www-form-urlencoded、米家 App UA。响应体 base64 RC4 密文，同一 signedNonce 解密（丢 1024）得 JSON。

分歧 A/B 实测：micloud 每参数值各自新建 RC4，另一 gist 同一条流连续加密；先按 micloud 并做开关与现有 Python 版对拍。ssecurity 字段必需性未确认。压缩先 Accept-Encoding identity。

data 格式：device_list 含 getVirtualModel=true、getHuamiDevices=1、get_split_device=false、support_smart_home=true。prop/set 的 data 是 params 数组，每项 did（字符串）、siid、piid、value；台灯开关常见 siid=2、piid=1、value 布尔，以型号 spec 为准。

Rust crate：reqwest、rc4（RustCrypto）、sha1、sha2、base64、rand/getrandom、serde_json、md5；GZIP 再加 flate2。版本未确认以 Cargo 解析为准，rand 0.8 OsRng fill_bytes、0.9 API 有变。
核心函数：gen_nonce、signed_nonce、rc4_crypt（丢 1024，加密解密同一函数）、enc_signature、build_form、reqwest 发送、响应解密。

wait_second 30：没查到公开出处，未确认。按它等、指数退避设上限、device_list 缓存、同账号单飞串行。控灯先单发一次 prop/set 验链路。

出处：rytilahti/micloud RC4 改造 commit；Doliman100 gist；ha0y/xiaomi_miot_raw；yihong0618/MiService；sw2719 mihome_guide gist。签名被拒先对拍：path 是否误带 /app、参数顺序、RC4 每值新建还是连续流。
