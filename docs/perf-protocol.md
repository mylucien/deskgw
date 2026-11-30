# 性能模式协议核对（Airhand v0.4.0）

设计文档 4.9 的细节读自被控端 v0.3.1。本文件记录对着 **v0.4.0** 源码重新核对的
结果，以及接入层实现（`internal/perfgw`）依赖的常量。被控端每次升级都要重跑一遍。

源码：`github.com/sqlpxc/airhand`，标签 `v0.4.0`。

## 与 v0.3.1 的差异

协议 crate 有 20 个文件有改动，但**线上格式只多了一处**：

| 项 | 变化 | 影响 |
| --- | --- | --- |
| `ControllerIntro` | 新增 `privacy` 字段（`n(6)`，`skip_if` false） | 兼容：不写防窥模式时数组不多一项 |
| `ControllerMsg` | 新增 `Privacy { on }` | 兼容：`open_enum` 之外的新变体，不认识的整条跳过 |
| `ClientMsg::Release` | 语义从「解除绑定」改为「作废控制码」 | 只影响服务端处理，线上格式不变 |

`SIGNAL_VERSION = 10`、`SESSION_VERSION = 1`、ALPN `airhand/1`、帧前缀、通道号、
密封单元、HKDF 标签全部未变，4.9 的其余内容对 v0.4.0 仍然成立。

## 接入层用到的常量（均已核对）

| 项 | 值 | 出处 |
| --- | --- | --- |
| ALPN | `airhand/1` | `airhand-proto/src/lib.rs` |
| 信令版本 | `10`，必须精确相等 | 同上 |
| 会话版本 | `1` | 同上 |
| 信令帧 | `u32 小端长度` + 负载 | `airhand-proto/src/framing.rs` |
| 单条信令上限 | 64 KiB | `MAX_SIGNAL_MSG` |
| 首条消息 | 被控端开一条**双向流**，先写 `ClientHello`，紧跟 `Register`，不等回答 | `airhand-link/src/net.rs` |
| 角色编号 | 被控端 0，控制端 1 | `Role` |
| 消息编码 | minicbor 派生：结构体是**数组**（`skip_if` 的尾部字段不写），带字段的枚举是 `[变体号, 字段数组]` | `tests/v10.rs` |
| 注册超时 | 被控端 10 秒 | `host/mod.rs` |

黄金字节（来自 `crates/airhand-proto/tests/v10.rs`，已作为单元测试的向量）：

```
ClientHello(Host,"PC","W")      84 0a 00 62 50 43 61 57
ServerHello(version)            81 0a
ServerHello(version, 0)         82 0a 00
Register{None,keep,false}       82 01 83 f6 f5 f4
Register{Some,[123456,h'07…]}   82 01 83 82 1a 0001e240 50 07…  f4 f4
Rekey{h'07…}                    82 04 81 50 07…
Release                         81 03
Registered{123456,h'07…}        82 01 82 1a 0001e240 50 07…
```

## 关键结论

**预置配对是必需前提，不是优化项。** 被控端只认 `gate.is_known(控制端公钥)`：
`Pattern::First`（Noise XX）也要先 `is_known` 才准入，否则一律
`Refusal::PairingRequired`。所以路由器控制端的 X25519 公钥必须写进被控端
`config.toml` 的 `[[paired]]`。

桌面客户端启动时读 `[[paired]]`（`client/src-tauri/src/config.rs`，
`Paired { key: 64 位小写十六进制, name, since }`），已验证可行。

**控制码可以被服务端改写。** 被控端拿到 `Registered{code}` 后直接采纳，
`host/mod.rs` 里只有「上一个控制码不可用了」的提示。所以待批准阶段可以先给
一个临时控制码，批准之后断开连接，被控端带 `reclaim` 重连时再换成主机 id。

**TLS 只校验叶子证书指纹。** `PinnedVerifier` 忽略证书链与服务器名称，只比较
`SHA-256(叶子证书 DER)`，64 位小写十六进制，就是 `server_fp` 要填的值。

## 握手实现（Go 侧自写 Noise）

路由器只做**发起方**（控制端），所以只实现 `Noise_IK` 与 `Noise_XX` 的发起方，
被控端那一侧不写 —— 少一半代码，也少一半解析面（`internal/perfgw/noise.go`）。

踩过的坑写在这里，免得下次再踩：

- **IK 的 `<- s` 预消息**。Noise 规定初始化时先 `MixHash` 响应方的 static 公钥。
  漏掉这一步时 `ck` 的演化不受影响（`MixKey` 不碰 `h`），所以密文能对上、密钥也对，
  只有 AEAD 的关联数据错了，表现为「消息解不开」。`newNoiseIK` 里那行
  `mixHash(peer)` 就是补这个的。
- **split 的方向**：第 1 段是发起方→响应方。被控端用 `snow` 的
  `dangerously_get_raw_split`，同样是 `HKDF(ck, 空, 2)` 的两段。
- **安全码是会话级的**，不是设备固定值：`derive(h, h, "airhand safety code")` 取前 8 字节
  小端模一百万。而且被控端在收到 `Confirm` 之前不会在托盘显示这个控制端，所以设计文档
  4.10 里「管理员核对被控端托盘上的安全码」做不到 —— 预置配对已经是带外信任，
  这一句可以去掉。

### 黄金向量怎么生成

`noise.go` 的正确性只能靠字节对比：标准文档对不出 `snow` 的实现细节（比如上面那条
预消息、`split` 的切法）。生成方式：

```
# .perf/vecgen：snow 0.10 + airhand 的同一套调用，static 与 ephemeral 私钥都固定
RUSTFLAGS='--cfg getrandom_backend="custom"' cargo run --release          # 握手向量
RUSTFLAGS='--cfg getrandom_backend="custom"' cargo run --release --bin cborvec   # CBOR 字节
```

输出抄进 `internal/perfgw/vectors_test.go`。`getrandom` 的自定义后端是为了绕开本机没有
C 工具链：`snow` 的 `std` feature 会隐式启用 `ring`（`std` 里的 `ring/std` 不是弱依赖），
编不过就换纯 Rust 的 resolver，但那样 `getrandom` 在 windows-gnu 下又要 `dlltool`。

## 信令与握手消息的线上形状

手写 CBOR 编码器全靠这些实测字节，改结构前先跑一遍 `cborvec`。

```
ServerMsg::Incoming = [3, [session_id, peer, observed, init]]
Peer        = [name, ip]
IpAddr      = [0, bytes(4)] | [1, bytes(16)]        # 0 = IPv4，1 = IPv6
SocketAddr  = [0, [ip_bytes, port]] | [1, [ip_bytes, port]]
HandshakeInit   = {0: pattern, 2: noise}            # 可选字段（pake）不写键
HandshakeReply  = {0: error} | {2: noise} | {3: verdict}   # 只写存在的字段
HandshakeFinish = [noise]                            # 结构体是定长数组
ControllerIntro = [version, name, os, settings, audio, view, (privacy)]
QualitySettings = [fps, bitrate_kbps, max_short, adaptive, codec, (draw_cursor)]
StreamView      = [display, max_short]
HostVerdict     = [version] | [version, refusal]
Confirm         = a0                                 # 空映射
```

两条尾部可选字段都用 `skip_if = is_false`，为 `false` 时整个不写，数组长度随之变短
（`ControllerIntro` 是 6 或 7 项，`QualitySettings` 是 5 或 6 项）。读的时候按剩余项数判断，
不能假定固定长度。

## 会话建立顺序

对着 `host/streams.rs` 的 `HostStreams::open` 与 `secure.rs` 的 `respond` 读出来的，
`session.go` 按这个顺序写：

1. 路由器在信令流上发 `Incoming`，`init` 是 `HandshakeInit`。
2. 被控端**立刻**开本端的控制流（9 字节会话头 + 长度前缀帧），握手回答写在里面 ——
   不是路由器先开、被控端后开。
3. `Pattern::Known`（IK）：被控端只回一条 `HandshakeReply`，里面同时有 `noise`（第 2 条）
   和 `verdict`。`Pattern::First`（XX）：第一条只有 `noise`，路由器要开自己的控制流、
   写 `HandshakeFinish`（负载是 `ControllerIntro`），被控端才回第二条带 `verdict` 的。
   **XX 里流要在读决定之前开**，否则被控端在 `first_stream` 上一直等。
4. `verdict` 是 `HostVerdict` 的密封单元：控制通道「被控端→控制端」的密钥、计数 0。
5. 路由器在自己的控制流上写 `Confirm`（空映射 `a0`）：控制通道「控制端→被控端」的
   密钥、计数 0。被控端解开它才会在托盘显示这个控制端。

- 握手的这几帧是**明文** CBOR（带长度前缀），`Confirm` 才是这条流上第一帧密文。
- 之后浏览器发的控制帧从计数 1 接着往下。
- `noiseMaxMsg` = 16 KiB 是单条 Noise 消息的上限；控制通道一帧的上限是 64 KiB。

## 控制端身份密钥

- 路由器有一把长期 X25519 私钥（`perf_identity`，首次启动生成，权限 600），
  公钥（64 位小写十六进制）要写进每台被控端 `config.toml`：

  ```toml
  [[paired]]
  key = "<公钥>"
  name = "deskgw"
  since = 0
  ```

- 被控端的 `gate.is_known(控制端公钥)` 是硬门槛，`Pattern::First` 也要过这一关；
  不在 `[[paired]]` 里就回 `Refusal::PairingRequired`（1）。
- 私钥丢了或换掉，所有被控端都要重新预置 —— 它比证书更要紧，证书只影响传输层。

## 仍待实机验证

- 空闲保活：控制通道没有消息时，靠控制数据报的 `Ping` 与 QUIC keepalive 撑住长会话。
- 被控端托盘「更换控制码」后，旧的 `perf_secret` 与 `[[paired]]` 的清理流程。
- `perf.enabled` 目前只在启动时读，后台改这项要重启网关。

## 浏览器侧转发协议（已实现）

`/ws/perf?ticket=…` 是一条文本与二进制混用的 WebSocket。票据由
`POST /api/perf/ticket` 签发，30 秒有效、只能用一次、绑定登录用户与来源 IP；
`connect` 里的主机还必须与票据里的主机一致。

文本（JSON）：

| 方向 | 消息 | 说明 |
| --- | --- | --- |
| 浏览器 → 路由器 | `{"type":"connect","host":"h3","display":0}` | 必须是第一条消息，10 秒内发出；`display` 可选，省略按 0 |
| 浏览器 → 路由器 | `{"type":"disconnect"}` / `{"type":"ping"}` | 断开；心跳 |
| 路由器 → 浏览器 | `ready` | `session_id`、`host{id,name,os}`、`safety`、`keys` |
| 路由器 → 浏览器 | `error` | `kind`：`hostOffline` / `notApproved` / `codeNotFound` / `hostBusy` / `limit` / `pairingRequired` / `hostKeyChanged` / `incompatible` / `serverError` |
| 路由器 → 浏览器 | `ended` | 结束原因，之后是正常的关闭帧 |
| 路由器 → 浏览器 | `pong` | 心跳应答 |

`ready.keys` 全部是 64 位十六进制，计数起点按 4.9：控制通道收发各从 1 开始（`Confirm` 与被控端的决定已经用掉 0），控制数据报与四路画面从 0 开始。
`ready` 写出去之后路由器立即清零手里的会话密钥，之后只搬密文。

`display` 是「想先看哪块屏」，只写进 `ControllerIntro.view`（`StreamView = [display,
max_short]`）。协议里**没有运行中切换显示器的消息**，所以前端在悬浮面板里选屏后是
重连一次会话让它生效，不是热切换。老前端不带这个字段，路由器按 0 处理。

前端把选中的 `index` 单独存一份再重连：重连会先清空 `hello` 里的显示器列表，靠
「下标 → index」现算必然落空，就会一直退回 0。新会话的 `hello` 到达后，如果这个
`index` 已经不在列表里（显示器被拔掉、换了主屏），退回 0 并在面板上提示一句。

二进制，首字节是类型：

```
0x01 下行流数据：类型 | 通道 u8 | 流序号 u32 小端 | 标志 u8 | 数据
0x02 下行数据报：类型 | 种类 u8 | 密封单元
0x11 上行流数据：类型 | 通道 u8 | 数据
0x12 上行数据报：类型 | 种类 u8 | 密封单元
```

- 通道号与 `airhand_proto::SessionLane::number()` 一致：

  | 通道 | 用途 | 流的形式 |
  | --- | --- | --- |
  | 0 | 控制（输入、Hello、Cursor…） | 一条常驻流挂整个会话，流序号固定 0 |
  | 1 | 大块（剪贴板、光标图像） | 一条常驻流挂整个会话，两个方向各一条，流序号从 1 起 |
  | 2–5 | 四路画面 | 一帧一条流，流序号逐个递增 |
  | 6 | 文件 | 不用（文件传输不在范围内） |

- 流序号由路由器分配：控制通道固定 0，其余从 1 开始递增。标志位 bit0 表示这条流
  结束，bit1 表示整帧被路由器丢弃（浏览器清掉组装状态）。
- 流里是「u32 长度前缀 + 密封单元」，路由器原样转发，前缀不动 —— 浏览器按
  前缀切帧。上行时路由器只补 9 字节会话头，浏览器无法指定会话号。
- 大块通道是常驻的：上行第一条消息与 9 字节会话头一次性写出（分两次小写时
  quic-go 对端只会 accept 到流、读不到数据），之后复用同一条流；会话结束时
  路由器 `CancelWrite`，浏览器看到流结束就清掉半帧状态。单条上限 2 MiB。
- 数据报只有种类 1（控制）转发，上行单条含会话头不超过 1000 字节；流上行单条
  不超过 64 KiB，并有限速（600 条/秒）。
- 写队列分两条：控制/数据报/光标/剪贴板走优先队列（128 条 / 4 MiB），视频走
  普通队列（1024 条 / 8 MiB）。两条队列的字节额度分开算——剪贴板单条就有
  2 MiB，与视频共用一个额度时，一条大剪贴板会把会话判成队列满而直接结束。
  `run` 每轮先排空优先队列，否则视频堆积时 Pong 会排在几百帧后面，RTT 被
  自己的队列测成几百毫秒，码率自适应随之误判。
- 丢帧只作内存兜底，不做拥塞控制：网关只搬密文，判断不了哪帧能丢。队列里
  已经堆着东西、且按实测写出速率要排 2 秒以上时，才整帧丢弃；队列空时进来
  的那一帧无论多大都放行——否则大关键帧永远进不来，画面会永久黑住。慢链路
  的代价是延迟变大，降码率交给被控端自适应与浏览器的 Report / RTT。
  （0.3.42 曾用 200ms / 2 MiB，慢链路上几乎每帧都超限、连关键帧都被丢，
  表现为画面冻住后掉线，已回退。）
- 会话结束时只把还没写的控制消息发完，画面帧直接丢弃。原实现会把积压全部
  写完，等于让浏览器把几十秒的旧画面当快进播一遍。
- 积压超过 50ms 时每秒最多上报一次文本消息
  `{"type":"stats","backlogMs":N,"queued":B}`，积压消失后补一条 0。面板据此
  显示「网关积压 N ms」，正常状态一条都不发。
- 只有控制队列满才结束会话。视频丢帧不再结束会话：慢但还通的链路踢掉只会
  变成「不断重连」，被控端本来会自己降码率，多等一会儿往往就恢复。

## 批准结果的持久化

批准时把重连密钥写进 `hosts.perf_secret`。网关重启后内存表是空的，被控端带着
控制码（= 主机 id）与密钥回来时，`registry.claim` 用 `OnAdopt` 查一次数据库，
对得上就直接放回「已批准」状态，管理员不必重新批准。被控端换控制码走 `Rekey`
时同步更新这份密钥。

## 与真实被控端的联调结果（Airhand 0.4.0，2026-11-26）

被控端装在本机，`config.toml` 指向 `127.0.0.1:14433`，与 `deskgw` 走真实 QUIC。

**被控端必须具备的三项配置**

```toml
server = "127.0.0.1:14433"   # UDP
server_fp = ""               # 首次连接记下服务器证书，之后变了就拒绝
[[paired]]                   # 必须是顶层数组表
key = "<后台显示的控制端公钥>"
name = "deskgw"
since = 0
```

- `[[paired]]` 写成 `[host]` 下的子表（`[[host.paired]]`）**不会被读取**：被控端日志仍是
  `paired=0`，握手会回 `PairingRequired`。顶层写法才得到 `paired=1` / `admission=Known`。
- 首次连上后被控端自己会写 `[server_trust]`（`server` + `fp`），之后换证书会拒绝连接。
- 改了 `server` / `server_fp` / `[[paired]]` 都要重启 Airhand（托盘退出再打开）。

**已验证**

| 项 | 结果 |
| --- | --- |
| `Register`（含 `reclaim`） | 真实被控端首帧被正确解析，出现在待批准列表 |
| 批准 → 断连 → 带旧码重连 | 服务端用 `alias` + `perf_secret` 认回，控制码变成 `hosts.id` |
| Noise XX（首次） | 握手成功，安全码在两端一致，公钥写入 `hosts.perf_key` |
| Noise IK（之后） | 同样成功，被控端日志仍为 `admission=Known` |
| 控制通道下行 | `HostMsg::Hello` 解出主机名、系统、`0.4.0`、显示器、H.264 编码器 |
| 控制通道上行 | `ControllerMsg::Audio{enabled:true}` 让被控端启动音频采集 |
| 数据报 | `Ping{t}` → `Pong{t}`，密钥与计数 0 起点正确 |
| 画面流 | `lane=2` 单向流到达并以结束标志收尾（未解码） |

安全码在三次会话里分别是 `497-256`、`225-902`、`305-843`，路由器 `ready` 与被控端
日志逐字相同 —— 这是握手哈希与派生一致的最直接证据。

被控端在路由器 `CancelWrite` 时会记一条 `stream failed: ... stream reset by peer` 的
WARN，属于正常收尾（我们主动取消流），不影响后续会话。

## 浏览器控制端（已实现）

代码在 `web/src/perf/`：

| 文件 | 职责 |
| --- | --- |
| `wire.ts` | 导入会话密钥、AES-GCM 密封/解封、媒体包头、SPS → `avc1.PPCCLL` |
| `cbor.ts` | 用到的 CBOR 子集（整数、字节串、文本、数组、映射、f32） |
| `messages.ts` | `HostMsg` 解析（含 `HostHello.touch`、`CursorImage`）；`Settings`、`Report`、`RequestKeyframe`、`Ack`、`Ping`、`InputEvent::Touch` 的编码 |
| `worker.ts` | 按流序号重组、控制通道顺序解密、WebCodecs 解码、Ack/Ping/Report/关键帧请求 |
| `client.ts` | WebSocket 与 Worker 之间的桥，密钥只在 `ready` 之后交给 Worker |

要点：

- **nonce 是 12 字节**：前 4 字节为 0，后 8 字节是小端计数，与
  `handshake.go` 的 `cipher.NewGCM` 一致。计数是 u64，JS 侧用 `BigInt` 读写，
  不能用 `>>>` 截断（会丢高位）。
- 控制通道是一条常驻流，按 u32 长度前缀切帧、串行解密；画面每帧一条流，
  按网关分配的流序号重组，密钥取 `keys.video[通道号 - 2]`。
- 每收到一帧就发 `Ack`（`seq`、到达时刻、`stream`），每秒发一次 `Ping` 并
  重发最近的 `Ack`（数据报会丢）；缺帧或解码器报错时发 `RequestKeyframe`。
  网关整帧丢弃时只用 `streamDrop` 标志清组装状态、不告诉被控端，所以浏览器
  收到这个标志后必须自己补一次 `RequestKeyframe`，否则画面要冻结到下一个
  自然关键帧。
- 解码端有背压，但**只暂停喂帧、不清等待队列**：`decodeQueueSize > 12` 时先不
  解，等解码器排空自然接着来。清队列会把起点（`expected`）置空，而解码器还在，
  之后没有任何分支把它设回来，画面就永久停在最后一帧——0.3.42 之后「卡住然后
  掉线」的直接原因。参考链真的断了（丢帧、等不到关键帧、解码器报错）用另一个
  标记 `needKey`：只接受下一个关键帧并重建解码器，这条路径一定会恢复。
- 一帧在待解码队列里躺超过 1.5 秒才算过期（原来 400ms，慢链路上每帧都判过期，
  等于自己把画面锁死）。
- 浏览器主动降码率：以见过的接近最小 RTT 为基线，RTT 高出 100ms 且持续 2 秒，
  就把 `Settings` 的码率乘 0.7（最低 1200）；恢复后每 10 秒回升 15%，直到
  用户设定的值。被控端的自适应只看得到 Ack/Report，网关队列里的排队延迟它
  看不见（帧到浏览器时仍然很均匀），这一侧量到的 RTT 才是端到端的真值。
- 每 500ms 发一次 `Report`（`ControllerDatagram` 变体 4，`[4,[[frames,stalled],(stream)]]`
  ，stream=0 省略），`frames` 是本周期收齐的帧数，`stalled` 是其中等重传卡住的
  （浏览器看不到 QUIC 重传，用「首包到收齐 ≥15ms」近似，与被控端 `STALL` 同阈值），
  `frames=0` 不发。被控端拿它算丢包率调码率；重复/过期样本它自己会丢。
- 画质用 `ControllerMsg::Settings`（变体 3）发，`[3,[[fps,码率kbps,短边,自适应,codec,(draw_cursor)]]]`，
  末项是 false 时不写数组。连上后按面板档位发一次，切档再发；被控端没有专门的回执，
  它收到后自己夹到合法范围（fps 1–120、码率 100–100000）。档位是
  流畅（30/2000/720）、均衡（30/4000/1080，与默认一致）、清晰（60/8000/0=不限），
  `adaptive=true` 固定开，codec 固定 H.264，记在 `deskgw.perfQuality`。
- 画面在 Worker 里解成 `VideoFrame` 后转移给主线程，主线程画到 canvas 上并
  立即 `close()`；主线程不接触密钥。
- **画面在 Worker 里直接画**：主线程把画布所有权转过去（`transferControlToOffscreen`），
  解码产出的 `VideoFrame` 就地 `drawImage` 后 `close()`，不再 transfer 回主线程。
  主线程同时跑着 Vue 面板（每秒刷统计）、自绘光标、输入处理，一卡就会表现在画面上；
  转过去之后渲染与这些彻底解耦。`transferControlToOffscreen()` 一个画布只能调一次，
  所以重连时换一个新的 canvas 元素（`canvasGen` 换代重建）。浏览器不支持时退回
  「Worker 转帧、主线程画」，功能一致。
- 画布按帧的**原始尺寸**算显示尺寸（宽度 = 帧宽 × `min(可用宽/帧宽, 可用高/帧高, 1)`），
  绝不超过 1:1：控制端用 2K 屏看 1080p 会话时画面是居中留黑边，不重采样放大。
  本地分辨率因此不改变码率、带宽与每帧的解码像素量。这里不用 CSS 的 `width:auto`
  靠元素固有尺寸：画布所有权交出去之后元素只是占位符，固有尺寸是否跟着
  `OffscreenCanvas` 变在各引擎上并不一致，赌错就是整块黑屏。
- **抖动缓冲是个开关（默认关）**：关着是「解出来就画」，延迟最低；打开后按帧自带
  的采集时间匀速出，目标深度约 2 帧（按平滑后的帧间隔算，夹在 30–80ms）。WiFi/TCP
  成批到帧时用它换平稳，代价就是这几十毫秒。队列超过 8 帧说明到得比放得快（或时钟
  基准偏了），丢掉旧的重新对齐——否则平滑会变成越用越卡；一次定时器最多放 3 帧，
  否则突发会把队列一口气刷空，等于没平滑。切回低延迟时只画最新那一帧。
- 只解 H.264（Annex-B）。codec 字符串从关键帧里第一段 SPS 的前三个字节拼出来，
  H.265/AV1 只提示不支持。
- 光标分两条消息：`Cursor`（可见性 + 当前形状引用，控制通道）与 `CursorImage`
  （形状像素，大块通道）。可见性在协议里是三态，不能压成布尔：
  - `shown`（1）：被控端不画光标，用本地光标；
  - `inFrame`（2）：被控端已经把光标画进画面，藏掉本地光标，**但照常发绝对坐标**
    （协议明确如此，误当成"隐藏"会让指针不动）；
  - `hidden`（0）：藏掉本地光标，改发 `MouseDelta`。
- `CursorImage`（变体 10）走大块通道：`[10,[[槽位,代际],[宽,高,热点x,热点y,rgba]]]`，
  `rgba` 是宽×高×4 字节的 RGBA8（非预乘），不是 PNG。浏览器把它转成 data URL，
  按槽位（0–31）缓存，**只接受代际更大的**（图像常比 `Cursor` 的引用先到，乱序也靠这个挡）。
  `Cursor` 里的 `{slot,generation}` 指定当前该显示哪个；`slot=-1` 表示没有形状，退回系统箭头。
  形状像素按画布的显示缩放比缩放，热点同比折算；桌面与触屏的指针共用这套自绘 img
  （触屏原先固定显示箭头，现在也用远端形状）。没有形状时桌面仍用系统默认箭头。
- 键鼠走 `ControllerMsg::Input`（控制通道上密封）：鼠标是归一化坐标（0..1，相对
  第 0 路画面），按键与滚轮按浏览器事件翻译。一批事件攒一帧发出，`t` 与控制数据报
  的 `Ping` 用同一个时钟（被控端按到达间隔判断是否过时，两边的绝对时钟不用对齐）。
  点击、滚轮、按键**立即发**，不等 `requestAnimationFrame`；只有鼠标移动按帧合并，
  并按 `getCoalescedEvents()` 把一帧内被合并掉的中间位置补上（详见下面输入一节）。
- 键盘分两条路，不重叠，由悬浮面板里的「文本 / 物理键」切换（记在 localStorage）：
  - **文本模式**（默认）：带 Ctrl/Alt/Meta 的组合、F1–F24、Escape、Tab、Enter、
    Backspace、Delete、方向键、Home/End/PageUp/PageDown、修饰键本身走
    `InputEvent::Key`；可打印字符不拦默认行为，交给一个 1×1 的隐藏 `textarea`，
    `input`（`isComposing` 为假时）与 `compositionend` 兜底把上屏的文本作为
    `InputEvent::Text` 发出去。中文、日文、emoji 都走这条，被控端按 Unicode 注入。
  - **物理键模式**：所有键（含字母数字）都按 `KeyboardEvent.code` 走
    `InputEvent::Key`，给读扫描码的程序用；中文与输入法组字一律不发送。切模式时
    先 `ReleaseAll`，并清掉输入代理里没上屏的内容。
  - 抬起时按"按下时发过没有"（`heldKeys`）决定，不看此刻的修饰键状态，否则
    Ctrl+A 的 `A` 抬起会漏发，被控端卡住这个键。
- 隐藏 `textarea` 只在文本模式、且用鼠标按下时才移到指针处并聚焦，输入法候选框
  跟着走；手指点画面不聚焦它，免得手机弹软键盘。切到物理键模式或触摸模式后，
  pointerdown 显式聚焦 canvas —— 事件被 `preventDefault` 了，焦点不会自己过去。
- **手机/平板的软键盘由面板里的「键盘」按钮负责**：触屏上没有手势时聚焦隐藏输入框，
  安卓会「聚焦了但不弹键盘」，焦点还留在输入框上，之后反而更难弹出来，所以触屏
  一律不自动聚焦。要打字时点「键盘」，它在 click 手势内同步 `focus()`。
  - 已经聚焦时不能直接 return：安卓（和部分平板）用软键盘的返回键收起键盘只关键盘，
  焦点仍在输入框，浏览器认为「焦点没变」不会再次弹出 —— 这是「有时候点了没反应」
  的根因。所以先 `blur()` 再 `focus()`，浏览器才当成一次新聚焦；有
  `navigator.virtualKeyboard.show()` 的（Chrome 安卓）再补一刀。
  - 键盘弹着时点画面不会把焦点抢回 canvas（否则正在打的字会被打断）；键盘是否开着
  以 `visualViewport` 的高度差判断（安卓用返回键收键盘不触发 `blur`）。
- **触摸**（面板里的「指针 / 触摸」切换）：`HostHello.touch`（字段 7）为真时才可选，
  否则按钮禁用并在面板里说明。按 `pointerId` 跟踪最多 10 个点，发
  `InputEvent::Touch`（变体 7，字段 `id / phase / x / y`，phase 为
  down=0 / move=1 / up=2 / cancel=3），坐标同 `MouseMove`；失焦、切模式、断开时
  给未抬起的点补 `cancel`。黄金字节 `82018205818207840201fa3f000000fa3e800000`
  由 v0.4.0 的 minicbor derive 生成。
- **触屏的「指针」模式是一块触控板**（与普通模式同款交互，只在触屏生效；鼠标仍走
  绝对坐标）：手指相对位移移动一个自绘箭头（虚拟指针初始在画面中心，位移按 1.5 倍
  屏幕像素换算），单击把虚拟指针位置同步过去再按左键，长按 520ms 出右键，双击后按住
  可拖拽（按下推迟到 560ms 的双击窗口之外，划过抖动阈值则立即按下），双指上下滑动
  按 60 CSS 像素一格折算成 `InputEvent::wheel`。被控端把光标藏起来时
  （`CursorVisibility=0`）改发 `MouseDelta`，与鼠标路径一致。切模式、失焦、断开时
  释放按住的键并清掉手势定时器。
- 顶栏已取消：应用顶部的状态条（品牌、主机/管理导航、用户名与「改密码 / 退出」）
  在性能模式路由下不再渲染，画面吃满整个视口（`100dvh`）。主机、安全码、读数、
  返回、断开，以及导航与账号入口全部收进可拖动的悬浮面板（与普通模式同一套交互），
  面板开合点按钮或面板外；按钮位置单独存 `deskgw.perfFabPos`，不影响 RDP 模式。
- **全屏**：面板里的「全屏」先请求元素全屏（`requestFullscreen`，老 Safari 试
  `webkitRequestFullscreen`）；浏览器不支持或拒绝时退成「沉浸模式」——页面
  `position: fixed; inset: 0` 铺满可视区，并留一个贴顶的「退出全屏」。
  iOS Safari 至今没实现元素全屏，真全屏得「添加到主屏幕」后从 PWA 打开（会提示）。
- **剪贴板走大块通道（通道 1）**：两个方向各一条常驻流，密钥 `bulk_send` /
  `bulk_recv`，计数都从 0 开始，帧还是「u32 长度前缀 + 密封单元」。
  - 下行：被控端剪贴板变了发 `HostMsg::Clipboard`（`[8, ["文本"]]`），浏览器
    直接 `navigator.clipboard.writeText`。写失败（页面没焦点、权限没给）就攒在
    `pendingRemote` 里，等下一次 `pointerdown` 这个用户手势再补一次。
  - 上行：在 **window** 上监听 `paste`，拿到纯文本后 `preventDefault`（否则会
    当成一次 `Text` 输入又发一遍），把原文用 `ControllerMsg::Clipboard`
    （`[7, ["文本"]]`）推过去，**等它真的写进 WebSocket 之后**再补一对 `KeyV`
    down/up —— 剪贴板走大块流、按键走控制流，两条流之间没有先后保证，直接连着
    发偶尔会粘到被控端的旧剪贴板。
  - `paste` 只有焦点在可编辑元素上才派发。物理键模式（和触屏）焦点在 canvas 上，
    浏览器根本不会派发这个事件，所以 Ctrl/Cmd+V 由 keydown 自己拦：目标是可编辑
    元素时留给 `paste`，否则 `preventDefault` 后调 `navigator.clipboard.readText()`
    （keydown 是用户手势，HTTPS 下可用）；权限被拒会明确提示，不再「按了没反应」。
  - 只做文本：图片、文件不碰（文件剪贴板不在范围内）。单条上限 2 MiB：网关的
    WebSocket 读限制按最大上行消息算（`maxBulkMsg + 转发头 + 长度前缀`），
    浏览器侧按 UTF-8 字节截到约 1.5 MB 并提示（汉字 3 字节，按字符数限会超）。
  - 不会来回弹：下行内容只是写进本地剪贴板，不触发 `copy`；去重只看「1.5 秒内
    内容相同」，按内容永久去重会让本地改过之后再复制同样内容永远同步不过来。
- 页面失焦、标签页隐藏、主动断开时先发 `ReleaseAll`，避免被控端留下按住的键。
  关闭连接时先让 Worker 把上行队列发完（最多等 300 ms）再 `terminate`：
  加密与封包是异步链，立刻杀掉 Worker 会让这一批松开事件一次也发不出去。
- **输入的时间戳在 Worker 里取**：协议要求 `Input.t` 与 `Ping.t` 同一个时钟，
  而 Ping 用的是 Worker 的 `performance.now()`。主线程是另一个 realm，时间原点
  不同，之前用主线程的 `performance.now()` 会让输入看起来早/晚到几秒。
- **点击、滚轮、按键立即发，只有鼠标移动按帧合并**：攒到 `requestAnimationFrame`
  等于给每个离散事件白加最多 16.7ms 的等待（刷新率低时更多），点一下要等一帧
  才动，手感上就是「拖」。移动是连续量，一帧发一次不会看出差别；但被合并掉的
  中间位置要从 `getCoalescedEvents()` 里补出来，否则快速拖动在远端是折线。
- **硬解探测只用来给建议**：`isConfigSupported({hardwareAcceleration:'prefer-hardware'})`
  返回 true 只代表这个配置能开（Chrome 上是提示，不保证真用硬解），所以只有
  「连偏硬件的配置都不支持」才当成确定的软解结论；其余靠运行中判据（fps < 15
  且解码延迟 ≥ 60ms 持续 5 秒）提示切到「流畅」档。面板上给一行字，不自动降档：
  用户可能正看着静态文档，自动降画质更让人困惑。
- 被控端把光标藏起来（`visibility: 0`，游戏）时只发相对位移，画布点击会请求
  Pointer Lock；否则鼠标顶到窗口边缘就转不动视角。
- 验证鼠标**不能靠画面帧差**：`shown` 时光标由控制端本地画，画面里没有指针，
  被控端也不会因为指针移动而重编码。要看效果（右键菜单、开始菜单、悬停高亮）。

实测（2026-11-27，本机，Chrome 稳定版）：

| 项 | 结果 |
| --- | --- |
| 控制通道 | Hello 解出主机名、系统、`0.4.0`、显示器、编码器 |
| 画面 | 1920×1080，30–31 fps，静态桌面 0.4–0.8 Mbps，RTT 1–12 ms |
| 连续 8 秒 | 无解码错误、无丢帧、会话不中断 |
| 安全码 | 每次会话与网关日志逐字一致 |
| 键盘输入 | `Win+R` 在被控端弹出「运行」对话框 |
| 鼠标单击 | 点任务栏开始按钮，被控端弹出开始菜单 |
| 鼠标右键 | 桌面空白处右键，菜单出现在指针所在位置（归一化坐标映射正确） |
| 光标可见性 | 被控端回 `cursor {visibility: 1}`，画面内无指针，本地光标跟随 |
| 英文文本 | 记事本里打出 `直接插入中文ABC组字上屏 xyz`（`Text` 逐段上屏，与 `Key` 混排） |
| 中文文本 | 输入法组字上屏、直接插入中文都进记事本（被控端按 Unicode 注入） |
| 剪贴板下行 | 被控端记事本里复制 `远端复制ABC-123`，浏览器 `navigator.clipboard.readText()` 读回一致 |
| 剪贴板上行 | 浏览器 `clipboard.writeText` 后按 Ctrl+V，被控端记事本粘出第二行 `浏览器推过来的xyz789`（截图确认） |
| 悬浮面板 | 桌面点击展开、拖动改位并写入 `deskgw.perfFabPos`、面板外点击收起；顶栏已移除 |
| 手机触摸 | 390×664 触摸模拟：面板在屏内可点，点画布后焦点在 canvas，不会弹软键盘 |
| 触屏指针手势 | 自绘箭头可见；单击发 `move+button0`，长按 520ms 在被控端弹出右键菜单（截图确认），双指滑动发 4 次 `wheel:50`，双击拖拽发出 `down→move→up` |
| 物理键模式 | 记事本里打出 `PHYS-ABC`（全部走 `Key`）；同模式下 `中文不应上屏` 一个字都没进 |
| 文本模式 | 切回后 `中文TEXT` 正常上屏（见截图 `keymode-text.png`） |
| 画质档位 | 面板三档切换后发 `Settings`，黄金字节与 v0.4.0 的 `QualitySettings` 逐字节一致（离线） |
| Report | 每 500ms 的数据报，`frames/stalled` 黄金字节对齐 v0.4.0（离线） |
| 光标形状 | `CursorImage` 的 RGBA 解出、缓存与 `Cursor` 引用匹配（离线黄金字节） |

离线核对（`.perf/tests/perf.test.mjs`）覆盖：Go 生成的密封单元能在浏览器侧解开、
再封回去字节一致；`v10.rs` 的 CBOR 黄金字节；媒体包头与 SPS。测试入口：

```
cd .perf/tests
../deskgw/web/node_modules/.bin/esbuild perf.test.mjs --bundle --format=esm --platform=node --outfile=out.mjs
node out.mjs
```

## 已知限制

- **系统对话框不认 Unicode 注入**：「运行」（Win+R）这类用 ANSI `WM_CHAR` 的老对话框
  收不到 `Text`，中文进不去（英文正常）。记事本、浏览器、Office 这些正常的编辑框没问题。
- **文本模式下读扫描码的程序拿不到物理键**：可打印字符走 `Text`，游戏（WASD）这类程序
  需要在面板里切到「物理键」模式（已做，切换会记住）。
- **形状变化未逐帧核对**：`CursorImage` 的解析、缓存与引用匹配有离线黄金字节，
  但不同程序的 I 型/忙碌形状在真机上的观感（尤其热点与缩放）还需要逐一看。
- **剪贴板只传文本**：图片、文件不传（文件剪贴板不在范围内）。下行写本地剪贴板
  需要页面有焦点，没焦点时先攒着，下一次点击补写。
- **粘贴靠被控端自己按 Ctrl+V**：浏览器把文本推过去，再补一对 `KeyV`。被控端
  当前焦点在游戏之类不认 `WM_PASTE` 的窗口里就粘不进去（键是按下去了）。
- **触摸开关受被控端限制**：Windows 被控端的 `HostHello.touch=false`，面板里的
  「触摸」禁用；手机仍能用「指针」模式，它有触控板手势（相对移动、单击、长按右键、
  双击拖拽、双指滚动），已真机验证。原生 Touch 注入效果验不了（离线有黄金字节）。
- **物理键模式下不发输入法内容**：软键盘打出来的字走的是 `Text`，物理键模式一律丢掉，
  所以面板里的「键盘」在物理键模式下只弹提示。要打中文先切回文本模式（接蓝牙键盘
  再切物理键模式，两者不冲突）。
- **多显示器要重连才能换屏**：`StreamView` 只在 `ControllerIntro` 里给一次，协议没有
  运行中切换的消息，面板里点「屏 N」是重连一次会话。
- **UAC 授权框、锁屏、登录界面只有系统服务安装才看得到**：这几块界面在 Windows 的
  安全桌面（`Winlogon`）上，只有以 SYSTEM 身份跑的服务才打得开（被控端
  `host/desktop.rs` 的自述，AIRHAND 的 `limitations` 里也写了）。按「为所有用户安装」
  的服务版能跟随桌面切换；「仅为我安装」/便携版是登录用户身份，采集线程切不过去，
  UAC 期间控制端是黑屏，关掉 UAC 回到 `Default` 桌面后画面自动恢复（不报错、不断线，
  所以也没有提示）。要换安装方式：先卸载，再以管理员身份运行安装程序选
  「为所有用户安装」；装好后 `sc query Airhand` 能看到服务。同一台机器用 RDP 模式
  看 UAC 不受这条限制（RDP 的画面由 Windows 自己渲染）。
- **解锁 / 切桌面后会话会断一次**：被控端在桌面切换（锁屏 → 登录 → 桌面）时重建
  自己的信号连接，网关这边就是一次「控制通道断开」，和网络故障看起来一样。控制端
  把这类结束（`控制通道断开` / `写入被控端失败` / WebSocket 非正常关闭）当作链路
  中断，自动重连最多 3 次（首次 700ms，之后 1.5s、4.5s）；被控端明确结束会话
  （踢人、换控制码）不重连，重连也会被拒。
- **Windows 7 / Server 2008 R2 连不上**：wasm 侧用的是 rustls，只支持 TLS 1.2/1.3 的
  ECDHE + AEAD 套件；那两套系统只提供了 CBC / RSA 密钥交换的套件，握手直接失败。
  要支持得换 OpenSSL 后端，wasm 里不现实。界面上会给出这条提示，不再只报「连接失败」。
- **网关丢帧必须配上 `ControllerDatagram::Lost`**：路由器是搬密文的中间人，不参与
  确认；被控端按「每一帧都会被确认」推进在途窗口（`flow.pending`）。网关丢掉的帧
  永远不会被确认，窗口会被占满、编码器停摆——表现是画面冻住、几十秒后被控端判失联
  并断开（于是控制端不断重连）。所以控制端收到 `streamDrop` 标记、或确认「该来的那
  一帧不在、后面却到了」时，要发 `[3, [decoded, stream?]]`（`Lost`，带它手里最后一帧
  的序号）。被控端据此作废在途帧、从那个参考帧重新编，控制端随后把收到的第一帧当作
  新起点接着解（0.3.44 起实现，0.3.45 收紧了触发条件）。

  两个坑：一是有 `expected` 那一帧还在队列里时**不能**报 Lost（批量到达时总成立，
  原来每 400ms 让被控端作废一次在途窗口，编码器一直在重编，下行几乎不出帧）；二是
  `decoded = 0`（还没解出过任何帧）时不要报，没有参考点，只能求关键帧。
- **缺口要等一会儿再判定**（0.3.47 起）：视频帧各走一条 QUIC 单向流，后一帧先收齐
  是常态（大关键帧要几十个分块，后面的 P 帧早到了）。一看到「后面的到了、前面的还
  没到」就报 Lost，会在完全没丢帧的链路上每秒误报一次——被控端不停作废在途窗口、
  重编，控制端要么花屏要么等关键帧。实测一次会话下行 117 MB、网关丢 0 帧，看板上
  仍然是持续马赛克，就是这条误报。现在等 300ms 才算缺口；缺口里已经有后续关键帧就
  直接跳过去，既不去报 Lost，也不等那几帧。
- **报过 Lost 之后不要接着解增量帧**（0.3.46 起）：被控端收到 Lost 后优先用「长期
  参考帧」补一帧增量帧——那个参考帧浏览器早就从 DPB 里挤掉了，硬解就是满屏马赛克，
  而且会一直花到下一个关键帧。Lost 只用来放开设控端在途窗口，画面一律等关键帧
  （`needKey`），关键帧是 IDR，自己会重置参考链。
- **关键帧请求可能被忽略，要升级**：被控端的判定是「你要的那一帧之后我已经发过关键帧
  → 不再编」。首帧在 Worker 就绪前被丢、或关键帧被网关丢掉之后，它会一直认为那一帧
  在路上，后续请求全部无效，控制端只能干等自然关键帧——表现是「进去等好几秒才出画面」。
  所以第一次带真实 `after`，700ms 还没等到就把 `after` 报大（远大于它已发送的位置），
  逼它重编；同时在 `needKey` 期间每秒催一次。

## WebTransport 诊断端点（0.3.51 起，只做验证）

面板里的「测试 WebTransport」连的不是数据面，而是一个只回显字节的端点。目的是在真正
把浏览器侧从 `wss`（TCP）换成 QUIC 之前，先确认三件事：这张证书浏览器认不认、UDP 通
不通、引擎实现的 draft 版本和 `webtransport-go` 对不对得上。这三条里任何一条不成立，
主链路就不该动。

- **单独一个 UDP 端口（默认 4434）**：浏览器侧 WebTransport 走 HTTP/3（ALPN `h3`），
  而被控端连的是 `airhand/1`。两条协议的 QUIC 配置要求不同（WT 要求
  `EnableStreamResetPartialDelivery` 与 `RequireStreamCreditRelease`，这两项会改变流的
  信用规则）。混在一个监听上，为了验证一个端点就得把被控端那条链路的语义一起改，
  风险不成比例。端口由 UCI 的 `perf_wt_listen` 控制，设成空串即关闭。
- **证书是单独一张、13 天有效期**：浏览器要求 `serverCertificateHashes` 用的证书
  「当下有效、有效期不超过 14 天、且是 ECDSA」。被控端固定指纹的那张 `perf.crt` 是十年
  期、指纹写在每台被控端的 `config.toml` 里，两者不能合并。新证书在数据目录下叫
  `perf_wt.crt` / `perf_wt.key`，网关每小时检查一次，到期前 3 天自动换新；前端每次连接
  前从 `/api/perf/wt-hashes` 现取哈希，所以换证对用户透明。
- **前端怎么连**：`new WebTransport("https://<主机>:<端口>/perf/wt-echo",
  {serverCertificateHashes:[{algorithm:"sha-256", value: <哈希字节>}]})`。注意端口要显式
  写出来（和页面的 8443 不是一个端口），`CheckOrigin` 在这个端点上放行所有来源——它只
  回显请求方自己发的字节，不读任何本地状态。
- **结果怎么读**：先看 `ready` 是否在 8 秒内完成（证书被拒、UDP 被封、draft 不匹配都会
  卡在这里），再看 5 个数据报的往返（WebTransport 里最要紧的一条路：Ping/Ack/Lost 都走
  不可靠通道），最后是双向流回显。数据报通了、流不通，说明能不切片地传实时数据但不能
  跑「每帧一条流」的模型。
