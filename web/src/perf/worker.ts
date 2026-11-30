// 性能模式控制端的内核，跑在 Worker 里：解密、解析控制消息、解码 H.264。
//
// 主线程只做三件事：把 WebSocket 的二进制帧转进来、把这里产出的上行帧发出去、
// 把 VideoFrame 画到画布上。密钥只在 Worker 里，被控端与浏览器之间的端到端
// 加密到此为止，网关始终只见到密文。

import { avcCodecString, importKeyBundle, openSealed, parseMediaHeader, sealUnit } from './wire'
import type { SessionKeys } from './wire'
import { decodeHostDatagram, decodeHostMsg, encodeAck, encodeClipboard, encodeEcho, encodeInput, encodeLost, encodePing, encodeReport, encodeRequestKeyframe, encodeSettings } from './messages'
import type { InputEvent, QualitySettings } from './messages'

const VD = (self as any).VideoDecoder
const post = (msg: any, transfer?: Transferable[]) => (self as any).postMessage(msg, transfer || [])

let keys: SessionKeys | null = null
let ctrlBuf = new Uint8Array(0)
let ctrlChain: Promise<void> = Promise.resolve()
// 大块通道也是一条常驻流、连续的帧，必须按顺序解开（计数一个接一个）。
let bulkBuf = new Uint8Array(0)
let bulkSeq = -1
let bulkChain: Promise<void> = Promise.resolve()
let upChain: Promise<void> = Promise.resolve()
let pingTimer: number | undefined
let reportTimer: number | undefined
let stopped = false

// 下行流的组装：每帧画面一条流（seq 由网关分配），控制通道固定 seq 0 常驻。
interface StreamBuf {
  parts: Uint8Array[]
  size: number
  arrived: number
}
const streams = new Map<number, StreamBuf>()

interface Waiting {
  seq: number
  key: boolean
  ts: number
  /** 这一帧收齐的本地时刻（nowUs）。用来判断它是不是已经在队列里等太久。 */
  arrived: number
  data: Uint8Array
}

interface DecoderState {
  decoder: any
  expected: number | null
  pending: Map<number, Waiting>
  lastSeq: number
  /** 第几路画面（与帧头里的 stream 一致），报 Lost 时要带上。 */
  stream: number
  width: number
  height: number
  codec: string
  /** 最近一次交给解码器的时刻，用 output 回调估计解码延迟。 */
  submitAt: number
  /**
   * 参考链已经断了（丢帧、报过 Lost、解码器报错），只能从下一个关键帧重来。
   *
   * 曾经这里还有一个 resync：报过 Lost 就把收到的下一帧直接当新起点解。但
   * 被控端收到 Lost 后可能只参考一个「长期参考帧」重新编增量帧，而浏览器的
   * 解码器早就把那个参考帧从 DPB 里挤掉了——硬解的结果就是持续马赛克。这
   * 条路径已经去掉：Lost 只用来放开被控端的在途窗口，画面一律等关键帧。
   */
  needKey: boolean
  /** 最近一次要关键帧的时刻，用来在请求被忽略时升级成强制请求。 */
  askedKeyAt: number
  /** 观察到「该来的那帧没来、后面的却到了」的起始时刻；0 表示没有缺口。 */
  gapSince: number
  /** 最近一次成功提交解码的时刻，tick 用它判断画面是不是卡住了。 */
  progressAt: number
}
const decoders = new Map<number, DecoderState>()

const stats = { frames: 0, bytes: 0, dropped: 0, decodeErrors: 0, rtt: 0, decQueue: 0, decodeLag: 0 }
let lastAck = new Map<number, { seq: number; arrived: number }>()

// 解码器积压超过这个数就不再喂新帧：解不过来还继续塞，只会让每一帧都比
// 真实时间晚得更多，而画面看起来「一直慢半拍」。
//
// 取 12 而不是 3：软解、手机、以及刚从一段积压里恢复时，队列瞬时到 4-6 是
// 常态，阈值 3 会不停触发「清空 + 请求关键帧」；而关键帧最大，最容易被网关
// 判成超限丢掉，于是浏览器永远等不到可解的帧——画面黑着，最后掉线。
const MAX_DECODE_QUEUE = 12

/**
 * 缺口要等这么久才认定（微秒）。
 *
 * 视频帧各走一条 QUIC 单向流，后一帧先到完完全正常：一条大关键帧要几十个
 * 分块，期间后面的 P 帧早就到了。300ms 足够覆盖同城 4G 的乱序窗口；等不到
 * 才说明真丢了。
 */
const GAP_WAIT_US = 300_000
/** 缺口里没有可用关键帧时，再等这么久才报 Lost（放开被控端的在途窗口）。 */
const GAP_LOST_US = 900_000
// 一帧在待解码队列里躺超过这个时长才认为「解出来也是过去式」。
//
// 400ms 对慢链路太苛刻：网关一旦多排了半秒，每帧都被判过期、每帧都跳关键帧，
// 等于自己把画面彻底锁死。1.5 秒仍然不够：慢链路上一个大关键帧从首块到收齐
// 就可能超过 1.5 秒，于是关键帧永远被判过期、永远在等下一个——表现就是
// 「一直黑着，过一会儿才出来」。3 秒只放过真正积压的情况。
const STALE_FRAME_US = 3_000_000

// 每 500ms 向被控端报一次各路画面的收帧情况，驱动它调码率。上游 pack 之间
// 隔 15ms 且有更晚的包越过就算「卡住」（等重传）；浏览器侧看不到 QUIC 重传，
// 用「一帧从首包到收齐超过 15ms」近似，指标只作提示，不影响解码。
const REPORT_EVERY_MS = 500
const STALL_US = 15_000
const reportStats = new Map<number, { frames: number; stalled: number }>()

const nowUs = () => Math.round(performance.now() * 1000)

function concat(parts: Uint8Array[], total = 0): Uint8Array {
  const size = total || parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(size)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

self.onmessage = (ev: MessageEvent) => {
  const m = ev.data
  if (!m || typeof m !== 'object') return
  if (m.type === 'start') void start(m)
  else if (m.type === 'frame') onBinary(new Uint8Array(m.data as ArrayBuffer))
  // 输入的时间戳在这里取：协议要求它与 Ping 用同一个时钟，而 Ping 用的是
  // Worker 里的 performance.now()。主线程是另一个 realm，时间原点不同。
  else if (m.type === 'input') sendControl(encodeInput(nowUs(), m.events as InputEvent[]))
  else if (m.type === 'settings') applyQuality(m.quality as QualitySettings)
  else if (m.type === 'smooth') setSmooth(!!m.on)
  else if (m.type === 'clipboard') {
    const text = String(m.text || '')
    void sendBulk(encodeClipboard(text)).then(() => {
      // 告诉主线程这块文本已经交给 WebSocket，它才会补 Ctrl+V。
      if (m.ack) post({ type: 'clipboard-sent', id: m.ack })
    })
  } else if (m.type === 'flush') {
    // 主线程要关连接了：把队列里剩下的上行帧发完（含 releaseAll），并停掉
    // 定时器，但不要置 stopped —— 否则链上的帧会被直接丢掉。
    flush()
  } else if (m.type === 'stop') stop()
}

/**
 * flush 等上行链跑完再回报。加密与封包都是异步的，主线程如果直接 terminate，
 * 退出时那一批「松开按键」永远发不出去。
 */
function flush() {
  if (pingTimer !== undefined) (self as any).clearInterval(pingTimer)
  if (reportTimer !== undefined) (self as any).clearInterval(reportTimer)
  pingTimer = undefined
  reportTimer = undefined
  const p = upChain.catch(() => {})
  p.then(() => post({ type: 'flushed' }))
}

async function start(m: any) {
  try {
    keys = await importKeyBundle(m.keys)
  } catch (e) {
    post({ type: 'fatal', message: '会话密钥无法使用：' + String(e) })
    return
  }
  // 主线程把画布的所有权转过来了：解码后直接在这里画，主线程不再参与。
  if (m.canvas) {
    out = m.canvas as OffscreenCanvas
    try {
      octx = out.getContext('2d', { alpha: false, desynchronized: true } as any)
    } catch {
      octx = null
    }
  }
  post({ type: 'ready', drawing: !!octx })
  lastStats = { frames: 0, bytes: 0, dropped: 0, at: performance.now() }
  pingTimer = (self as any).setInterval(tick, 1000)
  reportTimer = (self as any).setInterval(reportTick, REPORT_EVERY_MS)
  // 一就绪就要关键帧，别等 hello：hello 走控制通道，可能比这一路画面先处理，
  // 那时被控端还没建好这一路的发送管线，请求会被直接丢掉。
  askKeyframe(true)
}

function stop() {
  stopped = true
  if (pingTimer !== undefined) (self as any).clearInterval(pingTimer)
  if (reportTimer !== undefined) (self as any).clearInterval(reportTimer)
  if (outTimer !== undefined) (self as any).clearInterval(outTimer)
  outTimer = undefined
  // 队列里没放的帧要显式关：VideoFrame 不 close 会一直占着显存。
  for (const f of outQ) {
    try {
      f.close()
    } catch {
      /* 已经关了 */
    }
  }
  outQ = []
  for (const st of decoders.values()) {
    try {
      st.decoder?.close()
    } catch {
      /* 已经关了 */
    }
  }
  decoders.clear()
  streams.clear()
}

// ---- 下行帧 ---------------------------------------------------------------

function onBinary(u8: Uint8Array) {
  if (!keys || stopped || u8.length < 2) return
  stats.bytes += u8.length
  switch (u8[0]) {
    case 0x01:
      onDownStream(u8)
      break
    case 0x02:
      void onDatagram(u8.subarray(2))
      break
  }
}

function onDownStream(u8: Uint8Array) {
  if (u8.length < 7) return
  const lane = u8[1]
  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength)
  const seq = view.getUint32(2, true)
  const flags = u8[6]
  const data = u8.subarray(7)

  if (lane === 0) {
    // 控制通道：一条常驻流，里面是连续的长度前缀帧。
    ctrlBuf = concat([ctrlBuf, data], ctrlBuf.length + data.length)
    for (;;) {
      if (ctrlBuf.length < 4) break
      const n = new DataView(ctrlBuf.buffer, ctrlBuf.byteOffset, 4).getUint32(0, true)
      if (n === 0 || ctrlBuf.length < 4 + n) break
      const unit = ctrlBuf.slice(4, 4 + n)
      ctrlBuf = ctrlBuf.slice(4 + n)
      ctrlChain = ctrlChain.then(() => handleControl(unit))
    }
    return
  }
  if (lane === 1) {
    // 大块通道：剪贴板、光标图像。同样按长度前缀切，但共用一条流。
    if (bulkSeq !== seq) {
      bulkSeq = seq
      bulkBuf = new Uint8Array(0)
    }
    bulkBuf = concat([bulkBuf, data], bulkBuf.length + data.length)
    for (;;) {
      if (bulkBuf.length < 4) break
      const n = new DataView(bulkBuf.buffer, bulkBuf.byteOffset, 4).getUint32(0, true)
      if (n === 0 || bulkBuf.length < 4 + n) break
      const unit = bulkBuf.slice(4, 4 + n)
      bulkBuf = bulkBuf.slice(4 + n)
      bulkChain = bulkChain.then(() => handleBulk(unit))
    }
    return
  }
  if (lane < 2 || lane > 5) return

  let buf = streams.get(seq)
  if (!buf) {
    buf = { parts: [], size: 0, arrived: nowUs() }
    streams.set(seq, buf)
  }
  buf.parts.push(data)
  buf.size += data.length

  if (flags & 0x02) {
    // 网关整帧丢弃：清掉组装状态，并立刻要一个关键帧。
    //
    // 更要紧的是告诉被控端这一帧不用等了（Lost）：网关只是搬密文的中间人，
    // 被控端按「每一帧都会被确认」推进在途窗口，丢掉的帧永远不确认，窗口
    // 一填满编码器就停摆——画面冻住、几十秒后判失联。只请求关键帧不够：
    // 那只是让画面重新可解，在途窗口照样被这些帧占着。
    streams.delete(seq)
    stats.dropped++
    const stream = lane - 2
    // 这一帧也算「收到但卡住」：报告驱动被控端调码率，网关丢的帧在它那边
    // 看起来只是「发出去就没了」，不报它永远不会降码率。
    let r = reportStats.get(stream)
    if (!r) {
      r = { frames: 0, stalled: 0 }
      reportStats.set(stream, r)
    }
    r.frames++
    r.stalled++
    const st = decoders.get(stream)
    if (st) {
      // 这一帧确定没了（网关整帧丢掉）。不管 Lost 有没有真的发出去（它有
      // 1 秒节流），参考链都断了：清空等待队列，只等关键帧。以前这里靠
      // sendLost 的返回值决定，节流命中时就只是「请求关键帧」，而请求可能
      // 被被控端当成「关键帧已在路上」忽略——画面就停在半截的马赛克里。
      if (st.lastSeq) sendLost(st)
      st.pending.clear()
      st.expected = null
      st.needKey = true
    }
    askKeyframe()
    return
  }
  if (!(flags & 0x01)) {
    if (streams.size > 96) dropStaleStreams()
    return
  }
  streams.delete(seq)
  const whole = concat(buf.parts, buf.size)
  if (whole.length < 4) return
  const n = new DataView(whole.buffer, whole.byteOffset, 4).getUint32(0, true)
  if (4 + n > whole.length) return
  const stream = lane - 2
  // 收齐一帧就记一次；首包到收齐超过 15ms 算卡住（近似等重传）。
  let r = reportStats.get(stream)
  if (!r) {
    r = { frames: 0, stalled: 0 }
    reportStats.set(stream, r)
  }
  r.frames++
  if (nowUs() - buf.arrived >= STALL_US) r.stalled++
  void handleVideo(stream, whole.subarray(4, 4 + n), buf.arrived)
}

function dropStaleStreams() {
  const cut = nowUs() - 3_000_000
  for (const [seq, b] of streams) {
    if (b.arrived < cut) streams.delete(seq)
  }
}

async function handleBulk(unit: Uint8Array) {
  if (!keys) return
  let plain: Uint8Array
  try {
    plain = await openSealed(keys.bulkRecv, unit)
  } catch {
    // 大块通道乱序/丢帧：跳过这一条，别把整个会话废掉（剪贴板不是关键路径）。
    console.warn('[perf] 大块通道解密失败')
    return
  }
  const ev = decodeHostMsg(plain)
  // 大块通道上目前有剪贴板与光标形状两种消息，都交给主线程。
  if (ev && (ev.type === 'clipboard' || ev.type === 'cursorImage')) post({ type: 'event', event: ev })
}

async function handleControl(unit: Uint8Array) {
  if (!keys) return
  let plain: Uint8Array
  try {
    plain = await openSealed(keys.controlRecv, unit)
  } catch {
    // 计数必须一个接一个：解不开说明这条通道已经乱了，继续收也没意义。
    post({ type: 'fatal', message: '控制通道解密失败，会话已失效' })
    return
  }
  const ev = decodeHostMsg(plain)
  if (!ev) return
  if (ev.type === 'bye') {
    post({ type: 'event', event: ev })
    post({ type: 'ended', reason: byeText(ev.reason) })
    return
  }
  post({ type: 'event', event: ev })
  if (ev.type === 'hello') askKeyframe(true)
}

function byeText(reason: number): string {
  if (reason === 0) return '被控端的用户断开了所有控制端。'
  if (reason === 1) return '被控端更换了控制码，会话已结束。'
  return '被控端结束了会话。'
}

async function onDatagram(sealed: Uint8Array) {
  if (!keys) return
  let plain: Uint8Array
  try {
    plain = await openSealed(keys.datagramRecv, sealed)
  } catch {
    return
  }
  const dg = decodeHostDatagram(plain)
  if (!dg) return
  if (dg.type === 'probe') {
    sendDatagram(encodeEcho(dg.t))
  } else {
    const rtt = (nowUs() - dg.t) / 1000
    if (rtt >= 0 && rtt < 60_000) stats.rtt = Math.round(rtt)
  }
}

// ---- 画面输出：在 Worker 里画，可选的小抖动缓冲 ---------------------------

/**
 * 主线程转过所有权的画布。
 *
 * 拿不到（浏览器不支持 `transferControlToOffscreen`）就退回老路：把 VideoFrame
 * 转给主线程去画。两条路只差最后一笔，解码与背压完全一样。
 */
let out: OffscreenCanvas | null = null
let octx: any = null
let outW = 0
let outH = 0
let firstFrameSent = false

/**
 * 平滑模式（默认关，面板里的开关）。
 *
 * 关着的时候是「解出来就画」：延迟最低，但 WiFi/TCP 成批到帧时画面会一顿一顿。
 * 打开后按帧自带的采集时间匀速出，目标深度 2 帧左右（30fps 约 65ms、60fps
 * 约 33ms，夹在 30–80ms）。代价就是这些额外延迟，所以默认不开。
 */
let smooth = false
/** 出帧时刻 = frame.timestamp + clockBase + targetUs。 */
let clockBase = 0
let targetUs = 45_000
/** 上一帧的时间戳与平滑后的帧间隔，用来算目标深度。 */
let lastTs = 0
let frameGapUs = 33_000
let outQ: any[] = []
let outTimer: number | undefined

const SMOOTH_MIN_US = 30_000
const SMOOTH_MAX_US = 80_000
/**
 * 队列上限。到这儿还没放完说明帧到得比放得快（网络突发或时钟基准偏了）：
 * 丢掉旧的重新对齐，宁可掉几帧也别让延迟一路涨上去——那样平滑会变成越用越卡。
 */
const SMOOTH_DEPTH = 8
/** 一次定时器最多放几帧：不设上限时突发会把队列一口气刷空，等于没平滑。 */
const SMOOTH_BURST = 3

const clampUs = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v))

/** 画出来（或转给主线程）。两条路都在这儿收口，平滑与不平滑都走它。 */
function present(frame: any) {
  if (octx && out) {
    const w = frame.displayWidth || frame.codedWidth
    const h = frame.displayHeight || frame.codedHeight
    if (w && h && (w !== outW || h !== outH)) {
      out.width = w
      out.height = h
      outW = w
      outH = h
      // 主线程要靠它缩放自绘光标、显示分辨率。
      post({ type: 'frame-size', w, h })
    }
    try {
      octx.drawImage(frame, 0, 0)
    } catch (e) {
      console.warn('[perf] 画一帧失败', e)
    }
    frame.close()
  } else {
    post({ type: 'video', frame }, [frame])
  }
  if (!firstFrameSent) {
    firstFrameSent = true
    post({ type: 'first-frame' })
  }
}

/** 解码产出一帧：直接画，或按时间排进平滑队列。 */
function onDecoded(frame: any) {
  if (!smooth) {
    present(frame)
    return
  }
  const ts = frame.timestamp
  if (!clockBase) {
    // 第一帧当作「此刻该显示」：之后所有帧按采集间隔往后排。
    clockBase = nowUs() - ts - targetUs
  } else if (lastTs) {
    const gap = ts - lastTs
    // 只信合理范围：被控端改了帧率、或时间戳跳变时不跟着乱。
    if (gap > 0 && gap < 500_000) frameGapUs = Math.round(frameGapUs * 0.9 + gap * 0.1)
  }
  lastTs = ts
  targetUs = clampUs(2 * frameGapUs, SMOOTH_MIN_US, SMOOTH_MAX_US)
  outQ.push(frame)
  if (outQ.length > SMOOTH_DEPTH) {
    // 重锚：以最新这帧为准，把旧的全丢掉。画面会跳一下，但延迟回到目标值。
    while (outQ.length > 1) {
      const f = outQ.shift()
      try {
        f.close()
      } catch {
        /* 已经关了 */
      }
    }
    clockBase = nowUs() - ts - targetUs
    lastTs = 0
  }
}

function pump() {
  if (!smooth || !outQ.length) return
  const now = nowUs()
  for (let n = 0; n < SMOOTH_BURST && outQ.length; n++) {
    const head = outQ[0]
    if (head.timestamp + clockBase + targetUs > now) break
    outQ.shift()
    present(head)
  }
}

function setSmooth(on: boolean) {
  if (smooth === on) return
  smooth = on
  if (outTimer !== undefined) (self as any).clearInterval(outTimer)
  outTimer = undefined
  // 关掉时只要最新那一帧（其余丢掉）：用户切回低延迟要的是立刻看到现在，
  // 把队列里攒的旧帧一张张刷出去反而像卡了一下。
  if (!on && outQ.length) {
    const newest = outQ[outQ.length - 1]
    for (let i = 0; i < outQ.length - 1; i++) {
      try {
        outQ[i].close()
      } catch {
        /* 已经关了 */
      }
    }
    try {
      present(newest)
    } catch {
      /* 画不出来就丢 */
    }
  }
  outQ = []
  clockBase = 0
  lastTs = 0
  frameGapUs = 33_000
  targetUs = 45_000
  if (on) outTimer = (self as any).setInterval(pump, 4)
}

// ---- 画面 ----------------------------------------------------------------

async function handleVideo(stream: number, unit: Uint8Array, arrived: number) {
  if (!keys) return
  const key = keys.video[stream]
  if (!key) return
  let plain: Uint8Array
  try {
    plain = await openSealed(key, unit)
  } catch {
    return
  }
  const h = parseMediaHeader(plain)
  if (!h || h.kind !== 1) return

  // 收到就确认，被控端的发送窗口才往前走。
  sendAck(h.seq, arrived, h.stream)

  if (h.codec !== 0) {
    postOnce('codec', { type: 'event', event: { type: 'notice', text: '被控端用的是 H.265，这一版只会解 H.264。', recovered: false } })
    return
  }
  const st = decoderState(h.stream, h.width, h.height)
  if (st.pending.size >= 24) {
    // 缺的帧一直没补上：丢掉积压，等下一个关键帧重建。这里必须置 needKey，
    // 只清空并把 expected 置空的话，解码器还在、没有分支再设回来，画面就
    // 永久停住了。
    st.pending.clear()
    st.expected = null
    st.needKey = true
    st.gapSince = 0
    askKeyframe()
  }
  st.pending.set(h.seq, { seq: h.seq, key: h.key, ts: h.captureUs, arrived, data: plain.subarray(h.headerLen) })
  // 刚开始等（还没解出过帧）时用它作为看门狗的起点。
  if (!st.progressAt) st.progressAt = arrived
  drain(st)
}

const posted = new Set<string>()
function postOnce(tag: string, msg: any) {
  if (posted.has(tag)) return
  posted.add(tag)
  post(msg)
}

function decoderState(stream: number, width: number, height: number): DecoderState {
  let st = decoders.get(stream)
  if (!st) {
    st = {
      decoder: null, expected: null, pending: new Map(),
      lastSeq: 0, stream, width, height, codec: '', submitAt: 0, needKey: false,
      progressAt: 0, askedKeyAt: 0, gapSince: 0,
    }
    decoders.set(stream, st)
  }
  st.width = width
  st.height = height
  return st
}

function ensureDecoder(st: DecoderState, sample: Uint8Array): boolean {
  if (st.decoder) return true
  if (!VD) {
    postOnce('nocodecs', { type: 'fatal', message: '这个浏览器不支持 WebCodecs，无法解码画面。' })
    return false
  }
  const codec = avcCodecString(sample)
  if (!codec) return false
  const base = {
    codec,
    codedWidth: st.width || 1920,
    codedHeight: st.height || 1080,
    optimizeForLatency: true,
    avc: { format: 'annexb' },
  }
  probeDecode(base)
  let dec: any
  try {
    dec = new VD({
      output: (frame: any) => {
        stats.frames++
        // 从提交解码到拿到画面之间的间隔。顺序解码时这就是「积压了多少」
        // 的近似值，面板上能直接看出是这一侧跟不上还是链路慢。
        if (st.submitAt) {
          const lag = (nowUs() - st.submitAt) / 1000
          if (lag >= 0 && lag < 5000) {
            stats.decodeLag = Math.round(stats.decodeLag * 0.8 + lag * 0.2)
          }
        }
        onDecoded(frame)
      },
      error: (e: any) => onDecoderError(st, e),
    })
    // 先要硬件：Windows/安卓上有些机器默认会落到软解，给了提示才会挑硬解。
    // 它只是「偏好」，没有硬解时浏览器自己退回软件解码，不会因此失败；真失败
    // 了（个别驱动的硬解配置不认），下面用默认值再来一次。
    try {
      dec.configure({ ...base, hardwareAcceleration: 'prefer-hardware' })
    } catch {
      dec.configure(base)
    }
  } catch (e) {
    st.decoder = null
    postOnce('decode-config', { type: 'fatal', message: '解码器初始化失败：' + String(e) })
    return false
  }
  st.decoder = dec
  st.codec = codec
  return true
}

/**
 * 探测这路画面能不能硬件解码，结果报给面板。
 *
 * `isConfigSupported` 只能回答「这个配置能不能开」：`prefer-hardware` 是提示
 * 而不是保证，Chrome 在没硬解时照样返回 supported=true。所以只有
 * 「连偏硬件的配置都不支持」才是确定的软解结论，其余交给界面上的运行中判据
 * （fps 上不去 + 解码延迟上升）去提示。
 */
function probeDecode(base: Record<string, unknown>) {
  const anyVD = VD as any
  if (!anyVD || typeof anyVD.isConfigSupported !== 'function') return
  void anyVD.isConfigSupported({ ...base, hardwareAcceleration: 'prefer-hardware' })
    .then((hw: any) => {
      if (hw?.supported) {
        postOnce('decode-support', { type: 'decode-support', hardware: true, software: false })
        return
      }
      return anyVD.isConfigSupported({ ...base, hardwareAcceleration: 'prefer-software' })
        .then((sw: any) => postOnce('decode-support', {
          type: 'decode-support', hardware: false, software: !!sw?.supported,
        }))
    })
    .catch(() => {
      // 探测本身失败不影响解码，面板上没有结论就不显示。
    })
}

/** 关掉解码器，下一次 ensureDecoder 会按新的关键帧重新配。 */
function dropDecoder(st: DecoderState) {
  try {
    st.decoder?.close()
  } catch {
    /* 已经关了 */
  }
  st.decoder = null
  st.codec = ''
}

function onDecoderError(st: DecoderState, e: any) {
  stats.decodeErrors++
  console.warn('[perf] 解码器出错', e)
  dropDecoder(st)
  st.pending.clear()
  st.expected = null
  // 解码器重建必须从关键帧开始。
  st.needKey = true
  askKeyframe()
}

function drain(st: DecoderState) {
  // 解码端背压：这一侧跟不上时**只暂停喂帧**，不动等待队列。
  //
  // 原来这里会清空队列并把 expected 置成 null，但后面没有任何分支再把它设
  // 回来（解码器还在，走不到初始化那条路），于是画面永久停在最后一帧——这
  // 是 0.3.42 之后「卡住然后掉线」的直接原因。解码队列排空后自然接着喂。
  if (st.decoder && st.decoder.decodeQueueSize > MAX_DECODE_QUEUE) return

  // 参考链断过（丢帧风暴、关键帧没等到、解码器重建失败）：只能从下一个
  // 关键帧重来。中间帧硬喂进去只会花屏或直接报错。
  if (st.decoder && st.expected === null && !st.needKey) {
    // 兜底：起点被清掉却没人标记重建。宁可多等一个关键帧，也别让画面永久
    // 停在最后一帧——这是最容易被忽略、也最难从面板上看出来的一种卡死。
    st.needKey = true
  }
  if (st.needKey) {
    let key: Waiting | null = null
    for (const f of st.pending.values()) {
      if (f.key && (!key || f.seq < key.seq)) key = f
    }
    if (!key) {
      // 等关键帧期间攒太多就丢掉，别把内存吃满。
      if (st.pending.size > 48) st.pending.clear()
      // 被控端可能因为画面静止而不主动补关键帧，定时催一次（内部有 500ms 节流）。
      askKeyframe()
      return
    }
    for (const seq of [...st.pending.keys()]) {
      if (seq < key.seq) st.pending.delete(seq)
    }
    // 解码器还在就留着：关键帧是 IDR，自己会重置参考链，不必重建。重建要
    // 重新 configure、等一个刷新周期，正好是「点进去等半天才出画面」的来源。
    if (!st.decoder && !ensureDecoder(st, key.data)) {
      st.pending.clear()
      return
    }
    st.expected = key.seq
    st.needKey = false
    st.askedKeyAt = 0
  }

  if (!st.decoder) {
    let first: Waiting | null = null
    for (const f of st.pending.values()) {
      if (f.key && (!first || f.seq < first.seq)) first = f
    }
    if (!first) return
    if (!ensureDecoder(st, first.data)) {
      // 等不来可用的关键帧（不是 H.264），别一直攒着。
      st.pending.clear()
      return
    }
    st.expected = first.seq
    st.askedKeyAt = 0
  }

  // 缺口判定必须带等待：每一帧各占一条 QUIC 单向流，后一帧先收齐是常态
  // （1080p 的 P 帧比大关键帧先到完），一看到「后面的到了、前面的还没到」就
  // 报 Lost 等于每秒误报一次：被控端不停地作废在途窗口、重编，控制端要么花屏
  // 要么等关键帧，看起来就是「经常马赛克、一直不流畅」。真正的缺口要等一会
  // 儿才成立；而已经收到关键帧的缺口直接跳过去即可（关键帧自带参考链）。
  if (st.expected !== null) {
    let jump = -1
    let newer = false
    for (const f of st.pending.values()) {
      if (f.key && f.seq > st.expected + 3 && (jump < 0 || f.seq < jump)) jump = f.seq
      if (f.seq > st.expected) newer = true
    }
    if (!newer || st.pending.has(st.expected)) {
      st.gapSince = 0
    } else {
      const now = nowUs()
      if (!st.gapSince) st.gapSince = now
      const waited = now - st.gapSince
      if (waited > GAP_WAIT_US && jump >= 0) {
        // 缺的那几帧不等了：跳到后面的关键帧，迟到的帧由后续 ack 顺带释放。
        st.expected = jump
        st.gapSince = 0
      } else if (wait >= GAP_LOST_US && sendLost(st)) {
        return
      }
    }
  }

  while (st.expected !== null) {
    const f = st.pending.get(st.expected)
    if (!f) break
    st.pending.delete(f.seq)
    if (!st.decoder) break
    // 太晚的增量帧不发：解出来的画面已经是过去式，白白占住解码器，还会把
    // 后面的帧一起往后拖。关键帧例外——它是新的参考链起点，慢链路上一个大
    // 关键帧从首块到收齐本来就可能超过这个时长，丢掉它等于永远在黑屏里等
    // 下一个关键帧（而且请求还会被被控端当成「已在路上」忽略）。
    if (!f.key && f.arrived && nowUs() - f.arrived > STALE_FRAME_US) {
      st.pending.clear()
      st.expected = null
      st.needKey = true
      st.gapSince = 0
      askKeyframe()
      return
    }
    try {
      st.submitAt = nowUs()
      st.decoder.decode(new (self as any).EncodedVideoChunk({
        type: f.key ? 'key' : 'delta',
        timestamp: f.ts,
        data: f.data,
      }))
    } catch (e) {
      onDecoderError(st, e)
      return
    }
    st.lastSeq = f.seq
    st.progressAt = nowUs()
    st.expected++
  }
}

// ---- 上行 -----------------------------------------------------------------

function sendAck(seq: number, arrived: number, stream: number) {
  lastAck.set(stream, { seq, arrived })
  sendDatagram(encodeAck(seq, arrived, stream))
}

/**
 * 报 Lost：这一路从 lastSeq 之后都等不到了（网关丢帧、重传也没来）。
 *
 * 被控端收到后把在途的这些帧作废（释放窗口），并从我们手里这个参考帧重新
 * 编下一帧，所以这边要把等待队列清掉、标记「下一帧就是新起点」。按被控端
 * 的约定要重复报，它才敢确认我们是真等不到而不是还在路上；这里按时间节流，
 * 不跟着每一帧刷。
 */
const LOST_EVERY_US = 1_000_000
const lostAt = new Map<number, number>()

function sendLost(st: DecoderState): boolean {
  // lastSeq 为 0 表示还一帧都没解出来，没有可用的参考点：报 Lost 让被控端
  // 从 0 之后全部作废，代价极大却没有收益。这时只该求关键帧。
  if (!st.lastSeq) return false
  const now = nowUs()
  if (now - (lostAt.get(st.stream) || 0) < LOST_EVERY_US) return false
  lostAt.set(st.stream, now)
  st.pending.clear()
  st.expected = null
  st.gapSince = 0
  // 只放开在途窗口，不放宽解码条件：被控端可能用长期参考帧补一帧增量帧，
  // 而那个参考帧早就不在浏览器的 DPB 里，硬解就是满屏马赛克。等关键帧。
  st.needKey = true
  sendDatagram(encodeLost(st.lastSeq, st.stream))
  return true
}

function sendDatagram(plain: Uint8Array) {
  if (!keys) return
  void enqueue(async () => {
    if (!keys || stopped) return
    const sealed = await sealUnit(keys.datagramSend, keys.datagramSendCounter++, plain)
    const out = new Uint8Array(2 + sealed.length)
    out[0] = 0x12
    out[1] = 1
    out.set(sealed, 2)
    post({ type: 'uplink', data: out.buffer }, [out.buffer])
  })
}

// sendBulk 写大块通道：帧里只有长度前缀，网关负责写会话头、开流。
// 返回的 Promise 在这条帧真的交给主线程（并已 ws.send）之后才 resolve。
function sendBulk(plain: Uint8Array): Promise<void> {
  if (!keys) return Promise.resolve()
  return enqueue(async () => {
    if (!keys || stopped) return
    const sealed = await sealUnit(keys.bulkSend, keys.bulkSendCounter++, plain)
    const out = new Uint8Array(6 + sealed.length)
    out[0] = 0x11
    out[1] = 1
    new DataView(out.buffer).setUint32(2, sealed.length, true)
    out.set(sealed, 6)
    post({ type: 'uplink', data: out.buffer }, [out.buffer])
  })
}

function sendControl(plain: Uint8Array) {
  if (!keys) return
  void enqueue(async () => {
    if (!keys || stopped) return
    const sealed = await sealUnit(keys.controlSend, keys.sendCounter++, plain)
    const out = new Uint8Array(6 + sealed.length)
    out[0] = 0x11
    out[1] = 0
    new DataView(out.buffer).setUint32(2, sealed.length, true)
    out.set(sealed, 6)
    post({ type: 'uplink', data: out.buffer }, [out.buffer])
  })
}

/**
 * enqueue 串行化上行：控制通道的计数必须一个接一个，剪贴板与按键也要保持
 * 调用顺序。链上一次失败不能让它永久断掉，否则后面所有输入都发不出去。
 */
function enqueue(work: () => Promise<void>): Promise<void> {
  const p = upChain.then(work).catch((e) => {
    console.warn('[perf] 上行失败', e)
  })
  upChain = p
  return p
}

/** 同一路最多每 500ms 要一次关键帧。 */
const KEYFRAME_MIN_US = 500_000
/** 请求过这么久还没等到关键帧，就认为它当作「在路上」的那一帧其实丢了。 */
const KEYFRAME_FORCE_US = 700_000
/**
 * 强制重编时用的 `after`：被控端只算「你报的这帧之后我有没有发过关键帧」
 * （`sent - after > 0` 就不编），报一个比它任何发送序号都大的值就一定重编。
 * 取 2^31-1 而不是「lastSeq + 常数」：后者在长会话里会被真实序号追上。
 */
const KEYFRAME_FORCE_AFTER = 0x7fffffff

let askedAt = 0
function askKeyframe(force = false) {
  const now = nowUs()
  if (decoders.size === 0) {
    // 还没收到任何一帧，不知道是哪一路：先按第 0 路要。
    //
    // 被控端的判定是「你要的那一帧之后我已经发过关键帧 → 不再编」。首帧很
    // 可能在 Worker 就绪前就被丢掉（主线程那时还没把帧转过来），于是它认为
    // 关键帧已在路上、之后的请求全部忽略，我们只能干等自然关键帧——这就是
    // 「点进性能模式要等好几秒才出画面」。第二次起把 after 报大，逼它重编。
    if (!force && now - askedAt < KEYFRAME_MIN_US) return
    const after = askedAt > 0 && now - askedAt >= KEYFRAME_FORCE_US ? KEYFRAME_FORCE_AFTER : 0
    askedAt = now
    sendControl(encodeRequestKeyframe(after, 0))
    return
  }
  for (const st of decoders.values()) {
    if (!force && st.askedKeyAt && now - st.askedKeyAt < KEYFRAME_MIN_US) continue
    const escalate = st.askedKeyAt > 0 && now - st.askedKeyAt >= KEYFRAME_FORCE_US
    const after = escalate ? KEYFRAME_FORCE_AFTER : st.lastSeq
    st.askedKeyAt = now
    // 每一路各要各的：after 是「这一路收到的最后一帧」，报错路号被控端会拿
    // 另一路的进度判断，于是永远不给关键帧。
    sendControl(encodeRequestKeyframe(after, st.stream))
  }
}

// ---- 码率自适应 -----------------------------------------------------------

/**
 * 用户设定的画质，以及当前实际下发给被控端的码率。
 *
 * 被控端自己的自适应只看得见它收到的 Ack 与 Report，网关队列里排队的延迟
 * 它完全看不见——队列里的帧到浏览器时仍然「很均匀」，Report 判不出卡住。
 * 浏览器量到的 RTT 才是端到端延迟，所以由这一侧主动降码率。
 */
let quality: QualitySettings | null = null
let effKbps = 0
/** RTT 基线：见过的接近最小值。链路长期变慢时缓慢上抬，不会永远用最初的值。 */
let rttBase = 0
let slowSince = 0
let lastRaise = 0

const RTT_OVER_MS = 100 // 比基线高出这么多才算排队
const SLOW_HOLD_MS = 2_000 // 持续这么久才降，避免一次抖动就动码率
const RAISE_EVERY_MS = 10_000 // 回升要慢：降错了比降慢了更难受
const MIN_KBPS = 1_200
const DROP_FACTOR = 0.7
const RAISE_FACTOR = 1.15

function applyQuality(q: QualitySettings) {
  quality = q
  effKbps = q.bitrateKbps
  rttBase = 0
  slowSince = 0
  lastRaise = 0
  sendControl(encodeSettings({ ...q, bitrateKbps: effKbps }))
}

/**
 * adaptBitrate 按 RTT 相对基线的抬升降码率，之后按固定间隔缓慢回升。
 *
 * 只降不升会让一次偶发抖动永久压低画质；只升不降会让拥塞时一直堆队列。
 * 返回是否有变化（变化时要告知面板）。
 */
function adaptBitrate(now: number): boolean {
  if (!quality || !quality.adaptive || !stats.rtt) return false
  const rtt = stats.rtt
  if (rttBase === 0 || rtt < rttBase) {
    rttBase = rtt
  } else {
    rttBase += Math.max(0.5, (rtt - rttBase) * 0.02)
  }

  if (rtt - rttBase > RTT_OVER_MS) {
    if (slowSince === 0) {
      slowSince = now
      return false
    }
    if (now - slowSince >= SLOW_HOLD_MS && effKbps > MIN_KBPS) {
      effKbps = Math.max(MIN_KBPS, Math.round((effKbps * DROP_FACTOR) / 100) * 100)
      slowSince = now
      sendControl(encodeSettings({ ...quality, bitrateKbps: effKbps }))
      return true
    }
    return false
  }

  slowSince = 0
  if (effKbps < quality.bitrateKbps && now - lastRaise >= RAISE_EVERY_MS) {
    effKbps = Math.min(quality.bitrateKbps, Math.round((effKbps * RAISE_FACTOR) / 100) * 100)
    lastRaise = now
    sendControl(encodeSettings({ ...quality, bitrateKbps: effKbps }))
    return true
  }
  return false
}

// ---- 心跳与统计 -----------------------------------------------------------

/** 每 500ms 报一次各路画面的收帧情况；这一周期没画面就不报（上游的规则）。 */
function reportTick() {
  if (!keys || stopped) return
  for (const [stream, r] of reportStats) {
    if (r.frames > 0) sendDatagram(encodeReport(r.frames, r.stalled, stream))
  }
  reportStats.clear()
}

let lastStats = { frames: 0, bytes: 0, dropped: 0, at: 0 }
function tick() {
  if (!keys || stopped) return
  sendDatagram(encodePing(nowUs()))
  // 确认可能丢：随每次心跳重发最近的几个，被控端收到重复的什么也不做。
  for (const [stream, a] of lastAck) sendDatagram(encodeAck(a.seq, a.arrived, stream))
  dropStaleStreams()

  // 还没出过画面就一直补要关键帧：被控端在「那个关键帧已经在路上」时会把
  // 请求悄悄忽略，而那一帧可能早就丢了。askKeyframe 自己会在第二次升级成
  // 强制请求，所以这里每秒催一次就够，不会把码率刷爆。
  if (stats.frames === 0) askKeyframe()

  const now = performance.now()
  adaptBitrate(now)

  // 卡死兜底：等待队列里有帧、却两秒没有任何进展，说明状态卡住了（起点
  // 丢了、解码器哑了、或者一直在等一个不会来的缺口）。标记重建并强求关键帧。
  const stuckCut = nowUs() - 2_000_000
  for (const st of decoders.values()) {
    if (st.pending.size > 0 && st.progressAt > 0 && st.progressAt < stuckCut) {
      st.expected = null
      st.needKey = true
      st.progressAt = nowUs()
      askKeyframe(true)
      console.warn('[perf] 画面两秒没有进展，重建解码器')
    }
  }

  // 解码队列取所有画面里最深的一条：面板上看的是「最糟的那一路」。
  let decQueue = 0
  for (const st of decoders.values()) {
    const d = st.decoder?.decodeQueueSize || 0
    if (d > decQueue) decQueue = d
  }
  stats.decQueue = decQueue

  if (lastStats.at) {
    const dt = (now - lastStats.at) / 1000
    post({
      type: 'stats',
      stats: {
        fps: Math.round((stats.frames - lastStats.frames) / dt),
        kbps: Math.round(((stats.bytes - lastStats.bytes) * 8) / dt / 1000),
        bytes: stats.bytes,
        dropped: stats.dropped,
        // 累计值只增不减，面板上没法判断「现在还在丢吗」；同时给出本周期速率。
        dropRate: Math.round((stats.dropped - lastStats.dropped) / dt),
        rtt: stats.rtt,
        errors: stats.decodeErrors,
        decQueue,
        decodeLag: stats.decodeLag,
        capKbps: effKbps,
      },
    })
  }
  lastStats = { frames: stats.frames, bytes: stats.bytes, dropped: stats.dropped, at: now }
}
