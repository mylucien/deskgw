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
   * 刚报过 Lost：这一路之前的帧已经作废，被控端发来的下一帧是从 lastSeq
   * 那个参考帧编出来的，序号接不上也不能当缺口，收到就从头解。
   */
  resync: boolean
  /**
   * 等待队列被清空过，必须等下一个关键帧重建解码器。
   *
   * 与 resync 的区别：resync 是「被控端从我们手里的参考帧接着编」，下一帧
   * 序号不连续但可以直接解；needKey 是「参考链已经断了」，只能从关键帧重来。
   */
  needKey: boolean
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
// 一帧在待解码队列里躺超过这个时长才认为「解出来也是过去式」。
//
// 400ms 对慢链路太苛刻：网关一旦多排了半秒，每帧都被判过期、每帧都跳关键帧，
// 等于自己把画面彻底锁死。1.5 秒只放过真正积压的情况。
const STALE_FRAME_US = 1_500_000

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
  if (m.type === 'start') void start(m.keys)
  else if (m.type === 'frame') onBinary(new Uint8Array(m.data as ArrayBuffer))
  // 输入的时间戳在这里取：协议要求它与 Ping 用同一个时钟，而 Ping 用的是
  // Worker 里的 performance.now()。主线程是另一个 realm，时间原点不同。
  else if (m.type === 'input') sendControl(encodeInput(nowUs(), m.events as InputEvent[]))
  else if (m.type === 'settings') applyQuality(m.quality as QualitySettings)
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

async function start(bundle: any) {
  try {
    keys = await importKeyBundle(bundle)
  } catch (e) {
    post({ type: 'fatal', message: '会话密钥无法使用：' + String(e) })
    return
  }
  post({ type: 'ready' })
  lastStats = { frames: 0, bytes: 0, dropped: 0, at: performance.now() }
  pingTimer = (self as any).setInterval(tick, 1000)
  reportTimer = (self as any).setInterval(reportTick, REPORT_EVERY_MS)
}

function stop() {
  stopped = true
  if (pingTimer !== undefined) (self as any).clearInterval(pingTimer)
  if (reportTimer !== undefined) (self as any).clearInterval(reportTimer)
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
    if (st && !sendLost(st) && !st.lastSeq) {
      // 还没解出过任何一帧，报 Lost 没有参考点可用：直接等关键帧重建。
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
      lastSeq: 0, stream, width, height, codec: '', submitAt: 0, resync: false, needKey: false, progressAt: 0,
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
        post({ type: 'video', frame }, [frame])
      },
      error: (e: any) => onDecoderError(st, e),
    })
    dec.configure({
      codec,
      codedWidth: st.width || 1920,
      codedHeight: st.height || 1080,
      optimizeForLatency: true,
      avc: { format: 'annexb' },
    })
  } catch (e) {
    st.decoder = null
    postOnce('decode-config', { type: 'fatal', message: '解码器初始化失败：' + String(e) })
    return false
  }
  st.decoder = dec
  st.codec = codec
  return true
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
  st.resync = false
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
  if (st.decoder && st.expected === null && !st.resync && !st.needKey) {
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
    dropDecoder(st)
    if (!ensureDecoder(st, key.data)) {
      st.pending.clear()
      return
    }
    st.expected = key.seq
    st.needKey = false
    st.resync = false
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
    // 从头开始解了，之前那个「下一帧就是新起点」的标记用完了。
    st.resync = false
  }

  // 报过 Lost 之后被控端从我们手里那个参考帧重新起步，序号不再连续：收到的
  // 第一帧就是新的起点，直接接着解，别把这段当成缺口一直等下去。
  if (st.resync && st.decoder) {
    let first = -1
    for (const seq of st.pending.keys()) {
      if (first < 0 || seq < first) first = seq
    }
    if (first < 0) return
    st.expected = first
    st.resync = false
  }

  // 后面的关键帧可以跳过缺口：被控端放弃了那几帧，等下去只会越来越晚。
  // 有多个候选时取最小的，中间还能解的帧不白扔。
  if (st.expected !== null) {
    let jump = -1
    let newer = false
    for (const f of st.pending.values()) {
      if (f.key && f.seq > st.expected + 3 && (jump < 0 || f.seq < jump)) jump = f.seq
      if (f.seq > st.expected) newer = true
    }
    // 只有「该来的那一帧确实不在、后面却到了」才是缺口。原来只要后面有帧
    // 就报 Lost——正常批量到达时也成立，于是每 400ms 让被控端作废一次在途
    // 窗口，编码器一直在重编，下行几乎不出帧。
    if (newer && !st.pending.has(st.expected) && sendLost(st)) return
    if (jump >= 0) st.expected = jump
  }

  while (st.expected !== null) {
    const f = st.pending.get(st.expected)
    if (!f) break
    st.pending.delete(f.seq)
    if (!st.decoder) break
    // 太晚的帧不发：解出来的画面已经是过去式，白白占住解码器，还会把后面
    // 的帧一起往后拖。整段丢掉，从关键帧重来（needKey 有明确的恢复路径，
    // 只把 expected 置空会让画面永久停住）。
    if (f.arrived && nowUs() - f.arrived > STALE_FRAME_US) {
      st.pending.clear()
      st.expected = null
      st.needKey = true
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
  st.needKey = false
  st.resync = true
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

let askedAt = 0
function askKeyframe(force = false) {
  const now = nowUs()
  if (!force && now - askedAt < 500_000) return
  askedAt = now
  const last = Math.max(0, ...Array.from(decoders.values()).map((s) => s.lastSeq))
  sendControl(encodeRequestKeyframe(last, 0))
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
