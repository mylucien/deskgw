// WebTransport 连通性探测：只回答「这台浏览器 + 这条网络能不能连上网关的 WT
// 端点」，不搬任何会话数据。
//
// 浏览器连自签服务必须用 serverCertificateHashes（自签证书过不了信任链），
// 而上游规范要求那张证书是 ECDSA、当下有效、有效期不超过 14 天——网关侧就是
// 按这个来的，哈希由 /api/perf/wt-hashes 现取，所以网关换证对这里是透明的。

import { get } from '../api'

/** 网关的 connect-src 没放行 WT 端口时给的结论，比浏览器原文可操作。 */
const CSP_HINT = '浏览器安全策略（CSP）拦下了该端口：网关未在 connect-src 中放行 WebTransport 端点，需 0.3.53 及以上版本'

interface WTHashes {
  enabled: boolean
  port?: number
  path?: string
  expires_at?: number
  hashes?: Array<{ algorithm: string; value: string }>
}

export interface WTProbe {
  ok: boolean
  /** 数据报往返的最小值（毫秒）。 */
  rtt?: number
  /** 发出的数据报数。 */
  sent?: number
  /** 收回来的个数。 */
  got?: number
  /** 丢失比例（0..1）。 */
  loss?: number
  /** 双向流也能通。 */
  stream?: boolean
  error?: string
}

/** base64 → 字节。atob 给的是「每个字符一个字节」的字符串，必须自己转。 */
function fromBase64(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = window.setTimeout(() => reject(new Error(`${what}超过 ${ms}ms`)), ms)
    p.then(
      (v) => { window.clearTimeout(t); resolve(v) },
      (e) => { window.clearTimeout(t); reject(e) },
    )
  })
}

/**
 * 被 CSP 拦下的特征是浏览器原始报错里带 Content Security Policy：这时根本没发出
 * 握手，报「握手未完成」会指错方向，要单独说清楚是网关没放行这个端口。
 */
function cspBlocked(e: any): boolean {
  return /content security policy/i.test(String((e && e.message) || e || ''))
}

/**
 * 连一次、发几个数据报、再走一遍双向流，然后关掉。
 *
 * 数据报是 WebTransport 里最要紧的一条路：Ping/Ack/Lost 都走不可靠通道，它不通
 * 的话就算流能用也不该切过去。
 */
export async function probeWebTransport(host: string): Promise<WTProbe> {
  const Ctor = (globalThis as any).WebTransport
  if (typeof Ctor !== 'function') {
    return { ok: false, error: '浏览器未实现该协议（iOS 26.3 及更早版本、旧版 Firefox 均不支持）' }
  }
  let info: WTHashes
  try {
    info = await get<WTHashes>('/perf/wt-hashes')
  } catch (e: any) {
    return { ok: false, error: '获取证书哈希失败：' + (e?.message || '请求异常') }
  }
  if (!info.enabled || !info.port || !info.hashes?.length) {
    return {
      ok: false,
      error: '网关没有开启 WebTransport 诊断端点（默认关闭：在 /etc/config/deskgw 里把 perf_wt_listen 设成 0.0.0.0:4434 再重启服务）',
    }
  }
  const h = info.hashes.find((x) => x.algorithm === 'sha-256')
  if (!h) return { ok: false, error: '网关返回的证书哈希算法不是 sha-256' }

  const url = `https://${host}:${info.port}${info.path || '/perf/wt-echo'}`
  let wt: any
  try {
    wt = new Ctor(url, { serverCertificateHashes: [{ algorithm: 'sha-256', value: fromBase64(h.value) }] })
  } catch (e: any) {
    if (cspBlocked(e)) return { ok: false, error: CSP_HINT }
    return { ok: false, error: '创建 WebTransport 会话失败：' + (e?.message || String(e)) }
  }

  try {
    // 证书被拒、UDP 被封、draft 版本对不上，都会卡在 ready 上，所以要自己设超时。
    await withTimeout(wt.ready as Promise<void>, 8000, '建立会话')
  } catch (e: any) {
    try { wt.close() } catch { /* 已经关了 */ }
    if (cspBlocked(e)) return { ok: false, error: CSP_HINT }
    return { ok: false, error: '握手未完成：' + (e?.message || String(e)) }
  }

  let rtt: number | undefined
  let stream = false
  // 数据报本来是「不可靠」的：丢一两个是常态，不是故障。所以发一批、等一段时间、
  // 数回来几个，报丢包率——一个包超时就整次失败，会把「能用的链路」判成不能用。
  const SENT = 12
  let got = 0
  try {
    const writer = wt.datagrams.writable.getWriter()
    const reader = wt.datagrams.readable.getReader()
    for (let i = 0; i < SENT; i++) {
      const buf = new ArrayBuffer(10)
      const view = new DataView(buf)
      view.setUint8(0, 0xa5)
      view.setUint8(1, i)
      // 回显是原样打回来的：发出去的时刻就是唯一的载荷，回来一减就是往返。
      view.setFloat64(2, performance.now(), true)
      await writer.write(new Uint8Array(buf))
    }
    // 一起等：给整批 1.5 秒，中途没有新包就提前收工。
    const deadline = performance.now() + 1500
    while (got < SENT && performance.now() < deadline) {
      const left = Math.max(60, deadline - performance.now())
      let one: any
      try {
        one = await withTimeout(reader.read(), left, '数据报回显')
      } catch {
        break
      }
      if (one.done || !one.value || one.value.byteLength < 10) continue
      const back = new DataView(one.value.buffer, one.value.byteOffset, one.value.byteLength)
      if (back.getUint8(0) !== 0xa5) continue
      got++
      const ms = performance.now() - back.getFloat64(2, true)
      if (ms >= 0 && (rtt === undefined || ms < rtt)) rtt = Math.round(ms * 10) / 10
    }
    writer.releaseLock()
    reader.releaseLock()
  } catch (e: any) {
    try { wt.close() } catch { /* 忽略 */ }
    return { ok: false, error: '数据报通道打不开：' + (e?.message || String(e)) }
  }
  if (got === 0) {
    try { wt.close() } catch { /* 忽略 */ }
    return { ok: false, sent: SENT, got: 0, loss: 1, error: '一个数据报都没回来（UDP 被挡，或对端不认这条通道）' }
  }

  try {
    const s = await withTimeout(wt.createBidirectionalStream() as Promise<any>, 3000, '开双向流')
    const w = s.writable.getWriter()
    await w.write(new Uint8Array([1, 2, 3, 4]))
    w.releaseLock()
    const r = s.readable.getReader()
    const got = await withTimeout(r.read(), 3000, '双向流回显')
    stream = !!got.value && got.value.byteLength >= 4
    r.releaseLock()
  } catch {
    // 流不通不影响结论的主体：数据报通了就算能用，这里只做附加说明。
    stream = false
  }

  try { wt.close() } catch { /* 忽略 */ }
  return { ok: true, rtt, sent: SENT, got, loss: (SENT - got) / SENT, stream }
}
