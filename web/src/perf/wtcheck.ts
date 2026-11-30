// WebTransport 连通性探测：只回答「这台浏览器 + 这条网络能不能连上网关的 WT
// 端点」，不搬任何会话数据。
//
// 浏览器连自签服务必须用 serverCertificateHashes（自签证书过不了信任链），
// 而上游规范要求那张证书是 ECDSA、当下有效、有效期不超过 14 天——网关侧就是
// 按这个来的，哈希由 /api/perf/wt-hashes 现取，所以网关换证对这里是透明的。

import { get } from '../api'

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
 * 连一次、发几个数据报、再走一遍双向流，然后关掉。
 *
 * 数据报是 WebTransport 里最要紧的一条路：Ping/Ack/Lost 都走不可靠通道，它不通
 * 的话就算流能用也不该切过去。
 */
export async function probeWebTransport(host: string): Promise<WTProbe> {
  const Ctor = (globalThis as any).WebTransport
  if (typeof Ctor !== 'function') {
    return { ok: false, error: '这个浏览器不支持 WebTransport（iOS 26.3 及更早、旧版 Firefox 都没有）' }
  }
  let info: WTHashes
  try {
    info = await get<WTHashes>('/perf/wt-hashes')
  } catch (e: any) {
    return { ok: false, error: '取证书哈希失败：' + (e?.message || '请求出错') }
  }
  if (!info.enabled || !info.port || !info.hashes?.length) {
    return { ok: false, error: '网关没有开启 WebTransport 验证端点（UDP 端口被占或性能模式没启用）' }
  }
  const h = info.hashes.find((x) => x.algorithm === 'sha-256')
  if (!h) return { ok: false, error: '网关返回的证书哈希算法不是 sha-256' }

  const url = `https://${host}:${info.port}${info.path || '/perf/wt-echo'}`
  let wt: any
  try {
    wt = new Ctor(url, { serverCertificateHashes: [{ algorithm: 'sha-256', value: fromBase64(h.value) }] })
  } catch (e: any) {
    return { ok: false, error: '创建 WebTransport 失败：' + (e?.message || String(e)) }
  }

  try {
    // 证书被拒、UDP 被封、draft 版本对不上，都会卡在 ready 上，所以要自己设超时。
    await withTimeout(wt.ready as Promise<void>, 8000, '建立会话')
  } catch (e: any) {
    try { wt.close() } catch { /* 已经关了 */ }
    return { ok: false, error: '握手失败：' + (e?.message || String(e)) }
  }

  let rtt: number | undefined
  let stream = false
  try {
    const writer = wt.datagrams.writable.getWriter()
    const reader = wt.datagrams.readable.getReader()
    for (let i = 0; i < 5; i++) {
      const buf = new ArrayBuffer(9)
      const view = new DataView(buf)
      view.setUint8(0, 0xa5)
      // 回显是原样打回来的：发出去的时刻就是唯一的载荷，回来一减就是往返。
      view.setFloat64(1, performance.now(), true)
      await writer.write(new Uint8Array(buf))
      const got = await withTimeout(reader.read(), 2000, '数据报回显')
      if (!got.done && got.value?.byteLength >= 9) {
        const back = new DataView(got.value.buffer, got.value.byteOffset, got.value.byteLength)
        if (back.getUint8(0) === 0xa5) {
          const ms = performance.now() - back.getFloat64(1, true)
          if (rtt === undefined || ms < rtt) rtt = Math.round(ms * 10) / 10
        }
      }
      await new Promise((r) => window.setTimeout(r, 20))
    }
    writer.releaseLock()
    reader.releaseLock()
  } catch (e: any) {
    try { wt.close() } catch { /* 忽略 */ }
    return { ok: false, error: '数据报往返失败：' + (e?.message || String(e)) }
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
  return { ok: true, rtt, stream }
}
