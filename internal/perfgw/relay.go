package perfgw

// 密文转发：被控端的单向流与数据报搬到浏览器 WebSocket，反向亦然。
//
// 路由器不解析画面，也不解析控制消息：流里是长度前缀加密封单元，整段原样
// 转给浏览器，由浏览器按 4.11 的 frames.ts 切开解密。这里只做三件事——
// 给每条流编号、在消息前面加转发头、在队列满时丢整帧而不是丢半帧。

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mylucien/deskgw/internal/textutil"
	"github.com/quic-go/quic-go"
)

// reasonMax 是关闭帧原因的上限：协议规定 123 字节，留 3 字节余量。
const reasonMax = 120

const (
	// 与浏览器之间的二进制帧类型。首字节是类型，其余按类型解释（4.10）。
	frameDownStream   = 0x01 // 下行流数据：类型 | 通道 | 流序号 u32 | 标志 | 数据
	frameDownDatagram = 0x02 // 下行数据报：类型 | 种类 | 密封单元
	frameUpStream     = 0x11 // 上行流数据：类型 | 通道 | 数据
	frameUpDatagram   = 0x12 // 上行数据报：类型 | 种类 | 密封单元

	// 下行流数据的标志位。
	streamFin  = 1 << 0 // 这条流到此结束
	streamDrop = 1 << 1 // 整帧被路由器丢弃，浏览器应清掉这条流的组装状态

	// downHeader 是下行流数据帧的固定头：类型、通道、流序号、标志。
	downHeader = 7

	// downChunk 是每次转发的字节数。一帧画面最大 32MiB，按 64KiB 切成 512 块，
	// 既能摊平内存峰值，也不至于把 WebSocket 消息发得过碎。
	downChunk = 64 << 10

	// 写队列的字节上限（4.10）：这只是内存兜底，不是拥塞控制。
	//
	// 曾经压到 2MiB 并按 200ms 积压整帧丢弃（0.3.42），结果在慢链路上成了
	// 灾难：一帧还在写、下一帧进来就已经「超时」，于是几乎每一帧都被丢；
	// 而关键帧最大、写它最久，被丢的概率最高——浏览器永远等不到可解的帧，
	// 画面冻住，紧接着被控端 Ack 超时断开，用户看到的是「卡住、然后掉线」。
	// 网关只搬密文，不知道哪帧能丢哪帧不能，就不该做这个决定：慢链路宁可
	// 多等一会儿（延迟变大），也不要丢成黑屏。真正的降码率交给被控端自己
	// 的自适应，以及浏览器侧的 Report / RTT。
	queueBytes = 8 << 20
	queueItems = 1024

	// videoBacklogLimit 是「已经明显堵死」的兜底线：队列里的画面按实测写出
	// 速率要排 2 秒以上才考虑丢。正常抖动、一帧大关键帧都碰不到这个值。
	videoBacklogLimit = 2 * time.Second

	// urgentQueueItems 是控制消息独立队列的容量。控制帧都很小（数据报、
	// Pong、光标引用、剪贴板），128 条足够吸收一次突发。
	urgentQueueItems = 128

	// urgentQueueBytes 是控制队列自己的字节上限。必须和视频分开算：剪贴板
	// 单条上限就是 2MiB，和视频共用一个 2MiB 的额度时，一条大剪贴板会直接
	// 判队列满、把整个会话结束掉。
	urgentQueueBytes = 4 << 20

	// backlogReportEvery 是积压统计上报给浏览器面板的最小间隔。只在真有积压
	// 时发，正常状态一条消息都不多。
	backlogReportEvery = time.Second
	// backlogReportMin 之下不报：几十毫秒的抖动不值得在面板上闪一下。
	backlogReportMin = 50 * time.Millisecond

	// rateWindow 是估算写出速率的最短统计窗口（见 sink.noteWritten）。
	rateWindow = 250 * time.Millisecond

	// videoDropLimit 已经不用于断会话，只用来决定「一直丢帧」的告警频率。
	// 慢但还通的链路不该被踢：踢掉就是用户看到的「不断重连」，而被控端本来
	// 会自己降码率，多等一会儿往往就恢复。
	videoDropLimit = 30 * time.Second

	// dropDrainMax 是放弃一帧时最多陪它读掉多少字节；dropDrainIdle 是这种
	// 读法的单次等待上限。给得比单帧上限还宽：半路 CancelRead 会让被控端把
	// 同一帧改走中继重发一遍，比多读几 MB 更贵。
	dropDrainMax  = 8 << 20
	dropDrainIdle = 10 * time.Second

	// datagramMax 是单个会话数据报的上限，含 9 字节会话头（4.9）。
	datagramMax = 1000

	// kindControlDatagram 是唯一转发的数据报种类：0 是声音，不做。
	kindControlDatagram = 1

	// upHeader 是上行帧的固定头：类型，加上通道号或种类。
	upHeader = 2
	// datagramHeader 是下行数据报帧的固定头：类型、种类。
	datagramHeader = 2

	// streamIdle 是一条下行流允许的最长静默时间。被控端每帧都会把流写完，
	// 卡住不走说明对端已经异常，取消读取把名额让出来。
	streamIdle = 30 * time.Second
	// writeTimeout 是单次 WebSocket 写入与单次 QUIC 写入的上限。
	writeTimeout = 30 * time.Second
)

var (
	// errQueueFull 表示写队列已经排满，非视频数据不能再等。
	errQueueFull = errors.New("转发队列已满")
	// errUpLane 表示浏览器往不允许的通道发数据（目前只允许控制通道）。
	errUpLane = errors.New("上行只允许控制通道")
	// errUpSize 表示上行消息超过单条上限。
	errUpSize = errors.New("上行消息超长")
)

// outFrame 是一条待写出的 WebSocket 消息。
type outFrame struct {
	text bool
	data []byte
	// urgent 表示这条消息走优先队列：控制通道、数据报、光标与剪贴板。视频
	// 堆积时不能把 Pong 和光标一起拖住，否则 RTT 会测出虚高、光标发涩，
	// 码率自适应也会被自己的队列拖成误判。
	urgent bool
	// recycle 在写完（或确定不再写）之后调用，把整块缓冲还给池子。视频块走
	// 池子：一帧 32MiB 按 64KiB 切，MIPS 小路由上每次分配都会加重 GC。
	recycle func()
}

// framePool 复用下行流数据块。缓冲大小固定为 downHeader+downChunk，恰好装下
// 一块最大的转发帧；用完由 sink 归还。
var framePool = sync.Pool{
	New: func() any {
		b := make([]byte, downHeader+downChunk)
		return &b
	},
}

// sink 是单会话的 WebSocket 写队列。
//
// gorilla 不允许并发写，所以所有消息都进队列，由一个 goroutine 单独写出。
// 队列按字节数、条数与「积压时长」三重限制：视频可以丢，控制通道不能丢——
// 后者超限直接结束会话，避免一条卡住的 WebSocket 把路由器的内存拖垮。
type sink struct {
	ws     *websocket.Conn
	out    chan outFrame
	urgent chan outFrame
	done   chan struct{}
	once   sync.Once

	mu sync.Mutex
	// bytes 只统计视频帧：积压时长按它算，控制消息不该混进这个数字。
	bytes int
	// urgentBytes 单独统计控制队列。剪贴板一条就能有 2MiB，和视频共用额度
	// 会互相挤爆。
	urgentBytes int
	err         error
	reason      string

	// 写出速率的滑动平均（字节/秒），用来把「积压字节数」换算成时长。
	// 路由器的出口带宽未知也不必知道：浏览器实际吃掉多少，这里就测多少。
	//
	// 按「一段时间里写出多少字节」算，不按「一条消息 / 与上一条的间隔」算：
	// 后者会被小消息带偏——光标、Pong 只有几十字节，间隔却有十几毫秒，算出来
	// 的瞬时速率不到 2KB/s，混进平均值后积压时长直接虚高几十倍，于是每一帧
	// 都被判超限丢掉，画面就冻住了。
	rate       float64
	winBytes   int
	winStart   time.Time
	lastReport time.Time
	// reported 表示上一轮报的是「有积压」，用来在积压消失时补一条 0，
	// 否则面板上的数字会停在最后一次读数上，看起来像一直在堵。
	reported bool
}

func newSink(ws *websocket.Conn) *sink {
	return &sink{
		ws:     ws,
		out:    make(chan outFrame, queueItems),
		urgent: make(chan outFrame, urgentQueueItems),
		done:   make(chan struct{}),
	}
}

// backlogLocked 把当前积压字节数换算成「按实测写出速率还要多久才能排完」。
// 速率还没测出来时返回 0：会话刚开始队列本来就是空的，不该在这时丢帧。
func (s *sink) backlogLocked() time.Duration {
	if s.bytes <= 0 || s.rate < 1024 {
		return 0
	}
	return time.Duration(float64(s.bytes) / s.rate * float64(time.Second))
}

// push 把一条消息放进队列。droppable 为 true 时队列满就返回 false，交给
// 调用方决定丢帧；否则结束整个会话。
func (s *sink) push(f outFrame, droppable bool) bool {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return false
	}
	// 视频先看积压时长，但只在「队列里确实还堆着东西」时才考虑丢：
	// 队列空的这一刻进来的帧一定是新画面（很可能就是刚请求的关键帧），
	// 无论多大都得放行，否则大关键帧永远进不来，浏览器就只能一直黑着。
	if droppable && s.bytes >= downChunk && s.backlogLocked() > videoBacklogLimit {
		s.mu.Unlock()
		return false
	}
	// 两条队列的额度分开算：控制消息里最大的是剪贴板（单条 2MiB），
	// 和视频共用 2MiB 额度时，一条大剪贴板就会把会话判死。
	limit, used := queueBytes, s.bytes
	if f.urgent {
		limit, used = urgentQueueBytes, s.urgentBytes
	}
	// used == 0 时无条件放行：保证任何一帧都有机会写出去。单帧超过队列上限
	// 的情况只可能是超大关键帧，把它拒掉等于把画面永久卡死。
	if used > 0 && used+len(f.data) > limit {
		s.mu.Unlock()
		if droppable {
			return false
		}
		s.fail(errQueueFull)
		return false
	}
	if f.urgent {
		s.urgentBytes += len(f.data)
	} else {
		s.bytes += len(f.data)
	}
	s.mu.Unlock()

	ch := s.out
	if f.urgent {
		ch = s.urgent
	}
	select {
	case ch <- f:
		return true
	default:
		s.release(f)
		if droppable {
			return false
		}
		s.fail(errQueueFull)
		return false
	}
}

func (s *sink) release(f outFrame) {
	s.mu.Lock()
	if f.urgent {
		s.urgentBytes -= len(f.data)
	} else {
		s.bytes -= len(f.data)
	}
	s.mu.Unlock()
}

// fail 记下写失败的原因并让会话收尾。
func (s *sink) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	s.stop("写入浏览器失败")
}

// stop 停止接收新消息；已经排队的消息仍会写完，浏览器才看得到 ended。
func (s *sink) stop(reason string) {
	s.once.Do(func() {
		s.mu.Lock()
		s.reason = reason
		s.mu.Unlock()
		close(s.done)
	})
}

// err 返回第一个写失败的原因。
func (s *sink) errReason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err.Error()
	}
	return s.reason
}

// run 是唯一的写者，直到 done 关闭并收尾。
func (s *sink) run() {
	defer s.close()
	for {
		// 先把优先队列排空再碰视频：视频正在堆的时候，一条 Pong 或光标引用
		// 排在几百帧画面后面，RTT 就会被自己的队列测成几百毫秒。
		if !s.flushUrgent() {
			return
		}
		select {
		case f := <-s.urgent:
			if !s.write(f) {
				return
			}
		case f := <-s.out:
			if !s.write(f) {
				return
			}
		case <-s.done:
			s.drainAfterStop()
			return
		}
		s.reportBacklog()
	}
}

// flushUrgent 排空优先队列。返回 false 表示写失败，调用方应当收尾。
func (s *sink) flushUrgent() bool {
	for {
		select {
		case f := <-s.urgent:
			if !s.write(f) {
				return false
			}
		default:
			return true
		}
	}
}

// drainAfterStop 在会话结束后收尾：只把还没写的控制消息发出去，画面帧直接
// 扔掉。
//
// 原实现会把队列里剩下的全部写完，于是 2MiB 积压（更早是 32MiB）在会话结束
// 时被全速倒给浏览器，浏览器逐帧解码，等于把几十秒的旧画面当快进播一遍——
// 比直接停在最后一帧更让人困惑，而且这期间浏览器忙在解码旧帧上。
func (s *sink) drainAfterStop() {
	for {
		select {
		case f := <-s.urgent:
			if !s.write(f) {
				return
			}
		case f := <-s.out:
			if f.urgent {
				if !s.write(f) {
					return
				}
				continue
			}
			s.discard(f)
		default:
			return
		}
	}
}

// discard 放弃一条已经入队的消息，把名额与缓冲还回去。
func (s *sink) discard(f outFrame) {
	s.release(f)
	if f.recycle != nil {
		f.recycle()
	}
}

// reportBacklog 每秒最多一次，把队列积压上报给浏览器面板。只在真有积压时
// 发：正常状态一条消息都不多，出问题时面板上直接能看到「网关积压 N ms」，
// 不用回路由器翻日志。
func (s *sink) reportBacklog() {
	s.mu.Lock()
	now := time.Now()
	if now.Sub(s.lastReport) < backlogReportEvery {
		s.mu.Unlock()
		return
	}
	s.lastReport = now
	delay := s.backlogLocked()
	queued := s.bytes
	// 上一轮报过积压、这一轮没有：补一条 0，面板上的数字才会归零，不会停在
	// 最后一次的读数上让人以为还在堵。
	was := s.reported
	s.reported = delay >= backlogReportMin
	s.mu.Unlock()
	if !s.reported && !was {
		return
	}
	b, err := json.Marshal(map[string]any{
		"type":      "stats",
		"backlogMs": int(delay / time.Millisecond),
		"queued":    queued,
	})
	if err != nil {
		return
	}
	// 这条不走 push（就是本 goroutine 自己写），但 write 会按规矩把额度扣
	// 回去，这里必须先记上：只扣不记会把 urgentBytes 越扣越小，控制队列的
	// 字节上限从此形同虚设。
	s.mu.Lock()
	s.urgentBytes += len(b)
	s.mu.Unlock()
	s.write(outFrame{text: true, data: b, urgent: true})
}

func (s *sink) write(f outFrame) bool {
	defer func() {
		if f.recycle != nil {
			f.recycle()
		}
	}()
	_ = s.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	var err error
	if f.text {
		err = s.ws.WriteMessage(websocket.TextMessage, f.data)
	} else {
		err = s.ws.WriteMessage(websocket.BinaryMessage, f.data)
	}
	if err == nil {
		s.noteWritten(len(f.data))
	}
	s.release(f)
	if err != nil {
		s.fail(err)
		return false
	}
	return true
}

// noteWritten 更新写出速率的滑动平均。
//
// 统计窗口至少 rateWindow 才结算一次：窗口太短的时候一次 WriteMessage 只花
// 几十微秒，算出来的速率能虚高到没有意义；而按「字节/窗口时长」统计不会被
// 小消息冲淡（见 rate 字段上的说明）。
func (s *sink) noteWritten(n int) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.winBytes += n
	if s.winStart.IsZero() {
		s.winStart = now
		return
	}
	el := now.Sub(s.winStart)
	if el < rateWindow {
		return
	}
	inst := float64(s.winBytes) / el.Seconds()
	if s.rate == 0 {
		s.rate = inst
	} else {
		s.rate = s.rate*0.6 + inst*0.4
	}
	s.winBytes = 0
	s.winStart = now
}

// close 用正常的关闭帧结束 WebSocket，让浏览器能读到原因。
func (s *sink) close() {
	s.mu.Lock()
	reason := s.reason
	s.mu.Unlock()
	_ = s.ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, textutil.Clip(reason, reasonMax)),
		time.Now().Add(5*time.Second))
	_ = s.ws.Close()
}

// relay 把一条已建立的会话在 QUIC 与浏览器之间搬字节。
type relay struct {
	sess *session
	sid  uint64
	conn *quic.Conn
	sink *sink
	lim  *rateLimiter

	// seq 给被控端开的每条下行流编号；0 固定给控制通道的常驻流。
	seq atomic.Uint32

	// dropSince 是这一轮持续丢帧的起点（unix 纳秒），0 表示当前没在丢。
	dropSince atomic.Int64
	// 转发量与丢帧计数。画面不来时靠这几个数分清「被控端没发」「发了被丢掉」
	// 还是「发到浏览器了但没画」：downBytes 不涨说明网关根本没从 QUIC 读到
	// 东西，downBytes 涨而发出去的少说明丢在了这里。
	downBytes  atomic.Int64
	downFrames atomic.Int64
	dropFrames atomic.Int64
	upBytes    atomic.Int64
	upFrames   atomic.Int64
	// 首块日志只打一次，避免每帧刷屏。
	firstDown atomic.Bool
	firstUp   atomic.Bool
	stopOnce  sync.Once
	reason    string

	mu      sync.Mutex
	streams map[*quic.ReceiveStream]struct{}

	// bulk 是本端往被控端的大块通道，第一次要发剪贴板时才开（单向流，
	// 会话头只在开头写一次）。之后一直是这条流。
	bulkMu sync.Mutex
	bulk   *quic.SendStream
}

func newRelay(sess *session, ws *websocket.Conn, lim *rateLimiter) *relay {
	if lim == nil {
		lim = newRateLimiter()
	}
	return &relay{
		sess: sess, sid: sess.id, conn: sess.conn, sink: newSink(ws), lim: lim,
		streams: map[*quic.ReceiveStream]struct{}{},
	}
}

// run 启动两个方向的转发，直到 WebSocket 关闭。返回后浏览器侧已经断开，
// 调用方可以收尾（写会话记录、审计）。
func (r *relay) run() {
	go r.sink.run()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go r.readControl()
	go r.readDatagrams(ctx)
	go r.acceptStreams(ctx)

	// 5 秒还没从被控端读到任何字节，就说明画面这一侧根本没起来：多半是
	// 浏览器没把 Settings/RequestKeyframe 送到，或者被控端收到后不肯开流。
	// 有这条日志就不用等会话结束再猜。
	go func() {
		t := time.NewTimer(5 * time.Second)
		defer t.Stop()
		select {
		case <-t.C:
			if r.downBytes.Load() == 0 {
				log.Printf("性能模式：会话 %d 建立 5 秒仍无下行数据（上行 %d 字节/%d 块）",
					r.sid, r.upBytes.Load(), r.upFrames.Load())
			}
		case <-r.sink.done:
		}
	}()

	<-r.sink.done
	// 浏览器侧先断了：收尾前先把这一场的转发量记下来，画面不来时这是唯一
	// 能分清「被控端没发」「发了被丢掉」的证据。
	log.Printf("性能模式：会话 %d 转发统计 下行 %d 字节/%d 块（丢 %d 帧），上行 %d 字节/%d 块",
		r.sid, r.downBytes.Load(), r.downFrames.Load(), r.dropFrames.Load(),
		r.upBytes.Load(), r.upFrames.Load())
	// 取消所有读取，别让 goroutine 挂在 QUIC 流上。
	r.cancelReads()
	r.sess.close()
}

// stop 结束会话，reason 会作为 ended 消息发给浏览器。可被多处并发调用。
func (r *relay) stop(reason string) {
	r.stopOnce.Do(func() {
		r.reason = reason
		ended, _ := json.Marshal(map[string]any{"type": "ended", "reason": reason})
		r.sink.push(outFrame{text: true, data: ended, urgent: true}, false)
		log.Printf("性能模式：会话 %d 结束：%s", r.sid, reason)
		r.sink.stop(reason)
	})
}

// sendJSON 往浏览器发一条文本消息（pong 之类）。走优先队列：控制消息不该
// 排在几百帧画面后面。
func (r *relay) sendJSON(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	r.sink.push(outFrame{text: true, data: b, urgent: true}, false)
}

// endReason 返回会话结束的原因，供写会话记录与审计用。
func (r *relay) endReason() string {
	if r.reason != "" {
		return r.reason
	}
	return r.sink.errReason()
}

// cancelReads 取消本会话开的所有流，不影响这台被控端上的其他会话。
func (r *relay) cancelReads() {
	r.sess.ctrl.CancelWrite(0)
	if rs, ok := r.sess.ctrlIn.(*quic.ReceiveStream); ok {
		rs.CancelRead(0)
	}
	r.mu.Lock()
	for rs := range r.streams {
		rs.CancelRead(0)
	}
	r.streams = map[*quic.ReceiveStream]struct{}{}
	r.mu.Unlock()
	r.bulkMu.Lock()
	if r.bulk != nil {
		r.bulk.CancelWrite(0)
		r.bulk = nil
	}
	r.bulkMu.Unlock()
}

// ---- 被控端 → 浏览器 -------------------------------------------------------

// readControl 转发控制通道：握手之后被控端发的 Hello、Displays、Cursor 等
// 都在这一条流上，密文帧带长度前缀，原样交给浏览器。
func (r *relay) readControl() {
	r.forward(r.sess.ctrlIn, laneControl, 0, false)
}

// acceptStreams 处理被控端后续开的单向流。每帧画面一条流，大块通道常驻
// 一条（剪贴板、光标图像）；分拣已经由 hostConn.demux 按会话号做完，
// 这里只按通道分流。
func (r *relay) acceptStreams(ctx context.Context) {
	for {
		select {
		case st := <-r.sess.streams:
			switch {
			case st.lane == laneBulk:
				// 剪贴板、光标图像：一条流挂整个会话，不能丢（丢了浏览器会
				// 一直等长度前缀后面那半截），也不能设读超时 —— 会话空闲几小时
				// 是常态，原来那句 24 小时的期限会让长会话的剪贴板与光标通道
				// 无声失效。控制通道握手后同样清掉了 deadline，这里保持一致。
				r.track(st.rs)
				go func() {
					defer r.untrack(st.rs)
					r.forward(st.rs, laneBulk, r.seq.Add(1), false)
				}()
			case st.lane >= laneVideo0 && st.lane < laneFile:
				r.track(st.rs)
				go r.forward(st.rs, st.lane, r.seq.Add(1), true)
			default:
				// 控制通道的常驻流只有握手时那一条，文件通道不用。
				st.rs.CancelRead(0)
			}
		case <-ctx.Done():
			return
		}
	}
}

// forward 把一条流原样搬到浏览器：读多少发多少，末尾发一个结束标志。
//
// 视频流按帧短命，读超时就取消；控制通道要挂整个会话，不能设读超时
// （连接级的心跳与空闲超时负责发现失联），否则空闲几十秒就自己断了。
func (r *relay) forward(rd io.Reader, lane uint8, seq uint32, droppable bool) {
	rs, timed := rd.(*quic.ReceiveStream)
	if timed && droppable {
		defer r.untrack(rs)
	}
	for {
		if timed && droppable {
			_ = rs.SetReadDeadline(time.Now().Add(streamIdle))
		}
		// 直接读进转发缓冲的头部之后，省掉「先读到临时 buf、再拷进池子」这
		// 一遍：60 帧每秒就是每秒 60 次 64KiB 分配加 60 次拷贝，在 MIPS 路由
		// 上足够把 GC 拖出可见的抖动。
		fp := framePool.Get().(*[]byte)
		buf := (*fp)[:downHeader+downChunk]
		n, err := rd.Read(buf[downHeader:])
		if n > 0 {
			r.downBytes.Add(int64(n))
			r.downFrames.Add(1)
			if r.firstDown.CompareAndSwap(false, true) {
				log.Printf("性能模式：会话 %d 下行首块 通道 %d 长度 %d", r.sid, lane, n)
			}
			if !r.pushBlock(lane, seq, 0, buf[:downHeader+n], fp, droppable) {
				framePool.Put(fp)
				// 半帧已经在路上了，必须让浏览器把这条流的组装状态清掉，
				// 否则它会一直等一个永远不来的结尾。这条标记不能跟着丢：
				// 它只有 7 字节，走优先队列，不受积压判断影响。
				r.pushStream(lane, seq, streamDrop|streamFin, nil, false)
				r.noteDrop()
				// 把这一帧剩下的字节读掉再走。半路 CancelRead 会让被控端把
				// 这条流当成「直连路径堵了」，同一帧改走中继再发一遍，白烧
				// 一倍流量；读掉之后它以为发出去了，靠浏览器回的 Lost 放开
				// 在途窗口，链路恢复得快得多。只有画面会走到这里——控制与
				// 大块通道的推送失败已经在 push 里 fail 了整个会话。
				if droppable {
					r.drainStream(rd)
				}
				return
			}
			// 成功送出一帧说明链路还在动，持续拥塞的计时重新开始。
			if droppable {
				r.dropSince.Store(0)
			}
		} else {
			framePool.Put(fp)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.pushStream(lane, seq, streamFin, nil, droppable)
				r.dropSince.Store(0)
				if lane == laneControl {
					// 控制通道收尾就是被控端结束了这个会话。
					r.stop("被控端关闭了会话")
				}
			} else if lane == laneControl {
				r.stop("控制通道断开")
			}
			return
		}
	}
}

// pushBlock 发一块已经装好负载的下行流帧，头 7 字节留给本函数填。
//
// fp 是这块缓冲在池子里的引用：入队成功后由 sink 在写完（或丢弃）时归还。
func (r *relay) pushBlock(lane uint8, seq uint32, flags uint8, buf []byte, fp *[]byte, droppable bool) bool {
	buf[0] = frameDownStream
	buf[1] = lane
	binary.LittleEndian.PutUint32(buf[2:6], seq)
	buf[6] = flags
	// 视频是唯一可丢的通道，也就是唯一「不紧急」的：控制、光标、剪贴板都要
	// 插到画面前面去，否则 RTT 会被自己的视频队列测成几百毫秒。
	f := outFrame{data: buf, urgent: !droppable, recycle: func() { framePool.Put(fp) }}
	return r.sink.push(f, droppable)
}

// pushStream 发一条小负载的下行流帧（流结束标志、丢帧标记）。
func (r *relay) pushStream(lane uint8, seq uint32, flags uint8, data []byte, droppable bool) bool {
	if len(data) > downChunk {
		return false
	}
	fp := framePool.Get().(*[]byte)
	buf := (*fp)[:downHeader+len(data)]
	copy(buf[downHeader:], data)
	if !r.pushBlock(lane, seq, flags, buf, fp, droppable) {
		framePool.Put(fp)
		return false
	}
	return true
}

// readDatagrams 转发控制数据报（Ping/Pong、Ack、Lost、Report 都在里面）。
//
// ReceiveDatagram 是整条 QUIC 连接共享的：同一台被控端上开两个会话时，如果每个
// relay 各自读，谁先读到谁拿走，会话号不对的那条就被当成杂包丢掉。Pong/Ack/Report
// 会随机落到错误的会话上，RTT 与码率自适应随之失灵。所以真正的读者只有一个
// （hostConn.readDatagrams），这里按会话号从分发通道里取。
func (r *relay) readDatagrams(ctx context.Context) {
	ch := r.sess.host.subscribeDatagram(r.sid)
	defer r.sess.host.unsubscribeDatagram(r.sid)
	for {
		select {
		case sealed, ok := <-ch:
			if !ok {
				return
			}
			f := make([]byte, datagramHeader+len(sealed))
			f[0] = frameDownDatagram
			f[1] = kindControlDatagram
			copy(f[datagramHeader:], sealed)
			if !r.sink.push(outFrame{data: f, urgent: true}, false) {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

// ---- 浏览器 → 被控端 -------------------------------------------------------

// upStream 把浏览器的一块密文写进对应的上行通道。控制通道的会话头在握手时
// 已经写过，大块通道按需开流；浏览器无法指定会话号，也就无法写进别的会话。
func (r *relay) upStream(lane uint8, data []byte) error {
	r.upBytes.Add(int64(len(data)))
	r.upFrames.Add(1)
	if r.firstUp.CompareAndSwap(false, true) {
		log.Printf("性能模式：会话 %d 上行首块 通道 %d 长度 %d", r.sid, lane, len(data))
	}
	switch lane {
	case laneControl:
		return r.upControl(data)
	case laneBulk:
		return r.upBulk(data)
	}
	return errUpLane
}

func (r *relay) upControl(data []byte) error {
	if len(data) == 0 || len(data) > maxControlMsg {
		return errUpSize
	}
	if !r.lim.allow() {
		return errRate
	}
	_ = r.sess.ctrl.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := r.sess.ctrl.Write(data); err != nil {
		r.stop("写入被控端失败")
		return err
	}
	return nil
}

// upBulk 写大块通道。第一条消息时开一条单向流并写上会话头，之后复用。
func (r *relay) upBulk(data []byte) error {
	if len(data) == 0 || len(data) > maxBulkMsg {
		return errUpSize
	}
	if !r.lim.allow() {
		return errRate
	}
	r.bulkMu.Lock()
	defer r.bulkMu.Unlock()
	if r.bulk == nil {
		ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
		st, err := r.conn.OpenUniStreamSync(ctx)
		cancel()
		if err != nil {
			r.stop("打开大块通道失败")
			return err
		}
		r.bulk = st
		// 会话头与第一条消息一起写：分两次小写时对端只 accept 到流、读不到数据。
		buf := make([]byte, 0, sessionHeaderLen+len(data))
		buf = append(buf, sessionHeader(r.sid, laneBulk)...)
		buf = append(buf, data...)
		_ = st.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := st.Write(buf); err != nil {
			log.Printf("写大块通道失败: %v", err)
			r.stop("写入大块通道失败")
			// 与下面的分支一致：坏流不能留着，否则后续每次写入都打在
			// 同一条已经废掉的流上。
			r.bulk = nil
			return err
		}
		return nil
	}
	_ = r.bulk.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := r.bulk.Write(data); err != nil {
		r.stop("写入大块通道失败")
		r.bulk = nil
		return err
	}
	return nil
}

// upDatagram 转发浏览器发出的控制数据报，自己补上 9 字节会话头。
func (r *relay) upDatagram(kind uint8, sealed []byte) error {
	if kind != kindControlDatagram {
		return errUpLane
	}
	r.upBytes.Add(int64(len(sealed)))
	r.upFrames.Add(1)
	if r.firstUp.CompareAndSwap(false, true) {
		log.Printf("性能模式：会话 %d 上行首块 数据报 长度 %d", r.sid, len(sealed))
	}
	if len(sealed) == 0 || len(sealed)+sessionHeaderLen > datagramMax {
		return errUpSize
	}
	if !r.lim.allow() {
		return errRate
	}
	buf := make([]byte, sessionHeaderLen+len(sealed))
	binary.LittleEndian.PutUint64(buf[:8], r.sid)
	buf[8] = kind
	copy(buf[sessionHeaderLen:], sealed)
	if err := r.conn.SendDatagram(buf); err != nil {
		r.stop("发送数据报失败")
		return err
	}
	return nil
}

// noteDrop 记录一次丢帧。
//
// 这里**不结束会话**。一直丢帧说明链路确实不够快，但也能被控端自己降码率
// 救回来；把会话踢掉只会让用户重连，然后在新会话里重复一遍同样的拥塞。
// 只在连续丢了三分钟还没恢复时打一条日志，方便回看。
func (r *relay) noteDrop() {
	r.dropFrames.Add(1)
	now := time.Now().UnixNano()
	if r.dropSince.Load() == 0 {
		r.dropSince.CompareAndSwap(0, now)
		return
	}
	first := r.dropSince.Load()
	if first == 0 || now-first < int64(videoDropLimit) {
		return
	}
	// 每个窗口最多提醒一次，别把日志刷满。
	r.dropSince.Store(now)
	log.Printf("性能模式：会话 %d 连续丢帧超过 %s（已丢 %d 帧），链路可能持续不够",
		r.sid, videoDropLimit, r.dropFrames.Load())
}

// drainStream 把一条被放弃的流读到结尾，只丢字节不转发。
//
// 目的是别在被控端眼里「半路取消一条流」：那看起来像直连路径堵了，它会把
// 同一帧改走中继再发一遍。读到 downChunk 的整数倍够多就停手，剩下的交给
// CancelRead —— 真有几百 KB 的垃圾流也不必陪它读完。
func (r *relay) drainStream(rd io.Reader) {
	fp := framePool.Get().(*[]byte)
	defer framePool.Put(fp)
	buf := (*fp)[:downChunk]
	rs, ok := rd.(*quic.ReceiveStream)
	var total int
	for total < dropDrainMax {
		if ok {
			_ = rs.SetReadDeadline(time.Now().Add(dropDrainIdle))
		}
		n, err := rd.Read(buf)
		total += n
		if err != nil {
			return
		}
		if n == 0 {
			return
		}
	}
	if ok {
		rs.CancelRead(0)
	}
}

func (r *relay) track(rs *quic.ReceiveStream) {
	r.mu.Lock()
	r.streams[rs] = struct{}{}
	r.mu.Unlock()
}

func (r *relay) untrack(rs *quic.ReceiveStream) {
	r.mu.Lock()
	delete(r.streams, rs)
	r.mu.Unlock()
}
