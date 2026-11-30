package perfgw

// 这个文件是 WebTransport 的**连通性验证端点**，不是数据面。
//
// 为什么要单独一个监听：浏览器侧的 WebTransport 走 HTTP/3（ALPN "h3"），而被控端
// 连的是 "airhand/1"，两条协议的 QUIC 配置要求不一样（WT 要求
// EnableStreamResetPartialDelivery 与 RequireStreamCreditRelease，这两项会改变
// 流的信用规则）。混在一个监听上，为了验证一个端点就得把被控端那条链路的语义
// 一起改，风险不成比例。所以这里开第二个 UDP 端口，只跑 WT。
//
// 它现在只做两件事：把收到的数据报原样打回去（量一次往返），把双向流读到的
// 字节写回去（确认流也能通）。真正的数据面切换要等三引擎互通验证完成再谈。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"

	"github.com/mylucien/deskgw/internal/config"
)

// wtPath 是回显端点。前端用它做一次往返测量。
const wtPath = "/perf/wt-echo"

const (
	// 浏览器要求 serverCertificateHashes 用的证书「当下有效、且有效期不超过
	// 14 天」。取 13 天，留一天余量给时钟偏差；提前 3 天换新。
	wtCertLife    = 13 * 24 * time.Hour
	wtRenewBefore = 3 * 24 * time.Hour
	// 换证检查的间隔。换证期间旧连接不受影响：新握手才会用新证书。
	wtRenewEvery = time.Hour
	// 单条回显的上限，防止有人拿它当放大器。
	wtMaxEcho = 1200
)

// wtCert 是一张会自己轮换的短命证书。
//
// 它和被控端固定指纹用的那张（perf.crt，十年有效期）必须分开：那张的指纹写在
// 每台被控端的 config.toml 里，一换就要重配所有被控端；这张按规范每 13 天就要
// 换一次，前端每次连接前现取哈希，所以换证对用户是透明的。
type wtCert struct {
	certFile string
	keyFile  string

	mu       sync.RWMutex
	cert     *tls.Certificate
	hashes   []string
	notAfter time.Time
}

// load 读取现有证书；不存在、过期或快过期就重新生成。
func (c *wtCert) load(renew bool) error {
	if !renew {
		if cert, hashes, notAfter, err := readWTCert(c.certFile, c.keyFile); err == nil {
			if time.Until(notAfter) > wtRenewBefore {
				c.set(cert, hashes, notAfter)
				return nil
			}
		}
	}
	cert, hashes, notAfter, err := createWTCert(c.certFile, c.keyFile)
	if err != nil {
		return err
	}
	c.set(cert, hashes, notAfter)
	return nil
}

func (c *wtCert) set(cert *tls.Certificate, hashes []string, notAfter time.Time) {
	c.mu.Lock()
	c.cert, c.hashes, c.notAfter = cert, hashes, notAfter
	c.mu.Unlock()
}

// get 给 TLS 握手用。每次握手现取，所以换证不需要重启监听。
func (c *wtCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cert == nil {
		return nil, fmt.Errorf("WebTransport 证书还没就绪")
	}
	return c.cert, nil
}

// snapshot 返回当前证书的 SHA-256（base64，标准编码，带填充）。
func (c *wtCert) snapshot() ([]string, time.Time) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, len(c.hashes))
	copy(out, c.hashes)
	return out, c.notAfter
}

// renewLoop 每小时看一次，快到期就换。换证失败只记日志：手上那张还能用到明天。
func (c *wtCert) renewLoop(stop <-chan struct{}) {
	t := time.NewTicker(wtRenewEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			c.mu.RLock()
			left := time.Until(c.notAfter)
			c.mu.RUnlock()
			if left > wtRenewBefore {
				continue
			}
			if err := c.load(true); err != nil {
				log.Printf("性能模式：WebTransport 证书换新失败: %v", err)
				continue
			}
			log.Printf("性能模式：WebTransport 证书已换新")
		}
	}
}

// readWTCert 读一对现成的证书文件。
func readWTCert(certFile, keyFile string) (*tls.Certificate, []string, time.Time, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, time.Time{}, fmt.Errorf("证书为空")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		// serverCertificateHashes 只接受 ECDSA 证书，RSA 会被浏览器直接拒。
		return nil, nil, time.Time{}, fmt.Errorf("证书不是 ECDSA，浏览器不接受")
	}
	return &cert, []string{certHashOf(cert.Certificate[0])}, leaf.NotAfter, nil
}

// createWTCert 生成一张 ECDSA P-256 自签证书。
func createWTCert(certFile, keyFile string) (*tls.Certificate, []string, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "deskgw-wt"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(wtCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"deskgw-wt"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if dir := filepath.Dir(certFile); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, nil, time.Time{}, fmt.Errorf("创建证书目录: %w", err)
		}
	}
	if err := os.WriteFile(certFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("写入 WebTransport 证书: %w", err)
	}
	if err := os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("写入 WebTransport 私钥: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return &cert, []string{certHashOf(der)}, tmpl.NotAfter, nil
}

// certHashOf 返回 DER 的 SHA-256，按 serverCertificateHashes 的格式编码。
func certHashOf(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// WTServer 是 WebTransport 的验证端点。它不承载任何会话数据。
type WTServer struct {
	ln   *quic.Listener
	addr string
	h3   *http3.Server
	srv  *webtransport.Server
	cert *wtCert
	stop chan struct{}
	once sync.Once
}

// newWTServer 绑定 UDP 端口并准备好 HTTP/3 处理链。端口被占时返回错误，调用方
// 只记日志即可（性能模式本身还能用）。
func newWTServer(cfg config.Config) (*WTServer, error) {
	cert := &wtCert{certFile: cfg.PerfWTCert, keyFile: cfg.PerfWTKey}
	if err := cert.load(false); err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.PerfWTListen)
	if err != nil {
		return nil, fmt.Errorf("WebTransport 监听地址不合法: %w", err)
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("监听 %s: %w", cfg.PerfWTListen, err)
	}

	mux := http.NewServeMux()
	h3 := &http3.Server{Handler: mux}
	// 这个只做连通性验证：回显字节，不读任何本地状态。跨站页面即使连上也只
	// 能听到自己发出去的回声，所以不做 Origin 限制（默认策略会因为端口不同
	// 直接拒掉，那样反而验证不了）。
	wt := &webtransport.Server{H3: h3, CheckOrigin: func(*http.Request) bool { return true }}
	mux.HandleFunc(wtPath, func(w http.ResponseWriter, r *http.Request) {
		sess, err := wt.Upgrade(w, r)
		if err != nil {
			log.Printf("性能模式：WebTransport 升级失败: %v", err)
			http.Error(w, "upgrade failed", http.StatusInternalServerError)
			return
		}
		go echoSession(sess)
	})

	ln, err := quic.Listen(pc, &tls.Config{
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{http3.NextProtoH3},
		GetCertificate: cert.get,
	}, &quic.Config{
		EnableDatagrams: true,
		// WT 的两个硬要求：没有这两项 ServeQUICConn 直接拒收这条连接。
		EnableStreamResetPartialDelivery: true,
		RequireStreamCreditRelease:       true,
		HandshakeIdleTimeout:             10 * time.Second,
		MaxIdleTimeout:                   60 * time.Second,
		KeepAlivePeriod:                  20 * time.Second,
		MaxIncomingStreams:               32,
		MaxIncomingUniStreams:            32,
	})
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("启动 WebTransport QUIC 监听: %w", err)
	}
	return &WTServer{
		ln: ln, addr: pc.LocalAddr().String(), h3: h3, srv: wt, cert: cert,
		stop: make(chan struct{}),
	}, nil
}

// start 起接受循环与换证循环。
func (s *WTServer) start() {
	go s.accept()
	go s.cert.renewLoop(s.stop)
}

func (s *WTServer) accept() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
			}
			// 单条连接握手失败（比如浏览器中途放弃）不该停掉监听。
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			if err := s.srv.ServeQUICConn(conn); err != nil {
				select {
				case <-s.stop:
				default:
					log.Printf("性能模式：WebTransport 连接结束: %v", err)
				}
			}
		}()
	}
}

func (s *WTServer) close() error {
	var err error
	s.once.Do(func() {
		close(s.stop)
		err = s.ln.Close()
	})
	return err
}

func (s *WTServer) hashes() ([]string, time.Time) { return s.cert.snapshot() }

// echoSession 把数据报原样打回去，并回显双向流上的字节。
func echoSession(sess *webtransport.Session) {
	defer func() { _ = sess.CloseWithError(0, "") }()
	ctx := sess.Context()

	go func() {
		for {
			b, err := sess.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if len(b) > wtMaxEcho {
				b = b[:wtMaxEcho]
			}
			if err := sess.SendDatagram(b); err != nil {
				return
			}
		}
	}()

	go func() {
		for {
			str, err := sess.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				defer str.Close()
				buf := make([]byte, 4<<10)
				for {
					n, rerr := str.Read(buf)
					if n > 0 {
						if _, werr := str.Write(buf[:n]); werr != nil {
							return
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
		}
	}()

	<-ctx.Done()
}
