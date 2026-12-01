// Package api 提供 REST 接口、会话中间件与静态页面托管。
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/mylucien/deskgw/internal/audit"
	"github.com/mylucien/deskgw/internal/auth"
	"github.com/mylucien/deskgw/internal/config"
	"github.com/mylucien/deskgw/internal/filegw"
	"github.com/mylucien/deskgw/internal/host"
	"github.com/mylucien/deskgw/internal/perfgw"
	"github.com/mylucien/deskgw/internal/textutil"
	"github.com/mylucien/deskgw/internal/tunnel"
	"github.com/mylucien/deskgw/internal/user"
	"github.com/mylucien/deskgw/web"
)

const sessionCookie = "deskgw_session"
const csrfCookie = "deskgw_csrf"

// defaultMaxSessions 与 users 表的默认值一致。
const defaultMaxSessions = 2

// maxSessionsHard 与后台输入框、Limits 的上限保持一致，
// 避免 UI 允许填 32、服务端却按 8 处理。
const maxSessionsHard = 32

// dummyHash 是格式合法的 argon2id 串（原始哈希全零），仅用于用户名不存在时
// 消耗与真实校验相同的 CPU 时间，消除可枚举用户的时序差异。
const dummyHash = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// serverVersion 与 openwrt/Makefile 的 PKG_VERSION 保持一致，CI 会校验两者相同。
const serverVersion = "0.3.53"

// exportWriteTimeout 是审计导出每批写入的时限。客户端停止读取时，
// 写操作会一直阻塞，handler 和数据库连接都释放不掉。
const exportWriteTimeout = 60 * time.Second

// Server 保存 API 依赖。
type Server struct {
	db          *sql.DB
	auth        *auth.Manager
	cfg         config.Config
	tickets     *tunnel.TicketManager
	gateway     *tunnel.Gateway
	fileTokens  *filegw.TokenManager
	uploads     *filegw.UploadManager
	perf        *perfgw.Server
	perfConsole *perfgw.Console
	started     time.Time
}

type ctxKey int

const sessionKey ctxKey = 1

// New 构造 HTTP handler。perf 为 nil 表示性能模式没有启用。
func New(db *sql.DB, mgr *auth.Manager, cfg config.Config, perf *perfgw.Server) http.Handler {
	s := &Server{db: db, auth: mgr, cfg: cfg, perf: perf, started: time.Now()}
	// 启动时以数据库中持久化的会话超时为准（后台可改），缺省沿用环境变量配置。
	var savedIdle string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key='session_idle_min'`).Scan(&savedIdle); err == nil {
		if n, e := strconv.Atoi(savedIdle); e == nil && n > 0 {
			mgr.SetIdle(n)
		}
	}
	s.tickets = tunnel.NewTicketManager(30 * time.Second)
	s.fileTokens = filegw.NewTokenManager(30 * time.Minute)
	s.uploads = filegw.NewUploadManager(5 * time.Minute)
	s.gateway = tunnel.NewGateway(db, s.tickets,
		func(uid any, action, target, detail, ip string) {
			writeAudit(s, uid, action, target, detail, ip)
		}, func(sessionID int64) {
			// 会话结束时同时撤销文件令牌与未完成的上传连接。
			s.fileTokens.RevokeSession(sessionID)
			s.uploads.RevokeSession(sessionID)
		})
	// 收尾上一个进程遗留的会话，并周期清理未建立连接或已失联的僵尸记录。
	s.startSessionSweeper()
	if perf != nil {
		s.wirePerfConsole()
	}
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	// clientIP 直接取 r.RemoteAddr（真实 TCP 对端），不信任 X-Forwarded-For / X-Real-IP。
	// deskgw 部署在边缘、前面无反向代理；启用 RealIP 会让伪造头绕过登录限流与票据/令牌的 IP 绑定。
	r.Use(s.securityHeaders)
	r.Use(s.issueCSRF)
	r.Use(s.bodyTimeout)

	r.Get("/api/health", func(w http.ResponseWriter, r *http.Request) {
		ok(w, map[string]any{
			"status": "ok", "version": serverVersion,
			"uptime": int(time.Since(s.started).Seconds()),
		})
	})
	// 登录同样校验双提交 Cookie：登录页会先 GET 拿到 CSRF Cookie，
	// 这样第三方站点无法在用户不知情时把浏览器登录成攻击者的账号。
	r.With(s.requireCSRF).Post("/api/login", s.login)

	// WebSocket 握手由浏览器发起，无法附加自定义 CSRF 头；
	// 会话 Cookie 同源、Origin 校验与一次性票据共同提供保护。
	r.Group(func(r chi.Router) {
		r.Use(s.requireSession)
		r.Get("/ws/rdp", s.rdpWebSocket)
		r.Get("/ws/perf", s.perfWebSocket)
	})

	r.Group(func(r chi.Router) {
		r.Use(s.requireSession)
		r.Use(s.requireCSRF)
		r.Post("/api/logout", s.logout)
		r.Post("/api/password", s.changePassword)
		r.Get("/api/me", s.me)
		r.Get("/api/hosts", s.myHosts)
		r.Post("/api/sessions", s.createSession)
		r.Post("/api/perf/ticket", s.perfTicket)
		r.Get("/api/perf/wt-hashes", s.perfWTHashes)

		r.Route("/api/files", func(r chi.Router) {
			r.Post("/token", s.createFileToken)
			r.Get("/list", s.listFiles)
			r.Post("/upload", s.uploadFile)
			r.Post("/upload/begin", s.beginUpload)
			r.Post("/upload/chunk", s.uploadChunk)
			r.Post("/upload/finish", s.finishUpload)
			r.Post("/upload/abort", s.abortUpload)
			r.Get("/download", s.downloadFile)
			r.Post("/mkdir", func(w http.ResponseWriter, q *http.Request) { s.fileMutation(w, q, "mkdir") })
			r.Post("/rename", func(w http.ResponseWriter, q *http.Request) { s.fileMutation(w, q, "rename") })
			r.Post("/delete", func(w http.ResponseWriter, q *http.Request) { s.fileMutation(w, q, "delete") })
		})

		r.Route("/api/admin", func(r chi.Router) {
			r.Use(s.requireAdmin)
			r.Route("/users", func(r chi.Router) {
				r.Get("/", s.listUsers)
				r.Post("/", s.createUser)
				r.Put("/{id}", s.updateUser)
				r.Delete("/{id}", s.deleteUser)
			})
			r.Route("/hosts", func(r chi.Router) {
				r.Get("/", s.listHosts)
				r.Post("/", s.createHost)
				r.Put("/{id}", s.updateHost)
				r.Delete("/{id}", s.deleteHost)
			})
			r.Get("/audit", s.listAudit)
			r.Get("/audit/export", s.exportAudit)
			r.Get("/sessions", s.listSessions)
			r.Delete("/sessions/{id}", s.killSession)
			r.Get("/settings", s.getSettings)
			r.Put("/settings", s.putSettings)
			r.Get("/perf", s.perfStatus)
			r.Post("/perf/{code}/approve", s.perfApprove)
		})
	})

	static := web.Handler()
	r.Method(http.MethodGet, "/", static)
	r.Handle("/*", static)
	return r
}

// ---- 中间件 ---------------------------------------------------------------

// bodyReadTimeout 是「读完整个请求体」的时限。http.Server 只配了 ReadHeaderTimeout：
// 请求头读完之后的慢速请求体（每秒一个字节）不受任何约束，未登录的 /api/login
// 也能这样长期占住连接与 goroutine。
const bodyReadTimeout = 20 * time.Second

// bodyTimeout 给带请求体的接口设读取截止时间，处理完清掉，不影响 keep-alive 上的下一个请求。
// 文件上传（直传与分块）可能传很久；WebSocket 升级后是长连接；这两类跳过。
func (s *Server) bodyTimeout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.ContentLength == 0 || skipBodyTimeout(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)); err != nil {
			// 底层连接不支持设截止时间，按原样放行。
			next.ServeHTTP(w, r)
			return
		}
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		next.ServeHTTP(w, r)
	})
}

func skipBodyTimeout(path string) bool {
	return strings.HasPrefix(path, "/ws/") || strings.HasPrefix(path, "/api/files/upload")
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		// 便于从浏览器或 curl 直接判断当前进程的版本，排查「升级了但没重启」。
		h.Set("X-Deskgw-Version", serverVersion)
		h.Set("Content-Security-Policy",
			// wasm-unsafe-eval 是编译 WebAssembly 所需的最小授权（不允许 JS eval）；
			// connect-src 以同源为主，WebSocket 与 REST 都走当前源。
			"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data: blob:; font-src 'self' data:; connect-src "+s.connectSrc(r.Host)+"; "+
				"worker-src 'self' blob:; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// connectSrc 给出 connect-src 的取值。WebTransport 验证端点在另一个 UDP 端口上，
// 对浏览器而言它与页面不是同源，'self' 盖不到——不放行的话连握手都发不出去，
// 控制台只会留一句「Refused to connect ... violates the document's Content
// Security Policy」。开启该端点时把它的 origin 加进来，关闭时不加，保持最小授权。
func (s *Server) connectSrc(reqHost string) string {
	if s.perf == nil {
		return "'self'"
	}
	if origin := wtOrigin(reqHost, s.perf.WTListen()); origin != "" {
		return "'self' " + origin
	}
	return "'self'"
}

// wtOrigin 由请求的 Host 与 WT 监听地址算出页面要连的那个 origin；
// 端点没开、端口解析不出来或与页面同源时返回空。
func wtOrigin(reqHost, listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return ""
	}
	host := reqHost
	if h, p, herr := net.SplitHostPort(reqHost); herr == nil {
		if p == port {
			// 同端口就是同源，'self' 已经覆盖。
			return ""
		}
		host = h
	} else if strings.HasPrefix(reqHost, "[") && strings.HasSuffix(reqHost, "]") {
		host = reqHost[1 : len(reqHost)-1]
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") {
		// IPv6 字面量在 origin 里要带方括号。
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + port
}

// issueCSRF 使用双提交 Cookie：Cookie 非 HttpOnly，写操作要求同值请求头。
func (s *Server) issueCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if c, err := r.Cookie(csrfCookie); err == nil {
			tok = c.Value
		}
		if tok == "" {
			tok = auth.RandomToken(24)
			http.SetCookie(w, &http.Cookie{
				Name: csrfCookie, Value: tok, Path: "/",
				HttpOnly: false, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
			})
		}
		next.ServeHTTP(w, r.WithContext(setCSRF(r.Context(), tok)))
	})
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			fail(w, http.StatusUnauthorized, "unauthorized", "请先登录")
			return
		}
		sess, valid := s.auth.Get(c.Value)
		if !valid {
			clearCookie(w, sessionCookie, s.cfg.CookieSecure)
			fail(w, http.StatusUnauthorized, "unauthorized", "登录已过期")
			return
		}
		// 滑动续期：服务端的空闲计时已在上一步刷新，Cookie 的 MaxAge 必须同步延长，
		// 否则即使服务端会话仍有效，浏览器也会在原始 30 分钟后丢弃 Cookie。
		http.SetCookie(w, &http.Cookie{
			Name: sessionCookie, Value: c.Value, Path: "/",
			HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
			MaxAge: int(s.auth.Idle().Seconds()),
		})
		next.ServeHTTP(w, r.WithContext(withSession(r.Context(), sess)))
	})
}

func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-CSRF-Token") != csrfFrom(r.Context()) {
			fail(w, http.StatusForbidden, "csrf", "CSRF 校验失败")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := fromContext(r.Context())
		if sess == nil || sess.Role != "admin" {
			fail(w, http.StatusForbidden, "forbidden", "需要管理员权限")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- 登录与会话 -----------------------------------------------------------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	ip := clientIP(r)
	key := ip + "|" + in.Username
	// 两个维度：单个账号连续失败，以及同一来源 IP 跨用户名的总失败量。
	// 后者是为防「灌满用户名表把锁定条目挤掉」而设，换用户名绕不过去。
	if s.auth.Locked(key) || s.auth.LockedIP(ip) {
		writeAudit(s, nil, "login_locked", in.Username, "", ip)
		fail(w, http.StatusTooManyRequests, "locked", "尝试次数过多，请 10 分钟后再试")
		return
	}
	u, hash, err := user.GetByUsername(s.db, in.Username)
	// 用户不存在时也要执行一次同样代价的哈希校验，否则响应时间差可用来枚举用户名。
	verified := false
	if err == nil {
		verified = auth.VerifyPassword(hash, in.Password)
	} else {
		auth.VerifyPassword(dummyHash, in.Password)
	}
	if err != nil || !u.Enabled || !verified {
		s.auth.FailFrom(key, ip)
		writeAudit(s, nullableID(u.ID), "login_failed", in.Username, "", ip)
		fail(w, http.StatusUnauthorized, "invalidCredentials", "用户名或密码错误")
		return
	}
	// 成功登录同时清掉两个维度：账号维度的连续失败，以及该出口 IP 的累计失败。
	// 后者不清的话，同一个 NAT 后的正常用户会被别人的爆破拖到 50 次锁定。
	s.auth.Clear(key)
	s.auth.ClearIP(ip)
	tok, err := s.auth.Create(u.ID, u.Username, u.Role)
	if err != nil {
		fail(w, http.StatusInternalServerError, "serverError", "创建会话失败")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/",
		HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
		MaxAge: int(s.auth.Idle().Minutes()) * 60,
	})
	writeAudit(s, u.ID, "login", u.Username, "", ip)
	ok(w, map[string]any{"user": u})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.auth.Delete(c.Value)
	}
	clearCookie(w, sessionCookie, s.cfg.CookieSecure)
	ok(w, map[string]any{})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	sess := fromContext(r.Context())
	u, err := user.Get(s.db, sess.UserID)
	if err != nil {
		fail(w, http.StatusUnauthorized, "unauthorized", "用户已不存在")
		return
	}
	// 前端的标签数上限必须与后端的并发配额一致，否则会出现「面板显示 4 个、
	// 第 3 个就被服务端拒绝」的矛盾。这里把生效值一并返回。
	limit := u.MaxSessions
	if limit <= 0 {
		limit = defaultMaxSessions
	}
	ok(w, map[string]any{
		"user": u, "csrf": csrfFrom(r.Context()),
		"limits": map[string]any{"max_sessions": limit},
	})
}

// changePassword 让登录用户改自己的密码。管理员给他人改密走 updateUser，
// 但普通用户没有自助入口时只能找管理员，README 承诺过这一点。
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	sess := fromContext(r.Context())
	var in struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	if len(in.New) < 8 {
		fail(w, http.StatusBadRequest, "invalid", "新密码至少 8 位")
		return
	}
	// 改密码同样要限速：拿到会话 Cookie 的人可以在这里无限次猜当前密码，
	// 而 Argon2 只有两个并发槽，猜的同时也把 CPU 占满。复用登录的失败计数与锁定，
	// 键单独起一个前缀，避免和登录的 ip|用户名 互相干扰。
	key := "pw|" + strconv.FormatInt(sess.UserID, 10)
	if s.auth.Locked(key) {
		writeAudit(s, sess.UserID, "user.password_locked", sess.Username, "self", clientIP(r))
		fail(w, http.StatusTooManyRequests, "locked", "尝试次数过多，请 10 分钟后再试")
		return
	}
	u, hash, err := user.GetWithHash(s.db, sess.UserID)
	if err != nil {
		writeErr(w, err)
		return
	}
	if !auth.VerifyPassword(hash, in.Old) {
		s.auth.Fail(key)
		writeAudit(s, u.ID, "user.password_failed", u.Username, "self", clientIP(r))
		fail(w, http.StatusForbidden, "invalidCredentials", "当前密码不正确")
		return
	}
	s.auth.Clear(key)
	if err := user.SetPassword(s.db, u.ID, in.New); err != nil {
		fail(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	// 旧密码签发的其他登录态一并失效，只保留当前这台。
	s.auth.RevokeUserExcept(u.ID, sess.Token)
	writeAudit(s, u.ID, "user.password", u.Username, "self", clientIP(r))
	ok(w, map[string]any{})
}

// createSession 校验权限与并发上限后签发一次性 RDP 连接票据。
func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	sess := fromContext(r.Context())
	var in struct {
		HostID int64 `json:"host_id"`
	}
	if err := readJSON(r, &in); err != nil || in.HostID < 1 {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	h, permitted := s.authorizeHost(w, sess, in.HostID)
	if !permitted {
		return
	}
	ip := clientIP(r)
	sid, created := s.newPendingSession(w, sess, in.HostID, ip, "rdp")
	if !created {
		return
	}
	tok, err := s.tickets.Issue(sess.UserID, in.HostID, sid, ip)
	if err != nil {
		_, _ = s.db.Exec(`UPDATE sessions SET state='failed', ended_at=? WHERE id=?`,
			time.Now().Unix(), sid)
		serverError(w, err)
		return
	}
	writeAudit(s, sess.UserID, "rdp.ticket", h.Name, strconv.FormatInt(sid, 10), ip)
	ok(w, map[string]any{"ticket": tok, "session_id": sid, "ws_path": "/ws/rdp?ticket=" + tok})
}

// authorizeHost 校验主机存在、已启用、用户有权访问。失败时已经写好响应。
func (s *Server) authorizeHost(w http.ResponseWriter, sess *auth.Session, hostID int64) (host.Host, bool) {
	h, err := host.Get(s.db, hostID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !h.Enabled) {
		fail(w, http.StatusNotFound, "notFound", "主机不存在或已停用")
		return host.Host{}, false
	}
	if err != nil {
		serverError(w, err)
		return host.Host{}, false
	}
	if sess.Role != "admin" {
		var granted int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM user_hosts WHERE user_id=? AND host_id=?`,
			sess.UserID, hostID).Scan(&granted); err != nil {
			serverError(w, err)
			return host.Host{}, false
		}
		if granted == 0 {
			fail(w, http.StatusForbidden, "forbidden", "无权访问该主机")
			return host.Host{}, false
		}
	}
	return h, true
}

// newPendingSession 在并发上限内建一条 pending 会话记录，返回会话 id。
//
// 检查与插入必须原子：否则两个同时到达的请求都能读到同一个未达上限的计数，
// 各自建一条会话，突破 max_sessions。超过 90 秒仍未升级为 WebSocket 的
// pending 记录视为废票（票据 30 秒过期），不再占用名额，避免升级失败或
// 客户端放弃后要等清理任务才释放。
func (s *Server) newPendingSession(w http.ResponseWriter, sess *auth.Session, hostID int64, ip, mode string) (int64, bool) {
	u, err := user.Get(s.db, sess.UserID)
	if err != nil {
		serverError(w, err)
		return 0, false
	}
	limit := u.MaxSessions
	if limit <= 0 {
		limit = defaultMaxSessions
	}
	if limit > maxSessionsHard {
		limit = maxSessionsHard
	}
	tx, err := s.db.Begin()
	if err != nil {
		serverError(w, err)
		return 0, false
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sessions
		WHERE user_id=? AND (state='active' OR (state='pending' AND started_at > ?))`,
		sess.UserID, time.Now().Unix()-90).Scan(&active); err != nil {
		serverError(w, err)
		return 0, false
	}
	if active >= limit {
		fail(w, http.StatusTooManyRequests, "limit", "已达到并发会话上限")
		return 0, false
	}
	res, err := tx.Exec(`INSERT INTO sessions (user_id, host_id, client_ip, started_at, state, mode)
		VALUES (?, ?, ?, ?, 'pending', ?)`,
		sess.UserID, hostID, ip, time.Now().Unix(), mode)
	if err != nil {
		serverError(w, err)
		return 0, false
	}
	sid, err := res.LastInsertId()
	if err != nil {
		serverError(w, err)
		return 0, false
	}
	if err := tx.Commit(); err != nil {
		serverError(w, err)
		return 0, false
	}
	return sid, true
}

// rdpWebSocket 将已登录的请求交给隧道网关处理。
func (s *Server) rdpWebSocket(w http.ResponseWriter, r *http.Request) {
	sess := fromContext(r.Context())
	s.gateway.Serve(w, r, sess)
}

func (s *Server) myHosts(w http.ResponseWriter, r *http.Request) {
	sess := fromContext(r.Context())
	var list []host.Host
	var err error
	if sess.Role == "admin" {
		list, err = host.List(s.db)
	} else {
		list, err = host.ListByUser(s.db, sess.UserID)
	}
	if err != nil {
		serverError(w, err)
		return
	}
	ok(w, list)
}

// ---- 用户管理 -------------------------------------------------------------

func (s *Server) listUsers(w http.ResponseWriter, _ *http.Request) {
	list, err := user.List(s.db)
	if err != nil {
		serverError(w, err)
		return
	}
	ok(w, list)
}

type userInput struct {
	Username       string  `json:"username"`
	Password       string  `json:"password"`
	Role           string  `json:"role"`
	Enabled        bool    `json:"enabled"`
	AllowFile      bool    `json:"allow_file"`
	AllowClipboard bool    `json:"allow_clipboard"`
	MaxSessions    int     `json:"max_sessions"`
	HostIDs        []int64 `json:"host_ids"`
}

func inputToUser(in userInput) user.User {
	return user.User{
		Username: in.Username, Role: in.Role, Enabled: in.Enabled,
		AllowFile: in.AllowFile, AllowClipboard: in.AllowClipboard,
		MaxSessions: in.MaxSessions, HostIDs: in.HostIDs,
	}
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in userInput
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	if in.MaxSessions <= 0 {
		in.MaxSessions = defaultMaxSessions
	}
	if in.MaxSessions > maxSessionsHard {
		fail(w, http.StatusBadRequest, "invalid", "并发会话上限须在 1–32 之间")
		return
	}
	id, err := user.Create(s.db, inputToUser(in), in.Password, in.HostIDs)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid", userMessage(err))
		return
	}
	writeAudit(s, idFromContext(r), "user.create", in.Username, "", clientIP(r))
	ok(w, map[string]any{"id": id})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "ID 不正确")
		return
	}
	var in userInput
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	if in.MaxSessions <= 0 {
		in.MaxSessions = defaultMaxSessions
	}
	if in.MaxSessions > maxSessionsHard {
		fail(w, http.StatusBadRequest, "invalid", "并发会话上限须在 1–32 之间")
		return
	}
	target, err := user.Get(s.db, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	// 最后一个启用的管理员被降级或停用后，后台将无人可进，只能改数据库。
	if target.Role == "admin" && target.Enabled && (in.Role != "admin" || !in.Enabled) {
		n, err := user.CountAdmins(s.db)
		if err != nil {
			serverError(w, err)
			return
		}
		if n <= 1 {
			fail(w, http.StatusBadRequest, "invalid", "至少保留一个启用的管理员")
			return
		}
	}
	if err := user.Update(s.db, id, inputToUser(in), in.Password, in.HostIDs); err != nil {
		writeErr(w, err)
		return
	}
	// 角色、启用状态或密码变化后，旧登录态必须失效：
	// 会话里缓存了角色，降权后旧 Cookie 仍能访问管理接口。
	if !in.Enabled || in.Role != target.Role || in.Password != "" {
		if sess := fromContext(r.Context()); sess != nil && sess.UserID == id {
			// 管理员改自己的密码：保留当前这台的登录态，其余设备踢掉。
			s.auth.RevokeUserExcept(id, sess.Token)
		} else {
			s.auth.RevokeUser(id)
		}
	}
	// 停用或降权后，已经建立的远程会话也要断开：否则被停用的账号可以
	// 继续用旧标签操作远端的桌面，直到自己关掉为止。
	if !in.Enabled || in.Role != target.Role {
		s.gateway.CloseUser(id)
		if s.perfConsole != nil {
			s.perfConsole.CloseUser(id)
		}
	} else if lost := lostGrants(target.HostIDs, in.HostIDs); len(lost) > 0 {
		// 只收走了部分主机的授权：断掉这些主机上的会话，其他会话留着。
		// 之前只在停用/改角色时断，于是「取消勾选某台主机」对已经在跑
		// 的 RDP / 性能模式会话完全无效，用户还能继续操作到下一次重连。
		s.gateway.CloseUserHosts(id, lost)
		if s.perfConsole != nil {
			s.perfConsole.CloseUserHosts(id, lost)
		}
	}
	writeAudit(s, idFromContext(r), "user.update", in.Username, "", clientIP(r))
	ok(w, map[string]any{})
}

// lostGrants 返回「原来授权过、这次被取消」的主机集合。
func lostGrants(oldIDs, newIDs []int64) map[int64]bool {
	if len(oldIDs) == 0 {
		return nil
	}
	keep := make(map[int64]bool, len(newIDs))
	for _, id := range newIDs {
		keep[id] = true
	}
	var lost map[int64]bool
	for _, id := range oldIDs {
		if !keep[id] {
			if lost == nil {
				lost = make(map[int64]bool, 2)
			}
			lost[id] = true
		}
	}
	return lost
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "ID 不正确")
		return
	}
	sess := fromContext(r.Context())
	if sess != nil && sess.UserID == id {
		fail(w, http.StatusBadRequest, "invalid", "不能删除当前登录的账号")
		return
	}
	target, err := user.Get(s.db, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	if target.Role == "admin" && target.Enabled {
		n, err := user.CountAdmins(s.db)
		if err != nil {
			serverError(w, err)
			return
		}
		if n <= 1 {
			fail(w, http.StatusBadRequest, "invalid", "至少保留一个启用的管理员")
			return
		}
	}
	if err := user.Delete(s.db, id); err != nil {
		writeErr(w, err)
		return
	}
	s.auth.RevokeUser(id)
	s.gateway.CloseUser(id)
	if s.perfConsole != nil {
		s.perfConsole.CloseUser(id)
	}
	writeAudit(s, idFromContext(r), "user.delete", strconv.FormatInt(id, 10), "", clientIP(r))
	ok(w, map[string]any{})
}

// ---- 主机管理 -------------------------------------------------------------

func (s *Server) listHosts(w http.ResponseWriter, _ *http.Request) {
	list, err := host.List(s.db)
	if err != nil {
		serverError(w, err)
		return
	}
	ok(w, list)
}

func (s *Server) createHost(w http.ResponseWriter, r *http.Request) {
	h, err := readHost(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", err.Error())
		return
	}
	if err := host.Create(s.db, &h); err != nil {
		fail(w, http.StatusBadRequest, "invalid", userMessage(err))
		return
	}
	writeAudit(s, idFromContext(r), "host.create", h.Name, h.Address, clientIP(r))
	ok(w, map[string]any{"id": h.ID})
}

func (s *Server) updateHost(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "ID 不正确")
		return
	}
	h, err := readHost(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", err.Error())
		return
	}
	// 先取旧值：只有地址、端口或启用状态真的变了，隧道才需要断。
	// 原来的实现无条件断开，改一条备注也会把正在用的人踢下线。
	old, oldErr := host.Get(s.db, id)
	if err := host.Update(s.db, id, h); err != nil {
		writeErr(w, err)
		return
	}
	changed := oldErr != nil || old.Address != h.Address || old.RDPPort != h.RDPPort ||
		old.SMBPort != h.SMBPort || old.Enabled != h.Enabled
	// 连接方式里去掉 rdp 也要断：不然已经在跑的隧道不会看 Modes，
	// 继续跑到用户自己关标签，等于「停用了还能用」。
	if oldErr == nil && textutil.HasMode(old.Modes, "rdp") && !textutil.HasMode(h.Modes, "rdp") {
		changed = true
	}
	if changed {
		s.gateway.CloseHost(id)
		if s.perfConsole != nil {
			s.perfConsole.CloseHost(id)
		}
	}
	// 去掉 perf 连接方式后，别再让已批准的被控端挂在注册表里。
	if oldErr == nil && textutil.HasMode(old.Modes, "perf") && !textutil.HasMode(h.Modes, "perf") && s.perf != nil {
		s.perf.Forget(uint32(id))
	}
	writeAudit(s, idFromContext(r), "host.update", h.Name, h.Address, clientIP(r))
	ok(w, map[string]any{})
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "ID 不正确")
		return
	}
	if err := host.Delete(s.db, id); err != nil {
		writeErr(w, err)
		return
	}
	// 删了主机就要把指向它的隧道一起收掉，否则会话会继续跑到用户自己关标签；
	// 性能模式的注册表也要清，否则主键被复用后新的批准会报「id 已被占用」。
	s.gateway.CloseHost(id)
	if s.perfConsole != nil {
		s.perfConsole.CloseHost(id)
	}
	if s.perf != nil {
		s.perf.Forget(uint32(id))
	}
	writeAudit(s, idFromContext(r), "host.delete", strconv.FormatInt(id, 10), "", clientIP(r))
	ok(w, map[string]any{})
}

func readHost(r *http.Request) (host.Host, error) {
	var h host.Host
	if err := readJSON(r, &h); err != nil {
		return h, err
	}
	if h.RDPPort == 0 {
		h.RDPPort = 3389
	}
	if h.SMBPort == 0 {
		h.SMBPort = 445
	}
	if h.Modes == "" {
		h.Modes = "rdp"
	}
	if h.CreatedAt == 0 {
		h.CreatedAt = time.Now().Unix()
	}
	return h, nil
}

// ---- 审计 / 会话 / 设置 --------------------------------------------------

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	uid, _ := strconv.ParseInt(q.Get("user_id"), 10, 64)
	list, err := audit.List(s.db, uid, q.Get("action"), q.Get("q"), limit, offset)
	if err != nil {
		serverError(w, err)
		return
	}
	ok(w, list)
}

// exportAudit 把审计事件流式导出为 CSV。
// 逐行写出而不是先读进内存，导出量只受时间范围限制，不再被分页上限截断。
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uid, _ := strconv.ParseInt(q.Get("user_id"), 10, 64)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="deskgw-audit.csv"`)
	_, _ = w.Write([]byte("\xef\xbb\xbf时间,用户,动作,目标,详情,来源IP\n"))
	flusher, _ := w.(http.Flusher)
	// 客户端长时间收不动就中断，避免 handler 与数据库连接被无限占用。
	// 服务端没有全局 WriteTimeout（要为 WebSocket 让路），只能在这里按批刷新。
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(exportWriteTimeout))
	count := 0
	err := audit.Each(s.db, uid, q.Get("action"), q.Get("q"), 0, func(e audit.Event) error {
		var b strings.Builder
		row := []string{
			time.Unix(e.TS, 0).Format("2006-01-02 15:04:05"),
			e.Username, e.Action, e.Target, e.Detail, e.ClientIP,
		}
		for i, cell := range row {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(cell))
		}
		b.WriteByte('\n')
		if _, err := w.Write([]byte(b.String())); err != nil {
			return err
		}
		count++
		if count%500 == 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(exportWriteTimeout))
			if flusher != nil {
				flusher.Flush()
			}
		}
		return nil
	})
	if err != nil {
		// 表头已经发出，无法再改状态码；中断响应让客户端得到不完整的文件。
		return
	}
	writeAudit(s, idFromContext(r), "audit.export", "", strconv.Itoa(count), clientIP(r))
}

func csvCell(s string) string {
	// CSV 公式注入防护：Excel 会把以 = + - @ 或控制字符开头的单元格当公式执行，
	// 审计内容可能包含用户可控的用户名与文件名，导出前统一加前导单引号。
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	if !strings.ContainsAny(s, ",\"\n\r") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

type sessionView struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	HostID    int64  `json:"host_id"`
	HostName  string `json:"host_name"`
	ClientIP  string `json:"client_ip"`
	StartedAt int64  `json:"started_at"`
	EndedAt   any    `json:"ended_at"`
	State     string `json:"state"`
	Mode      string `json:"mode"`
	// Detail 记录会话结束原因（如“无法连接目标主机”），排障时后台直接可见。
	Detail string `json:"detail"`
	Live   bool   `json:"live"`
	// Closable 表示这条记录仍占用并发配额，后台可以对它执行「强制下线」；
	// 包括网关重启后残留、内存里已无连接的僵尸记录。
	Closable bool `json:"closable"`
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&total); err != nil {
		serverError(w, err)
		return
	}
	rows, err := s.db.Query(`SELECT se.id, COALESCE(u.username,''), se.host_id,
		COALESCE(h.name,''), se.client_ip, se.started_at, se.ended_at, se.state, se.mode, se.detail
		FROM sessions se LEFT JOIN users u ON u.id=se.user_id
		LEFT JOIN hosts h ON h.id=se.host_id
		ORDER BY se.id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		serverError(w, err)
		return
	}
	defer rows.Close()
	live := s.gateway.LiveIDs()
	out := []sessionView{}
	for rows.Next() {
		var v sessionView
		var ended sql.NullInt64
		if err := rows.Scan(&v.ID, &v.Username, &v.HostID, &v.HostName, &v.ClientIP,
			&v.StartedAt, &ended, &v.State, &v.Mode, &v.Detail); err != nil {
			serverError(w, err)
			return
		}
		if ended.Valid {
			v.EndedAt = ended.Int64
		}
		v.Live = live[v.ID]
		v.Closable = v.Live || v.State == "pending" || v.State == "active"
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		serverError(w, err)
		return
	}
	ok(w, map[string]any{
		"web_sessions": s.auth.ActiveSessions(),
		"sessions":     out,
		"total":        total,
		"limit":        limit,
		"offset":       offset,
	})
}

func (s *Server) killSession(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "ID 不正确")
		return
	}
	// 先落 killed 状态并撤销文件令牌，再触发网关关闭。
	// 这样网关异步的 endSession 因 ended_at 已置而不会覆盖状态或重复撤销。
	res, err := s.db.Exec(`UPDATE sessions SET state='killed', ended_at=? WHERE id=? AND ended_at IS NULL`,
		time.Now().Unix(), id)
	if err != nil {
		serverError(w, err)
		return
	}
	if n, err := res.RowsAffected(); err == nil && n > 0 {
		s.fileTokens.RevokeSession(id)
		s.uploads.RevokeSession(id)
	}
	// 记录可能早已结束（僵尸），此时 CloseSession 不命中，但仍应尝试关闭潜在连接。
	var mode string
	_ = s.db.QueryRow(`SELECT mode FROM sessions WHERE id=?`, id).Scan(&mode)
	if mode == "perf" {
		if s.perfConsole != nil {
			s.perfConsole.CloseSession(id)
		}
		writeAudit(s, idFromContext(r), "perf.kick", strconv.FormatInt(id, 10), "", clientIP(r))
	} else {
		s.gateway.CloseSession(id)
		writeAudit(s, idFromContext(r), "rdp.kill", strconv.FormatInt(id, 10), "", clientIP(r))
	}
	ok(w, map[string]any{})
}

var allowedSettings = map[string]bool{
	"session_idle_min":  true,
	"max_upload_mb":     true,
	"perf.enabled":      false, // 开关只在启动时读，改库不会拉起 QUIC 监听
	"perf.max_sessions": true,
	"perf.max_per_host": true,
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	// 以生效值为底：UCI 只是首次启动的初始值，没在后台保存过时数据库里没有记录，
	// 前端不该拿到空对象再自己编 30/2048 这些写死的默认值。
	out := map[string]string{
		"session_idle_min":  strconv.Itoa(s.cfg.SessionIdleMin),
		"max_upload_mb":     strconv.Itoa(s.cfg.MaxUploadMB),
		"perf.max_sessions": "2",
		"perf.max_per_host": "1",
	}
	rows, err := s.db.Query(`SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		serverError(w, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			serverError(w, err)
			return
		}
		out[k] = v
	}
	ok(w, out)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := readJSON(r, &in); err != nil {
		fail(w, http.StatusBadRequest, "badRequest", "请求格式不正确")
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		serverError(w, err)
		return
	}
	defer tx.Rollback()
	for k, v := range in {
		allowed, exists := allowedSettings[k]
		if !exists || !allowed {
			fail(w, http.StatusBadRequest, "invalid", "设置项 "+k+" 暂不可用")
			return
		}
		if k == "session_idle_min" {
			n, e := strconv.Atoi(v)
			if e != nil || n <= 0 {
				fail(w, http.StatusBadRequest, "invalid", "会话空闲超时须为正整数")
				return
			}
		}
		if k == "perf.max_sessions" || k == "perf.max_per_host" {
			n, e := strconv.Atoi(v)
			if e != nil || n <= 0 || n > maxSessionsHard {
				fail(w, http.StatusBadRequest, "invalid", "性能模式名额须为 1–32 之间的整数")
				return
			}
			if k == "perf.max_per_host" && n > 8 {
				fail(w, http.StatusBadRequest, "invalid", "每台主机的同时会话数不能超过 8")
				return
			}
		}
		if k == "max_upload_mb" {
			n, e := strconv.Atoi(v)
			if e != nil || n <= 0 || n > 102400 {
				fail(w, http.StatusBadRequest, "invalid", "上传上限须为 1–102400 之间的整数（MB）")
				return
			}
		}
		if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
			serverError(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		serverError(w, err)
		return
	}
	// 会话空闲超时需在运行时即时生效，而不只是写库。
	if v, exists := in["session_idle_min"]; exists {
		if n, e := strconv.Atoi(v); e == nil {
			s.auth.SetIdle(n)
		}
	}
	// 性能模式的并发上限同理：改完立刻对下一次连接生效。
	// 两个键可能同时提交，只重载一次就够。
	_, hasPerfMax := in["perf.max_sessions"]
	_, hasPerfHost := in["perf.max_per_host"]
	if hasPerfMax || hasPerfHost {
		s.reloadPerfLimits()
	}
	writeAudit(s, idFromContext(r), "settings.update", strings.Join(keysOf(in), ","), "", clientIP(r))
	ok(w, map[string]any{})
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// ---- 工具 -----------------------------------------------------------------

func readJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, "notFound", "对象不存在")
		return
	}
	fail(w, http.StatusBadRequest, "invalid", userMessage(err))
}

// userMessage 把数据库原始错误翻译成用户能看懂的话。
// 直接把 "UNIQUE constraint failed: users.username" 甩给前端，等于把表名和
// 索引结构一起暴露出去，普通用户也不知道该改什么。
func userMessage(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed: users.username"):
		return "用户名已存在"
	case strings.Contains(msg, "UNIQUE constraint failed: hosts.id"):
		return "主机 ID 已被占用，请换一个"
	case strings.Contains(msg, "UNIQUE constraint failed"):
		return "记录已存在"
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return "关联的主机或用户不存在"
	case strings.Contains(msg, "database is locked"), strings.Contains(msg, "database table is locked"):
		return "数据库正忙，请稍后重试"
	}
	return msg
}

// serverError 记录详细错误到日志，但只向客户端返回通用文案，
// 避免 SQL、路径、内部地址等信息随 500 响应泄漏。
func serverError(w http.ResponseWriter, err error) {
	log.Printf("内部错误: %v", err)
	fail(w, http.StatusInternalServerError, "serverError", "服务器内部错误")
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	failWith(w, status, code, msg, nil)
}

// failWith 在错误体里附带结构化数据（例如分片上传期望的偏移量），
// 前端不用从文案里正则抠数字。
func failWith(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	body := map[string]any{"code": code, "message": msg}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": body})
}

func ok(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: name == sessionCookie, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

func nullableID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func pathID(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(chi.URLParam(r, name), 10, 64)
}

func idFromContext(r *http.Request) any {
	if s := fromContext(r.Context()); s != nil {
		return s.UserID
	}
	return nil
}

func withSession(ctx context.Context, s *auth.Session) context.Context {
	return context.WithValue(ctx, sessionKey, s)
}

func fromContext(ctx context.Context) *auth.Session {
	s, _ := ctx.Value(sessionKey).(*auth.Session)
	return s
}

func setCSRF(ctx context.Context, tok string) context.Context {
	return context.WithValue(ctx, csrfKey, tok)
}

func csrfFrom(ctx context.Context) string {
	v, _ := ctx.Value(csrfKey).(string)
	return v
}

type csrfCtxKey int

const csrfKey csrfCtxKey = 2

func writeAudit(s *Server, userID any, action, target, detail, ip string) {
	_ = audit.Write(s.db, userID, action, target, detail, ip)
}
