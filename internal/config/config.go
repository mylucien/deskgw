// Package config 从环境变量读取网关配置。OpenWrt 的 init 脚本把 UCI 选项映射为这些变量。
package config

import (
	"os"
	"strconv"
	"strings"
)

// Config 是网关运行参数。Perf* 一组只在打开性能模式时使用：UDP 监听地址、
// 独立的证书与私钥（被控端固定这张证书的指纹）。
type Config struct {
	Listen          string
	RedirectListen  string
	CertFile        string
	KeyFile         string
	CertNames       []string
	DataDir         string
	DBPath          string
	InitialPassword string
	CookieSecure    bool
	SessionIdleMin  int
	MaxUploadMB     int
	PerfEnabled     bool
	PerfListen      string
	PerfCert        string
	PerfKey         string
	PerfIdentity    string
	// PerfWT* 是浏览器侧 WebTransport 验证端点的一组参数：独立的 UDP 端口与
	// 一张 13 天有效期的 ECDSA 证书（浏览器要求 ≤ 14 天且只认 ECDSA）。
	PerfWTListen string
	PerfWTCert   string
	PerfWTKey    string
}

// Load 读取环境变量，未设置时使用默认值。
func Load() Config {
	c := Config{
		Listen:          env("DESKGW_LISTEN", "0.0.0.0:8443"),
		RedirectListen:  os.Getenv("DESKGW_REDIRECT_LISTEN"),
		CertFile:        env("DESKGW_CERT", ""),
		KeyFile:         env("DESKGW_KEY", ""),
		DataDir:         env("DESKGW_DATA_DIR", "/etc/deskgw"),
		InitialPassword: os.Getenv("DESKGW_INITIAL_PASSWORD"),
		CookieSecure:    envBool("DESKGW_COOKIE_SECURE", true),
		SessionIdleMin:  envInt("DESKGW_SESSION_IDLE_MIN", 30),
		MaxUploadMB:     envInt("DESKGW_MAX_UPLOAD_MB", 2048),
		PerfEnabled:     envBool("DESKGW_PERF_ENABLED", false),
		PerfListen:      env("DESKGW_PERF_LISTEN", "0.0.0.0:4433"),
		PerfCert:        env("DESKGW_PERF_CERT", ""),
		PerfKey:         env("DESKGW_PERF_KEY", ""),
		PerfIdentity:    env("DESKGW_PERF_IDENTITY", ""),
		PerfWTListen:    env("DESKGW_PERF_WT_LISTEN", "0.0.0.0:4434"),
		PerfWTCert:      env("DESKGW_PERF_WT_CERT", ""),
		PerfWTKey:       env("DESKGW_PERF_WT_KEY", ""),
	}
	names := os.Getenv("DESKGW_CERT_NAMES")
	if names == "" {
		names = "localhost,127.0.0.1"
	}
	for _, n := range strings.Split(names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			c.CertNames = append(c.CertNames, n)
		}
	}
	if c.CertFile == "" || c.KeyFile == "" {
		c.CertFile = c.DataDir + "/server.crt"
		c.KeyFile = c.DataDir + "/server.key"
	}
	// 性能模式单独一张证书：它只被被控端按指纹固定，与 HTTPS 的域名无关，
	// 换 HTTPS 证书时不会连带把所有被控端的 server_fp 弄失效。
	if c.PerfCert == "" || c.PerfKey == "" {
		c.PerfCert = c.DataDir + "/perf.crt"
		c.PerfKey = c.DataDir + "/perf.key"
	}
	if c.PerfIdentity == "" {
		c.PerfIdentity = c.DataDir + "/perf_identity"
	}
	// 这张会自己轮换（13 天），所以不能和被控端固定指纹的那张共用。
	if c.PerfWTCert == "" || c.PerfWTKey == "" {
		c.PerfWTCert = c.DataDir + "/perf_wt.crt"
		c.PerfWTKey = c.DataDir + "/perf_wt.key"
	}
	if p := os.Getenv("DESKGW_DB"); p != "" {
		c.DBPath = p
	} else {
		c.DBPath = c.DataDir + "/data.db"
	}
	return c
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	v, err := strconv.Atoi(os.Getenv(k))
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func envBool(k string, def bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
