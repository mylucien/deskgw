package api

import "testing"

// wtOrigin 决定面板上的「测试 WebTransport」能不能真的发出握手：算错就等于
// 又把端口交给 CSP 拦一次，所以各种 Host 形态都钉死。
func TestWTOOrigin(t *testing.T) {
	cases := []struct {
		name    string
		reqHost string
		listen  string
		want    string
	}{
		{"带端口的 IPv4", "192.168.1.1:8443", "0.0.0.0:4434", "https://192.168.1.1:4434"},
		{"不带端口的主机名", "desk.example.com", "0.0.0.0:4434", "https://desk.example.com:4434"},
		{"监听地址只写端口", "desk.example.com:8443", ":4434", "https://desk.example.com:4434"},
		{"带端口的 IPv6", "[fe80::1]:8443", "0.0.0.0:4434", "https://[fe80::1]:4434"},
		{"裸 IPv6", "[fe80::1]", "0.0.0.0:4434", "https://[fe80::1]:4434"},
		// 与页面同端口属于同源，'self' 已经覆盖，不必重复写。
		{"与页面同端口", "192.168.1.1:4434", "0.0.0.0:4434", ""},
		// 端点没开时不该往 CSP 里加东西。
		{"端点未启用", "192.168.1.1:8443", "", ""},
		{"Host 为空", "", "0.0.0.0:4434", ""},
		{"监听地址没有端口", "192.168.1.1:8443", "0.0.0.0", ""},
	}
	for _, c := range cases {
		if got := wtOrigin(c.reqHost, c.listen); got != c.want {
			t.Errorf("%s: wtOrigin(%q, %q) = %q, 期望 %q", c.name, c.reqHost, c.listen, got, c.want)
		}
	}
}
