package perfgw

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// WebTransport 的证书由浏览器按哈希固定，条件很硬：ECDSA、当下有效、有效期不超过
// 14 天。这里的断言就是这三条，改实现时别悄悄破坏。
func TestWTCert(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "wt.crt")
	keyFile := filepath.Join(dir, "wt.key")

	c := &wtCert{certFile: certFile, keyFile: keyFile}
	if err := c.load(false); err != nil {
		t.Fatalf("生成证书失败: %v", err)
	}
	hashes, notAfter := c.snapshot()
	if len(hashes) != 1 {
		t.Fatalf("哈希数量 = %d，期望 1", len(hashes))
	}

	der := readDER(t, certFile)
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("证书不是 ECDSA：浏览器不接受 serverCertificateHashes 用 RSA")
	}
	if leaf.NotAfter.After(time.Now().Add(14 * 24 * time.Hour)) {
		t.Fatalf("有效期 %v 超过 14 天", leaf.NotAfter.Sub(time.Now()))
	}
	if time.Until(leaf.NotAfter) < 24*time.Hour {
		t.Fatalf("有效期只剩 %v，太短", time.Until(leaf.NotAfter))
	}
	sum := sha256.Sum256(der)
	if want := base64.StdEncoding.EncodeToString(sum[:]); want != hashes[0] {
		t.Fatalf("哈希不符：%s != %s", hashes[0], want)
	}
	// X.509 只存到秒，内存里的 tmpl 带纳秒：比到秒就行。
	if !notAfter.Truncate(time.Second).Equal(leaf.NotAfter) {
		t.Fatalf("到期时间不一致：%v != %v", notAfter, leaf.NotAfter)
	}

	// 未到期时再启动一次不能换证：前端拿到的哈希要稳定，否则每次重启都要重取。
	c2 := &wtCert{certFile: certFile, keyFile: keyFile}
	if err := c2.load(false); err != nil {
		t.Fatalf("二次加载失败: %v", err)
	}
	if h2, _ := c2.snapshot(); h2[0] != hashes[0] {
		t.Fatal("未到期却换了证书")
	}

	// 强制换新：哈希必须变，并且新文件真的被写回磁盘。
	if err := c2.load(true); err != nil {
		t.Fatalf("换证失败: %v", err)
	}
	h3, _ := c2.snapshot()
	if h3[0] == hashes[0] {
		t.Fatal("强制换证后哈希没变")
	}
	der2 := readDER(t, certFile)
	sum2 := sha256.Sum256(der2)
	if base64.StdEncoding.EncodeToString(sum2[:]) != h3[0] {
		t.Fatal("换证后磁盘上的证书与内存里的哈希不一致")
	}
}

func readDER(t *testing.T, file string) []byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("读 %s: %v", file, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s 不是 PEM", file)
	}
	return block.Bytes
}
