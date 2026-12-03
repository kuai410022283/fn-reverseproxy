package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// writeSelfSignedCert 生成自签证书链与私钥，返回文件路径
func writeSelfSignedCert(t *testing.T, dir, domain string) (certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{domain},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certPath = filepath.Join(dir, domain+".crt")
	keyPath = filepath.Join(dir, domain+".key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	return certPath, keyPath
}

func writeCertConfig(t *testing.T, path string, entries []fnosCert) {
	t.Helper()
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func withTempCertPath(t *testing.T) (dir string, restore func()) {
	t.Helper()
	dir = t.TempDir()
	confPath := filepath.Join(dir, "network_cert_all.conf")

	certCacheMu.Lock()
	oldPath := fnosCertPath
	oldCache := certCache
	oldIssues := certIssues
	oldPaths := certWatchPaths
	oldSig := certWatchSig
	fnosCertPath = confPath
	certCacheMu.Unlock()

	restore = func() {
		certCacheMu.Lock()
		fnosCertPath = oldPath
		certCache = oldCache
		if certCache == nil {
			certCache = make(map[string]tls.Certificate)
		}
		certIssues = oldIssues
		certWatchPaths = oldPaths
		certWatchSig = oldSig
		certCacheMu.Unlock()
	}
	return dir, restore
}

func TestLoadFnOSCertsSuccess(t *testing.T) {
	dir, restore := withTempCertPath(t)
	defer restore()

	certPath, keyPath := writeSelfSignedCert(t, dir, "app.example.com")
	confPath := filepath.Join(dir, "network_cert_all.conf")
	writeCertConfig(t, confPath, []fnosCert{{
		Domain:     "app.example.com",
		SAN:        []string{"app.example.com"},
		Fullchain:  certPath,
		PrivateKey: keyPath,
	}})

	loadFnOSCerts()

	certCacheMu.RLock()
	cached := len(certCache)
	issues := len(certIssues)
	certCacheMu.RUnlock()

	if cached == 0 {
		t.Fatalf("expected certificates in cache, got %d (issues=%d)", cached, issues)
	}
	if _, ok := findCertForDomain("app.example.com"); !ok {
		t.Fatalf("expected cert lookup to succeed for app.example.com")
	}

	status := GetCertStatus()
	if got := status["total_certs"].(int); got == 0 {
		t.Fatalf("expected total_certs > 0, got %d", got)
	}
	if got := status["permission_denied"].(int); got != 0 {
		t.Fatalf("expected no permission issues, got %d", got)
	}

	list := GetCertsList()
	if len(list) != 1 || !list[0].Readable {
		t.Fatalf("expected readable cert detail, got %+v", list)
	}
}

func TestLoadFnOSCertsMissingFiles(t *testing.T) {
	dir, restore := withTempCertPath(t)
	defer restore()

	confPath := filepath.Join(dir, "network_cert_all.conf")
	writeCertConfig(t, confPath, []fnosCert{{
		Domain:     "missing.example.com",
		Fullchain:  filepath.Join(dir, "not-exist.crt"),
		PrivateKey: filepath.Join(dir, "not-exist.key"),
	}})

	loadFnOSCerts()

	certCacheMu.RLock()
	issues := append([]CertLoadIssue(nil), certIssues...)
	certCacheMu.RUnlock()

	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d: %+v", len(issues), issues)
	}
	if issues[0].PermissionDenied {
		t.Fatalf("missing file should not be flagged as permission denied")
	}
	if status := GetCertStatus(); status["total_certs"].(int) != 0 {
		t.Fatalf("expected empty cache for missing files")
	}
}

func TestCertHotReloadDetectsChange(t *testing.T) {
	dir, restore := withTempCertPath(t)
	defer restore()

	certPath, keyPath := writeSelfSignedCert(t, dir, "one.example.com")
	confPath := filepath.Join(dir, "network_cert_all.conf")
	writeCertConfig(t, confPath, []fnosCert{{
		Domain:     "one.example.com",
		Fullchain:  certPath,
		PrivateKey: keyPath,
	}})

	loadFnOSCerts()

	if certFilesChanged() {
		t.Fatalf("signature should be stable right after load")
	}

	certPath2, keyPath2 := writeSelfSignedCert(t, dir, "two.example.com")
	writeCertConfig(t, confPath, []fnosCert{
		{Domain: "one.example.com", Fullchain: certPath, PrivateKey: keyPath},
		{Domain: "two.example.com", Fullchain: certPath2, PrivateKey: keyPath2},
	})

	// 确保 mtime 有可观测变化
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(confPath, future, future)

	if !certFilesChanged() {
		t.Fatalf("expected certificate change to be detected")
	}

	ReloadCerts()

	if _, ok := findCertForDomain("two.example.com"); !ok {
		t.Fatalf("expected reloaded cert for two.example.com")
	}
	if certFilesChanged() {
		t.Fatalf("signature should be stable after reload")
	}
}

func TestCertWatcherAutoReloads(t *testing.T) {
	dir, restore := withTempCertPath(t)
	defer restore()

	certPath, keyPath := writeSelfSignedCert(t, dir, "one.example.com")
	confPath := filepath.Join(dir, "network_cert_all.conf")
	writeCertConfig(t, confPath, []fnosCert{{
		Domain:     "one.example.com",
		Fullchain:  certPath,
		PrivateKey: keyPath,
	}})

	loadFnOSCerts()

	// 缩短检测周期并启动监听
	oldInterval := certReloadInterval
	certReloadInterval = 50 * time.Millisecond
	certWatcherOnce = sync.Once{}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		certReloadInterval = oldInterval
	}()
	startCertWatcherWithCtx(ctx)

	if _, ok := findCertForDomain("two.example.com"); ok {
		t.Fatalf("two.example.com should not be cached yet")
	}

	certPath2, keyPath2 := writeSelfSignedCert(t, dir, "two.example.com")
	writeCertConfig(t, confPath, []fnosCert{
		{Domain: "one.example.com", Fullchain: certPath, PrivateKey: keyPath},
		{Domain: "two.example.com", Fullchain: certPath2, PrivateKey: keyPath2},
	})
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(confPath, future, future)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		certCacheMu.RLock()
		_, cached := certCache["two.example.com"]
		certCacheMu.RUnlock()
		if cached {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("watcher did not reload certificate within timeout")
}
