package daemon

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func writeMLDSA87CertAndKey(t *testing.T, dir, prefix string) (certPath, keyPath string, certPEM []byte) {
	t.Helper()
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:         true,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
	if err != nil {
		t.Fatalf("CreateCertificate ML-DSA-87: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey ML-DSA-87: %v", err)
	}
	defer clear(keyDER)

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)

	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath, certPEM
}

func TestDaemon_TLS13MLKEM1024AndMLDSA87mTLS(t *testing.T) {
	dir := t.TempDir()
	serverCert, serverKey, serverCAPEM := writeMLDSA87CertAndKey(t, dir, "server")
	clientCert, clientKey, clientCAPEM := writeMLDSA87CertAndKey(t, dir, "client")

	clientCAPath := filepath.Join(dir, "client-ca.crt")
	if err := os.WriteFile(clientCAPath, clientCAPEM, 0o600); err != nil {
		t.Fatalf("write client CA: %v", err)
	}

	store, err := sqlite.NewSQLiteStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	d := NewDaemon(Config{
		TCPAddr:         "127.0.0.1:0",
		TLSCertFile:     serverCert,
		TLSKeyFile:      serverKey,
		TLSClientCAFile: clientCAPath,
	}, mgr, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Daemon.Start mTLS failed: %v", err)
	}
	defer d.Stop()

	cliCert, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		t.Fatalf("LoadX509KeyPair client: %v", err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(serverCAPEM)

	// Client enforcing SecP384r1MLKEM1024 succeeds with TLS 1.3 + ML-KEM-1024!
	clientCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		Certificates:     []tls.Certificate{cliCert},
		RootCAs:          rootPool,
		ServerName:       "127.0.0.1",
	}
	conn, err := tls.Dial("tcp", d.BoundTCPAddr(), clientCfg)
	if err != nil {
		t.Fatalf("PQC mTLS handshake failed: %v", err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()

	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", state.Version)
	}
	if state.CurveID != tls.SecP384r1MLKEM1024 && state.CurveID != tls.MLKEM1024 {
		t.Fatalf("expected ML-KEM-1024 curve, got %v", state.CurveID)
	}

	// Pure ML-KEM-1024 client also succeeds with TLS 1.3 + ML-KEM-1024.
	purePQCCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{cliCert},
		RootCAs:          rootPool,
		ServerName:       "127.0.0.1",
	}
	pureConn, err := tls.Dial("tcp", d.BoundTCPAddr(), purePQCCfg)
	if err != nil {
		t.Fatalf("pure ML-KEM-1024 mTLS handshake failed: %v", err)
	}
	pureState := pureConn.ConnectionState()
	_ = pureConn.Close()
	if pureState.CurveID != tls.MLKEM1024 {
		t.Fatalf("expected negotiated tls.MLKEM1024, got %v", pureState.CurveID)
	}
}
