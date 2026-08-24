package tlsenum

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestScanLocalTLS12ServerFindsCipher(t *testing.T) {
	address := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{testCertificate(t)},
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	options := DefaultOptions(address, "localhost")
	options.Timeout = 2 * time.Second
	options.Versions = []uint16{tls.VersionTLS12}
	options.IncludeInsecure = false
	options.ProbeGroups = false
	options.ProbeTLS13Ciphers = false

	report, err := Scan(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Scans) != 1 || !report.Scans[0].Supported {
		t.Fatalf("TLS 1.2 scan = %#v", report.Scans)
	}
	for _, cipher := range report.Scans[0].Ciphers {
		if cipher.ID == tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			if !cipher.Supported {
				t.Fatalf("cipher error = %q", cipher.Error)
			}
			return
		}
	}
	t.Fatal("expected TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 probe")
}

func TestScanLocalTLS13ServerFindsCipherAndHybridGroup(t *testing.T) {
	address := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{testCertificate(t)},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curveX25519MLKEM768, tls.X25519, tls.CurveP256},
	})
	options := DefaultOptions(address, "localhost")
	options.Timeout = 2 * time.Second
	options.Versions = []uint16{tls.VersionTLS13}
	options.IncludeInsecure = false

	report, err := Scan(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Scans) != 1 || !report.Scans[0].Supported {
		t.Fatalf("TLS 1.3 scan = %#v", report.Scans)
	}
	sawCipher := false
	for _, cipher := range report.Scans[0].Ciphers {
		sawCipher = sawCipher || cipher.Supported
	}
	if !sawCipher {
		t.Fatal("expected a supported TLS 1.3 cipher")
	}
	for _, group := range report.Scans[0].Groups {
		if group.Name == "X25519MLKEM768" {
			if !group.Supported {
				t.Fatalf("hybrid group error = %q", group.Error)
			}
			return
		}
	}
	t.Fatal("expected X25519MLKEM768 probe")
}

func startTLSServer(t *testing.T, config *tls.Config) string {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				tlsConnection, ok := connection.(*tls.Conn)
				if !ok {
					return
				}
				_ = tlsConnection.Handshake()
				_ = tlsConnection.SetDeadline(time.Now().Add(50 * time.Millisecond))
				_, _ = io.Copy(io.Discard, tlsConnection)
			}()
		}
	}()
	return listener.Addr().String()
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}
