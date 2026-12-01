package tlsenum

import (
	"bytes"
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

func TestScanLocalTLS13ServerFindsCipherAndPostQuantumGroups(t *testing.T) {
	address := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{testCertificate(t)},
		MinVersion:   tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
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
	seenGroups := map[string]GroupScan{}
	for _, group := range report.Scans[0].Groups {
		seenGroups[group.Name] = group
	}
	for _, name := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"} {
		group, ok := seenGroups[name]
		if !ok {
			t.Fatalf("expected %s probe", name)
		}
		if !group.Supported {
			t.Fatalf("%s group error = %q", name, group.Error)
		}
	}
	for _, group := range report.Scans[0].Groups {
		if !group.Supported {
			t.Fatalf("default scan should only include supported groups, got unsupported %s", group.Name)
		}
	}

	options.IncludeAllGroups = true
	allReport, err := Scan(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if len(allReport.Scans[0].Groups) != len(KnownGroups()) {
		t.Fatalf("IncludeAllGroups len = %d, want %d", len(allReport.Scans[0].Groups), len(KnownGroups()))
	}
	sawUnsupported := false
	for _, group := range allReport.Scans[0].Groups {
		if !group.Supported {
			sawUnsupported = true
			break
		}
	}
	if !sawUnsupported {
		t.Fatal("expected IncludeAllGroups to include unsupported groups")
	}
}

func TestBuildTLS13ClientHelloIncludesPostQuantumSignatureSchemes(t *testing.T) {
	hello, err := buildTLS13ClientHello("localhost", []uint16{tls.TLS_AES_128_GCM_SHA256}, rawTLS13GroupIDs())
	if err != nil {
		t.Fatal(err)
	}
	wantSchemes := []tls.SignatureScheme{
		tls.MLDSA44,
		tls.MLDSA65,
		tls.MLDSA87,
		SigSLHDSASHA2128s,
		SigSLHDSASHA2256f,
		SigSLHDSASHAKE128s,
		SigSLHDSASHAKE256f,
	}
	for _, scheme := range wantSchemes {
		encoded := []byte{byte(scheme >> 8), byte(scheme)}
		if !bytes.Contains(hello, encoded) {
			t.Errorf("ClientHello missing signature scheme 0x%04x", uint16(scheme))
		}
	}
}

func TestCIRCLKeySharesMatchExpectedWireSizes(t *testing.T) {
	tests := []struct {
		group    tls.CurveID
		wantSize int
	}{
		{GroupMLKEM512, 800},
		{GroupMLKEM768, 1184},
		{tls.MLKEM1024, 1568},
		{tls.X25519MLKEM768, 1184 + 32},
		{tls.SecP256r1MLKEM768, 65 + 1184},
		{tls.SecP384r1MLKEM1024, 97 + 1568},
		{GroupX25519Kyber768Draft00, 32 + 1184},
		{GroupSecP256r1Kyber768Draft00, 65 + 1184},
		{GroupX25519Kyber512Draft00, 32 + 800},
	}
	for _, test := range tests {
		share, err := keyShare(test.group)
		if err != nil {
			t.Fatalf("keyShare(%s): %v", groupDisplayName(test.group), err)
		}
		if len(share) != test.wantSize {
			t.Errorf("keyShare(%s) len = %d, want %d", groupDisplayName(test.group), len(share), test.wantSize)
		}
	}
}

func TestProbeCIRCLTLS13GroupAgainstMockServer(t *testing.T) {
	for _, group := range []tls.CurveID{GroupMLKEM768, GroupX25519Kyber768Draft00} {
		t.Run(groupDisplayName(group), func(t *testing.T) {
			scheme := circlKEMScheme(group)
			if scheme == nil {
				t.Fatalf("missing CIRCL KEM scheme for %s", groupDisplayName(group))
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })

			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				header := make([]byte, 5)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				recordLen := int(header[3])<<8 | int(header[4])
				payload := make([]byte, recordLen)
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
				clientShare, ok := extractFirstKeyShare(payload, group)
				if !ok {
					return
				}
				pk, err := scheme.UnmarshalBinaryPublicKey(clientShare)
				if err != nil {
					return
				}
				ct, _, err := scheme.Encapsulate(pk)
				if err != nil {
					return
				}
				_, _ = conn.Write(buildMockTLS13ServerHello(tls.TLS_AES_128_GCM_SHA256, group, ct))
			}()

			options := DefaultOptions(listener.Addr().String(), "localhost")
			options.Timeout = 2 * time.Second
			result := probeTLS13Group(context.Background(), options, group)
			if !result.Supported {
				t.Fatalf("probeTLS13Group(%s) error = %q", groupDisplayName(group), result.Error)
			}
			if result.Provider != "circl" || result.Probe != "raw-clienthello" {
				t.Errorf("result metadata = provider=%q probe=%q", result.Provider, result.Probe)
			}
			if result.Cipher != "TLS_AES_128_GCM_SHA256" {
				t.Errorf("result.Cipher = %q, want TLS_AES_128_GCM_SHA256", result.Cipher)
			}
		})
	}
}

func extractFirstKeyShare(handshake []byte, wantGroup tls.CurveID) ([]byte, bool) {
	if len(handshake) < 4+34 {
		return nil, false
	}
	pos := 4 + 2 + 32
	if pos >= len(handshake) {
		return nil, false
	}
	sessionIDLen := int(handshake[pos])
	pos += 1 + sessionIDLen
	if pos+2 > len(handshake) {
		return nil, false
	}
	cipherLen := int(handshake[pos])<<8 | int(handshake[pos+1])
	pos += 2 + cipherLen
	if pos >= len(handshake) {
		return nil, false
	}
	compLen := int(handshake[pos])
	pos += 1 + compLen
	if pos+2 > len(handshake) {
		return nil, false
	}
	extLen := int(handshake[pos])<<8 | int(handshake[pos+1])
	pos += 2
	end := pos + extLen
	if end > len(handshake) {
		return nil, false
	}
	for pos+4 <= end {
		extType := uint16(handshake[pos])<<8 | uint16(handshake[pos+1])
		eLen := int(handshake[pos+2])<<8 | int(handshake[pos+3])
		pos += 4
		if pos+eLen > end {
			return nil, false
		}
		if extType == 51 && eLen >= 6 {
			shares := handshake[pos+2 : pos+eLen]
			group := tls.CurveID(uint16(shares[0])<<8 | uint16(shares[1]))
			keyLen := int(shares[2])<<8 | int(shares[3])
			if group == wantGroup && 4+keyLen <= len(shares) {
				return shares[4 : 4+keyLen], true
			}
		}
		pos += eLen
	}
	return nil, false
}

func buildMockTLS13ServerHello(cipher uint16, group tls.CurveID, keyExchange []byte) []byte {
	var body bytes.Buffer
	writeUint16(&body, tls.VersionTLS12)
	body.Write(make([]byte, 32))
	body.WriteByte(0)
	writeUint16(&body, cipher)
	body.WriteByte(0)

	var extensions bytes.Buffer
	writeExtension(&extensions, 43, []byte{0x03, 0x04})
	var keyShare bytes.Buffer
	writeUint16(&keyShare, uint16(group))
	writeUint16(&keyShare, uint16(len(keyExchange)))
	keyShare.Write(keyExchange)
	writeExtension(&extensions, 51, keyShare.Bytes())

	writeUint16(&body, uint16(extensions.Len()))
	body.Write(extensions.Bytes())

	var handshake bytes.Buffer
	handshake.WriteByte(tlsHandshakeServer)
	writeUint24(&handshake, body.Len())
	handshake.Write(body.Bytes())

	var record bytes.Buffer
	record.WriteByte(tlsRecordHandshake)
	writeUint16(&record, tls.VersionTLS12)
	writeUint16(&record, uint16(handshake.Len()))
	record.Write(handshake.Bytes())
	return record.Bytes()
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
