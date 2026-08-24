package tlsenum

import (
	"crypto/tls"
	"testing"
)

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		raw, address, serverName string
	}{
		{"example.com", "example.com:443", "example.com"},
		{"https://www.example.com/path", "www.example.com:443", "www.example.com"},
		{"127.0.0.1:8443", "127.0.0.1:8443", ""},
	}
	for _, test := range tests {
		address, serverName, err := NormalizeTarget(test.raw, 443)
		if err != nil {
			t.Fatalf("NormalizeTarget(%q): %v", test.raw, err)
		}
		if address != test.address || serverName != test.serverName {
			t.Errorf("NormalizeTarget(%q) = %q, %q", test.raw, address, serverName)
		}
	}
}

func TestParseVersions(t *testing.T) {
	versions, err := ParseVersions("tls1.2,tls1.3")
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0] != tls.VersionTLS12 || versions[1] != tls.VersionTLS13 {
		t.Fatalf("versions = %#v", versions)
	}
	if _, err := ParseVersions("tls9.9"); err == nil {
		t.Fatal("expected invalid version error")
	}
}

func TestLocalCapabilitiesIncludeHybridGroup(t *testing.T) {
	for _, group := range Local(false).Groups {
		if group.Name == "X25519MLKEM768" && group.HybridPQ {
			return
		}
	}
	t.Fatal("local capabilities did not include X25519MLKEM768")
}
