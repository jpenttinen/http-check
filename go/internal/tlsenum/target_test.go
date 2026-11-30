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

func TestLocalCapabilitiesIncludePostQuantumAlgorithms(t *testing.T) {
	local := Local(false)
	wantGroups := map[string]struct {
		hybridPQ    bool
		postQuantum bool
		provider    string
	}{
		"X25519MLKEM768":           {hybridPQ: true, postQuantum: false, provider: "crypto/tls"},
		"SecP256r1MLKEM768":        {hybridPQ: true, postQuantum: false, provider: "crypto/tls"},
		"SecP384r1MLKEM1024":       {hybridPQ: true, postQuantum: false, provider: "crypto/tls"},
		"MLKEM512":                 {hybridPQ: false, postQuantum: true, provider: "circl"},
		"MLKEM768":                 {hybridPQ: false, postQuantum: true, provider: "circl"},
		"MLKEM1024":                {hybridPQ: false, postQuantum: true, provider: "crypto/tls"},
		"X25519Kyber768Draft00":    {hybridPQ: true, postQuantum: false, provider: "circl"},
		"SecP256r1Kyber768Draft00": {hybridPQ: true, postQuantum: false, provider: "circl"},
		"X25519Kyber512Draft00":    {hybridPQ: true, postQuantum: false, provider: "circl"},
	}
	seenGroups := map[string]NamedGroup{}
	for _, group := range local.Groups {
		seenGroups[group.Name] = group
	}
	for name, want := range wantGroups {
		group, ok := seenGroups[name]
		if !ok {
			t.Fatalf("local capabilities did not include key-exchange group %s", name)
		}
		if group.HybridPQ != want.hybridPQ || group.PostQuantum != want.postQuantum || group.Provider != want.provider {
			t.Errorf("group %s = %#v, want hybridPQ=%v postQuantum=%v provider=%q", name, group, want.hybridPQ, want.postQuantum, want.provider)
		}
	}

	seenSchemes := map[string]SignatureSchemeInfo{}
	for _, scheme := range local.SignatureSchemes {
		seenSchemes[scheme.Name] = scheme
	}
	for _, name := range []string{"MLDSA44", "MLDSA65", "MLDSA87"} {
		scheme, ok := seenSchemes[name]
		if !ok {
			t.Fatalf("local capabilities did not include signature scheme %s", name)
		}
		if !scheme.PostQuantum || scheme.Provider != "crypto/tls" {
			t.Errorf("signature scheme %s = %#v, want postQuantum=true provider=crypto/tls", name, scheme)
		}
	}
	for _, name := range []string{"SLHDSA_SHA2_128s", "SLHDSA_SHA2_256f", "SLHDSA_SHAKE_128s", "SLHDSA_SHAKE_256f"} {
		scheme, ok := seenSchemes[name]
		if !ok {
			t.Fatalf("local capabilities did not include signature scheme %s", name)
		}
		if !scheme.PostQuantum || scheme.Provider != "circl" {
			t.Errorf("signature scheme %s = %#v, want postQuantum=true provider=circl", name, scheme)
		}
	}
}
