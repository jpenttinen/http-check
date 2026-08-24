package tlsenum

import (
	"crypto/tls"
	"runtime"
	"time"
)

const DefaultTimeout = 5 * time.Second

type Options struct {
	Address           string
	ServerName        string
	Timeout           time.Duration
	VerifyCertificate bool
	Versions          []uint16
	IncludeInsecure   bool
	ProbeTLS13Ciphers bool
	ProbeGroups       bool
}

type TargetInfo struct {
	Address           string `json:"address"`
	ServerName        string `json:"server_name,omitempty"`
	VerifyCertificate bool   `json:"verify_certificate"`
	Timeout           string `json:"timeout"`
}

type Report struct {
	Target TargetInfo        `json:"target"`
	Local  LocalCapabilities `json:"local"`
	Scans  []VersionScan     `json:"scans"`
	Notes  []string          `json:"notes,omitempty"`
}

type LocalCapabilities struct {
	GoVersion string        `json:"go_version"`
	Versions  []VersionInfo `json:"versions"`
	Ciphers   []CipherInfo  `json:"ciphers"`
	Groups    []NamedGroup  `json:"key_exchange_groups"`
	Notes     []string      `json:"notes,omitempty"`
}

type VersionInfo struct {
	ID   uint16 `json:"id"`
	Hex  string `json:"hex"`
	Name string `json:"name"`
}

type CipherInfo struct {
	ID                uint16   `json:"id"`
	Hex               string   `json:"hex"`
	Name              string   `json:"name"`
	Insecure          bool     `json:"insecure"`
	SupportedVersions []string `json:"supported_versions"`
}

type NamedGroup struct {
	ID          uint16 `json:"id"`
	Hex         string `json:"hex"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	HybridPQ    bool   `json:"hybrid_post_quantum"`
	PostQuantum bool   `json:"post_quantum"`
}

type VersionScan struct {
	ID        uint16       `json:"id"`
	Hex       string       `json:"hex"`
	Name      string       `json:"name"`
	Supported bool         `json:"supported"`
	Error     string       `json:"error,omitempty"`
	Ciphers   []CipherScan `json:"ciphers,omitempty"`
	Groups    []GroupScan  `json:"key_exchange_groups,omitempty"`
}

type CipherScan struct {
	ID        uint16   `json:"id"`
	Hex       string   `json:"hex"`
	Name      string   `json:"name"`
	Insecure  bool     `json:"insecure"`
	Supported bool     `json:"supported"`
	Probe     string   `json:"probe"`
	Error     string   `json:"error,omitempty"`
	Group     string   `json:"key_exchange_group,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

type GroupScan struct {
	ID          uint16 `json:"id"`
	Hex         string `json:"hex"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	HybridPQ    bool   `json:"hybrid_post_quantum"`
	PostQuantum bool   `json:"post_quantum"`
	Supported   bool   `json:"supported"`
	Cipher      string `json:"cipher,omitempty"`
	Error       string `json:"error,omitempty"`
}

func DefaultOptions(address, serverName string) Options {
	return Options{
		Address:           address,
		ServerName:        serverName,
		Timeout:           DefaultTimeout,
		VerifyCertificate: false,
		Versions:          SupportedVersions(),
		IncludeInsecure:   true,
		ProbeTLS13Ciphers: true,
		ProbeGroups:       true,
	}
}

func SupportedVersions() []uint16 {
	return []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
}

func Local(includeInsecure bool) LocalCapabilities {
	return LocalCapabilities{
		GoVersion: runtime.Version(),
		Versions:  versionInfos(SupportedVersions()),
		Ciphers:   cipherInfos(allCipherSuites(includeInsecure)),
		Groups:    KnownGroups(),
		Notes: []string{
			"TLS 1.3 cipher suites are implemented by Go but are not configurable through tls.Config.CipherSuites.",
			"Post-quantum TLS key exchange support is represented by the hybrid X25519MLKEM768 named group when supported by the Go toolchain.",
			"Raw TLS 1.3 cipher probes use classical ECDH key shares; X25519MLKEM768 is probed with complete crypto/tls handshakes.",
		},
	}
}
