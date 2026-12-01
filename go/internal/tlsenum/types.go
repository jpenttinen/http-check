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
	IncludeAllGroups  bool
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
	GoVersion        string                `json:"go_version"`
	Versions         []VersionInfo         `json:"versions"`
	Ciphers          []CipherInfo          `json:"ciphers"`
	Groups           []NamedGroup          `json:"key_exchange_groups"`
	SignatureSchemes []SignatureSchemeInfo `json:"signature_schemes,omitempty"`
	Notes            []string              `json:"notes,omitempty"`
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
	Provider    string `json:"provider,omitempty"`
	HybridPQ    bool   `json:"hybrid_post_quantum"`
	PostQuantum bool   `json:"post_quantum"`
}

type SignatureSchemeInfo struct {
	ID          uint16 `json:"id"`
	Hex         string `json:"hex"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Provider    string `json:"provider,omitempty"`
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
	Provider    string `json:"provider,omitempty"`
	Probe       string `json:"probe,omitempty"`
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
		GoVersion:        runtime.Version(),
		Versions:         versionInfos(SupportedVersions()),
		Ciphers:          cipherInfos(allCipherSuites(includeInsecure)),
		Groups:           KnownGroups(),
		SignatureSchemes: KnownSignatureSchemes(),
		Notes: []string{
			"TLS 1.3 cipher suites are implemented by Go but are not configurable through tls.Config.CipherSuites.",
			"Post-quantum TLS key exchange support includes standardized hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), pure ML-KEM groups (MLKEM512, MLKEM768, MLKEM1024), and legacy draft Kyber hybrids (X25519Kyber768Draft00, SecP256r1Kyber768Draft00, X25519Kyber512Draft00) via crypto/tls and cloudflare/circl.",
			"Post-quantum TLS signature support includes ML-DSA (MLDSA44, MLDSA65, MLDSA87 via crypto/tls) and SLH-DSA (FIPS 205 parameter sets via cloudflare/circl).",
			"Groups natively supported by Go crypto/tls are probed with complete TLS 1.3 handshakes; additional cloudflare/circl post-quantum groups are probed with raw TLS 1.3 ClientHello key shares.",
		},
	}
}
