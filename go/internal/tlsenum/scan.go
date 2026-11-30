package tlsenum

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"
)

func Scan(ctx context.Context, options Options) (*Report, error) {
	if options.Address == "" {
		return nil, errors.New("address is required")
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}
	if len(options.Versions) == 0 {
		options.Versions = SupportedVersions()
	}
	report := &Report{
		Target: TargetInfo{
			Address: options.Address, ServerName: options.ServerName,
			VerifyCertificate: options.VerifyCertificate, Timeout: options.Timeout.String(),
		},
		Local: Local(options.IncludeInsecure),
		Notes: []string{
			"Legacy TLS cipher probes use complete TLS handshakes with one offered cipher suite at a time.",
			"TLS 1.3 cipher probes use a raw ClientHello with one offered TLS 1.3 cipher suite and X25519MLKEM768 plus classical ECDH key shares, then stop after ServerHello or HelloRetryRequest.",
			"TLS 1.3 key-exchange group probes use complete Go crypto/tls handshakes for stdlib groups and raw TLS 1.3 ClientHello key shares via cloudflare/circl for additional post-quantum groups.",
		},
	}
	for _, version := range options.Versions {
		report.Scans = append(report.Scans, scanVersion(ctx, options, version))
	}
	return report, nil
}

func scanVersion(ctx context.Context, options Options, version uint16) VersionScan {
	info := versionInfo(version)
	scan := VersionScan{ID: info.ID, Hex: info.Hex, Name: info.Name}
	if version == tls.VersionTLS13 {
		scanTLS13(ctx, options, &scan)
		return scan
	}
	for _, cipher := range ciphersForVersion(version, options.IncludeInsecure) {
		result := probeLegacyCipher(ctx, options, version, cipher)
		if result.Supported {
			scan.Supported = true
		}
		scan.Ciphers = append(scan.Ciphers, result)
	}
	if !scan.Supported {
		scan.Error = firstMeaningfulCipherError(scan.Ciphers)
	}
	return scan
}

func scanTLS13(ctx context.Context, options Options, scan *VersionScan) {
	if options.ProbeTLS13Ciphers {
		for _, cipher := range ciphersForVersion(tls.VersionTLS13, options.IncludeInsecure) {
			result := probeTLS13Cipher(ctx, options, cipher)
			if result.Supported {
				scan.Supported = true
			}
			scan.Ciphers = append(scan.Ciphers, result)
		}
	}
	if options.ProbeGroups {
		for _, group := range groupIDs() {
			result := probeTLS13Group(ctx, options, group)
			if result.Supported {
				scan.Supported = true
			}
			scan.Groups = append(scan.Groups, result)
		}
	}
	if !scan.Supported {
		scan.Error = firstMeaningfulCipherError(scan.Ciphers)
		if scan.Error == "" {
			scan.Error = firstMeaningfulGroupError(scan.Groups)
		}
	}
}

func probeLegacyCipher(ctx context.Context, options Options, version uint16, cipher *tls.CipherSuite) CipherScan {
	result := CipherScan{ID: cipher.ID, Hex: hex16(cipher.ID), Name: cipher.Name, Insecure: cipher.Insecure, Probe: "full-handshake"}
	config := baseTLSConfig(options, version)
	config.CipherSuites = []uint16{cipher.ID}
	state, err := handshake(ctx, options.Address, options.Timeout, config)
	if err != nil {
		result.Error = cleanError(err)
		return result
	}
	if state.Version == version && state.CipherSuite == cipher.ID {
		result.Supported = true
		if state.CurveID != 0 {
			result.Group = state.CurveID.String()
		}
	}
	return result
}

func probeTLS13Cipher(ctx context.Context, options Options, cipher *tls.CipherSuite) CipherScan {
	result := CipherScan{ID: cipher.ID, Hex: hex16(cipher.ID), Name: cipher.Name, Insecure: cipher.Insecure, Probe: "raw-clienthello"}
	raw, err := rawTLS13CipherProbe(ctx, options.Address, options.ServerName, options.Timeout, cipher.ID, rawTLS13GroupIDs())
	if err != nil {
		result.Error = cleanError(err)
		return result
	}
	if raw.Alert != "" {
		result.Error = raw.Alert
		return result
	}
	if raw.Version == tls.VersionTLS13 && raw.CipherSuite == cipher.ID {
		result.Supported = true
		if raw.Group != 0 {
			result.Group = groupDisplayName(raw.Group)
		}
		if raw.HelloRetryRequest {
			result.Notes = append(result.Notes, "server answered with HelloRetryRequest")
		}
		return result
	}
	result.Error = "server did not select offered TLS 1.3 cipher"
	return result
}

func probeTLS13Group(ctx context.Context, options Options, group tls.CurveID) GroupScan {
	info := describeGroup(group)
	result := GroupScan{
		ID: info.ID, Hex: info.Hex, Name: info.Name, Kind: info.Kind,
		Provider: info.Provider, HybridPQ: info.HybridPQ, PostQuantum: info.PostQuantum,
	}
	if !isStdlibTLSGroup(group) {
		result.Probe = "raw-clienthello"
		raw, err := rawTLS13GroupProbe(ctx, options.Address, options.ServerName, options.Timeout, group)
		if err != nil {
			result.Error = cleanError(err)
			return result
		}
		if raw.Alert != "" {
			result.Error = raw.Alert
			return result
		}
		if raw.Version == tls.VersionTLS13 && raw.Group == group && !raw.HelloRetryRequest {
			result.Supported = true
			result.Cipher = cipherName(raw.CipherSuite)
			return result
		}
		if raw.HelloRetryRequest {
			result.Error = "server answered with HelloRetryRequest"
			return result
		}
		result.Error = "server did not select offered TLS 1.3 group"
		return result
	}
	result.Probe = "full-handshake"
	config := baseTLSConfig(options, tls.VersionTLS13)
	config.CurvePreferences = []tls.CurveID{group}
	state, err := handshake(ctx, options.Address, options.Timeout, config)
	if err != nil {
		result.Error = cleanError(err)
		return result
	}
	if state.Version == tls.VersionTLS13 && state.CurveID == group {
		result.Supported = true
		result.Cipher = cipherName(state.CipherSuite)
	}
	return result
}

func baseTLSConfig(options Options, version uint16) *tls.Config {
	return &tls.Config{
		ServerName: options.ServerName, InsecureSkipVerify: !options.VerifyCertificate,
		MinVersion: version, MaxVersion: version,
	}
}

func handshake(ctx context.Context, address string, timeout time.Duration, config *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}
	tcpConnection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer tcpConnection.Close()
	if err := tcpConnection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return tls.ConnectionState{}, err
	}
	tlsConnection := tls.Client(tcpConnection, config)
	if err := tlsConnection.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return tlsConnection.ConnectionState(), nil
}

func cleanError(err error) string {
	if err == nil {
		return ""
	}
	message := strings.TrimPrefix(err.Error(), "remote error: ")
	return strings.TrimPrefix(message, "local error: ")
}

func firstMeaningfulCipherError(ciphers []CipherScan) string {
	for _, cipher := range ciphers {
		if cipher.Error != "" {
			return cipher.Error
		}
	}
	return ""
}

func firstMeaningfulGroupError(groups []GroupScan) string {
	for _, group := range groups {
		if group.Error != "" {
			return group.Error
		}
	}
	return ""
}
