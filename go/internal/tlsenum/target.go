package tlsenum

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func NormalizeTarget(raw string, defaultPort int) (address, serverName string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("target is required")
	}
	if strings.Contains(raw, "://") {
		parsed, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", "", parseErr
		}
		raw = parsed.Host
	}

	host, port, splitErr := net.SplitHostPort(raw)
	if splitErr != nil {
		if strings.Contains(splitErr.Error(), "missing port in address") || strings.Contains(splitErr.Error(), "too many colons in address") {
			host = raw
			port = strconv.Itoa(defaultPort)
		} else {
			return "", "", splitErr
		}
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return "", "", fmt.Errorf("target host is empty")
	}
	if port == "" {
		port = strconv.Itoa(defaultPort)
	}
	if net.ParseIP(host) == nil {
		serverName = host
	}
	return net.JoinHostPort(host, port), serverName, nil
}

func ParseVersions(raw string) ([]uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "all") {
		return SupportedVersions(), nil
	}
	seen := map[uint16]bool{}
	versions := make([]uint16, 0)
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		part = strings.NewReplacer("_", "", "-", "", " ", "").Replace(part)
		var version uint16
		switch part {
		case "1", "tls1", "tls10", "tls1.0", "tlsv1", "tlsv10", "tlsv1.0":
			version = tls.VersionTLS10
		case "11", "1.1", "tls11", "tls1.1", "tlsv11", "tlsv1.1":
			version = tls.VersionTLS11
		case "12", "1.2", "tls12", "tls1.2", "tlsv12", "tlsv1.2":
			version = tls.VersionTLS12
		case "13", "1.3", "tls13", "tls1.3", "tlsv13", "tlsv1.3":
			version = tls.VersionTLS13
		default:
			return nil, fmt.Errorf("unknown TLS version %q", part)
		}
		if !seen[version] {
			seen[version] = true
			versions = append(versions, version)
		}
	}
	return versions, nil
}

func sniName(serverName string) string {
	serverName = strings.TrimSpace(strings.TrimSuffix(serverName, "."))
	if serverName == "" || net.ParseIP(serverName) != nil {
		return ""
	}
	return serverName
}
