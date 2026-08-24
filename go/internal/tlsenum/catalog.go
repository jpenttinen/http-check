package tlsenum

import (
	"crypto/tls"
	"fmt"
	"slices"
)

const curveX25519MLKEM768 = tls.X25519MLKEM768

func versionInfos(versions []uint16) []VersionInfo {
	out := make([]VersionInfo, 0, len(versions))
	for _, version := range versions {
		out = append(out, versionInfo(version))
	}
	return out
}

func allCipherSuites(includeInsecure bool) []*tls.CipherSuite {
	ciphers := append([]*tls.CipherSuite{}, tls.CipherSuites()...)
	if includeInsecure {
		ciphers = append(ciphers, tls.InsecureCipherSuites()...)
	}
	slices.SortFunc(ciphers, func(a, b *tls.CipherSuite) int {
		return int(a.ID) - int(b.ID)
	})
	return ciphers
}

func cipherInfos(ciphers []*tls.CipherSuite) []CipherInfo {
	out := make([]CipherInfo, 0, len(ciphers))
	for _, cipher := range ciphers {
		versions := make([]string, 0, len(cipher.SupportedVersions))
		for _, version := range cipher.SupportedVersions {
			versions = append(versions, tls.VersionName(version))
		}
		out = append(out, CipherInfo{
			ID: cipher.ID, Hex: hex16(cipher.ID), Name: cipher.Name,
			Insecure: cipher.Insecure, SupportedVersions: versions,
		})
	}
	return out
}

func ciphersForVersion(version uint16, includeInsecure bool) []*tls.CipherSuite {
	out := make([]*tls.CipherSuite, 0)
	for _, cipher := range allCipherSuites(includeInsecure) {
		if slices.Contains(cipher.SupportedVersions, version) {
			out = append(out, cipher)
		}
	}
	return out
}

func cipherName(id uint16) string {
	for _, cipher := range allCipherSuites(true) {
		if cipher.ID == id {
			return cipher.Name
		}
	}
	return hex16(id)
}

func KnownGroups() []NamedGroup {
	groups := []tls.CurveID{curveX25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	out := make([]NamedGroup, 0, len(groups))
	for _, group := range groups {
		out = append(out, describeGroup(group))
	}
	return out
}

func describeGroup(group tls.CurveID) NamedGroup {
	info := NamedGroup{ID: uint16(group), Hex: hex16(uint16(group)), Name: group.String(), Kind: "classical"}
	switch group {
	case curveX25519MLKEM768:
		info.Name = "X25519MLKEM768"
		info.Kind = "hybrid post-quantum"
		info.HybridPQ = true
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		info.Kind = "elliptic curve"
	}
	return info
}

func groupIDs() []tls.CurveID {
	groups := KnownGroups()
	out := make([]tls.CurveID, 0, len(groups))
	for _, group := range groups {
		out = append(out, tls.CurveID(group.ID))
	}
	return out
}

func rawTLS13GroupIDs() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}

func versionInfo(version uint16) VersionInfo {
	return VersionInfo{ID: version, Hex: hex16(version), Name: tls.VersionName(version)}
}

func hex16(value uint16) string {
	return fmt.Sprintf("0x%04x", value)
}
