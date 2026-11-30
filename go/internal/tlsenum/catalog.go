package tlsenum

import (
	"crypto/tls"
	"fmt"
	"slices"
)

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
	groups := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		GroupMLKEM512,
		GroupMLKEM768,
		tls.MLKEM1024,
		GroupX25519Kyber768Draft00,
		GroupSecP256r1Kyber768Draft00,
		GroupX25519Kyber512Draft00,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
	out := make([]NamedGroup, 0, len(groups))
	for _, group := range groups {
		out = append(out, describeGroup(group))
	}
	return out
}

func describeGroup(group tls.CurveID) NamedGroup {
	provider := "crypto/tls"
	if !isStdlibTLSGroup(group) {
		provider = "circl"
	}
	info := NamedGroup{
		ID:       uint16(group),
		Hex:      hex16(uint16(group)),
		Name:     groupDisplayName(group),
		Kind:     "classical",
		Provider: provider,
	}
	switch group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		info.Kind = "hybrid post-quantum"
		info.HybridPQ = true
	case GroupX25519Kyber768Draft00, GroupSecP256r1Kyber768Draft00, GroupX25519Kyber512Draft00:
		info.Kind = "hybrid post-quantum (draft)"
		info.HybridPQ = true
	case GroupMLKEM512, GroupMLKEM768, tls.MLKEM1024:
		info.Kind = "post-quantum"
		info.PostQuantum = true
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		info.Kind = "elliptic curve"
	}
	return info
}

func KnownSignatureSchemes() []SignatureSchemeInfo {
	schemes := []tls.SignatureScheme{
		tls.MLDSA44,
		tls.MLDSA65,
		tls.MLDSA87,
	}
	for _, slh := range circlSLHDSASchemes {
		schemes = append(schemes, slh.ID)
	}
	schemes = append(schemes,
		tls.PSSWithSHA256,
		tls.ECDSAWithP256AndSHA256,
		tls.Ed25519,
		tls.PSSWithSHA384,
		tls.PSSWithSHA512,
		tls.PKCS1WithSHA256,
		tls.PKCS1WithSHA384,
		tls.PKCS1WithSHA512,
		tls.ECDSAWithP384AndSHA384,
		tls.ECDSAWithP521AndSHA512,
		tls.PKCS1WithSHA1,
		tls.ECDSAWithSHA1,
	)
	out := make([]SignatureSchemeInfo, 0, len(schemes))
	for _, scheme := range schemes {
		out = append(out, describeSignatureScheme(scheme))
	}
	return out
}

func describeSignatureScheme(scheme tls.SignatureScheme) SignatureSchemeInfo {
	if name, ok := circlSLHDSAName(scheme); ok {
		return SignatureSchemeInfo{
			ID:          uint16(scheme),
			Hex:         hex16(uint16(scheme)),
			Name:        name,
			Kind:        "post-quantum",
			Provider:    "circl",
			PostQuantum: true,
		}
	}
	info := SignatureSchemeInfo{
		ID:       uint16(scheme),
		Hex:      hex16(uint16(scheme)),
		Name:     scheme.String(),
		Kind:     "classical",
		Provider: "crypto/tls",
	}
	switch scheme {
	case tls.MLDSA44, tls.MLDSA65, tls.MLDSA87:
		info.Kind = "post-quantum"
		info.PostQuantum = true
	case tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
		info.Kind = "RSA-PSS"
	case tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512, tls.PKCS1WithSHA1:
		info.Kind = "RSA-PKCS1"
	case tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512, tls.ECDSAWithSHA1:
		info.Kind = "ECDSA"
	case tls.Ed25519:
		info.Kind = "EdDSA"
	}
	return info
}

func signatureSchemeIDs() []tls.SignatureScheme {
	schemes := KnownSignatureSchemes()
	out := make([]tls.SignatureScheme, 0, len(schemes))
	for _, scheme := range schemes {
		out = append(out, tls.SignatureScheme(scheme.ID))
	}
	return out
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
	return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}

func tls13CipherIDs() []uint16 {
	ciphers := ciphersForVersion(tls.VersionTLS13, false)
	out := make([]uint16, 0, len(ciphers))
	for _, cipher := range ciphers {
		out = append(out, cipher.ID)
	}
	return out
}

func versionInfo(version uint16) VersionInfo {
	return VersionInfo{ID: version, Hex: hex16(version), Name: tls.VersionName(version)}
}

func hex16(value uint16) string {
	return fmt.Sprintf("0x%04x", value)
}
