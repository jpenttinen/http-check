package tlsenum

import (
	"crypto/ecdh"
	"crypto/tls"
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// Pure ML-KEM TLS 1.3 named groups (draft-ietf-tls-mlkem).
	// MLKEM1024 (0x0202) is provided directly by crypto/tls.
	GroupMLKEM512 tls.CurveID = 0x0200
	GroupMLKEM768 tls.CurveID = 0x0201

	// Legacy pre-standard draft hybrid Kyber TLS 1.3 named groups.
	GroupX25519Kyber768Draft00    tls.CurveID = 0x6399
	GroupSecP256r1Kyber768Draft00 tls.CurveID = 0x639a
	GroupX25519Kyber512Draft00    tls.CurveID = 0xfe30
)

const (
	// Pure SLH-DSA (FIPS 205) TLS 1.3 signature schemes (draft-reddy-tls-slhdsa).
	SigSLHDSASHA2128s  tls.SignatureScheme = 0x0911
	SigSLHDSASHA2128f  tls.SignatureScheme = 0x0912
	SigSLHDSASHA2192s  tls.SignatureScheme = 0x0913
	SigSLHDSASHA2192f  tls.SignatureScheme = 0x0914
	SigSLHDSASHA2256s  tls.SignatureScheme = 0x0915
	SigSLHDSASHA2256f  tls.SignatureScheme = 0x0916
	SigSLHDSASHAKE128s tls.SignatureScheme = 0x0917
	SigSLHDSASHAKE128f tls.SignatureScheme = 0x0918
	SigSLHDSASHAKE192s tls.SignatureScheme = 0x0919
	SigSLHDSASHAKE192f tls.SignatureScheme = 0x091a
	SigSLHDSASHAKE256s tls.SignatureScheme = 0x091b
	SigSLHDSASHAKE256f tls.SignatureScheme = 0x091c
)

type circlSLHDSADefinition struct {
	ID     tls.SignatureScheme
	Name   string
	Scheme sign.Scheme
}

var circlSLHDSASchemes = []circlSLHDSADefinition{
	{ID: SigSLHDSASHA2128s, Name: "SLHDSA_SHA2_128s", Scheme: slhdsa.SHA2_128s.Scheme()},
	{ID: SigSLHDSASHA2128f, Name: "SLHDSA_SHA2_128f", Scheme: slhdsa.SHA2_128f.Scheme()},
	{ID: SigSLHDSASHA2192s, Name: "SLHDSA_SHA2_192s", Scheme: slhdsa.SHA2_192s.Scheme()},
	{ID: SigSLHDSASHA2192f, Name: "SLHDSA_SHA2_192f", Scheme: slhdsa.SHA2_192f.Scheme()},
	{ID: SigSLHDSASHA2256s, Name: "SLHDSA_SHA2_256s", Scheme: slhdsa.SHA2_256s.Scheme()},
	{ID: SigSLHDSASHA2256f, Name: "SLHDSA_SHA2_256f", Scheme: slhdsa.SHA2_256f.Scheme()},
	{ID: SigSLHDSASHAKE128s, Name: "SLHDSA_SHAKE_128s", Scheme: slhdsa.SHAKE_128s.Scheme()},
	{ID: SigSLHDSASHAKE128f, Name: "SLHDSA_SHAKE_128f", Scheme: slhdsa.SHAKE_128f.Scheme()},
	{ID: SigSLHDSASHAKE192s, Name: "SLHDSA_SHAKE_192s", Scheme: slhdsa.SHAKE_192s.Scheme()},
	{ID: SigSLHDSASHAKE192f, Name: "SLHDSA_SHAKE_192f", Scheme: slhdsa.SHAKE_192f.Scheme()},
	{ID: SigSLHDSASHAKE256s, Name: "SLHDSA_SHAKE_256s", Scheme: slhdsa.SHAKE_256s.Scheme()},
	{ID: SigSLHDSASHAKE256f, Name: "SLHDSA_SHAKE_256f", Scheme: slhdsa.SHAKE_256f.Scheme()},
}

func isStdlibTLSGroup(group tls.CurveID) bool {
	switch group {
	case tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521:
		return true
	default:
		return false
	}
}

func circlKEMScheme(group tls.CurveID) kem.Scheme {
	switch group {
	case GroupMLKEM512:
		return mlkem512.Scheme()
	case GroupMLKEM768:
		return mlkem768.Scheme()
	case tls.MLKEM1024:
		return mlkem1024.Scheme()
	case tls.X25519MLKEM768:
		return hybrid.X25519MLKEM768()
	case GroupX25519Kyber768Draft00:
		return hybrid.Kyber768X25519()
	case GroupSecP256r1Kyber768Draft00:
		return hybrid.P256Kyber768Draft00()
	case GroupX25519Kyber512Draft00:
		return hybrid.Kyber512X25519()
	default:
		return nil
	}
}

func circlKeyShare(group tls.CurveID) ([]byte, error) {
	if scheme := circlKEMScheme(group); scheme != nil {
		publicKey, _, err := scheme.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		return publicKey.MarshalBinary()
	}
	switch group {
	case tls.SecP256r1MLKEM768:
		return ecdhThenKEMKeyShare(ecdh.P256(), mlkem768.Scheme())
	case tls.SecP384r1MLKEM1024:
		return ecdhThenKEMKeyShare(ecdh.P384(), mlkem1024.Scheme())
	default:
		return nil, fmt.Errorf("unsupported CIRCL named group %s", groupDisplayName(group))
	}
}

func ecdhThenKEMKeyShare(curve ecdh.Curve, scheme kem.Scheme) ([]byte, error) {
	classicalShare, err := ecdhKeyShare(curve)
	if err != nil {
		return nil, err
	}
	publicKey, _, err := scheme.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pqShare, err := publicKey.MarshalBinary()
	if err != nil {
		return nil, err
	}
	combined := make([]byte, 0, len(classicalShare)+len(pqShare))
	combined = append(combined, classicalShare...)
	combined = append(combined, pqShare...)
	return combined, nil
}

func groupDisplayName(group tls.CurveID) string {
	switch group {
	case GroupMLKEM512:
		return "MLKEM512"
	case GroupMLKEM768:
		return "MLKEM768"
	case GroupX25519Kyber768Draft00:
		return "X25519Kyber768Draft00"
	case GroupSecP256r1Kyber768Draft00:
		return "SecP256r1Kyber768Draft00"
	case GroupX25519Kyber512Draft00:
		return "X25519Kyber512Draft00"
	default:
		return group.String()
	}
}

func circlSLHDSAName(scheme tls.SignatureScheme) (string, bool) {
	for _, definition := range circlSLHDSASchemes {
		if definition.ID == scheme {
			return definition.Name, true
		}
	}
	return "", false
}
