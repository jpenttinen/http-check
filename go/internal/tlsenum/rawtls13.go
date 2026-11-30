package tlsenum

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	tlsRecordHandshake = 22
	tlsRecordAlert     = 21
	tlsHandshakeServer = 2
)

var helloRetryRequestRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

type rawTLS13Result struct {
	Version           uint16
	CipherSuite       uint16
	Group             tls.CurveID
	HelloRetryRequest bool
	Alert             string
}

func rawTLS13CipherProbe(ctx context.Context, address, serverName string, timeout time.Duration, cipher uint16, groups []tls.CurveID) (rawTLS13Result, error) {
	return rawTLS13Probe(ctx, address, serverName, timeout, []uint16{cipher}, groups)
}

func rawTLS13GroupProbe(ctx context.Context, address, serverName string, timeout time.Duration, group tls.CurveID) (rawTLS13Result, error) {
	return rawTLS13Probe(ctx, address, serverName, timeout, tls13CipherIDs(), []tls.CurveID{group})
}

func rawTLS13Probe(ctx context.Context, address, serverName string, timeout time.Duration, ciphers []uint16, groups []tls.CurveID) (rawTLS13Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	clientHello, err := buildTLS13ClientHello(serverName, ciphers, groups)
	if err != nil {
		return rawTLS13Result{}, err
	}
	dialer := &net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return rawTLS13Result{}, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return rawTLS13Result{}, err
	}
	if _, err := connection.Write(clientHello); err != nil {
		return rawTLS13Result{}, err
	}
	return readRawTLS13ServerHello(connection)
}

func buildTLS13ClientHello(serverName string, ciphers []uint16, groups []tls.CurveID) ([]byte, error) {
	randomBytes := make([]byte, 32)
	sessionID := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return nil, err
	}
	if _, err := rand.Read(sessionID); err != nil {
		return nil, err
	}
	var body bytes.Buffer
	writeUint16(&body, tls.VersionTLS12)
	body.Write(randomBytes)
	body.WriteByte(byte(len(sessionID)))
	body.Write(sessionID)
	writeUint16(&body, uint16(len(ciphers)*2))
	for _, cipher := range ciphers {
		writeUint16(&body, cipher)
	}
	body.Write([]byte{1, 0})
	extensions, err := buildTLS13Extensions(serverName, groups)
	if err != nil {
		return nil, err
	}
	writeUint16(&body, uint16(len(extensions)))
	body.Write(extensions)

	var handshake bytes.Buffer
	handshake.WriteByte(1)
	writeUint24(&handshake, body.Len())
	handshake.Write(body.Bytes())
	var record bytes.Buffer
	record.WriteByte(tlsRecordHandshake)
	writeUint16(&record, tls.VersionTLS10)
	writeUint16(&record, uint16(handshake.Len()))
	record.Write(handshake.Bytes())
	return record.Bytes(), nil
}

func buildTLS13Extensions(serverName string, groups []tls.CurveID) ([]byte, error) {
	var extensions bytes.Buffer
	if name := sniName(serverName); name != "" {
		var names bytes.Buffer
		names.WriteByte(0)
		writeUint16(&names, uint16(len(name)))
		names.WriteString(name)
		var list bytes.Buffer
		writeUint16(&list, uint16(names.Len()))
		list.Write(names.Bytes())
		writeExtension(&extensions, 0, list.Bytes())
	}
	var supportedGroups bytes.Buffer
	writeUint16(&supportedGroups, uint16(len(groups)*2))
	for _, group := range groups {
		writeUint16(&supportedGroups, uint16(group))
	}
	writeExtension(&extensions, 10, supportedGroups.Bytes())
	writeExtension(&extensions, 11, []byte{1, 0})

	signatureSchemes := signatureSchemeIDs()
	var signatures bytes.Buffer
	writeUint16(&signatures, uint16(len(signatureSchemes)*2))
	for _, scheme := range signatureSchemes {
		writeUint16(&signatures, uint16(scheme))
	}
	writeExtension(&extensions, 13, signatures.Bytes())
	writeExtension(&extensions, 43, []byte{2, 0x03, 0x04})
	writeExtension(&extensions, 45, []byte{1, 1})

	var shares bytes.Buffer
	for _, group := range groups {
		share, err := keyShare(group)
		if err != nil {
			return nil, err
		}
		writeUint16(&shares, uint16(group))
		writeUint16(&shares, uint16(len(share)))
		shares.Write(share)
	}
	var keyShares bytes.Buffer
	writeUint16(&keyShares, uint16(shares.Len()))
	keyShares.Write(shares.Bytes())
	writeExtension(&extensions, 51, keyShares.Bytes())
	return extensions.Bytes(), nil
}

func keyShare(group tls.CurveID) ([]byte, error) {
	switch group {
	case tls.X25519:
		return ecdhKeyShare(ecdh.X25519())
	case tls.CurveP256:
		return ecdhKeyShare(ecdh.P256())
	case tls.CurveP384:
		return ecdhKeyShare(ecdh.P384())
	case tls.CurveP521:
		return ecdhKeyShare(ecdh.P521())
	default:
		return circlKeyShare(group)
	}
}

func ecdhKeyShare(curve ecdh.Curve) ([]byte, error) {
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

func readRawTLS13ServerHello(connection net.Conn) (rawTLS13Result, error) {
	var handshake bytes.Buffer
	for handshake.Len() < 4 || handshake.Len() < 4+int(uint24(handshake.Bytes()[1:4])) {
		header := make([]byte, 5)
		if _, err := io.ReadFull(connection, header); err != nil {
			return rawTLS13Result{}, err
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
		if _, err := io.ReadFull(connection, payload); err != nil {
			return rawTLS13Result{}, err
		}
		switch header[0] {
		case tlsRecordHandshake:
			handshake.Write(payload)
		case tlsRecordAlert:
			return rawTLS13Result{Alert: parseAlert(payload)}, nil
		}
	}
	data := handshake.Bytes()
	if data[0] != tlsHandshakeServer {
		return rawTLS13Result{}, fmt.Errorf("expected ServerHello, got handshake type %d", data[0])
	}
	messageLength := int(uint24(data[1:4]))
	if len(data) < 4+messageLength {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	return parseServerHello(data[4 : 4+messageLength])
}

func parseServerHello(data []byte) (rawTLS13Result, error) {
	if len(data) < 38 {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	position := 0
	legacyVersion := readUint16(data, &position)
	randomBytes := data[position : position+32]
	position += 32
	helloRetry := bytes.Equal(randomBytes, helloRetryRequestRandom)
	if position >= len(data) {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	sessionIDLength := int(data[position])
	position++
	if len(data) < position+sessionIDLength+3 {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	position += sessionIDLength
	cipher := readUint16(data, &position)
	position++
	if len(data) < position+2 {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	extensionsLength := int(readUint16(data, &position))
	if len(data) < position+extensionsLength {
		return rawTLS13Result{}, io.ErrUnexpectedEOF
	}
	end := position + extensionsLength
	result := rawTLS13Result{Version: legacyVersion, CipherSuite: cipher, HelloRetryRequest: helloRetry}
	for position < end {
		if len(data) < position+4 {
			return rawTLS13Result{}, io.ErrUnexpectedEOF
		}
		extensionType := readUint16(data, &position)
		extensionLength := int(readUint16(data, &position))
		if len(data) < position+extensionLength {
			return rawTLS13Result{}, io.ErrUnexpectedEOF
		}
		extension := data[position : position+extensionLength]
		position += extensionLength
		switch extensionType {
		case 43:
			if len(extension) == 2 {
				result.Version = binary.BigEndian.Uint16(extension)
			}
		case 51:
			if helloRetry && len(extension) == 2 {
				result.Group = tls.CurveID(binary.BigEndian.Uint16(extension))
			} else if !helloRetry && len(extension) >= 4 {
				result.Group = tls.CurveID(binary.BigEndian.Uint16(extension[:2]))
			}
		}
	}
	return result, nil
}

func writeExtension(buffer *bytes.Buffer, extensionType uint16, value []byte) {
	writeUint16(buffer, extensionType)
	writeUint16(buffer, uint16(len(value)))
	buffer.Write(value)
}

func writeUint16(buffer *bytes.Buffer, value uint16) {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], value)
	buffer.Write(encoded[:])
}

func writeUint24(buffer *bytes.Buffer, value int) {
	buffer.Write([]byte{byte(value >> 16), byte(value >> 8), byte(value)})
}

func readUint16(data []byte, position *int) uint16 {
	value := binary.BigEndian.Uint16(data[*position : *position+2])
	*position += 2
	return value
}

func uint24(data []byte) uint32 {
	return uint32(data[0])<<16 | uint32(data[1])<<8 | uint32(data[2])
}

func parseAlert(payload []byte) string {
	if len(payload) < 2 {
		return "TLS alert"
	}
	return fmt.Sprintf("TLS alert: %s", alertDescription(payload[1]))
}

func alertDescription(id byte) string {
	names := map[byte]string{
		0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed",
		22: "record_overflow", 40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
		44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter",
		48: "unknown_ca", 49: "access_denied", 50: "decode_error", 51: "decrypt_error",
		70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
		90: "user_canceled", 109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
	}
	if name, ok := names[id]; ok {
		return name
	}
	return fmt.Sprintf("alert_%d", id)
}
