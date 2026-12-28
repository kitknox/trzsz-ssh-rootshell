package iosbridge

import (
	"crypto/ecdh"
	"encoding/binary"

	"golang.org/x/crypto/ssh"
)

// The key types only Swift understands: composite ML-DSA keys and P-384
// security keys. Swift signs with them, but x/crypto/ssh cannot parse them,
// nor any certificate that holds or is issued by one.
const (
	keyAlgoMLDSA44Ed25519       = "ssh-mldsa44-ed25519"
	keyAlgoMLDSA44Ed25519Legacy = "ssh-mldsa44-ed25519@openssh.com"
	keyAlgoMLDSA87P384          = "ssh-mldsa87-p384"
	keyAlgoSKECDSA384           = "sk-ecdsa-sha2-nistp384@openssh.com"

	mldsa44PublicKeyLen = 1312
	mldsa87PublicKeyLen = 2592
	ed25519PublicKeyLen = 32
)

// certKeyLayout describes the key a certificate type holds: its plain type
// name and how many wire fields (strings or mpints) encode it.
type certKeyLayout struct {
	plain  string
	fields int
}

var certKeyLayouts = map[string]certKeyLayout{
	ssh.CertAlgoED25519v01:                        {ssh.KeyAlgoED25519, 1},
	ssh.CertAlgoECDSA256v01:                       {ssh.KeyAlgoECDSA256, 2},
	ssh.CertAlgoECDSA384v01:                       {ssh.KeyAlgoECDSA384, 2},
	ssh.CertAlgoECDSA521v01:                       {ssh.KeyAlgoECDSA521, 2},
	ssh.CertAlgoRSAv01:                            {ssh.KeyAlgoRSA, 2},
	ssh.CertAlgoSKED25519v01:                      {ssh.KeyAlgoSKED25519, 2},
	ssh.CertAlgoSKECDSA256v01:                     {ssh.KeyAlgoSKECDSA256, 3},
	"ssh-mldsa44-ed25519-cert":                    {keyAlgoMLDSA44Ed25519, 1},
	"ssh-mldsa44-ed25519-cert-v01@openssh.com":    {keyAlgoMLDSA44Ed25519Legacy, 1},
	"ssh-mldsa87-p384-cert":                       {keyAlgoMLDSA87P384, 1},
	"sk-ecdsa-sha2-nistp384-cert-v01@openssh.com": {keyAlgoSKECDSA384, 3},
}

// identityFormat returns the algorithm name of an agent identity blob, or ""
// for one to leave out of the list. A remote ssh abandons the whole identity
// list on a malformed key of a type it knows, so every blob is checked: by
// x/crypto/ssh where it can parse the key, and structurally here for Swift-only
// keys and the certificates that involve them. Certificate signatures are not
// verified, as they are not for the types x/crypto/ssh parses.
func identityFormat(blob []byte) string {
	if pubKey, err := ssh.ParsePublicKey(blob); err == nil {
		return pubKey.Type()
	}
	format, body, ok := readSSHString(blob)
	if !ok {
		return ""
	}
	if _, isCert := certKeyLayouts[string(format)]; isCert {
		if !validSwiftOnlyCertificateBody(string(format), body) {
			return ""
		}
	} else if !isSwiftOnlyKeyFormat(string(format)) || !validPlainKey(blob) {
		return ""
	}
	return string(format)
}

func isSwiftOnlyKeyFormat(format string) bool {
	switch format {
	case keyAlgoMLDSA44Ed25519, keyAlgoMLDSA44Ed25519Legacy, keyAlgoMLDSA87P384, keyAlgoSKECDSA384:
		return true
	}
	return false
}

// validPlainKey reports whether blob is a well-formed public key that is not
// a certificate.
func validPlainKey(blob []byte) bool {
	format, body, ok := readSSHString(blob)
	if !ok {
		return false
	}
	switch string(format) {
	case keyAlgoMLDSA44Ed25519, keyAlgoMLDSA44Ed25519Legacy:
		// string(mldsaPK || ed25519PK)
		key, rest, ok := readSSHString(body)
		return ok && len(rest) == 0 && len(key) == mldsa44PublicKeyLen+ed25519PublicKeyLen
	case keyAlgoMLDSA87P384:
		// string(mldsaPK || string(Q)), Q an uncompressed point on P-384
		key, rest, ok := readSSHString(body)
		if !ok || len(rest) != 0 || len(key) < mldsa87PublicKeyLen {
			return false
		}
		point, rest, ok := readSSHString(key[mldsa87PublicKeyLen:])
		if !ok || len(rest) != 0 {
			return false
		}
		return validP384Point(point)
	case keyAlgoSKECDSA384:
		// string curve, string Q, string application
		curve, rest, ok := readSSHString(body)
		if !ok || string(curve) != "nistp384" {
			return false
		}
		point, rest, ok := readSSHString(rest)
		if !ok || !validP384Point(point) {
			return false
		}
		_, rest, ok = readSSHString(rest)
		return ok && len(rest) == 0
	}
	pubKey, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return false
	}
	_, isCert := pubKey.(*ssh.Certificate)
	return !isCert
}

func validP384Point(point []byte) bool {
	_, err := ecdh.P384().NewPublicKey(point)
	return err == nil
}

// validSwiftOnlyCertificateBody walks an OpenSSH certificate after its type
// name (see PROTOCOL.certkeys), checking the key it holds and its issuer's
// key. It only accepts a certificate one of those keys makes unparseable to
// x/crypto/ssh; for any other, that parser's verdict stands.
func validSwiftOnlyCertificateBody(format string, body []byte) bool {
	layout := certKeyLayouts[format]
	_, rest, ok := readSSHString(body) // nonce
	if !ok {
		return false
	}
	keyFields := rest
	for i := 0; i < layout.fields; i++ {
		if _, rest, ok = readSSHString(rest); !ok {
			return false
		}
	}
	keyFields = keyFields[:len(keyFields)-len(rest)]
	if !validPlainKey(append(ssh.Marshal(struct{ Format string }{layout.plain}), keyFields...)) {
		return false
	}

	// uint64 serial, uint32 type
	if len(rest) < 12 {
		return false
	}
	if certType := binary.BigEndian.Uint32(rest[8:12]); certType != ssh.UserCert && certType != ssh.HostCert {
		return false
	}
	rest = rest[12:]
	if _, rest, ok = readSSHString(rest); !ok { // key id
		return false
	}
	principals, rest, ok := readSSHString(rest)
	if !ok || !validStringList(principals, 1) {
		return false
	}
	// uint64 valid after, uint64 valid before
	if len(rest) < 16 {
		return false
	}
	rest = rest[16:]
	for i := 0; i < 2; i++ { // critical options, extensions: name/value pairs
		var options []byte
		if options, rest, ok = readSSHString(rest); !ok || !validStringList(options, 2) {
			return false
		}
	}
	if _, rest, ok = readSSHString(rest); !ok { // reserved
		return false
	}
	signatureKey, rest, ok := readSSHString(rest)
	if !ok || !validPlainKey(signatureKey) {
		return false
	}
	issuerFormat, _, _ := readSSHString(signatureKey)
	if !isSwiftOnlyKeyFormat(layout.plain) && !isSwiftOnlyKeyFormat(string(issuerFormat)) {
		return false
	}
	signature, rest, ok := readSSHString(rest)
	if !ok || len(rest) != 0 {
		return false
	}
	_, signatureBody, ok := readSSHString(signature)
	return ok && len(signatureBody) > 0
}

// validStringList reports whether data is a run of SSH strings whose count is
// a multiple of group.
func validStringList(data []byte, group int) bool {
	count := 0
	for len(data) > 0 {
		var ok bool
		if _, data, ok = readSSHString(data); !ok {
			return false
		}
		count++
	}
	return count%group == 0
}

// readSSHString splits a length-prefixed string off the front of in.
func readSSHString(in []byte) (value, rest []byte, ok bool) {
	if len(in) < 4 {
		return nil, nil, false
	}
	length := binary.BigEndian.Uint32(in)
	if uint64(length) > uint64(len(in)-4) {
		return nil, nil, false
	}
	return in[4 : 4+length], in[4+length:], true
}
