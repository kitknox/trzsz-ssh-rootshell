package iosbridge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// stubAgentCallback serves fixed identities and records what it is asked to sign.
type stubAgentCallback struct {
	identities []agentIdentityJSON
	signedBlob []byte
	signature  []byte
}

func (c *stubAgentCallback) ListIdentities() (string, error) {
	out, err := json.Marshal(c.identities)
	return string(out), err
}

func (c *stubAgentCallback) SignData(publicKeyBlob []byte, data []byte, flags int32) ([]byte, error) {
	c.signedBlob = publicKeyBlob
	return c.signature, nil
}

// fixtureBlob reads the key blob of a testdata public key or certificate
// line. The files were written by ssh-keygen from OpenSSH's main branch; a
// name like k87-by-caed-cert.pub is the k87 key certified by the caed CA. The
// sk384 pair is ecdsa384_sk1 from OpenSSH's own unit tests.
func fixtureBlob(t *testing.T, name string) []byte {
	t.Helper()
	line, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		t.Fatalf("%s: not a public key line", name)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// corrupt flips the last byte of the first occurrence of part within blob.
func corrupt(t *testing.T, blob, part []byte) []byte {
	t.Helper()
	at := bytes.Index(blob, part)
	if at < 0 {
		t.Fatal("part not found in blob")
	}
	out := bytes.Clone(blob)
	out[at+len(part)-1] ^= 0x01
	return out
}

func sshString(value []byte) []byte {
	return ssh.Marshal(struct{ Value []byte }{value})
}

func TestIdentityFormatAcceptsWellFormedIdentities(t *testing.T) {
	for name, format := range map[string]string{
		"ed.pub":  ssh.KeyAlgoED25519,
		"ec.pub":  ssh.KeyAlgoECDSA384,
		"rsa.pub": ssh.KeyAlgoRSA,
		"k44.pub": "ssh-mldsa44-ed25519",
		"k87.pub": "ssh-mldsa87-p384",
		// Classic keys certified by composite CAs.
		"ed-by-ca87-cert.pub":  ssh.CertAlgoED25519v01,
		"ec-by-ca44-cert.pub":  ssh.CertAlgoECDSA384v01,
		"rsa-by-ca87-cert.pub": ssh.CertAlgoRSAv01,
		// Composite keys certified by classic and composite CAs.
		"k87-by-caed-cert.pub": "ssh-mldsa87-p384-cert",
		"k87-by-ca87-cert.pub": "ssh-mldsa87-p384-cert",
		"k44-by-ca87-cert.pub": "ssh-mldsa44-ed25519-cert",
		// A P-384 security key, plain and certified by a classic CA.
		"sk384.pub":      "sk-ecdsa-sha2-nistp384@openssh.com",
		"sk384-cert.pub": "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
	} {
		if got := identityFormat(fixtureBlob(t, name)); got != format {
			t.Errorf("%s: expected %q, got %q", name, format, got)
		}
	}
}

func TestIdentityFormatRejectsMalformedIdentities(t *testing.T) {
	ed := fixtureBlob(t, "ed.pub")
	k44 := fixtureBlob(t, "k44.pub")
	k87 := fixtureBlob(t, "k87.pub")
	ca87 := fixtureBlob(t, "ca87.pub")
	edByCA87 := fixtureBlob(t, "ed-by-ca87-cert.pub")
	k87ByCAEd := fixtureBlob(t, "k87-by-caed-cert.pub")
	k87ByCA87 := fixtureBlob(t, "k87-by-ca87-cert.pub")

	sk384 := fixtureBlob(t, "sk384.pub")
	sk384Cert := fixtureBlob(t, "sk384-cert.pub")
	sk384Point := sk384[len(sk384)-4-len("ssh:")-97 : len(sk384)-4-len("ssh:")]

	name87 := sshString([]byte("ssh-mldsa87-p384"))
	name44 := sshString([]byte("ssh-mldsa44-ed25519"))
	// The key field of a certificate is the plain blob without its type name.
	k87Fields := k87[len(name87):]

	for name, blob := range map[string][]byte{
		"empty":                {},
		"truncated name":       {0, 0, 0, 9, 'x'},
		"unknown type":         append(sshString([]byte("ssh-other")), k87Fields...),
		"ed25519 trailing":     append(bytes.Clone(ed), 1),
		"mldsa87 no key":       name87,
		"mldsa87 no point":     append(bytes.Clone(name87), sshString(bytes.Repeat([]byte{0x42}, 2693))...),
		"mldsa87 off curve":    corrupt(t, k87, k87),
		"mldsa87 truncated":    k87[:len(k87)-1],
		"mldsa87 trailing":     append(bytes.Clone(k87), 0),
		"mldsa44 short":        append(bytes.Clone(name44), sshString(bytes.Repeat([]byte{0x42}, 1343))...),
		"mldsa44 trailing":     append(bytes.Clone(k44), 0),
		"sk384 wrong curve":    bytes.Replace(sk384, sshString([]byte("nistp384")), sshString([]byte("nistp256")), 1),
		"sk384 off curve":      corrupt(t, sk384, sk384Point),
		"sk384 truncated":      sk384[:len(sk384)-1],
		"sk384 no application": sk384[:len(sk384)-4-len("ssh:")],
		"sk384 trailing":       append(bytes.Clone(sk384), 0),
		"sk384 cert bad key":   corrupt(t, sk384Cert, sk384Point),
		"sk384 cert trailing":  append(bytes.Clone(sk384Cert), 0),
		"cert truncated":       edByCA87[:len(edByCA87)-1],
		"cert trailing":        append(bytes.Clone(edByCA87), 0),
		"cert bad issuer":      corrupt(t, edByCA87, ca87),
		"cert bad key":         corrupt(t, k87ByCAEd, k87Fields),
		"cert bad key and CA":  corrupt(t, k87ByCA87, k87Fields),
		"cert of unknown type": append(sshString([]byte("ssh-other-cert")), edByCA87[len(sshString([]byte(ssh.CertAlgoED25519v01))):]...),
	} {
		if got := identityFormat(blob); got != "" {
			t.Errorf("%s: expected rejection, got %q", name, got)
		}
	}
}

// Without a composite key or issuer, a certificate x/crypto/ssh rejects stays
// rejected: the walk here must not widen what that parser accepts.
func TestIdentityFormatLeavesClassicCertificatesToSSH(t *testing.T) {
	// Give a real certificate a classic CA, which x/crypto/ssh parses...
	cert := fixtureBlob(t, "ed-by-ca87-cert.pub")
	classic := bytes.Replace(cert, sshString(fixtureBlob(t, "ca87.pub")), sshString(fixtureBlob(t, "caed.pub")), 1)
	if got := identityFormat(classic); got != ssh.CertAlgoED25519v01 {
		t.Fatalf("expected the classic certificate to parse, got %q", got)
	}
	// ...then put its extensions out of order, which only x/crypto/ssh minds.
	unordered := bytes.Replace(classic, []byte("permit-user-rc"), []byte("aermit-user-rc"), 1)
	if bytes.Equal(unordered, classic) {
		t.Fatal("extension not found")
	}
	if got := identityFormat(unordered); got != "" {
		t.Errorf("expected rejection, got %q", got)
	}
}

func TestAgentListDropsMalformedIdentities(t *testing.T) {
	ed := fixtureBlob(t, "ed.pub")
	k87 := fixtureBlob(t, "k87.pub")
	cert := fixtureBlob(t, "ed-by-ca87-cert.pub")
	encode := base64.StdEncoding.EncodeToString
	callback := &stubAgentCallback{identities: []agentIdentityJSON{
		{Blob: encode(ed), Comment: "classic"},
		{Blob: encode(append(bytes.Clone(ed), 1)), Comment: "malformed classic"},
		{Blob: encode(k87), Comment: "composite"},
		{Blob: encode(corrupt(t, k87, k87)), Comment: "malformed composite"},
		{Blob: encode(cert), Comment: "certificate"},
		{Blob: "not base64", Comment: "garbage"},
	}}

	keys, err := (&swiftBackedAgent{callback: callback}).List()
	if err != nil {
		t.Fatal(err)
	}
	var comments []string
	for _, key := range keys {
		comments = append(comments, key.Comment)
	}
	if got := strings.Join(comments, ","); got != "classic,composite,certificate" {
		t.Fatalf("unexpected identities %q", got)
	}
	if keys[1].Format != "ssh-mldsa87-p384" || !bytes.Equal(keys[1].Blob, k87) {
		t.Errorf("unexpected composite key %q", keys[1].Format)
	}
	if keys[2].Format != ssh.CertAlgoED25519v01 {
		t.Errorf("unexpected certificate format %q", keys[2].Format)
	}
}

// A remote ssh lists and signs through the forwarded agent with a key type
// only the Swift side understands.
func TestAgentServesCompositeKeys(t *testing.T) {
	composite := fixtureBlob(t, "k87.pub")
	signature := ssh.Marshal(ssh.Signature{Format: "ssh-mldsa87-p384", Blob: []byte("signed")})
	callback := &stubAgentCallback{
		identities: []agentIdentityJSON{{Blob: base64.StdEncoding.EncodeToString(composite), Comment: "composite"}},
		signature:  signature,
	}

	server, client := net.Pipe()
	defer client.Close()
	go func() {
		_ = agent.ServeAgent(&swiftBackedAgent{callback: callback}, server)
		server.Close()
	}()

	remote := agent.NewClient(client)
	keys, err := remote.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Format != "ssh-mldsa87-p384" {
		t.Fatalf("unexpected keys %v", keys)
	}
	sig, err := remote.Sign(keys[0], []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != "ssh-mldsa87-p384" || string(sig.Blob) != "signed" {
		t.Errorf("unexpected signature %q %q", sig.Format, sig.Blob)
	}
	if !bytes.Equal(callback.signedBlob, composite) {
		t.Error("the sign request did not carry the key blob")
	}
}
