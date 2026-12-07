package tokens

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	stdjson "encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A key setting is a file path. PEM text given in its place is not decoded:
// it is a path that does not exist, so a key would be generated there and
// writing it fails.
func TestPublicKeyPathIsNotPEMText(t *testing.T) {
	const inline = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\ntrailing"

	if _, err := loadPublicKey(inline); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("loadPublicKey error = %v, want a file-not-found error", err)
	}
}

// New key files are private; an existing file keeps the mode its owner gave it.
func TestKeyFileModes(t *testing.T) {
	dir := t.TempDir()

	generated, _ := generateKeyPairForTest(t, dir, "jwt", "ML-DSA-44")
	if info, err := os.Stat(generated); err != nil || info.Mode().Perm() != keyFileMode {
		t.Fatalf("generated key mode = %v (err %v), want %#o", info.Mode().Perm(), err, keyFileMode)
	}

	existing := filepath.Join(dir, "existing.pub")
	if err := os.WriteFile(existing, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(existing, []byte("x")); err != nil {
		t.Fatalf("writeKeyFile: %v", err)
	}
	if info, err := os.Stat(existing); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("existing file mode = %v (err %v), want it left at 0644", info.Mode().Perm(), err)
	}
}

// A PKCS #1 RSA key, as older Meiling releases and OpenSSL wrote, still loads
// and is rewritten as PKCS #8.
func TestLegacyRSAKeyIsRewrittenAsPKCS8(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.key")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadOrGeneratePrivateKey(path, "RS256")
	if err != nil || !key.Equal(loaded) {
		t.Fatalf("loadOrGeneratePrivateKey: %v", err)
	}
	data, _ := os.ReadFile(path)
	if block, _ := pem.Decode(data); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("key file was not rewritten as PKCS #8: %s", data)
	}
}

func TestSessionPayloadMarshalsToJSON(t *testing.T) {
	if _, err := stdjson.Marshal(&SessionPayload{Users: []string{"a"}}); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
}
