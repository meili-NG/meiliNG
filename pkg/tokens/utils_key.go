package tokens

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"runtime"

	"github.com/go-jose/go-jose/v4"
)

// keyFileMode is the mode new key files get. An existing file keeps its own.
const keyFileMode = 0o600

// writeKeyFile writes data to path, creating it with keyFileMode.
func writeKeyFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, keyFileMode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// warnUnsafePermissions logs when a private key file is accessible to the
// group or other users. It only warns: the operator owns the file's mode.
func warnUnsafePermissions(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		log.Printf("warning: unsafe permission %#o on private key %s; restrict it to %#o", info.Mode().Perm(), path, keyFileMode)
	}
}

// loadOrGeneratePrivateKey loads the private key at path, generating one for
// alg there when the file does not exist. A PKCS #1 or SEC 1 key is rewritten
// as PKCS #8.
func loadOrGeneratePrivateKey(path string, alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	if path == "" {
		return nil, errors.New("private key path is not set")
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return generatePrivateKey(path, alg)
	}
	if err != nil {
		return nil, err
	}
	warnUnsafePermissions(path)

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		var legacyErr error
		if parsed, legacyErr = x509.ParsePKCS1PrivateKey(block.Bytes); legacyErr != nil {
			if parsed, legacyErr = x509.ParseECPrivateKey(block.Bytes); legacyErr != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		// resave as PKCS8
		if serialized, err := x509.MarshalPKCS8PrivateKey(parsed); err == nil {
			_ = writeKeyFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serialized}))
		}
	}

	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported private key type %T", path, parsed)
	}
	return key, nil
}

// newRSAKeyBits is the modulus size of generated RSA keys.
const newRSAKeyBits = 3072

func generatePrivateKey(path string, alg jose.SignatureAlgorithm) (crypto.Signer, error) {
	var key crypto.Signer
	var err error
	switch alg {
	case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
		key, err = rsa.GenerateKey(rand.Reader, newRSAKeyBits)
	case jose.ES256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.ES384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case jose.ES512:
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case jose.MLDSA44:
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case jose.MLDSA65:
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case jose.MLDSA87:
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("cannot generate a key for %s", alg)
	}
	if err != nil {
		return nil, err
	}

	serialized, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeKeyFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serialized})); err != nil {
		return nil, err
	}
	log.Printf("generated a new %s JWT signing key at %s", alg, path)
	return key, nil
}

// loadPublicKey loads the public key at path, in SubjectPublicKeyInfo or
// PKCS #1 (RSA) form.
func loadPublicKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}

	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		rsaKey, rsaErr := x509.ParsePKCS1PublicKey(block.Bytes)
		if rsaErr != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return rsaKey, nil
	}
	return key, nil
}

// ensurePublicKey checks the public key file at path matches public, writing
// it when the file does not exist. An empty path is skipped.
func ensurePublicKey(path string, public crypto.PublicKey) error {
	if path == "" {
		return nil
	}

	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		serialized, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			return err
		}
		return writeKeyFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: serialized}))
	}

	stored, err := loadPublicKey(path)
	if err != nil {
		return err
	}
	if equal, ok := stored.(interface{ Equal(crypto.PublicKey) bool }); !ok || !equal.Equal(public) {
		return fmt.Errorf("public key %s does not match the private key", path)
	}
	return nil
}
