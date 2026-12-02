package certstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistsValidECAndRSAMaterialWithPrivatePermissions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "certs")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := newTestCertificate(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	certificatePath, keyPath, err := store.Put(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(certificatePath) || !filepath.IsAbs(keyPath) {
		t.Fatalf("paths must be absolute: %q %q", certificatePath, keyPath)
	}
	assertFile(t, certificatePath, certificate)
	assertFile(t, keyPath, key)
	if info, err := os.Stat(root); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("certificate directory mode = %v, %v", info.Mode(), err)
	}

	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	againCertificate, againKey, err := store.Put(certificate, key)
	if err != nil || againCertificate != certificatePath || againKey != keyPath {
		t.Fatalf("idempotent put changed paths: %q %q %v", againCertificate, againKey, err)
	}
	assertFile(t, keyPath, key)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCertificate := certificateForKey(t, rsaKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	rsaKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustMarshalKey(t, rsaKey)})
	if certPath, keyPath, err := store.Put(rsaCertificate, rsaKeyPEM); err != nil || certPath == certificatePath || keyPath == againKey {
		t.Fatalf("valid RSA material was rejected or reused another key: %v", err)
	}
}

func TestStoreRejectsInvalidMaterialWithoutReturningUsablePaths(t *testing.T) {
	now := time.Now()
	validCert, validKey := newTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherKey := newTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert := certificateWithKey(t, validKey, now.Add(-2*time.Hour), now.Add(-time.Hour))
	futureCert := certificateWithKey(t, validKey, now.Add(time.Hour), now.Add(2*time.Hour))

	for name, material := range map[string]struct{ certificate, key []byte }{
		"bad PEM":       {[]byte("not a certificate"), validKey},
		"bad key":       {validCert, []byte("not a private key")},
		"mismatched":    {validCert, otherKey},
		"expired":       {expiredCert, validKey},
		"not yet valid": {futureCert, validKey},
		"oversized":     {bytes.Repeat([]byte("a"), maxMaterialBytes+1), validKey},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := Open(filepath.Join(t.TempDir(), "certs"))
			if err != nil {
				t.Fatal(err)
			}
			certificatePath, keyPath, err := store.Put(material.certificate, material.key)
			if err == nil || certificatePath != "" || keyPath != "" {
				t.Fatalf("invalid material returned paths %q %q: %v", certificatePath, keyPath, err)
			}
			if !errors.Is(err, ErrInvalidMaterial) {
				t.Fatalf("invalid material was not classified: %v", err)
			}
		})
	}
}

func TestStorePersistenceFailureReturnsNoPaths(t *testing.T) {
	root := filepath.Join(t.TempDir(), "certs")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	certificate, key := newTestCertificate(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	certificatePath, keyPath, err := store.Put(certificate, key)
	if err == nil || certificatePath != "" || keyPath != "" {
		t.Fatalf("failed persistence returned paths %q %q: %v", certificatePath, keyPath, err)
	}
}

func TestOpenRejectsARegularFileAsRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "certs")
	if err := os.WriteFile(root, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("a regular file was accepted as the certificate directory")
	}
}

func newTestCertificate(t *testing.T, notBefore, notAfter time.Time) (certificatePEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM = certificateForKey(t, key, notBefore, notAfter)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustMarshalKey(t, key)})
	return certificatePEM, keyPEM
}

func certificateForKey(t *testing.T, key crypto.Signer, notBefore, notAfter time.Time) []byte {
	t.Helper()
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node.example.com"},
		DNSNames:     []string{"node.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func certificateWithKey(t *testing.T, keyPEM []byte, notBefore, notAfter time.Time) []byte {
	t.Helper()
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		t.Fatal("test key cannot sign certificates")
	}
	return certificateForKey(t, signer, notBefore, notAfter)
}

func mustMarshalKey(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func assertFile(t *testing.T, path string, expected []byte) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("file mode = %v", info.Mode())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, expected) {
		t.Fatal("stored file contents differ")
	}
}
