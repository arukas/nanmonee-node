package certstore

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const maxMaterialBytes = 256 << 10

var ErrInvalidMaterial = errors.New("invalid certificate material")

// Store owns the private certificate directory used by one agent instance.
type Store struct {
	root string
}

func Open(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("certificate directory is empty")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absolute, 0700); err != nil {
		return nil, err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("certificate root is not a directory")
	}
	if err := os.Chmod(absolute, 0700); err != nil {
		return nil, err
	}
	return &Store{root: absolute}, nil
}

// Put validates the pair before making either path available to the runtime.
func (s *Store) Put(certificatePEM, privateKeyPEM []byte) (string, string, error) {
	if len(certificatePEM) == 0 || len(privateKeyPEM) == 0 || len(certificatePEM) > maxMaterialBytes || len(privateKeyPEM) > maxMaterialBytes {
		return "", "", invalidMaterial("certificate and private key must be between 1 and 262144 bytes")
	}
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		return "", "", invalidMaterial("certificate and private key do not form a valid pair")
	}
	if len(pair.Certificate) == 0 {
		return "", "", invalidMaterial("certificate chain has no leaf")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", "", invalidMaterial("leaf certificate cannot be parsed")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return "", "", invalidMaterial("certificate is not yet valid")
	}
	if !now.Before(leaf.NotAfter) {
		return "", "", invalidMaterial("certificate has expired")
	}

	certificatePath := filepath.Join(s.root, "cert-"+digest(certificatePEM)+".pem")
	privateKeyPath := filepath.Join(s.root, "key-"+digest(privateKeyPEM)+".pem")
	if err := s.write(certificatePath, certificatePEM); err != nil {
		return "", "", err
	}
	if err := s.write(privateKeyPath, privateKeyPEM); err != nil {
		return "", "", err
	}
	return certificatePath, privateKeyPath, nil
}

func invalidMaterial(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidMaterial, reason)
}

func digest(contents []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(contents))
}

func (s *Store) write(path string, contents []byte) error {
	if info, err := os.Stat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("certificate target is not a regular file")
		}
		return os.Chmod(path, 0600)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	file, err := os.CreateTemp(s.root, ".certificate-")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(contents)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return s.syncDir()
}

func (s *Store) syncDir() error {
	directory, err := os.Open(s.root)
	if err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return err
	}
	return directory.Close()
}
