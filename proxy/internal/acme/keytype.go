package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"fmt"
)

// KeyType selects the private key type of ACME certificates.
type KeyType string

const (
	// KeyTypeECDSAP256 is autocert's built-in key type and the default.
	KeyTypeECDSAP256 KeyType = "ecdsa-p256"
	// KeyTypeECDSAP384 issues certificates with ECDSA P-384 keys. autocert
	// cannot generate these, so the manager places the first certificate
	// of a domain in autocert's cache itself; autocert then serves it and
	// renews it with the same key.
	KeyTypeECDSAP384 KeyType = "ecdsa-p384"
)

// ParseKeyType validates s. An empty string selects KeyTypeECDSAP256.
func ParseKeyType(s string) (KeyType, error) {
	switch KeyType(s) {
	case "", KeyTypeECDSAP256:
		return KeyTypeECDSAP256, nil
	case KeyTypeECDSAP384:
		return KeyTypeECDSAP384, nil
	default:
		return "", fmt.Errorf("unsupported ACME key type %q (supported: %s, %s)", s, KeyTypeECDSAP256, KeyTypeECDSAP384)
	}
}

func (k KeyType) curve() elliptic.Curve {
	if k == KeyTypeECDSAP384 {
		return elliptic.P384()
	}
	return elliptic.P256()
}

func (k KeyType) generate() (crypto.Signer, error) {
	return ecdsa.GenerateKey(k.curve(), rand.Reader)
}

// matches reports whether cert carries an ECDSA key on k's curve.
func (k KeyType) matches(cert *tls.Certificate) bool {
	if cert == nil || cert.Leaf == nil {
		return false
	}
	pub, ok := cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == k.curve()
}
