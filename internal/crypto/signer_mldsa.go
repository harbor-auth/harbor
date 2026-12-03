package crypto

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
)

const (
	SigningES256   = "ES256"
	SigningMLDSA44 = "ML-DSA-44"
)

// MLDSASigner implements the pure ML-DSA-44 JWS algorithm from RFC 9964.
type MLDSASigner struct {
	privateKey *mldsa.PrivateKey
	jwk        JWK
}

func NewMLDSASigner() (*MLDSASigner, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	return NewMLDSASignerFromKey(key)
}

func NewMLDSASignerFromKey(key *mldsa.PrivateKey) (*MLDSASigner, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA44() {
		return nil, fmt.Errorf("crypto: expected ML-DSA-44 signing key")
	}
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	// RFC 9964 specifies the AKP thumbprint members and their order.
	thumbprint := sha256.Sum256([]byte(`{"alg":"ML-DSA-44","kty":"AKP","pub":"` + pub + `"}`))
	return &MLDSASigner{
		privateKey: key,
		jwk: JWK{
			Kty: "AKP",
			Kid: base64.RawURLEncoding.EncodeToString(thumbprint[:]),
			Use: "sig",
			Alg: SigningMLDSA44,
			Pub: pub,
		},
	}, nil
}

func (s *MLDSASigner) KeyID() string { return s.jwk.Kid }

func (s *MLDSASigner) PublicJWK() JWK { return s.jwk }

func (s *MLDSASigner) Sign(input []byte) ([]byte, error) {
	return s.privateKey.Sign(nil, input, nil)
}

func (s *MLDSASigner) PrivateKeyDER() ([]byte, error) {
	return x509.MarshalPKCS8PrivateKey(s.privateKey)
}
