package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
)

// Signer signs JWT signing inputs with the asymmetric JWS algorithm in PublicJWK().Alg.
type Signer interface {
	// Sign signs the raw JWT header.payload and returns the JWS signature bytes.
	Sign(signingInput []byte) ([]byte, error)
	// KeyID returns the RFC 7638 JWK Thumbprint of the signing key.
	KeyID() string
	// PublicJWK returns the public key as a JWK for JWKS publication.
	PublicJWK() JWK
}

// PrivateKeyExporter is an optional interface a Signer may implement to expose
// its PKCS#8 DER-encoded private key bytes for software wrapping (KeyProvider.
// WrapKey). HSM-backed signers must NOT implement this interface — the private
// key never leaves the HSM boundary (docs/DESIGN.md §7.3). LocalSigner (dev/
// single-node) implements it so its key can be sealed under the regional KEK
// and persisted for reconstruction on restart.
type PrivateKeyExporter interface {
	PrivateKeyDER() ([]byte, error)
}

// JWK is a public signing key in the EC or AKP format.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	Kid string `json:"kid"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Pub string `json:"pub,omitempty"`
}

// SigningPublicKey validates the JWK type and parses the key for its advertised algorithm.
func (j JWK) SigningPublicKey() (stdcrypto.PublicKey, error) {
	switch j.Alg {
	case SigningES256:
		if j.Kty != "EC" || j.Crv != "P-256" || j.Pub != "" {
			return nil, fmt.Errorf("crypto: invalid ES256 JWK")
		}
		return j.ToPublicKey()
	case SigningMLDSA44:
		if j.Kty != "AKP" || j.Crv != "" || j.X != "" || j.Y != "" {
			return nil, fmt.Errorf("crypto: invalid ML-DSA-44 JWK")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(j.Pub)
		if err != nil {
			return nil, fmt.Errorf("crypto: ML-DSA-44 JWK public key: %w", err)
		}
		return mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
	default:
		return nil, fmt.Errorf("crypto: unsupported signing algorithm %q", j.Alg)
	}
}

// ToPublicKey reconstructs the *ecdsa.PublicKey from the JWK. It returns an
// error if the coordinates are malformed or the point is not on P-256.
func (j JWK) ToPublicKey() (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil {
		return nil, fmt.Errorf("crypto: JWK x decode: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil {
		return nil, fmt.Errorf("crypto: JWK y decode: %w", err)
	}
	if len(xBytes) > 32 || len(yBytes) > 32 {
		return nil, fmt.Errorf("crypto: JWK coordinate exceeds 32 bytes")
	}
	var xPad, yPad [32]byte
	copy(xPad[32-len(xBytes):], xBytes)
	copy(yPad[32-len(yBytes):], yBytes)
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xPad[:])
	copy(uncompressed[33:65], yPad[:])
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("crypto: JWK coordinates are not on P-256: %w", err)
	}
	return pub, nil
}

// LocalSigner is a dev-only in-process ES256 signer whose private key is held
// in memory. It self-identifies as DEV-ONLY at construction.
//
// SCAFFOLD — NOT FOR PRODUCTION. The production Signer wraps the regional HSM
// (docs/DESIGN.md §7.3): the private key never leaves the HSM boundary.
type LocalSigner struct {
	priv *ecdsa.PrivateKey
	jwk  JWK
	kid  string
}

// Compile-time proof that LocalSigner implements Signer.
var _ Signer = (*LocalSigner)(nil)

// NewLocalSigner generates a fresh P-256 key and returns a LocalSigner. It logs
// a prominent DEV-ONLY warning; String() returns "localSigner(DEV-ONLY)".
func NewLocalSigner() (*LocalSigner, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate P-256 key: %w", err)
	}
	s := newSignerFromKey(priv)
	slog.Warn("[HARBOR] DEV-ONLY localSigner: in-process ECDSA key, NOT backed by HSM — NEVER use in production",
		"kid", s.kid)
	return s, nil
}

// NewSignerFromKey wraps an existing *ecdsa.PrivateKey as a LocalSigner.
// Intended for tests and deterministic golden-vector construction.
func NewSignerFromKey(priv *ecdsa.PrivateKey) *LocalSigner {
	return newSignerFromKey(priv)
}

func newSignerFromKey(priv *ecdsa.PrivateKey) *LocalSigner {
	var xBuf, yBuf [32]byte
	priv.X.FillBytes(xBuf[:])
	priv.Y.FillBytes(yBuf[:])
	x := base64.RawURLEncoding.EncodeToString(xBuf[:])
	y := base64.RawURLEncoding.EncodeToString(yBuf[:])
	kid := jwkThumbprint(x, y)
	return &LocalSigner{
		priv: priv,
		kid:  kid,
		jwk: JWK{
			Kty: "EC",
			Crv: "P-256",
			Kid: kid,
			X:   x,
			Y:   y,
			Use: "sig",
			Alg: "ES256",
		},
	}
}

// jwkThumbprint computes the RFC 7638 JWK Thumbprint for a P-256 key. The
// required members in lexicographic order are: crv, kty, x, y (compact JSON,
// no extra whitespace).
func jwkThumbprint(x, y string) string {
	raw, err := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}{Crv: "P-256", Kty: "EC", X: x, Y: y})
	if err != nil {
		// Marshaling a struct of plain strings is infallible; this branch is unreachable.
		panic(fmt.Sprintf("crypto: jwkThumbprint: unreachable marshal failure: %v", err))
	}
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Sign implements Signer. It computes SHA-256 of signingInput and returns the
// raw ES256 signature R‖S (each 32 bytes, left-padded via FillBytes).
func (s *LocalSigner) Sign(signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	r, sig, err := ecdsa.Sign(rand.Reader, s.priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: ECDSA sign: %w", err)
	}
	var out [64]byte
	r.FillBytes(out[:32])
	sig.FillBytes(out[32:])
	return out[:], nil
}

// KeyID implements Signer.
func (s *LocalSigner) KeyID() string { return s.kid }

// PublicJWK implements Signer.
func (s *LocalSigner) PublicJWK() JWK { return s.jwk }

// String returns the human-readable DEV-ONLY identifier.
func (s *LocalSigner) String() string { return "localSigner(DEV-ONLY)" }

// PrivateKeyDER implements PrivateKeyExporter: it returns the PKCS#8 DER
// encoding of the in-memory private key. Callers seal these bytes under the
// regional KEK (KeyProvider.WrapKey) before persisting them; they are never
// written or logged in the clear.
func (s *LocalSigner) PrivateKeyDER() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(s.priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal PKCS#8 private key: %w", err)
	}
	return der, nil
}
