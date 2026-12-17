// Package recoverymail contains the region-bound format shared by the recovery
// producer and durable mail worker.
package recoverymail

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

type Payload struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

func Encrypt(key []byte, region string, payload Payload) ([]byte, error) {
	if region == "" || len(key) != 32 || payload.To == "" || payload.Subject == "" || payload.Body == "" {
		return nil, errors.New("recoverymail: invalid payload configuration")
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key, region)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, plain, []byte("harbor-recovery-mail-v1:"+region))...), nil
}

func Decrypt(key []byte, region string, ciphertext []byte) (Payload, error) {
	var payload Payload
	if region == "" || len(key) != 32 {
		return payload, errors.New("recoverymail: invalid payload configuration")
	}
	aead, err := newAEAD(key, region)
	if err != nil {
		return payload, err
	}
	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return payload, errors.New("recoverymail: malformed payload")
	}
	nonce, ciphertext := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte("harbor-recovery-mail-v1:"+region))
	if err != nil {
		return payload, errors.New("recoverymail: payload authentication failed")
	}
	if err := json.Unmarshal(plain, &payload); err != nil || payload.To == "" || payload.Subject == "" || payload.Body == "" {
		return Payload{}, errors.New("recoverymail: invalid message")
	}
	return payload, nil
}

func CodeVerifier(key []byte, region, requestID, contactID string, policyVersion int64, code string) []byte {
	h := hmac.New(sha256.New, key)
	if _, err := fmt.Fprintf(h, "harbor-recovery-email-code-v1\x00%s\x00%s\x00%s\x00%d\x00%s", region, requestID, contactID, policyVersion, code); err != nil {
		return nil
	}
	return h.Sum(nil)
}

func GenerateCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", value.Int64()), nil
}

func GenerateToken() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func TokenHash(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

func newAEAD(key []byte, region string) (cipher.AEAD, error) {
	derive := hmac.New(sha256.New, key)
	_, _ = derive.Write([]byte("harbor-recovery-mail-key-v1\x00" + region))
	block, err := aes.NewCipher(derive.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
