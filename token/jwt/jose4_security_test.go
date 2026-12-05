// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestJOSE4_UnsafeEmbeddedKeys_RejectedBeforeKeyfunc(t *testing.T) {
	const oversizedModulusBytes = 2049

	large := make([]byte, oversizedModulusBytes)
	large[0] = 128
	huge := base64.RawURLEncoding.EncodeToString(large)

	for _, header := range []string{
		`{"alg":"RS256","jwk":{"kty":"RSA","n":"AQ","e":"AQAB","d":"AQ","p":"` + huge + `","q":"Aw"}}`,
		`{"alg":"RS256","jwk":{"kty":"RSA","n":"` + huge + `","e":"AQAB"}}`,
	} {
		raw := base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.eA"
		called := false

		_, parseErr := ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) {
			called = true

			return nil, nil
		})
		if parseErr == nil || called {
			t.Fatalf("unsafe key parsed: err=%v keyfunc=%v", parseErr, called)
		}

		if !strings.Contains(parseErr.Error(), "private parameters") && !strings.Contains(parseErr.Error(), "modulus too large") {
			t.Fatalf("unexpected rejection: %v", parseErr)
		}
	}
}

func TestJOSE4_TypedNilVerificationKeys_RejectedWithoutPanic(t *testing.T) {
	const rsaKeyBits = 2048

	privateKey, keyErr := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if keyErr != nil {
		t.Fatal(keyErr)
	}

	raw, signErr := NewWithClaims(jose.RS256, MapClaims{"sub": "typed-nil"}).SignedString(privateKey)
	if signErr != nil {
		t.Fatal(signErr)
	}

	var nilBytes *[]byte
	var nilEd25519 *ed25519.PublicKey

	for name, key := range map[string]interface{}{
		"byte slice pointer":         nilBytes,
		"Ed25519 public key pointer": nilEd25519,
	} {
		t.Run(name, func(t *testing.T) {
			_, parseErr := ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) {
				return key, nil
			})
			if parseErr == nil {
				t.Fatal("typed nil verification key unexpectedly accepted")
			}
		})
	}
}

func TestJOSE4_SignedAlgorithms_RoundTripAndWrongKeyRejected(t *testing.T) {
	const rsaKeyBits = 2048

	rsaKey, rsaErr := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if rsaErr != nil {
		t.Fatal(rsaErr)
	}

	otherRSAKey, otherRSAErr := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if otherRSAErr != nil {
		t.Fatal(otherRSAErr)
	}

	edPub, edKey, edErr := ed25519.GenerateKey(rand.Reader)
	if edErr != nil {
		t.Fatal(edErr)
	}

	otherEdPub, _, otherEdErr := ed25519.GenerateKey(rand.Reader)
	if otherEdErr != nil {
		t.Fatal(otherEdErr)
	}

	type algCase struct {
		alg         jose.SignatureAlgorithm
		sign        interface{}
		verify      interface{}
		wrongVerify interface{}
	}

	var cases []algCase
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512} {
		cases = append(cases, algCase{
			alg:         alg,
			sign:        rsaKey,
			verify:      &rsaKey.PublicKey,
			wrongVerify: &otherRSAKey.PublicKey,
		})
	}

	for _, alg := range []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512} {
		key := []byte(strings.Repeat("test-only-key-", 8))
		cases = append(cases, algCase{
			alg:         alg,
			sign:        key,
			verify:      key,
			wrongVerify: []byte("wrong-key"),
		})
	}

	for _, ec := range []struct {
		alg   jose.SignatureAlgorithm
		curve elliptic.Curve
	}{
		{alg: jose.ES256, curve: elliptic.P256()},
		{alg: jose.ES384, curve: elliptic.P384()},
		{alg: jose.ES512, curve: elliptic.P521()},
	} {
		key, ecErr := ecdsa.GenerateKey(ec.curve, rand.Reader)
		if ecErr != nil {
			t.Fatal(ecErr)
		}

		otherKey, otherECErr := ecdsa.GenerateKey(ec.curve, rand.Reader)
		if otherECErr != nil {
			t.Fatal(otherECErr)
		}

		cases = append(cases, algCase{
			alg:         ec.alg,
			sign:        key,
			verify:      &key.PublicKey,
			wrongVerify: &otherKey.PublicKey,
		})
	}

	cases = append(cases, algCase{
		alg:         jose.EdDSA,
		sign:        edKey,
		verify:      edPub,
		wrongVerify: otherEdPub,
	})

	for _, tc := range cases {
		t.Run(string(tc.alg), func(t *testing.T) {
			claims := MapClaims{"sub": "preserved", "exp": time.Now().Add(time.Minute).Unix()}

			raw, signErr := NewWithClaims(tc.alg, claims).SignedString(tc.sign)
			if signErr != nil {
				t.Fatal(signErr)
			}

			parsed, parseErr := ParseWithClaims(raw, MapClaims{}, func(token *Token) (interface{}, error) {
				if token.Method != tc.alg {
					t.Fatalf("algorithm changed: %s", token.Method)
				}

				return tc.verify, nil
			})
			if parseErr != nil || !parsed.Valid() {
				t.Fatalf("valid %s failed: %v", tc.alg, parseErr)
			}

			_, wrongErr := ParseWithClaims(raw, MapClaims{}, func(*Token) (interface{}, error) {
				return tc.wrongVerify, nil
			})
			if wrongErr == nil {
				t.Fatal("wrong key accepted")
			}
		})
	}
}

func TestJOSE4_RSAKeyRoundTrip(t *testing.T) {
	for _, bits := range []int{2048, 4096} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			private, keyErr := rsa.GenerateKey(rand.Reader, bits)
			if keyErr != nil {
				t.Fatal(keyErr)
			}

			for _, key := range []interface{}{private, &private.PublicKey} {
				encoded, marshalErr := json.Marshal(jose.JSONWebKey{Key: key})
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}

				var decoded jose.JSONWebKey
				if unmarshalErr := json.Unmarshal(encoded, &decoded); unmarshalErr != nil {
					t.Fatal(unmarshalErr)
				}

				if !decoded.Valid() || decoded.Public().Key.(*rsa.PublicKey).N.Cmp(private.N) != 0 {
					t.Fatal("RSA key changed")
				}
			}
		})
	}
}

func TestJOSE4_UnsafeRSAHeaders_RejectedAcrossSerializations(t *testing.T) {
	const oversizedModulusBytes = 2049

	large := make([]byte, oversizedModulusBytes)
	large[0] = 128
	huge := base64.RawURLEncoding.EncodeToString(large)

	for _, field := range []string{"n", "p", "q", "d"} {
		key := map[string]string{"kty": "RSA", "n": "Dw", "e": "AQAB"}
		expected := "modulus too large"

		if field != "n" {
			key["d"] = "Aw"
			key["p"] = "Aw"
			key["q"] = "BQ"
			expected = "private parameters"
		}

		key[field] = huge

		header, marshalErr := json.Marshal(map[string]interface{}{"alg": "RS256", "jwk": key})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}

		protected := base64.RawURLEncoding.EncodeToString(header)
		serializations := map[string]string{
			"compact":             protected + ".e30.eA",
			"flattened":           `{"protected":"` + protected + `","payload":"e30","signature":"eA"}`,
			"general-unprotected": `{"payload":"e30","signatures":[{"header":` + string(header) + `,"signature":"eA"}]}`,
		}

		for format, raw := range serializations {
			t.Run(field+"/"+format, func(t *testing.T) {
				_, parseErr := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
				if parseErr == nil || !strings.Contains(parseErr.Error(), expected) {
					t.Fatalf("expected %s, got %v", expected, parseErr)
				}
			})
		}
	}
}

func TestJOSE4_PrivateHeaderErrors_RedactPrivateInput(t *testing.T) {
	const sentinel = "private-key-input-must-not-appear-in-errors"

	private := map[string]interface{}{
		"kty": "RSA",
		"n":   "Dw",
		"e":   "AQAB",
		"d":   "Aw",
		"p":   "Aw",
		"q":   "BQ",
		"kid": sentinel,
	}

	assertRedacted := func(t *testing.T, parseErr error) {
		t.Helper()
		if parseErr == nil {
			t.Fatal("private key accepted")
		}

		if strings.Contains(parseErr.Error(), sentinel) {
			t.Fatalf("private input leaked: %v", parseErr)
		}
	}

	jwsHeader, _ := json.Marshal(map[string]interface{}{"alg": "RS256", "jwk": private})
	protected := base64.RawURLEncoding.EncodeToString(jwsHeader)
	jwsCases := map[string]string{
		"compact":   protected + ".e30.eA",
		"flattened": `{"protected":"` + protected + `","payload":"e30","signature":"eA"}`,
		"general":   `{"payload":"e30","signatures":[{"header":` + string(jwsHeader) + `,"signature":"eA"}]}`,
	}

	for name, raw := range jwsCases {
		t.Run("JWS-JWK/"+name, func(t *testing.T) {
			_, parseErr := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
			assertRedacted(t, parseErr)
			if !strings.Contains(parseErr.Error(), "private parameters") {
				t.Fatalf("unexpected boundary: %v", parseErr)
			}
		})
	}

	jweHeader, _ := json.Marshal(map[string]interface{}{"alg": "dir", "enc": "A256GCM", "jwk": private})
	protected = base64.RawURLEncoding.EncodeToString(jweHeader)
	jweCases := map[string]string{
		"compact":   protected + "..eA.eA.eA",
		"flattened": `{"protected":"` + protected + `","iv":"eA","ciphertext":"eA","tag":"eA"}`,
		"general":   `{"protected":"` + protected + `","recipients":[{}],"iv":"eA","ciphertext":"eA","tag":"eA"}`,
	}

	for name, raw := range jweCases {
		t.Run("JWE-JWK/"+name, func(t *testing.T) {
			_, parseErr := jose.ParseEncrypted(raw, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
			assertRedacted(t, parseErr)
			if !strings.Contains(parseErr.Error(), "private parameters") {
				t.Fatalf("unexpected boundary: %v", parseErr)
			}
		})
	}

	recipient, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}

	encrypter, encrypterErr := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: &recipient.PublicKey}, nil)
	if encrypterErr != nil {
		t.Fatal(encrypterErr)
	}

	encrypted, encryptErr := encrypter.Encrypt([]byte("valid-public-epk"))
	if encryptErr != nil {
		t.Fatal(encryptErr)
	}

	compact, serializeErr := encrypted.CompactSerialize()
	if serializeErr != nil {
		t.Fatal(serializeErr)
	}

	parsed, parseErr := jose.ParseEncrypted(compact, []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
	if parseErr != nil {
		t.Fatal(parseErr)
	}

	plaintext, decryptErr := parsed.Decrypt(recipient)
	if decryptErr != nil || string(plaintext) != "valid-public-epk" {
		t.Fatalf("valid EPK failed: %v", decryptErr)
	}

	parts := strings.Split(compact, ".")
	decoded, decodeErr := base64.RawURLEncoding.DecodeString(parts[0])
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}

	var header map[string]interface{}
	if unmarshalErr := json.Unmarshal(decoded, &header); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}

	epk := header["epk"].(map[string]interface{})
	epk["d"] = base64.RawURLEncoding.EncodeToString([]byte(sentinel))
	epk["kid"] = sentinel
	changed, _ := json.Marshal(header)
	parts[0] = base64.RawURLEncoding.EncodeToString(changed)

	epkCases := map[string]string{
		"compact":   strings.Join(parts, "."),
		"flattened": `{"protected":"` + parts[0] + `","iv":"` + parts[2] + `","ciphertext":"` + parts[3] + `","tag":"` + parts[4] + `"}`,
		"general":   `{"protected":"` + parts[0] + `","recipients":[{}],"iv":"` + parts[2] + `","ciphertext":"` + parts[3] + `","tag":"` + parts[4] + `"}`,
	}

	for name, raw := range epkCases {
		t.Run("JWE-EPK/"+name, func(t *testing.T) {
			parsedEPK, epkParseErr := jose.ParseEncrypted(raw, []jose.KeyAlgorithm{jose.ECDH_ES}, []jose.ContentEncryption{jose.A256GCM})
			if epkParseErr != nil {
				t.Fatalf("EPK header did not reach decryption boundary: %v", epkParseErr)
			}

			decrypted, epkDecryptErr := parsedEPK.Decrypt(recipient)
			assertRedacted(t, epkDecryptErr)
			if epkDecryptErr != jose.ErrCryptoFailure || len(decrypted) != 0 {
				t.Fatalf("unexpected private EPK result: payload=%q err=%v", decrypted, epkDecryptErr)
			}
		})
	}
}
