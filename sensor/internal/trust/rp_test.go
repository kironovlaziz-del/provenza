// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// assertionFor is what a passkey made for this relying party signs over a
// challenge: authenticator data (rpIdHash, user present and verified, a
// counter) and the client data, ES256.
func assertionFor(t *testing.T, key *ecdsa.PrivateKey, rpID string, challenge []byte) map[string]any {
	t.Helper()
	rp := sha256.Sum256([]byte(rpID))
	auth := append(append([]byte{}, rp[:]...), 0x05, 0, 0, 0, 1)
	client, _ := json.Marshal(map[string]string{"type": "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": "https://" + rpID})
	ch := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, auth...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return map[string]any{"authenticator_data": enc(auth), "client_data_json": enc(client), "signature": enc(sig)}
}

// The relying party a signed manifest names (rp_id) is checked against the
// assertion's rpIdHash; a manifest made before it named one checks nothing more.
func TestAnAssertionIsForTheManifestsRelyingParty(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	spki := base64.StdEncoding.EncodeToString(der)
	challenge := sha256.Sum256([]byte("a statement"))
	a := assertionFor(t, key, "provenza.example", challenge[:])

	if err := verifyAssertion(spki, es256, a, challenge[:], "provenza.example"); err != nil {
		t.Fatalf("made for this relying party: %v", err)
	}
	if err := verifyAssertion(spki, es256, a, challenge[:], ""); err != nil {
		t.Fatalf("a manifest without rp_id: %v", err)
	}
	err = verifyAssertion(spki, es256, a, challenge[:], "other.example")
	if err == nil || !strings.Contains(err.Error(), "another relying party") {
		t.Fatalf("made for another relying party: %v", err)
	}
}
