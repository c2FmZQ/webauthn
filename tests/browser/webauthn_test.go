// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//go:build js && wasm

// Package browser tests the webauthn and ssh packages with the WebAuthn API of a
// real browser. See ../run-headless-tests.sh.
package browser

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/c2FmZQ/webauthn"
)

// reset removes all the credentials from the authenticator.
func reset(t *testing.T) {
	t.Helper()
	resp, err := http.Post(webauthn.Origin()+"/reset", "", nil)
	if err != nil {
		t.Fatalf("/reset: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/reset: %s", resp.Status)
	}
}

// sendJSON encodes in and decodes it into out, like when the browser sends a
// response to the server.
func sendJSON(t *testing.T, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
}

func attestationOptions(t *testing.T, algs ...int) *webauthn.AttestationOptions {
	t.Helper()
	opts, err := webauthn.NewAttestationOptions()
	if err != nil {
		t.Fatalf("NewAttestationOptions: %v", err)
	}
	opts.RelyingParty.Name = "Test"
	opts.RelyingParty.ID = webauthn.Hostname()
	opts.User.ID = webauthn.Bytes("user-id-123")
	opts.User.Name = "alice"
	opts.User.DisplayName = "Alice"
	if len(algs) > 0 {
		opts.PubKeyCredParams = nil
		for _, alg := range algs {
			opts.PubKeyCredParams = append(opts.PubKeyCredParams, webauthn.PubKeyCredParam{Type: "public-key", Alg: alg})
		}
	}
	return opts
}

func assertionOptions(t *testing.T, ids ...webauthn.Bytes) *webauthn.AssertionOptions {
	t.Helper()
	opts, err := webauthn.NewAssertionOptions()
	if err != nil {
		t.Fatalf("NewAssertionOptions: %v", err)
	}
	opts.RPID = webauthn.Hostname()
	for _, id := range ids {
		opts.AllowCredentials = append(opts.AllowCredentials, webauthn.CredentialID{Type: "public-key", ID: id})
	}
	return opts
}

// register creates a credential, and verifies it.
func register(t *testing.T, opts *webauthn.AttestationOptions) *webauthn.VerifiedCredential {
	t.Helper()
	browserResp, err := webauthn.Create(opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	var resp webauthn.AttestationResponse
	sendJSON(t, browserResp, &resp)
	cred, err := webauthn.VerifyAttestation(&resp, webauthn.VerifyAttestationOptions{
		Challenge:                  opts.Challenge,
		Origin:                     webauthn.Origin(),
		RPID:                       webauthn.Hostname(),
		RequireUserVerification:    true,
		VerifyAttestationStatement: true,
	})
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	return cred
}

// authenticate gets an assertion, and verifies that it is from cred.
func authenticate(t *testing.T, opts *webauthn.AssertionOptions, cred *webauthn.VerifiedCredential) *webauthn.VerifiedAssertion {
	t.Helper()
	browserResp, err := webauthn.Get(opts)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	var resp webauthn.AssertionResponse
	sendJSON(t, browserResp, &resp)
	verifyOpts := webauthn.VerifyAssertionOptions{
		Challenge:               opts.Challenge,
		Origin:                  webauthn.Origin(),
		RPID:                    webauthn.Hostname(),
		COSEKey:                 cred.COSEKey,
		CredentialID:            cred.ID,
		RequireUserVerification: true,
		PrevSignCount:           cred.SignCount,
	}
	assertion, err := webauthn.VerifyAssertion(&resp, verifyOpts)
	if err != nil {
		t.Fatalf("VerifyAssertion: %v", err)
	}
	verifyOpts.Challenge = []byte("another challenge")
	if _, err := webauthn.VerifyAssertion(&resp, verifyOpts); err == nil {
		t.Error("VerifyAssertion with the wrong challenge succeeded, want error")
	}
	return assertion
}

func TestLocation(t *testing.T) {
	if got, want := webauthn.Hostname(), "devtest.local"; got != want {
		t.Errorf("Hostname() = %q, want %q", got, want)
	}
	if got, want := webauthn.Origin(), "https://devtest.local:8443"; got != want {
		t.Errorf("Origin() = %q, want %q", got, want)
	}
}

func TestCreateAndGet(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  int
	}{
		{"ES256", webauthn.AlgES256},
		{"ES384", webauthn.AlgES384},
		{"EdDSA", webauthn.AlgEdDSA},
		{"RS256", webauthn.AlgRS256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			cred := register(t, attestationOptions(t, tc.alg))
			if cred.Algorithm != tc.alg {
				t.Errorf("Algorithm = %d, want %d", cred.Algorithm, tc.alg)
			}
			if len(cred.Transports) != 1 || cred.Transports[0] != "internal" {
				t.Errorf("Transports = %q, want [internal]", cred.Transports)
			}
			assertion := authenticate(t, assertionOptions(t, cred.ID), cred)
			if assertion.SignCount <= cred.SignCount {
				t.Errorf("SignCount = %d, want > %d", assertion.SignCount, cred.SignCount)
			}
		})
	}
}

// With the attestation "direct", the authenticator signs the attestation.
func TestDirectAttestation(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  int
	}{
		{"ES256", webauthn.AlgES256},
		{"ES384", webauthn.AlgES384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			opts := attestationOptions(t, tc.alg)
			opts.Attestation = "direct"
			cred := register(t, opts)
			if got, want := cred.Attestation.Format, "packed"; got != want {
				t.Errorf("Attestation.Format = %q, want %q", got, want)
			}
		})
	}
}

// Without AllowCredentials, the authenticator finds the credential, and returns
// the ID of the user.
func TestDiscoverableCredential(t *testing.T) {
	reset(t)
	opts := attestationOptions(t)
	opts.AuthenticatorSelection.ResidentKey = "required"
	cred := register(t, opts)
	assertion := authenticate(t, assertionOptions(t), cred)
	if !bytes.Equal(assertion.UserHandle, opts.User.ID) {
		t.Errorf("UserHandle = %q, want %q", assertion.UserHandle, opts.User.ID)
	}
}

func TestExcludeCredentials(t *testing.T) {
	reset(t)
	cred := register(t, attestationOptions(t))
	opts := attestationOptions(t)
	opts.ExcludeCredentials = []webauthn.CredentialID{{Type: "public-key", ID: cred.ID}}
	if _, err := webauthn.Create(opts); err == nil || !strings.Contains(err.Error(), "InvalidStateError") {
		t.Errorf("Create = %v, want InvalidStateError", err)
	}
}

func TestUnknownCredential(t *testing.T) {
	reset(t)
	opts := assertionOptions(t, webauthn.Bytes("unknown"))
	opts.Timeout = 1000
	if _, err := webauthn.Get(opts); err == nil || !strings.Contains(err.Error(), "NotAllowedError") {
		t.Errorf("Get = %v, want NotAllowedError", err)
	}
}

// The browser rejects the binary inputs that are not a BufferSource.
func TestExtensions(t *testing.T) {
	reset(t)
	ext := map[string]any{
		"prf": map[string]any{
			"eval": map[string]any{"first": webauthn.Bytes("salt")},
		},
	}
	createOpts := attestationOptions(t)
	createOpts.Extensions = ext
	cred := register(t, createOpts)
	getOpts := assertionOptions(t, cred.ID)
	getOpts.Extensions = ext
	authenticate(t, getOpts, cred)
}
