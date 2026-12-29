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

package browser

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/webauthn"
	"github.com/c2FmZQ/webauthn/ssh"
)

// signAndVerify signs data with key, and verifies the signature with only what
// the SSH server receives: the public key and the signature in wire format.
func signAndVerify(t *testing.T, key *ssh.Key, wantFormat string) {
	t.Helper()
	data := []byte("the data to sign")
	sig, err := key.Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.Format != wantFormat {
		t.Errorf("Signature format = %q, want %q", sig.Format, wantFormat)
	}

	pub, err := ssh.UnmarshalPublic(key.Marshal())
	if err != nil {
		t.Fatalf("UnmarshalPublic: %v", err)
	}
	var got gossh.Signature
	if err := gossh.Unmarshal(gossh.Marshal(sig), &got); err != nil {
		t.Fatalf("Unmarshal(sig): %v", err)
	}
	if err := pub.Verify(data, &got); err != nil {
		t.Errorf("Verify: %v", err)
	}
	if err := pub.Verify([]byte("other data"), &got); err == nil {
		t.Error("Verify with other data succeeded, want error")
	}
}

func TestSSHCreateAndSign(t *testing.T) {
	for _, tc := range []struct {
		name       string
		keyTypes   []string
		wantType   string
		wantFormat string
	}{
		{"Default", nil, ssh.KeyTypeP256, ssh.SignatureFormatP256},
		{"P-256", []string{ssh.KeyTypeP256}, ssh.KeyTypeP256, ssh.SignatureFormatP256},
		{"P-384", []string{ssh.KeyTypeP384}, ssh.KeyTypeP384, ssh.SignatureFormatP384},
		{"P-384 or P-256", []string{ssh.KeyTypeP384, ssh.KeyTypeP256}, ssh.KeyTypeP384, ssh.SignatureFormatP384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			key, err := ssh.Create("my-key", false, tc.keyTypes...)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if got := key.Type(); got != tc.wantType {
				t.Errorf("Type() = %q, want %q", got, tc.wantType)
			}
			if got, want := string(key.RPID()), webauthn.Hostname(); got != want {
				t.Errorf("RPID() = %q, want %q", got, want)
			}
			signAndVerify(t, key, tc.wantFormat)

			// The key still works after it is saved and loaded.
			block, err := key.MarshalPrivate("passphrase")
			if err != nil {
				t.Fatalf("MarshalPrivate: %v", err)
			}
			loaded, err := ssh.Unmarshal(pem.EncodeToMemory(block), "my-key", func(string) (string, error) {
				return "passphrase", nil
			})
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !bytes.Equal(loaded.Marshal(), key.Marshal()) {
				t.Error("The loaded key has a different public key")
			}
			signAndVerify(t, loaded, tc.wantFormat)
		})
	}
}

func TestSSHDiscover(t *testing.T) {
	for _, tc := range []struct {
		name       string
		keyType    string
		wantFormat string
	}{
		{"P-256", ssh.KeyTypeP256, ssh.SignatureFormatP256},
		{"P-384", ssh.KeyTypeP384, ssh.SignatureFormatP384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset(t)
			key, err := ssh.Create("my-key", true, tc.keyType)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			var prompts int
			found, name, err := ssh.Discover(func(string) { prompts++ })
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			if name != "my-key" {
				t.Errorf("name = %q, want my-key", name)
			}
			if prompts != 2 {
				t.Errorf("Discover prompted %d times, want 2", prompts)
			}
			if !bytes.Equal(found.ID(), key.ID()) {
				t.Errorf("ID() = %x, want %x", found.ID(), key.ID())
			}
			if !bytes.Equal(found.Marshal(), key.Marshal()) {
				t.Error("The discovered key has a different public key")
			}
			signAndVerify(t, found, tc.wantFormat)
		})
	}
}

// Discover can find a credential that is not an SSH key.
func TestSSHDiscoverNotECDSA(t *testing.T) {
	reset(t)
	opts := attestationOptions(t, webauthn.AlgRS256)
	opts.AuthenticatorSelection.ResidentKey = "required"
	register(t, opts)
	if _, _, err := ssh.Discover(nil); err == nil || !strings.Contains(err.Error(), "not an ECDSA") {
		t.Errorf("Discover = %v, want not an ECDSA key", err)
	}
}
