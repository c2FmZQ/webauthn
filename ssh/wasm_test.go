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

package ssh

import (
	"bytes"
	"crypto/rand"
	"slices"
	"strings"
	"syscall/js"
	"testing"

	"github.com/c2FmZQ/webauthn"
)

func setupMockWASM(t *testing.T, auth *webauthn.FakeAuthenticator, hostname, origin string, onCreate ...func(*webauthn.AttestationOptions)) {
	t.Helper()
	global := js.Global()
	objCtor := global.Get("Object")
	arrCtor := global.Get("Array")
	u8Ctor := global.Get("Uint8Array")

	newObj := func(m map[string]any) js.Value {
		o := objCtor.New()
		for k, v := range m {
			o.Set(k, v)
		}
		return o
	}
	toJSBytes := func(b []byte) js.Value {
		u := u8Ctor.New(len(b))
		js.CopyBytesToJS(u, b)
		return u
	}
	fromJSBytes := func(v js.Value) []byte {
		b := make([]byte, v.Length())
		js.CopyBytesToGo(b, v)
		return b
	}

	origDoc := global.Get("document")
	origNav := global.Get("navigator")

	setGlobal := func(name string, val js.Value) {
		objCtor.Call("defineProperty", global, name, newObj(map[string]any{
			"value":        val,
			"configurable": true,
			"writable":     true,
		}))
	}

	setGlobal("document", newObj(map[string]any{
		"location": newObj(map[string]any{
			"hostname": hostname,
			"origin":   origin,
		}),
	}))

	createFn := js.FuncOf(func(this js.Value, args []js.Value) any {
		promiseCtor := global.Get("Promise")
		var execFn js.Func
		execFn = js.FuncOf(func(this js.Value, pArgs []js.Value) any {
			defer execFn.Release()
			resolve := pArgs[0]
			reject := pArgs[1]
			pk := args[0].Get("publicKey")
			ao := &webauthn.AttestationOptions{
				Challenge:   fromJSBytes(pk.Get("challenge")),
				Attestation: pk.Get("attestation").String(),
			}
			rp := pk.Get("rp")
			ao.RelyingParty.Name = rp.Get("name").String()
			ao.RelyingParty.ID = ao.RelyingParty.Name
			user := pk.Get("user")
			ao.User.ID = fromJSBytes(user.Get("id"))
			ao.User.Name = user.Get("name").String()
			ao.User.DisplayName = user.Get("displayName").String()
			if sel := pk.Get("authenticatorSelection"); sel.Truthy() {
				if rk := sel.Get("residentKey"); rk.Type() == js.TypeString {
					ao.AuthenticatorSelection.ResidentKey = rk.String()
				}
			}
			params := pk.Get("pubKeyCredParams")
			for i := 0; i < params.Length(); i++ {
				p := params.Index(i)
				ao.PubKeyCredParams = append(ao.PubKeyCredParams, webauthn.PubKeyCredParam{
					Type: p.Get("type").String(),
					Alg:  p.Get("alg").Int(),
				})
			}
			for _, fn := range onCreate {
				if fn != nil {
					fn(ao)
				}
			}
			cd, attObj, err := auth.Create(ao)
			if err != nil {
				reject.Invoke(err.Error())
				return nil
			}
			parsedAtt, err := webauthn.ParseAttestationObject(attObj)
			if err != nil {
				reject.Invoke(err.Error())
				return nil
			}
			credID := parsedAtt.AuthData.AttestedCredentials.ID
			resolve.Invoke(newObj(map[string]any{
				"id":    credID.String(),
				"rawId": toJSBytes(credID),
				"type":  "public-key",
				"response": newObj(map[string]any{
					"clientDataJSON":    toJSBytes(cd),
					"attestationObject": toJSBytes(attObj),
				}),
			}))
			return nil
		})
		return promiseCtor.New(execFn)
	})

	getFn := js.FuncOf(func(this js.Value, args []js.Value) any {
		promiseCtor := global.Get("Promise")
		var execFn js.Func
		execFn = js.FuncOf(func(this js.Value, pArgs []js.Value) any {
			defer execFn.Release()
			resolve := pArgs[0]
			reject := pArgs[1]
			pk := args[0].Get("publicKey")
			aso := &webauthn.AssertionOptions{
				Challenge: fromJSBytes(pk.Get("challenge")),
			}
			if allow := pk.Get("allowCredentials"); allow.Truthy() {
				for i := 0; i < allow.Length(); i++ {
					c := allow.Index(i)
					aso.AllowCredentials = append(aso.AllowCredentials, webauthn.CredentialID{
						Type: c.Get("type").String(),
						ID:   fromJSBytes(c.Get("id")),
					})
				}
			}
			id, cd, ad, sig, uh, err := auth.Get(aso)
			if err != nil {
				reject.Invoke(err.Error())
				return nil
			}
			respMap := map[string]any{
				"clientDataJSON":    toJSBytes(cd),
				"authenticatorData": toJSBytes(ad),
				"signature":         toJSBytes(sig),
			}
			if len(uh) > 0 {
				respMap["userHandle"] = toJSBytes(uh)
			}
			_ = arrCtor
			resolve.Invoke(newObj(map[string]any{
				"id":       webauthn.Bytes(id).String(),
				"rawId":    toJSBytes(id),
				"type":     "public-key",
				"response": newObj(respMap),
			}))
			return nil
		})
		return promiseCtor.New(execFn)
	})

	setGlobal("navigator", newObj(map[string]any{
		"credentials": newObj(map[string]any{
			"create": createFn,
			"get":    getFn,
		}),
	}))

	t.Cleanup(func() {
		setGlobal("document", origDoc)
		setGlobal("navigator", origNav)
		createFn.Release()
		getFn.Release()
	})
}

func TestWASMSSHCreateDiscoverAndSign(t *testing.T) {
	for _, tc := range []struct {
		name          string
		keyTypes      []string
		wantKeyType   string
		wantSigFormat string
	}{
		{
			name:          "default P-256",
			keyTypes:      nil,
			wantKeyType:   KeyTypeP256,
			wantSigFormat: SignatureFormatP256,
		},
		{
			name:          "prefer P-256 over P-384",
			keyTypes:      []string{KeyTypeP256, KeyTypeP384},
			wantKeyType:   KeyTypeP256,
			wantSigFormat: SignatureFormatP256,
		},
		{
			name:          "prefer P-384 over P-256",
			keyTypes:      []string{KeyTypeP384, KeyTypeP256},
			wantKeyType:   KeyTypeP384,
			wantSigFormat: SignatureFormatP384,
		},
		{
			name:          "P-384 only via SignatureFormat",
			keyTypes:      []string{SignatureFormatP384},
			wantKeyType:   KeyTypeP384,
			wantSigFormat: SignatureFormatP384,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := webauthn.NewFakeAuthenticator()
			if err != nil {
				t.Fatalf("NewFakeAuthenticator: %v", err)
			}
			auth.SetOrigin("https://example.com")
			setupMockWASM(t, auth, "example.com", "https://example.com")

			key, err := Create("my-rk-key", true, tc.keyTypes...)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if key.Type() != tc.wantKeyType {
				t.Errorf("Create key.Type() = %q, want %q", key.Type(), tc.wantKeyType)
			}

			var prompts int
			discKey, discName, err := Discover(func(string) { prompts++ })
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			if prompts != 2 {
				t.Errorf("Discover prompts = %d, want 2", prompts)
			}
			if discName != "my-rk-key" {
				t.Errorf("Discover name = %q, want my-rk-key", discName)
			}
			if discKey.Type() != tc.wantKeyType {
				t.Errorf("Discover key.Type() = %q, want %q", discKey.Type(), tc.wantKeyType)
			}
			if !bytes.Equal(discKey.Marshal(), key.Marshal()) {
				t.Errorf("discovered public key does not match created key")
			}

			data := []byte("ssh-handshake-payload")
			sig, err := discKey.Sign(rand.Reader, data)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if sig.Format != tc.wantSigFormat {
				t.Errorf("Sign sig.Format = %q, want %q", sig.Format, tc.wantSigFormat)
			}
			if err := key.Verify(data, sig); err != nil {
				t.Errorf("Verify(Sign): %v", err)
			}
			if _, err := (*Key)(nil).Sign(rand.Reader, data); err == nil {
				t.Error("(*Key)(nil).Sign succeeded, want error")
			}
		})
	}

	t.Run("unsupported key type", func(t *testing.T) {
		if _, err := Create("bad", false, "sk-ssh-ed25519@openssh.com"); err == nil {
			t.Error("Create with unsupported key type succeeded, want error")
		}
	})

	t.Run("pubKeyCredParams ordering, dedup, and RS256 gating", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			keyTypes []string
			wantAlgs []int
		}{
			{
				name:     "dedup P-384 then P-256 appends RS256",
				keyTypes: []string{KeyTypeP384, SignatureFormatP384, KeyTypeP256, SignatureFormatP256},
				wantAlgs: []int{webauthn.AlgES384, webauthn.AlgES256, webauthn.AlgRS256},
			},
			{
				name:     "P-384 only omits RS256",
				keyTypes: []string{KeyTypeP384},
				wantAlgs: []int{webauthn.AlgES384},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auth, err := webauthn.NewFakeAuthenticator()
				if err != nil {
					t.Fatalf("NewFakeAuthenticator: %v", err)
				}
				auth.SetOrigin("https://example.com")
				var gotAlgs []int
				setupMockWASM(t, auth, "example.com", "https://example.com", func(ao *webauthn.AttestationOptions) {
					for _, p := range ao.PubKeyCredParams {
						gotAlgs = append(gotAlgs, p.Alg)
					}
				})
				if _, err := Create("k", false, tc.keyTypes...); err != nil {
					t.Fatalf("Create: %v", err)
				}
				if !slices.Equal(gotAlgs, tc.wantAlgs) {
					t.Errorf("PubKeyCredParams algs = %v, want %v", gotAlgs, tc.wantAlgs)
				}
			})
		}
	})

	t.Run("authenticator fallback from P-384 to P-256", func(t *testing.T) {
		auth, err := webauthn.NewFakeAuthenticator()
		if err != nil {
			t.Fatalf("NewFakeAuthenticator: %v", err)
		}
		auth.SetOrigin("https://example.com")
		// Simulate an authenticator that does not support ES384 and picks ES256 instead.
		setupMockWASM(t, auth, "example.com", "https://example.com", func(ao *webauthn.AttestationOptions) {
			ao.PubKeyCredParams = []webauthn.PubKeyCredParam{{Type: "public-key", Alg: webauthn.AlgES256}}
		})
		key, err := Create("fallback-key", true, KeyTypeP384, KeyTypeP256)
		if err != nil {
			t.Fatalf("Create fallback: %v", err)
		}
		if key.Type() != KeyTypeP256 {
			t.Errorf("fallback key.Type() = %q, want %q", key.Type(), KeyTypeP256)
		}
	})

	t.Run("reject unrequested curve or RSA credential", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			keyTypes    []string
			returnedAlg int
		}{
			{"P-256 returned when only P-384 requested", []string{KeyTypeP384}, webauthn.AlgES256},
			{"RS256 returned when P-256 requested", []string{KeyTypeP256}, webauthn.AlgRS256},
			{"EdDSA returned when P-384 requested", []string{KeyTypeP384}, webauthn.AlgEdDSA},
			{"ES512 returned when P-384 requested", []string{KeyTypeP384}, webauthn.AlgES512},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auth, err := webauthn.NewFakeAuthenticator()
				if err != nil {
					t.Fatalf("NewFakeAuthenticator: %v", err)
				}
				auth.SetOrigin("https://example.com")
				setupMockWASM(t, auth, "example.com", "https://example.com", func(ao *webauthn.AttestationOptions) {
					ao.PubKeyCredParams = []webauthn.PubKeyCredParam{{Type: "public-key", Alg: tc.returnedAlg}}
				})
				if _, err := Create("k", false, tc.keyTypes...); err == nil {
					t.Errorf("Create(%s) succeeded, want error", tc.name)
				}
			})
		}
	})

	t.Run("Discover rejects non-ECDSA and P-521 credentials", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			alg     int
			wantSub string
		}{
			{"Ed25519", webauthn.AlgEdDSA, "only ecdsa-sk keys can be discovered"},
			{"P-521", webauthn.AlgES512, "only ecdsa-sk keys can be discovered"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auth, err := webauthn.NewFakeAuthenticator()
				if err != nil {
					t.Fatalf("NewFakeAuthenticator: %v", err)
				}
				auth.SetOrigin("https://example.com")
				opts, err := webauthn.NewAttestationOptions()
				if err != nil {
					t.Fatalf("NewAttestationOptions: %v", err)
				}
				opts.RelyingParty = webauthn.RelyingPartyEntity{Name: "example.com", ID: "example.com"}
				opts.User = webauthn.UserEntity{ID: []byte("user"), Name: "user", DisplayName: "user"}
				opts.PubKeyCredParams = []webauthn.PubKeyCredParam{{Type: "public-key", Alg: tc.alg}}
				opts.AuthenticatorSelection.ResidentKey = "required"
				if _, _, err := auth.Create(opts); err != nil {
					t.Fatalf("auth.Create(%s): %v", tc.name, err)
				}
				setupMockWASM(t, auth, "example.com", "https://example.com")
				_, _, err = Discover(nil)
				if err == nil {
					t.Fatalf("Discover(%s) succeeded, want error", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("Discover(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantSub)
				}
			})
		}
	})
}
