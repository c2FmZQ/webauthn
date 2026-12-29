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

//go:build !js

// Package testserver runs the tests of the browser package in a headless
// browser that has a virtual authenticator. See ../run-headless-tests.sh.
package testserver

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

var (
	addr         = flag.String("addr", ":8443", "The TCP address to listen to")
	docRoot      = flag.String("document-root", "", "The document root directory")
	withChromeDP = flag.String("with-chromedp", "", "The url of the remote debugging port")
)

func TestBrowser(t *testing.T) {
	if *withChromeDP == "" || *docRoot == "" {
		t.Skip("--with-chromedp and --document-root are not set, see run-headless-tests.sh")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	ctx, cancel = remote.NewAllocator(ctx, *withChromeDP)
	defer cancel()
	ctx, cancel = chromedp.NewContext(ctx,
		chromedp.WithErrorf(t.Logf),
		chromedp.WithLogf(t.Logf),
	)
	defer cancel()

	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{EnableUI: new(false)}); err != nil {
		t.Fatalf("webauthn.Enable(): %v", err)
	}
	authRes, err := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
		Options: &webauthn.VirtualAuthenticatorOptions{
			Protocol:                    webauthn.AuthenticatorProtocolCtap2,
			Ctap2version:                webauthn.Ctap2versionCtap21,
			Transport:                   webauthn.AuthenticatorTransportInternal,
			HasResidentKey:              true,
			HasUserVerification:         true,
			AutomaticPresenceSimulation: true,
			IsUserVerified:              true,
		},
	})
	if err != nil {
		t.Fatalf("webauthn.AddVirtualAuthenticator(): %v", err)
	}

	mux := http.NewServeMux()
	// The tests call /reset to remove all the credentials from the authenticator.
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, req *http.Request) {
		if _, err := chromedp.Call(ctx, webauthn.ClearCredentials, webauthn.ClearCredentialsParams{
			AuthenticatorID: authRes.AuthenticatorID,
		}); err != nil {
			t.Errorf("webauthn.ClearCredentials(): %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "OK")
	})
	mux.Handle("/", http.FileServer(http.Dir(*docRoot)))

	l, err := net.Listen("tcp", *addr)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	// WebAuthn requires a secure context. The browser ignores certificate errors.
	server := httptest.NewUnstartedServer(mux)
	server.Listener.Close()
	server.Listener = l
	server.StartTLS()
	defer server.Close()

	messages := chromedp.Console(ctx)
	if err := chromedp.Do(ctx, chromedp.Navigate("https://devtest.local:8443/tests.html")); err != nil {
		t.Fatalf("chromedp.Navigate: %v", err)
	}
	for m, err := range messages {
		if err != nil {
			t.Fatalf("The tests did not finish: %v", err)
		}
		if m.IsException() {
			t.Fatalf("Exception: %s", m.Text)
		}
		var code int
		if n, _ := fmt.Sscanf(m.Text, "tests.wasm exit code: %d", &code); n == 1 {
			if code != 0 {
				t.Errorf("tests.wasm exit code: %d", code)
			}
			return
		}
		t.Log(m.Text)
	}
	t.Fatal("The console closed before the end of the tests")
}
