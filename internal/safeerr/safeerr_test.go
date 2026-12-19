package safeerr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestCauseHidesDNSHost(t *testing.T) {
	const (
		host     = "secret.example.com"
		resolver = "10.0.0.1:53"
		fake     = "10.0.0.99:53"
	)
	dnsErr := &net.DNSError{
		// Err may itself embed an address; it must never be printed.
		Err:        "lookup on " + fake + ": dial tcp: no route",
		Name:       host,
		Server:     resolver,
		IsNotFound: true,
	}
	opErr := &net.OpError{Op: "dial", Net: "tcp", Err: dnsErr}
	err := &url.Error{Op: "Get", URL: "https://" + host + "/api", Err: opErr}

	got := Cause(err).Error()
	if !strings.Contains(got, "no such host") {
		t.Errorf("cause lost the DNS category: %q", got)
	}
	for _, leak := range []string{host, resolver, fake, "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCauseUnwrapsNestedOpError(t *testing.T) {
	inner := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443},
		Err:  errors.New("connection refused"),
	}
	outer := &net.OpError{
		Op:   "proxy",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(10, 9, 9, 9), Port: 8080},
		Err:  inner,
	}
	err := &url.Error{Op: "Get", URL: "https://secret.example.com/x", Err: outer}

	got := Cause(err).Error()
	if !strings.Contains(got, "connection refused") {
		t.Errorf("cause lost the underlying reason: %q", got)
	}
	for _, leak := range []string{"secret.example.com", "10.0.0.1", "10.9.9.9", "443", "8080", "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCauseDNSPreservesCancellationAndTimeout(t *testing.T) {
	dnsErr := &net.DNSError{
		Err:       "dial tcp 10.0.0.99:53: connect: no route to host",
		Name:      "secret.example.com",
		Server:    "10.0.0.1:53",
		IsTimeout: true,
		UnwrapErr: context.Canceled,
	}
	err := &url.Error{
		Op:  "Get",
		URL: "https://secret.example.com/x",
		Err: &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443}, Err: dnsErr},
	}

	cause := Cause(err)
	if !errors.Is(cause, context.Canceled) {
		t.Errorf("cause must preserve the wrapped cancellation")
	}
	var ne net.Error
	if !errors.As(cause, &ne) || !ne.Timeout() {
		t.Errorf("cause lost the timeout classification: %T", cause)
	}
	got := cause.Error()
	if !strings.Contains(got, "network timeout") {
		t.Errorf("cause lost the timeout category: %q", got)
	}
	for _, leak := range []string{"secret.example.com", "10.0.0.1", "10.0.0.99", "53", "443", "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCausePreservesContextCancellation(t *testing.T) {
	err := &url.Error{
		Op:  "Get",
		URL: "https://secret.example.com/x",
		Err: &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443}, Err: context.Canceled},
	}

	cause := Cause(err)
	if !errors.Is(cause, context.Canceled) {
		t.Errorf("cause must preserve the wrapped cancellation, got %T", cause)
	}
	got := cause.Error()
	for _, leak := range []string{"secret.example.com", "10.0.0.1", "443", "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCauseHidesMalformedRedirectLocation(t *testing.T) {
	raw := `failed to parse Location header "http://secret.example.com/next?token=secret": parse "http://secret.example.com/next?token=secret": invalid character "\n"`
	err := &url.Error{Op: "Get", URL: "https://secret.example.com/api", Err: errors.New(raw)}

	got := Cause(err).Error()
	if !strings.Contains(got, "invalid redirect location") {
		t.Errorf("cause lost the redirect context: %q", got)
	}
	for _, leak := range []string{"secret.example.com", "token", "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCauseHidesIPLiteralHost(t *testing.T) {
	//nolint:staticcheck // SA1007: the invalid IP-literal URL is the point of the test
	_, parseErr := url.Parse("http://[secret.example.com]/x")
	if parseErr == nil {
		t.Fatal("expected a parse error for the IP literal")
	}

	got := Cause(parseErr).Error()
	if !strings.Contains(got, "invalid host") {
		t.Errorf("cause lost the host context: %q", got)
	}
	if strings.Contains(got, "secret.example.com") || strings.Contains(got, "http://") {
		t.Errorf("cause leaks host/URL: %q", got)
	}
}

func TestCauseNilStaysNil(t *testing.T) {
	if got := Cause(nil); got != nil {
		t.Errorf("Cause(nil) = %v, want nil", got)
	}
}

func TestCauseHidesTLSCertificateHost(t *testing.T) {
	const (
		host    = "secret.example.com"
		certSAN = "api.example.com"
	)
	cert := &x509.Certificate{DNSNames: []string{certSAN}}
	hostErr := x509.HostnameError{Certificate: cert, Host: host}
	verifyErr := &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{cert},
		Err:                    hostErr,
	}
	err := &url.Error{Op: "Get", URL: "https://" + host + "/api", Err: verifyErr}

	got := Cause(err).Error()
	if !strings.Contains(got, "certificate") {
		t.Errorf("cause lost the certificate context: %q", got)
	}
	for _, leak := range []string{host, certSAN, "https://"} {
		if strings.Contains(got, leak) {
			t.Errorf("cause leaks %q: %q", leak, got)
		}
	}
}

func TestCauseHidesBareCertificateVerificationError(t *testing.T) {
	verifyErr := &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{{}},
		Err:                    x509.UnknownAuthorityError{},
	}

	got := Cause(verifyErr).Error()
	if !strings.Contains(got, "certificate") {
		t.Errorf("cause lost the certificate context: %q", got)
	}
	if strings.Contains(got, "x509") {
		t.Errorf("cause leaks x509 detail: %q", got)
	}
}

func TestCauseStripsFilesystemPaths(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		want       string
		isNotExist bool
	}{
		{"path read", &fs.PathError{Op: "open", Path: "/home/alice/token.json", Err: syscall.ENOENT}, "no such file or directory", true},
		{"path remove", &fs.PathError{Op: "remove", Path: "/home/alice/.local/token.json", Err: syscall.ENOTEMPTY}, "directory not empty", false},
		{"link rename", &os.LinkError{Op: "rename", Old: "/home/alice/.token-tmp", New: "/home/alice/token.json", Err: syscall.EEXIST}, "file exists", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cause := Cause(tc.err)
			if !strings.Contains(cause.Error(), tc.want) {
				t.Errorf("cause lost the reason: %q", cause)
			}
			for _, leak := range []string{"/home/", "alice", "token.json", ".token-"} {
				if strings.Contains(cause.Error(), leak) {
					t.Errorf("cause leaks %q: %q", leak, cause)
				}
			}
			if got := errors.Is(cause, os.ErrNotExist); got != tc.isNotExist {
				t.Errorf("errors.Is(os.ErrNotExist) = %v, want %v", got, tc.isNotExist)
			}
		})
	}
}

func TestCauseHidesAddrErrorHost(t *testing.T) {
	const host = "secret.example.com"
	err := &net.AddrError{Err: "missing port in address", Addr: host}

	got := Cause(err).Error()
	if got != "invalid address" {
		t.Errorf("cause = %q, want invalid address", got)
	}
	if strings.Contains(got, host) {
		t.Errorf("cause leaks %q: %q", host, got)
	}
}
