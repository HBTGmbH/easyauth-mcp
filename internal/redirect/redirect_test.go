package redirect

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func request(method string, u *url.URL) *http.Request {
	return &http.Request{Method: method, URL: u}
}

func TestCheckRedirectAllowsSameOrigin(t *testing.T) {
	original := request(http.MethodPost, mustURL(t, "https://api.example.com/api/x"))
	next := request(http.MethodPost, mustURL(t, "https://api.example.com/api/x/redirected"))
	if err := CheckRedirect(next, []*http.Request{original}); err != nil {
		t.Fatalf("same-origin redirect must be allowed: %v", err)
	}
}

func TestCheckRedirectRejectsMethodChange(t *testing.T) {
	original := request(http.MethodPost, mustURL(t, "https://api.example.com/api/x"))
	next := request(http.MethodGet, mustURL(t, "https://api.example.com/api/x/redirected"))
	err := CheckRedirect(next, []*http.Request{original})
	if err == nil {
		t.Fatal("a method-changing redirect must be rejected")
	}
	if !strings.Contains(err.Error(), "changes the HTTP method") {
		t.Fatalf("error %q lacks the method-change text", err)
	}
	if strings.Contains(err.Error(), "example.com") || strings.Contains(err.Error(), "https://") {
		t.Fatalf("error leaks URL/host: %q", err)
	}
}

func TestCheckRedirectRejectsDifferentOrigin(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
	}{
		{"other host", "https://api.example.com/x", "https://other.example.com/x"},
		{"subdomain", "https://example.com/x", "https://api.example.com/x"},
		{"other port", "https://example.com/x", "https://example.com:8443/x"},
		{"scheme downgrade", "https://example.com/x", "http://example.com/x"},
		{"scheme upgrade", "http://example.com/x", "https://example.com/x"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			original := request(http.MethodGet, mustURL(t, tc.from))
			next := request(http.MethodGet, mustURL(t, tc.to))
			err := CheckRedirect(next, []*http.Request{original})
			if err == nil {
				t.Fatal("cross-origin redirect must be rejected")
			}
			if !strings.Contains(err.Error(), "different origin") {
				t.Fatalf("error %q lacks the origin text", err)
			}
			if strings.Contains(err.Error(), "example.com") ||
				strings.Contains(err.Error(), "https://") ||
				strings.Contains(err.Error(), "http://") {
				t.Fatalf("error leaks URL/host: %q", err)
			}
		})
	}
}

func TestCheckRedirectPortAndCaseNormalization(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		ok   bool
	}{
		{"https default port made explicit", "https://example.com/x", "https://example.com:443/x", true},
		{"http default port made explicit", "http://example.com/x", "http://example.com:80/x", true},
		{"host case insensitive", "https://EXAMPLE.com/x", "https://example.com/x", true},
		{"scheme case insensitive", "HTTPS://example.com/x", "https://example.com/x", true},
		{"http default port is not https", "http://example.com/x", "https://example.com/x", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			original := request(http.MethodGet, mustURL(t, tc.from))
			next := request(http.MethodGet, mustURL(t, tc.to))
			err := CheckRedirect(next, []*http.Request{original})
			if tc.ok && err != nil {
				t.Fatalf("same-origin redirect rejected: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("cross-origin redirect must be rejected")
			}
		})
	}
}

func TestCheckRedirectLimit(t *testing.T) {
	original := request(http.MethodGet, mustURL(t, "https://example.com/x"))
	via := make([]*http.Request, 0, MaxRedirects)
	for range MaxRedirects {
		via = append(via, original)
	}
	next := request(http.MethodGet, mustURL(t, "https://example.com/x"))
	err := CheckRedirect(next, via)
	if err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("error %v, want redirect-limit text", err)
	}
}
