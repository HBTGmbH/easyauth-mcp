// Package redirect implements the redirect policy shared by every outbound
// HTTP client in the server. A redirect may not exceed the hop limit, change
// the HTTP method, or leave the origin of the initial request, so tokens,
// proxy identity headers and request bodies never reach a different host, port
// or scheme. Error messages never mention a URL or host: they can surface in
// tool results.
package redirect

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// MaxRedirects is the maximum number of redirects a client follows, matching
// the net/http default.
const MaxRedirects = 10

// CheckRedirect implements http.Client.CheckRedirect for every outbound
// client. Only a same-origin redirect that preserves the method is followed.
func CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("stopped after %d redirects", MaxRedirects)
	}
	previous := via[len(via)-1]
	if req.Method != previous.Method {
		return fmt.Errorf("redirect changes the HTTP method to %s", req.Method)
	}
	if !sameOrigin(via[0].URL, req.URL) {
		return fmt.Errorf("redirect to a different origin is not allowed")
	}
	return nil
}

// sameOrigin reports whether two URLs share a scheme, host and effective port.
// The effective port falls back to the scheme's default, so https://host and
// https://host:443 compare equal. Scheme and host match case-insensitively.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// Cause returns the underlying error of a transport failure with the
// *url.Error and *net.OpError wrappers removed. Both wrap the request address
// into their Error text, so the wrapped message can leak a host into a tool
// result; the returned cause never carries one.
func Cause(err error) error {
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		err = urlErr.Err
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok {
		if opErr.Err != nil {
			err = opErr.Err
		}
	}
	return err
}
