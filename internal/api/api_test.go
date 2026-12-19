package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/HBTGmbH/easyauth-mcp/internal/auth"
	"github.com/HBTGmbH/easyauth-mcp/internal/spec"
)

func tokenFunc(tok auth.Token) func(context.Context) (auth.Token, error) { //nolint:gocritic // hugeParam: a test helper value copy
	return func(context.Context) (auth.Token, error) { return tok, nil }
}

func schema(props ...string) map[string]any {
	properties := make(map[string]any, len(props))
	for _, p := range props {
		properties[p] = map[string]any{"type": "string"}
	}
	return map[string]any{"type": "object", "properties": properties}
}

// paramIn maps every named argument to "query" unless it is overridden.
func paramIn(where string, names ...string) map[string]string {
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[n] = where
	}
	return m
}

func TestCallGetWithTokenHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("x-ms-client-principal-id") != "oid-1" {
			t.Errorf("x-ms-client-principal-id = %q", r.Header.Get("x-ms-client-principal-id"))
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "tok", OID: "oid-1"}))
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/favorite", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d", res.Status)
	}
	if res.Body != `{"ok":true}` {
		t.Fatalf("body = %q", res.Body)
	}
}

func TestCallPathEncoding(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.RequestURI
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/workingday/{employeeSign}",
		InputSchema: schema("employeeSign"),
		ParamIn:     map[string]string{"employeeSign": "path"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"employeeSign": "a b/c"})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if !strings.Contains(gotPath, "%20") || !strings.Contains(gotPath, "%2F") {
		t.Fatalf("RequestURI = %q, want escaped space and slash", gotPath)
	}
}

func TestCallPathTraversalRejected(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/workingday/{employeeSign}",
		InputSchema: schema("employeeSign"),
		ParamIn:     map[string]string{"employeeSign": "path"},
	}

	for _, unsafe := range []string{"..", "../x", "", `a\b`, "a/../b"} {
		res := c.Call(context.Background(), &tool, map[string]any{"employeeSign": unsafe})
		if !res.IsError {
			t.Errorf("employeeSign %q: expected error", unsafe)
			continue
		}
		if !strings.Contains(res.ErrorMessage, "invalid path parameter") {
			t.Errorf("employeeSign %q: ErrorMessage = %q", unsafe, res.ErrorMessage)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallPathLiteralDotSegment(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/workingday/.me", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotPath != "/api/workingday/.me" {
		t.Fatalf("path = %q, want /api/workingday/.me", gotPath)
	}
}

func TestCallQueryFiltersUnknownArgs(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/daily-reports/list",
		InputSchema: schema("refDate", "days"),
		ParamIn:     paramIn("query", "refDate", "days"),
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"refDate": "2025-09-09",
		"days":    float64(3),
		"jhre":    "typo",
	})
	if !res.IsError {
		t.Fatal("a typo must be reported, not dropped")
	}
	if !strings.Contains(res.ErrorMessage, "jhre") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
	if query != "" {
		t.Fatalf("no request may be sent, query = %q", query)
	}
}

func TestCallHeaderParameter(t *testing.T) {
	var gotTenant, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("X-Tenant")
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "tok"}))
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/x",
		InputSchema: schema("X-Tenant", "Authorization"),
		ParamIn:     map[string]string{"X-Tenant": "header", "Authorization": "header"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"X-Tenant":      "tenant-1",
		"Authorization": "Bearer injected",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotTenant != "tenant-1" {
		t.Fatalf("X-Tenant = %q", gotTenant)
	}
	if gotAuth != "Bearer tok" {
		t.Fatalf("Authorization = %q, want token value", gotAuth)
	}
}

func TestCallNoParamMetadataIsError(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema()}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError || !strings.Contains(res.ErrorMessage, "parameter metadata") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallRetryAfter401(t *testing.T) {
	var calls, refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`expired`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer fresh" {
			t.Errorf("Authorization = %q after refresh", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "old", OID: "oid"}))
	c.Refresh = func(context.Context) (auth.Token, error) {
		refreshes.Add(1)
		return auth.Token{AccessToken: "fresh", OID: "oid"}, nil
	}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/favorite", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if res.Status != http.StatusOK || res.Body != `{"ok":true}` {
		t.Fatalf("status=%d body=%q", res.Status, res.Body)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if refreshes.Load() != 1 {
		t.Fatalf("refreshes = %d, want 1", refreshes.Load())
	}
}

func TestCallRetryAfter401StillUnauthorized(t *testing.T) {
	var calls, refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`nope`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "old"}))
	c.Refresh = func(context.Context) (auth.Token, error) {
		refreshes.Add(1)
		return auth.Token{AccessToken: "fresh"}, nil
	}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/favorite", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatal("expected error")
	}
	if !strings.Contains(res.ErrorMessage, "unauthorized after token refresh") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if refreshes.Load() != 1 {
		t.Fatalf("refreshes = %d, want 1", refreshes.Load())
	}
}

func TestCallUnauthorizedWithoutRefresh(t *testing.T) {
	tests := []struct {
		name  string
		token func(context.Context) (auth.Token, error)
	}{
		{name: "static mode", token: nil},
		{name: "token without refresh", token: tokenFunc(auth.Token{AccessToken: "tok"})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`denied`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, tc.token)
			tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

			res := c.Call(context.Background(), &tool, nil)
			if !res.IsError {
				t.Fatal("401 must be an error")
			}
			if !strings.Contains(res.ErrorMessage, "unauthorized") {
				t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
			}
			if calls.Load() != 1 {
				t.Fatalf("calls = %d, want 1 (no retry)", calls.Load())
			}
		})
	}
}

func TestCallForbiddenNoRefresh(t *testing.T) {
	var refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"role"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "tok"}))
	c.Refresh = func(context.Context) (auth.Token, error) {
		refreshes.Add(1)
		return auth.Token{}, nil
	}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("403 must not be an error: %s", res.ErrorMessage)
	}
	if res.Status != http.StatusForbidden || res.Body != `{"error":"role"}` {
		t.Fatalf("status=%d body=%q", res.Status, res.Body)
	}
	if refreshes.Load() != 0 {
		t.Fatalf("refreshes = %d, want 0", refreshes.Load())
	}
}

func TestCallNotFoundIsContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("404 must not be an error: %s", res.ErrorMessage)
	}
	if res.Status != http.StatusNotFound || res.Body != `{}` {
		t.Fatalf("status=%d body=%q", res.Status, res.Body)
	}
}

func TestCallServerErrorIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`boom`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatal("500 must be an error")
	}
	if res.Status != http.StatusInternalServerError || res.Body != "boom" {
		t.Fatalf("status=%d body=%q", res.Status, res.Body)
	}
}

func TestCallTruncatesBody(t *testing.T) {
	payload := strings.Repeat("x", 1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	c.MaxBody = 100
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if !res.Truncated {
		t.Fatal("expected Truncated")
	}
	if !strings.Contains(res.Body, "[truncated to 100 bytes]") {
		t.Fatalf("missing truncation hint: %q", res.Body)
	}
	if len(res.Body) > 100+len("\n[truncated to 100 bytes]") {
		t.Fatalf("body too long: %d", len(res.Body))
	}
}

func TestCallTruncationKeepsValidUTF8(t *testing.T) {
	// Multi-byte runes so that a byte-based cut would split one.
	payload := strings.Repeat("ä", 500)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	c.MaxBody = 101 // odd limit inside a 2-byte rune
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	body := strings.TrimSuffix(res.Body, "\n[truncated to 101 bytes]")
	if !utf8.ValidString(body) {
		t.Fatalf("truncated body is not valid UTF-8: %q", body)
	}
	if len(body) > 101 {
		t.Fatalf("truncated body too long: %d", len(body))
	}
}

func TestCallStaticHeaders(t *testing.T) {
	var tokenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer static" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("x-ms-client-principal-id") != "static-oid" {
			t.Errorf("x-ms-client-principal-id = %q", r.Header.Get("x-ms-client-principal-id"))
		}
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, func(context.Context) (auth.Token, error) {
		tokenCalls.Add(1)
		return auth.Token{AccessToken: "tok"}, nil
	})
	c.Token = nil
	c.Static = http.Header{
		"Authorization":            {"Bearer static"},
		"X-Ms-Client-Principal-Id": {"static-oid"},
	}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if tokenCalls.Load() != 0 {
		t.Fatalf("token func called %d times", tokenCalls.Load())
	}
}

func TestCallStaticHeaderNotOverwrittenByToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`ok`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "tok"}))
	c.Static = http.Header{"Authorization": {"Bearer static"}}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotAuth != "Bearer static" {
		t.Fatalf("Authorization = %q, want static value", gotAuth)
	}
}

func TestCallTransportErrorHidesURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srvURL := srv.URL
	srv.Close() // server is gone
	host := strings.TrimPrefix(srvURL, "http://")

	c := NewClient(srvURL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatal("expected transport error")
	}
	if res.ErrorMessage == "" {
		t.Fatal("expected error message")
	}
	if strings.Contains(res.ErrorMessage, host) || strings.Contains(res.ErrorMessage, srvURL) {
		t.Fatalf("ErrorMessage leaks URL/host: %q", res.ErrorMessage)
	}
}

// errReadCloser is an io.ReadCloser whose Read always fails with a fixed error,
// used to simulate a connection reset mid-body.
type errReadCloser struct{ err error }

func (r errReadCloser) Read([]byte) (int, error) { return 0, r.err }
func (r errReadCloser) Close() error             { return nil }

// readFailTransport returns a 200 response whose body fails to read.
type readFailTransport struct{ err error }

func (t readFailTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       errReadCloser{err: t.err},
	}, nil
}

func TestCallBodyReadErrorHidesAddress(t *testing.T) {
	const sentinel = "203.0.113.7"
	c := NewClient("http://example.test", nil)
	c.HTTP = &http.Client{Transport: readFailTransport{err: &net.OpError{
		Op:   "read",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP(sentinel), Port: 8443},
		Err:  errors.New("connection reset by peer"),
	}}}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatalf("expected a body read error, got status %d body %q", res.Status, res.Body)
	}
	if !strings.Contains(res.ErrorMessage, "reading response") {
		t.Errorf("error loses context: %q", res.ErrorMessage)
	}
	if !strings.Contains(res.ErrorMessage, "connection reset by peer") {
		t.Errorf("error loses the reason: %q", res.ErrorMessage)
	}
	if strings.Contains(res.ErrorMessage, sentinel) || strings.Contains(res.ErrorMessage, "8443") {
		t.Errorf("error leaks address: %q", res.ErrorMessage)
	}
}

func TestCallTokenError(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", func(context.Context) (auth.Token, error) {
		return auth.Token{}, errors.New("login failed")
	})
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError || !strings.Contains(res.ErrorMessage, "login failed") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallMissingPathParam(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/workingday/{employeeSign}",
		InputSchema: schema("employeeSign"),
		ParamIn:     map[string]string{"employeeSign": "path"},
	}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError || !strings.Contains(res.ErrorMessage, "employeeSign") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallPostSendsJSONBody(t *testing.T) {
	var gotBody string
	var gotMethod, gotQuery, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotQuery = r.URL.RawQuery
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodPost,
		Path:        "/api/x/{id}",
		InputSchema: schema("id", "date", "startTime", "queryFlag"),
		ParamIn: map[string]string{
			"id":        "path",
			"date":      "body",
			"startTime": "body",
			"queryFlag": "query",
		},
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"id":        "1",
		"date":      "2025-09-09",
		"startTime": "08:00",
		"queryFlag": "yes",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q", gotMethod)
	}
	if gotQuery != "queryFlag=yes" {
		t.Fatalf("query = %q", gotQuery)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if !strings.Contains(gotBody, `"date":"2025-09-09"`) || !strings.Contains(gotBody, `"startTime":"08:00"`) {
		t.Fatalf("body = %q", gotBody)
	}
	if strings.Contains(gotBody, "id") || strings.Contains(gotBody, "queryFlag") {
		t.Fatalf("body must only contain body args: %q", gotBody)
	}
}

func TestCallGetWithBodyPropertyIsError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/x",
		InputSchema: schema("date"),
		ParamIn:     map[string]string{"date": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"date": "2025-09-09"})
	if !res.IsError {
		t.Fatal("expected error for body field on GET")
	}
	if !strings.Contains(res.ErrorMessage, "does not take a body") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallBaseURLQueryPreserved(t *testing.T) {
	var gotLoginName, gotDays string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLoginName = r.URL.Query().Get("login-name")
		gotDays = r.URL.Query().Get("days")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"?login-name=tt", nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/favorite",
		InputSchema: schema("days"),
		ParamIn:     map[string]string{"days": "query"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"days": float64(3)})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotLoginName != "tt" {
		t.Fatalf("login-name = %q, want tt", gotLoginName)
	}
	if gotDays != "3" {
		t.Fatalf("days = %q, want 3", gotDays)
	}
}

func TestCallBaseURLQueryWithoutToolArgs(t *testing.T) {
	var gotLoginName string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLoginName = r.URL.Query().Get("login-name")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"?login-name=tt", nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/favorite", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotLoginName != "tt" {
		t.Fatalf("login-name = %q, want tt", gotLoginName)
	}
}

func TestCallToolWithoutParameters(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	c.Static = http.Header{"Authorization": {"Bearer static"}}
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/favorite",
		InputSchema: map[string]any{"type": "object"},
		ParamIn:     map[string]string{},
	}

	res := c.Call(context.Background(), &tool, nil)
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotPath != "/api/favorite" || gotQuery != "" {
		t.Fatalf("request = %q?%q", gotPath, gotQuery)
	}
}

func TestCallRejectsMissingParameterMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/favorite"}
	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError || !strings.Contains(res.ErrorMessage, "parameter metadata") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallServerErrorKeepsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"detail":"upstream unavailable"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	c.Static = http.Header{"Authorization": {"Bearer x"}}
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema(), ParamIn: map[string]string{}}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatal("expected a server error to be reported as error")
	}
	if !strings.Contains(res.ErrorMessage, "502") || !strings.Contains(res.ErrorMessage, "upstream unavailable") {
		t.Fatalf("error message lacks status or body: %q", res.ErrorMessage)
	}
}

func TestCallRedirectChangingMethodIsError(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target must not be reached, got %s", r.Method)
	}))
	defer final.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodPost,
		Path:        "/api/x",
		InputSchema: schema("date"),
		ParamIn:     map[string]string{"date": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"date": "2025-09-09"})
	if !res.IsError {
		t.Fatal("a redirect that changes POST to GET must be reported as error")
	}
	if !strings.Contains(res.ErrorMessage, "changes the HTTP method") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
}

func TestCallRedirectKeepingMethodKeepsBody(t *testing.T) {
	var gotMethod, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/x" {
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
			return
		}
		gotMethod = r.Method
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodPost,
		Path:        "/api/x",
		InputSchema: schema("date"),
		ParamIn:     map[string]string{"date": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"date": "2025-09-09"})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method after 307 = %q, want POST", gotMethod)
	}
	if !strings.Contains(gotBody, `"date":"2025-09-09"`) {
		t.Fatalf("body after 307 = %q", gotBody)
	}
}

func TestCallRedirectCrossOriginRejected(t *testing.T) {
	var targetCalls atomic.Int32
	var leakedAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		leakedAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/target", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, tokenFunc(auth.Token{AccessToken: "tok", OID: "oid-1"}))
	tool := spec.Tool{
		Method:      http.MethodPost,
		Path:        "/api/x",
		InputSchema: schema("date"),
		ParamIn:     map[string]string{"date": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"date": "2025-09-09"})
	if !res.IsError {
		t.Fatal("cross-origin redirect must be rejected")
	}
	if !strings.Contains(res.ErrorMessage, "different origin") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
	targetHost := strings.TrimPrefix(target.URL, "http://")
	if strings.Contains(res.ErrorMessage, targetHost) || strings.Contains(res.ErrorMessage, target.URL) {
		t.Fatalf("ErrorMessage leaks host/URL: %q", res.ErrorMessage)
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("target server calls = %d, want 0", targetCalls.Load())
	}
	if leakedAuth != "" {
		t.Fatalf("Authorization leaked to target: %q", leakedAuth)
	}
}

func TestCallRedirectLimit(t *testing.T) {
	// A fixed relative Location loops on the same handler without echoing a
	// tainted URL back into the response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/api/x")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{Method: http.MethodGet, Path: "/api/x", InputSchema: schema("opt"), ParamIn: paramIn("query", "opt")}

	res := c.Call(context.Background(), &tool, nil)
	if !res.IsError {
		t.Fatal("an endless redirect loop must be reported as error")
	}
	if !strings.Contains(res.ErrorMessage, "redirects") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
}

func TestCallDeleteSendsJSONBody(t *testing.T) {
	var gotMethod, gotContentType, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodDelete,
		Path:        "/api/daily-reports/",
		InputSchema: schema("date", "duration"),
		ParamIn:     map[string]string{"date": "body", "duration": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"date":     "2026-11-20",
		"duration": "01:00",
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotMethod != http.MethodDelete {
		t.Fatalf("method = %q, want DELETE", gotMethod)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if !strings.Contains(gotBody, `"date":"2026-11-20"`) || !strings.Contains(gotBody, `"duration":"01:00"`) {
		t.Fatalf("body = %q", gotBody)
	}
}

func TestCallDeleteWithoutBodyFieldsSendsNoBody(t *testing.T) {
	var gotMethod string
	var gotContentType string
	var gotBodyLen int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBodyLen = len(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodDelete,
		Path:        "/api/daily-reports/{id}",
		InputSchema: schema("id"),
		ParamIn:     map[string]string{"id": "path"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"id": float64(7)})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	if gotMethod != http.MethodDelete {
		t.Fatalf("method = %q, want DELETE", gotMethod)
	}
	if gotContentType != "" {
		t.Fatalf("Content-Type = %q, want none without a body", gotContentType)
	}
	if gotBodyLen != 0 {
		t.Fatalf("body length = %d, want 0", gotBodyLen)
	}
}

func TestCallGetWithBodyFieldsStillRejected(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/x",
		InputSchema: schema("date"),
		ParamIn:     map[string]string{"date": "body"},
	}

	res := c.Call(context.Background(), &tool, map[string]any{"date": "2025-09-09"})
	if !res.IsError || !strings.Contains(res.ErrorMessage, "does not take a body") {
		t.Fatalf("unexpected result: %+v", res)
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallExtraQueryExpandsObject(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("reportId", "extraQuery"),
		ParamIn:     map[string]string{"reportId": "query", "extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"reportId": float64(42),
		"extraQuery": map[string]any{
			"jahr": "2025",
			"von":  "date,2025-09-01",
			"kw":   "number,KW",
		},
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}

	q, err := url.ParseQuery(gotQuery)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	want := map[string]string{"reportId": "42", "jahr": "2025", "von": "date,2025-09-01", "kw": "number,KW"}
	for k, v := range want {
		if got := q.Get(k); got != v {
			t.Errorf("query %q = %q, want %q", k, got, v)
		}
	}
	if _, present := q["extraQuery"]; present {
		t.Errorf("extraQuery must be expanded, not sent literally: %q", gotQuery)
	}
}

func TestCallExtraQueryNumberAndBoolUseStringForm(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("extraQuery"),
		ParamIn:     map[string]string{"extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"extraQuery": map[string]any{"jahr": float64(2025), "all": true},
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	q, _ := url.ParseQuery(gotQuery)
	if q.Get("jahr") != "2025" {
		t.Errorf("jahr = %q, want 2025", q.Get("jahr"))
	}
	if q.Get("all") != "true" {
		t.Errorf("all = %q, want true", q.Get("all"))
	}
}

func TestCallExtraQueryRejectsNonObject(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("extraQuery"),
		ParamIn:     map[string]string{"extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	for _, bad := range []any{"jahr=2025", float64(1), []any{"a"}} {
		res := c.Call(context.Background(), &tool, map[string]any{"extraQuery": bad})
		if !res.IsError {
			t.Errorf("value %v: expected error", bad)
			continue
		}
		if !strings.Contains(res.ErrorMessage, "must be an object") {
			t.Errorf("value %v: ErrorMessage = %q", bad, res.ErrorMessage)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallExtraQueryRejectsReservedName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request must not be sent")
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("extraQuery"),
		ParamIn:     map[string]string{"extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	// Accept is set by the client for every request and must stay fixed.
	res := c.Call(context.Background(), &tool, map[string]any{
		"extraQuery": map[string]any{"accept": "text/csv"},
	})
	if !res.IsError || !strings.Contains(res.ErrorMessage, "reserved query name") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallExtraQueryRejectsDeniedName(t *testing.T) {
	t.Cleanup(func() { spec.SetDeniedParams(nil) })
	spec.SetDeniedParams([]string{"csv"})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request must not be sent")
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("extraQuery"),
		ParamIn:     map[string]string{"extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"extraQuery": map[string]any{"csv": "true"},
	})
	if !res.IsError || !strings.Contains(res.ErrorMessage, "denied query name") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCallDeniedParamDoesNotFail(t *testing.T) {
	t.Cleanup(func() { spec.SetDeniedParams(nil) })
	spec.SetDeniedParams([]string{"csv"})

	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/favorite",
		InputSchema: schema("opt"),
		ParamIn:     paramIn("query", "opt"),
	}

	// A client that still sends a denied parameter must not fail: it is dropped.
	res := c.Call(context.Background(), &tool, map[string]any{"opt": "x", "csv": true})
	if res.IsError {
		t.Fatalf("denied parameter must be ignored, got: %s", res.ErrorMessage)
	}
	if gotQuery != "opt=x" {
		t.Fatalf("query = %q, want only opt=x", gotQuery)
	}
}

func TestCallExtraQueryDoesNotOverrideExplicitValue(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("reportId", "extraQuery"),
		ParamIn:     map[string]string{"reportId": "query", "extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	res := c.Call(context.Background(), &tool, map[string]any{
		"reportId":   float64(42),
		"extraQuery": map[string]any{"reportId": "999"},
	})
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.ErrorMessage)
	}
	q, _ := url.ParseQuery(gotQuery)
	if got := q["reportId"]; len(got) != 1 || got[0] != "42" {
		t.Fatalf("reportId = %v, want exactly 42", got)
	}
}

func TestCallUnknownArgumentIsError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/favorite",
		InputSchema: schema("opt"),
		ParamIn:     paramIn("query", "opt"),
	}

	res := c.Call(context.Background(), &tool, map[string]any{"opt": "x", "jhre": "2025"})
	if !res.IsError {
		t.Fatal("unknown argument must be an error")
	}
	if !strings.Contains(res.ErrorMessage, "jhre") || !strings.Contains(res.ErrorMessage, "declares") {
		t.Fatalf("ErrorMessage = %q", res.ErrorMessage)
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallUnknownArgumentPointsAtExtraQuery(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/reports/execute",
		InputSchema: schema("reportId", "extraQuery"),
		ParamIn:     map[string]string{"reportId": "query", "extraQuery": "query"},
		ExtraQuery:  "extraQuery",
	}

	// The exact shape the agent used by mistake.
	res := c.Call(context.Background(), &tool, map[string]any{
		"reportId": float64(115),
		"jahr":     "number,2025",
	})
	if !res.IsError {
		t.Fatal("a top-level undeclared argument must not be silently dropped")
	}
	for _, want := range []string{"jahr", "extraQuery"} {
		if !strings.Contains(res.ErrorMessage, want) {
			t.Errorf("ErrorMessage %q lacks %q", res.ErrorMessage, want)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("server calls = %d, want 0", calls.Load())
	}
}

func TestCallNilArgumentIgnored(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, nil)
	tool := spec.Tool{
		Method:      http.MethodGet,
		Path:        "/api/favorite",
		InputSchema: schema("opt"),
		ParamIn:     paramIn("query", "opt"),
	}

	res := c.Call(context.Background(), &tool, map[string]any{"opt": "x", "unused": nil})
	if res.IsError {
		t.Fatalf("nullable unused argument must not fail: %s", res.ErrorMessage)
	}
	if gotQuery != "opt=x" {
		t.Fatalf("query = %q", gotQuery)
	}
}
