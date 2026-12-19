// Package safeerr removes the location-carrying wrappers from an error so its
// message can be shown in logs and tool results without leaking a hostname,
// address, DNS/TLS detail, or filesystem path. Classification is preserved
// where possible: the returned error still unwraps to its original cause, so
// errors.Is (context.Canceled, os.ErrNotExist) and net.Error timeout checks
// keep working without ever printing the original, location-bearing text.
package safeerr

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
)

// Cause returns the underlying error of a transport or filesystem failure with
// the location-carrying wrappers removed. *url.Error and *net.OpError embed the
// request URL and resolved address, *os.LinkError and *fs.PathError a
// filesystem path; all are unwrapped repeatedly, because proxy chains and
// filesystem operations nest them. The remaining causes (syscall errno,
// os.SyscallError, context cancellation, io.EOF, ...) never carry an address or
// path in their own text, so they are returned unchanged and stay useful.
// Errors whose own text embeds a host are mapped to a host-free message instead
// (see below).
func Cause(err error) error {
	if err == nil {
		return nil
	}

	err = stripLocation(err)

	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok {
		return &maskedError{msg: dnsCategory(dnsErr), err: dnsErr}
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return errors.New("certificate not valid for the requested host")
	}
	if _, ok := errors.AsType[*x509.HostnameError](err); ok {
		return errors.New("certificate not valid for the requested host")
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return errors.New("certificate verification failed")
	}
	if _, ok := errors.AsType[*net.AddrError](err); ok {
		return errors.New("invalid address")
	}

	// A few net/http and net/url errors embed raw input (a Location header or a
	// bracketed host literal) in their message and expose no exportable type to
	// match, so they are caught here by their message.
	msg := err.Error()
	if strings.Contains(msg, "failed to parse Location header") {
		return errors.New("invalid redirect location")
	}
	if strings.Contains(msg, "invalid host") {
		return errors.New("invalid host")
	}
	return err
}

// stripLocation removes the location-carrying wrappers (*url.Error,
// *net.OpError, *os.LinkError, *fs.PathError) until none remain. A wrapper
// whose Err is nil cannot be reduced, so it is replaced by a generic message
// instead of surfacing its URL, address or path.
func stripLocation(err error) error {
	for err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			if ue.Err == nil {
				return errors.New("request failed")
			}
			err = ue.Err
			continue
		}
		if oe, ok := errors.AsType[*net.OpError](err); ok {
			if oe.Err == nil {
				return errors.New("network error")
			}
			err = oe.Err
			continue
		}
		if le, ok := errors.AsType[*os.LinkError](err); ok {
			if le.Err == nil {
				return errors.New("file operation failed")
			}
			err = le.Err
			continue
		}
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			if pe.Err == nil {
				return errors.New("file operation failed")
			}
			err = pe.Err
			continue
		}
		break
	}
	return err
}

// dnsCategory maps a DNS failure to a host-free message that still names the
// useful category. dnsErr.Err is never used because it can itself embed an
// address.
func dnsCategory(dnsErr *net.DNSError) string {
	switch {
	case dnsErr.IsNotFound:
		return "no such host"
	case dnsErr.IsTimeout:
		return "network timeout"
	default:
		return "DNS lookup failed"
	}
}

// maskedError replaces an error's message with a fixed, host-free string while
// still unwrapping to the original cause, so errors.Is/As keep classifying the
// error without ever surfacing its original text.
type maskedError struct {
	msg string
	err error
}

func (m *maskedError) Error() string { return m.msg }
func (m *maskedError) Unwrap() error { return m.err }
