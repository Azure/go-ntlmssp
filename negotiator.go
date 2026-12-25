// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

package ntlmssp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// negotiatorBody wraps an io.ReadSeeker to allow waiting for its closure
// before rewinding and reusing it.
type negotiatorBody struct {
	body     io.ReadSeeker
	closed   chan struct{}
	startPos int64
	seekMu   sync.Mutex // Close may interrupt Read, but must not overlap Seek.
}

// prepare saves the initial position, buffering only if the body can't seek.
func (b *negotiatorBody) prepare(ctx context.Context, body io.Reader) error {
	if seeker, ok := body.(io.ReadSeeker); ok {
		b.body = seeker
		if pos, err := b.seek(ctx, 0, io.SeekCurrent); err == nil {
			b.startPos = pos
			return nil
		}
	}
	// Closing the body can interrupt a blocked Read, but doesn't
	// necessarily prevent subsequent reads (for example, io.NopCloser).
	data, err := io.ReadAll(contextReader{ctx, body})
	if err != nil {
		return err
	}
	b.body = bytes.NewReader(data)
	return nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := context.Cause(r.ctx); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func (b *negotiatorBody) seek(ctx context.Context, offset int64, whence int) (int64, error) {
	b.seekMu.Lock()
	defer b.seekMu.Unlock()
	if err := context.Cause(ctx); err != nil {
		return 0, err
	}
	return b.body.Seek(offset, whence)
}

func (b *negotiatorBody) Read(p []byte) (n int, err error) {
	return b.body.Read(p)
}

// Close signals that the body is no longer needed for the current request.
// It allows the negotiator to rewind the body for potential reuse.
// RoundTrip owns the original request body.
func (b *negotiatorBody) Close() error {
	select {
	case b.closed <- struct{}{}:
	default:
		// Already signaled
	}
	return nil
}

// GetDomain extracts the user domain from the username if present.
//
// Deprecated: Pass the username directly to [ProcessChallenge], it will handle domain extraction.
// Don't pass the resulting domain to [NewNegotiateMessage], that function expects the client
// machine domain, not the user domain.
func GetDomain(username string) (user string, domain string, domainNeeded bool) {
	if strings.Contains(username, "\\") {
		ucomponents := strings.SplitN(username, "\\", 2)
		domain = ucomponents[0]
		user = ucomponents[1]
		domainNeeded = true
	} else if strings.Contains(username, "@") {
		user = username
		domainNeeded = false
	} else {
		user = username
		domainNeeded = true
	}
	return user, domain, domainNeeded
}

// Negotiator is a [net/http.RoundTripper] decorator that automatically
// converts basic authentication to NTLM/Negotiate authentication when appropriate.
//
// The credentials must be set using [net/http.Request.SetBasicAuth] on a per-request basis.
//
// By default, no credentials will be sent to the server unless it requests
// Basic authentication and [Negotiator.AllowBasicAuth] is set to true.
type Negotiator struct {
	// RoundTripper is the underlying round tripper to use.
	// If nil, http.DefaultTransport is used.
	http.RoundTripper

	// AllowBasicAuth controls whether to send Basic authentication credentials
	// if the server requests it.
	//
	// If false (default), Basic authentication requests are ignored
	// and only NTLM/Negotiate authentication is performed.
	// If true, Basic authentication requests are honored.
	//
	// Only set this to true if you trust the server you are connecting to.
	// Basic authentication sends the credentials in clear text and may be
	// vulnerable to man-in-the-middle attacks and compromised servers.
	AllowBasicAuth bool

	// WorkstationDomain is the domain of the client machine.
	// It is normally not needed to set this field.
	// It is passed to the negotiate message.
	WorkstationDomain string

	// WorkstationName is the workstation name of the client machine.
	// It is passed to the negotiate and authenticate messages.
	// Useful for auditing purposes on the server side.
	WorkstationName string
}

func (l Negotiator) transport() http.RoundTripper {
	if l.RoundTripper != nil {
		return l.RoundTripper
	}
	return http.DefaultTransport
}

// CloseIdleConnections forwards the call to the underlying transport if it
// supports it. For a zero-value Negotiator this affects [http.DefaultTransport].
func (l Negotiator) CloseIdleConnections() {
	if rt, ok := l.transport().(interface{ CloseIdleConnections() }); ok {
		rt.CloseIdleConnections()
	}
}

// RoundTrip sends the request to the server, handling any authentication
// re-sends as needed. If the 401 that would need to be replayed exceeds
// 1 MiB, RoundTrip returns it with its body intact instead of retrying.
func (l Negotiator) RoundTrip(req *http.Request) (*http.Response, error) {
	rt := l.transport()

	// If it is not basic auth, just round trip the request as usual
	username, password, ok := req.BasicAuth()
	if !ok {
		return rt.RoundTrip(req)
	}
	id := identity{
		username: username,
		password: password,
	}

	ctx := req.Context()
	req = req.Clone(ctx)

	// Preserve nil and http.NoBody so net/http knows the request is empty.
	if original := req.Body; original != nil && original != http.NoBody {
		body := &negotiatorBody{closed: make(chan struct{}, 1)}
		// Close the original even when buffering replaces it with a copy.
		// Cancellation must also unblock a pending Read.
		closeBody := sync.OnceFunc(func() {
			body.seekMu.Lock()
			defer body.seekMu.Unlock()
			_ = original.Close()
		})
		defer closeBody()
		stop := context.AfterFunc(ctx, closeBody)
		defer stop()

		err := body.prepare(ctx, original)
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		if err != nil {
			return nil, err
		}
		req.Body = body
	}

	// First try anonymous, in case the server still finds us authenticated from previous traffic
	req.Header.Del("Authorization")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		// No authentication required, return the response as is
		return resp, nil
	}

	originalResp := resp
	resauth := newAuthHeader(resp.Header)
	if l.AllowBasicAuth && resauth.isBasic() {
		if ok, err := saveChallenge(ctx, resp); err != nil {
			return nil, err
		} else if !ok {
			return resp, nil
		}
		if rewindBody(req) != nil {
			return unauthorized(ctx, originalResp)
		}
		req = req.Clone(ctx)
		req.SetBasicAuth(id.username, id.password)
		resp, err = rt.RoundTrip(req)
		if err != nil {
			return retryFailure(ctx, originalResp, err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return resp, nil
		}
		// The server may have upgraded from Basic to NTLM/Negotiate.
		originalResp = resp
		resauth = newAuthHeader(resp.Header)
	}
	if !resauth.isNTLM() {
		return resp, nil
	}

	if ok, err := saveChallenge(ctx, originalResp); err != nil {
		return nil, err
	} else if !ok {
		return originalResp, nil
	}

	// First step: send negotiate message
	req = req.Clone(ctx)
	negotiate, err := prepareNegotiate(req, resauth.schema, l.WorkstationDomain, l.WorkstationName)
	if err != nil || rewindBody(req) != nil {
		return unauthorized(ctx, originalResp)
	}
	resp, err = rt.RoundTrip(req)
	if err != nil {
		return retryFailure(ctx, originalResp, err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		// The server may accept the negotiate message directly (RFC 4559, section 5).
		return resp, nil
	}
	resauth = newAuthHeader(resp.Header)
	req = req.Clone(ctx)
	if !resauth.isNTLM() || !prepareAuthenticate(resauth, req, id, negotiate, l.WorkstationName) {
		closeResponse(resp)
		return unauthorized(ctx, originalResp)
	}

	// Only the original 401 can be returned on failure. Drain the intermediate
	// challenge without retaining it before sending the authenticate message.
	if err := drainChallenge(ctx, resp.Body); err != nil {
		return nil, err
	}
	if rewindBody(req) != nil {
		return unauthorized(ctx, originalResp)
	}
	resp, err = rt.RoundTrip(req)
	if err != nil {
		return retryFailure(ctx, originalResp, err)
	}
	return resp, nil
}

type identity struct {
	username string
	password string
}

func closeResponse(resp *http.Response) {
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func unauthorized(ctx context.Context, resp *http.Response) (*http.Response, error) {
	if err := context.Cause(ctx); err != nil {
		closeResponse(resp)
		return nil, err
	}
	return resp, nil
}

// Preserve the triggering 401 on ordinary authentication retry failures.
func retryFailure(ctx context.Context, resp *http.Response, err error) (*http.Response, error) {
	var netErr net.Error
	if ctx.Err() == nil && errors.As(err, &netErr) && netErr.Timeout() {
		closeResponse(resp)
		return nil, err
	}
	return unauthorized(ctx, resp)
}

func rewindBody(req *http.Request) error {
	ctx := req.Context()
	b, ok := req.Body.(*negotiatorBody)
	if !ok {
		return context.Cause(ctx)
	}
	// The transport may close the body asynchronously after RoundTrip returns.
	select {
	case <-b.closed:
		if _, err := b.seek(ctx, b.startPos, io.SeekStart); err != nil {
			return err
		}
		return context.Cause(ctx)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

const maxReplayBody = 1 << 20

// saveChallenge releases the connection before retrying, keeping the 401
// readable if negotiation fails. On overflow the caller owns the unread tail.
func saveChallenge(ctx context.Context, resp *http.Response) (bool, error) {
	body := resp.Body
	if err := context.Cause(ctx); err != nil {
		closeResponse(resp)
		return false, err
	}
	if body == nil || body == http.NoBody {
		return true, nil
	}
	if resp.ContentLength > maxReplayBody {
		return false, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, body}, maxReplayBody+1))
	if !stop() {
		return false, context.Cause(ctx)
	}
	if cause := context.Cause(ctx); cause != nil {
		err = cause
	}
	if err != nil {
		_ = body.Close()
		return false, err
	}
	if len(data) > maxReplayBody {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), body), body}
		return false, nil
	}
	_ = body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return true, nil
}

func drainChallenge(ctx context.Context, body io.ReadCloser) error {
	if body == nil {
		return context.Cause(ctx)
	}
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	_, err := io.Copy(io.Discard, contextReader{ctx, body})
	if stop() {
		_ = body.Close()
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}

// prepareNegotiate returns the exact NEGOTIATE message covered by the MIC.
func prepareNegotiate(req *http.Request, schema string, domain, workstation string) ([]byte, error) {
	auth, err := NewNegotiateMessageWithOptions(NegotiateMessageOptions{
		Domain:      domain,
		Workstation: workstation,
	})
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", schema+" "+base64.StdEncoding.EncodeToString(auth))
	return auth, nil
}

func prepareAuthenticate(resauth authheader, req *http.Request, id identity, negotiate []byte, workstation string) bool {
	challenge, err := resauth.token()
	if err != nil || len(challenge) == 0 {
		return false
	}
	auth, err := NewAuthenticateMessage(challenge, id.username, id.password, &AuthenticateMessageOptions{
		WorkstationName:  workstation,
		NegotiateMessage: negotiate,
	})
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", resauth.schema+" "+base64.StdEncoding.EncodeToString(auth))
	return true
}
