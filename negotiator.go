// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

package ntlmssp

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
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

// RoundTrip sends the request to the server, handling any authentication
// re-sends as needed.
func (l Negotiator) RoundTrip(req *http.Request) (*http.Response, error) {
	// Use default round tripper if not provided
	rt := l.RoundTripper
	if rt == nil {
		rt = http.DefaultTransport
	}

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

	// Note that from here on, the response returned in case of error or unsuccessful
	// negotiation is the one we just got from the server. This is to allow the caller
	// to do its own handling in case we can't do it in this roundtrip.
	originalResp := resp

	resauth := newAuthHeader(resp.Header)
	if l.AllowBasicAuth && resauth.isBasic() {
		// Basic auth requested instead of NTLM/Negotiate.
		//
		// Rewind the body, we will resend it.
		if rewindBody(req) != nil {
			return unauthorized(ctx, originalResp)
		}
		req = req.Clone(ctx)
		req.SetBasicAuth(id.username, id.password)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return unauthorized(ctx, originalResp)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			drainResponse(originalResp)
			return resp, nil
		}
		// Don't wait for EOF on a superseded challenge before handling the new one.
		if originalResp.Body != nil {
			_ = originalResp.Body.Close()
		}
		resauth = newAuthHeader(resp.Header)
		if !resauth.isNTLM() {
			// No NTLM/Negotiate requested, return the response as is
			return resp, nil
		}
		// The fallback no longer has a payload after draining the upgrade.
		drainResponse(resp)
		resp.Body = http.NoBody
		resp.ContentLength = 0
		resp.TransferEncoding = nil
		resp.Trailer = nil
		resp.Header.Del("Content-Length")
		resp.Header.Del("Transfer-Encoding")
		resp.Header.Del("Trailer")
		originalResp = resp
	} else if !resauth.isNTLM() {
		// No NTLM/Negotiate requested, return the response as is
		return originalResp, nil
	}

	// Server requested Negotiate/NTLM, start handshake

	// First step: send negotiate message
	resp, negotiate := clientHandshake(rt, req, resauth.schema, l.WorkstationDomain, l.WorkstationName)
	if resp == nil {
		return unauthorized(ctx, originalResp)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		// We are expecting a 401 with challenge, but the server responded differently,
		// maybe it even accepted our negotiate message without further challenge, which is
		// valid per the spec (RFC 4559 Section 5).
		// Return the response as is, negotiation is over.
		drainResponse(originalResp)
		return resp, nil
	}
	resauth = newAuthHeader(resp.Header)
	drainResponse(resp)

	// Second step: process challenge and resend the original body with the authenticate message
	resp = completeHandshake(rt, resauth, req, id, negotiate, l.WorkstationName)
	if resp == nil {
		return unauthorized(ctx, originalResp)
	}
	// We could return the original response in case of 401 again, but at this point
	// it's better to return the latest response from the server, as it might be the case
	// that we are really not authorized.
	drainResponse(originalResp) // Done with the original response
	return resp, nil
}

type identity struct {
	username string
	password string
}

func drainResponse(res *http.Response) {
	if res.Body == nil {
		return
	}
	// Drain body and close it to allow reusing the connection
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
}

func unauthorized(ctx context.Context, resp *http.Response) (*http.Response, error) {
	if err := context.Cause(ctx); err != nil {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	return resp, nil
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

// clientHandshake sends the NEGOTIATE message and returns the server's response
// along with the NEGOTIATE message that was sent, which the MIC covers.
func clientHandshake(rt http.RoundTripper, req *http.Request, schema string, domain, workstation string) (*http.Response, []byte) {
	if rewindBody(req) != nil {
		return nil, nil
	}
	auth, err := NewNegotiateMessageWithOptions(NegotiateMessageOptions{
		Domain:      domain,
		Workstation: workstation,
	})
	if err != nil {
		return nil, nil
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", schema+" "+base64.StdEncoding.EncodeToString(auth))
	res, err := rt.RoundTrip(req)
	if err != nil {
		return nil, nil
	}
	return res, auth
}

func completeHandshake(rt http.RoundTripper, resauth authheader, req *http.Request, id identity, negotiate []byte, workstation string) *http.Response {
	if rewindBody(req) != nil {
		return nil
	}
	challenge, err := resauth.token()
	if err != nil {
		return nil
	}
	if !resauth.isNTLM() || len(challenge) == 0 {
		// The only expected schema here is NTLM/Negotiate with a challenge token,
		// otherwise the negotiation is over.
		return nil
	}
	auth, err := NewAuthenticateMessage(challenge, id.username, id.password, &AuthenticateMessageOptions{
		WorkstationName:  workstation,
		NegotiateMessage: negotiate,
	})
	if err != nil {
		return nil
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", resauth.schema+" "+base64.StdEncoding.EncodeToString(auth))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil
	}
	return resp
}
