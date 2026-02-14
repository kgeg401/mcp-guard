package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/kgeg401/mcp-guard/internal/audit"
	"github.com/kgeg401/mcp-guard/internal/config"
	"github.com/kgeg401/mcp-guard/internal/jsonrpc"
	"github.com/kgeg401/mcp-guard/internal/policy"
	"github.com/kgeg401/mcp-guard/internal/ratelimit"
	"github.com/kgeg401/mcp-guard/internal/redact"
)

type memorySink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memorySink) Write(event audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *memorySink) Close() error {
	return nil
}

func (m *memorySink) Events() []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	copyEvents := make([]audit.Event, len(m.events))
	copy(copyEvents, m.events)
	return copyEvents
}

func TestSessionAllowsAndForwards(t *testing.T) {
	sink := &memorySink{}
	engine, err := policy.NewEngine(config.Policies{
		AllowTools:      []string{"http.fetch"},
		MaxPayloadBytes: 4096,
	}, config.Defaults{DenyUnknownTools: true})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	limiter, err := ratelimit.NewManager(nil)
	if err != nil {
		t.Fatalf("new limiter: %v", err)
	}

	redactor, err := redact.New(config.Redaction{})
	if err != nil {
		t.Fatalf("new redactor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upstreamInR, upstreamInW := io.Pipe()
	upstreamOutR, upstreamOutW := io.Pipe()

	session := NewSession(Options{
		ServerName:            "local",
		ClientIDFallback:      "test-client",
		UpstreamTimeoutMS:     1000,
		UpstreamContentLength: false,
		RequestExcerptBytes:   512,
		ResponseExcerptBytes:  512,
		FailClosed:            true,
		PolicyEngine:          engine,
		Redactor:              redactor,
		RateLimiter:           limiter,
		AuditSink:             sink,
	})

	done := make(chan error, 1)
	go func() {
		done <- session.Run(ctx, clientInR, clientOutW, upstreamInW, upstreamOutR)
	}()

	go func() {
		reader := jsonrpc.NewFrameReader(upstreamInR)
		writer := jsonrpc.NewFrameWriter(upstreamOutW)
		frame, err := reader.ReadFrame()
		if err != nil {
			return
		}
		req, err := jsonrpc.ParseRequestPayload(frame.Payload)
		if err != nil {
			return
		}

		respBytes, _ := json.Marshal(jsonrpc.Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"ok": true},
		})
		_ = writer.WriteFrame(respBytes, false)
	}()

	requestBytes, _ := json.Marshal(jsonrpc.Request{
		JSONRPC: "2.0",
		ID:      "1",
		Method:  "http.fetch",
		Params:  map[string]any{"url": "https://example.com"},
	})

	clientWriter := jsonrpc.NewFrameWriter(clientInW)
	if err := clientWriter.WriteFrame(requestBytes, false); err != nil {
		t.Fatalf("write request: %v", err)
	}

	reader := jsonrpc.NewFrameReader(clientOutR)
	frame, err := readWithTimeout(reader, 2*time.Second)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	resp, err := jsonrpc.ParseResponsePayload(frame.Payload)
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected error response: %+v", resp.Error)
	}

	cancel()
	_ = clientInW.Close()
	_ = upstreamOutW.Close()
	_ = upstreamInR.Close()
	_ = clientOutR.Close()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("session error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not stop")
	}

	if len(sink.Events()) == 0 {
		t.Fatalf("expected audit events")
	}
}

func TestSessionDeniesBeforeForwarding(t *testing.T) {
	sink := &memorySink{}
	engine, err := policy.NewEngine(config.Policies{
		AllowTools:      []string{"http.fetch"},
		DenyTools:       []string{"filesystem.delete"},
		MaxPayloadBytes: 4096,
	}, config.Defaults{DenyUnknownTools: true})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	limiter, _ := ratelimit.NewManager(nil)
	redactor, _ := redact.New(config.Redaction{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upstreamInR, upstreamInW := io.Pipe()
	upstreamOutR, upstreamOutW := io.Pipe()

	session := NewSession(Options{
		ServerName:            "local",
		ClientIDFallback:      "test-client",
		UpstreamTimeoutMS:     1000,
		UpstreamContentLength: false,
		RequestExcerptBytes:   512,
		ResponseExcerptBytes:  512,
		FailClosed:            true,
		PolicyEngine:          engine,
		Redactor:              redactor,
		RateLimiter:           limiter,
		AuditSink:             sink,
	})

	done := make(chan error, 1)
	go func() {
		done <- session.Run(ctx, clientInR, clientOutW, upstreamInW, upstreamOutR)
	}()

	forwarded := make(chan struct{}, 1)
	go func() {
		reader := jsonrpc.NewFrameReader(upstreamInR)
		if _, err := reader.ReadFrame(); err == nil {
			forwarded <- struct{}{}
		}
	}()

	requestBytes, _ := json.Marshal(jsonrpc.Request{
		JSONRPC: "2.0",
		ID:      "2",
		Method:  "filesystem.delete",
		Params:  map[string]any{"path": "/tmp/a"},
	})

	clientWriter := jsonrpc.NewFrameWriter(clientInW)
	if err := clientWriter.WriteFrame(requestBytes, false); err != nil {
		t.Fatalf("write request: %v", err)
	}

	reader := jsonrpc.NewFrameReader(clientOutR)
	frame, err := readWithTimeout(reader, 2*time.Second)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	resp, err := jsonrpc.ParseResponsePayload(frame.Payload)
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != jsonrpc.ErrCodePolicyDenied {
		t.Fatalf("expected policy denied error, got %+v", resp.Error)
	}

	select {
	case <-forwarded:
		t.Fatalf("request should not have been forwarded upstream")
	case <-time.After(300 * time.Millisecond):
	}

	cancel()
	_ = clientInW.Close()
	_ = upstreamOutW.Close()
	_ = upstreamInR.Close()
	_ = clientOutR.Close()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("session error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not stop")
	}
}

func TestSessionTimeoutReturnsRetryableError(t *testing.T) {
	sink := &memorySink{}
	engine, _ := policy.NewEngine(config.Policies{
		AllowTools:      []string{"http.fetch"},
		MaxPayloadBytes: 4096,
	}, config.Defaults{DenyUnknownTools: true})
	limiter, _ := ratelimit.NewManager(nil)
	redactor, _ := redact.New(config.Redaction{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upstreamInR, upstreamInW := io.Pipe()
	upstreamOutR, upstreamOutW := io.Pipe()

	session := NewSession(Options{
		ServerName:            "local",
		ClientIDFallback:      "test-client",
		UpstreamTimeoutMS:     150,
		UpstreamContentLength: false,
		RequestExcerptBytes:   512,
		ResponseExcerptBytes:  512,
		FailClosed:            true,
		PolicyEngine:          engine,
		Redactor:              redactor,
		RateLimiter:           limiter,
		AuditSink:             sink,
	})

	done := make(chan error, 1)
	go func() {
		done <- session.Run(ctx, clientInR, clientOutW, upstreamInW, upstreamOutR)
	}()

	go func() {
		reader := jsonrpc.NewFrameReader(upstreamInR)
		_, _ = reader.ReadFrame()
		// Intentionally do not respond.
	}()

	requestBytes, _ := json.Marshal(jsonrpc.Request{
		JSONRPC: "2.0",
		ID:      "3",
		Method:  "http.fetch",
		Params:  map[string]any{"url": "https://example.com"},
	})

	clientWriter := jsonrpc.NewFrameWriter(clientInW)
	_ = clientWriter.WriteFrame(requestBytes, false)

	reader := jsonrpc.NewFrameReader(clientOutR)
	frame, err := readWithTimeout(reader, 2*time.Second)
	if err != nil {
		t.Fatalf("read timeout response: %v", err)
	}

	resp, err := jsonrpc.ParseResponsePayload(frame.Payload)
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}

	if resp.Error == nil || resp.Error.Code != jsonrpc.ErrCodeUpstreamTimeout {
		t.Fatalf("expected upstream timeout, got %+v", resp.Error)
	}

	cancel()
	_ = clientInW.Close()
	_ = upstreamOutW.Close()
	_ = upstreamInR.Close()
	_ = clientOutR.Close()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("session error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not stop")
	}

	found := false
	for _, event := range sink.Events() {
		if event.Reason == "upstream_timeout" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected upstream_timeout audit event")
	}
}

func readWithTimeout(reader *jsonrpc.FrameReader, timeout time.Duration) (jsonrpc.Frame, error) {
	type result struct {
		frame jsonrpc.Frame
		err   error
	}

	ch := make(chan result, 1)
	go func() {
		frame, err := reader.ReadFrame()
		ch <- result{frame: frame, err: err}
	}()

	select {
	case out := <-ch:
		return out.frame, out.err
	case <-time.After(timeout):
		return jsonrpc.Frame{}, errors.New("timeout waiting for frame")
	}
}
