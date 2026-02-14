package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/kgeg401/mcp-guard/internal/audit"
	"github.com/kgeg401/mcp-guard/internal/jsonrpc"
	"github.com/kgeg401/mcp-guard/internal/policy"
	"github.com/kgeg401/mcp-guard/internal/ratelimit"
	"github.com/kgeg401/mcp-guard/internal/redact"
	"golang.org/x/sync/errgroup"
)

type Options struct {
	ServerName            string
	ClientIDFallback      string
	UpstreamTimeoutMS     int
	UpstreamContentLength bool
	RequestExcerptBytes   int
	ResponseExcerptBytes  int
	FailClosed            bool

	PolicyEngine *policy.Engine
	Redactor     *redact.Redactor
	RateLimiter  *ratelimit.Manager
	AuditSink    audit.Sink
}

type Session struct {
	opts Options
	now  func() time.Time

	pendingMu sync.Mutex
	pending   map[string]pendingRequest

	timedOutMu sync.Mutex
	timedOut   map[string]time.Time
}

type pendingRequest struct {
	event    audit.Event
	id       any
	deadline time.Time
	clientCL bool
	start    time.Time
}

func NewSession(opts Options) *Session {
	return &Session{
		opts:     opts,
		now:      time.Now,
		pending:  make(map[string]pendingRequest),
		timedOut: make(map[string]time.Time),
	}
}

func (s *Session) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, upstreamIn io.Writer, upstreamOut io.Reader) error {
	if s.opts.PolicyEngine == nil {
		return errors.New("policy engine is required")
	}
	if s.opts.Redactor == nil {
		return errors.New("redactor is required")
	}
	if s.opts.RateLimiter == nil {
		return errors.New("rate limiter is required")
	}
	if s.opts.AuditSink == nil {
		return errors.New("audit sink is required")
	}

	if s.opts.UpstreamTimeoutMS <= 0 {
		s.opts.UpstreamTimeoutMS = 30_000
	}
	if s.opts.RequestExcerptBytes <= 0 {
		s.opts.RequestExcerptBytes = 512
	}
	if s.opts.ResponseExcerptBytes <= 0 {
		s.opts.ResponseExcerptBytes = 512
	}

	clientReader := jsonrpc.NewFrameReader(clientIn)
	serverReader := jsonrpc.NewFrameReader(upstreamOut)
	clientWriter := jsonrpc.NewFrameWriter(clientOut)
	serverWriter := jsonrpc.NewFrameWriter(upstreamIn)

	group, groupCtx := errgroup.WithContext(ctx)

	group.Go(func() error {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-groupCtx.Done():
				return nil
			case <-ticker.C:
				if err := s.handleTimeouts(clientWriter); err != nil {
					return err
				}
			}
		}
	})

	group.Go(func() error {
		for {
			frame, err := clientReader.ReadFrame()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}

			if err := s.handleClientFrame(groupCtx, frame, serverWriter, clientWriter); err != nil {
				return err
			}
		}
	})

	group.Go(func() error {
		for {
			frame, err := serverReader.ReadFrame()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if err := s.handleServerFrame(frame, clientWriter); err != nil {
				return err
			}
		}
	})

	return group.Wait()
}

func (s *Session) handleClientFrame(ctx context.Context, frame jsonrpc.Frame, serverWriter *jsonrpc.FrameWriter, clientWriter *jsonrpc.FrameWriter) error {
	req, err := jsonrpc.ParseRequestPayload(frame.Payload)
	if err != nil {
		// Non-request payloads are forwarded as-is.
		if forwardErr := serverWriter.WriteFrame(frame.Payload, s.opts.UpstreamContentLength); forwardErr != nil {
			return forwardErr
		}

		// If payload is malformed JSON-RPC, return parse error when possible.
		var raw any
		if json.Unmarshal(frame.Payload, &raw) != nil {
			if writeErr := s.writeError(clientWriter, frame.ContentLength, jsonrpc.ExtractID(frame.Payload), jsonrpc.ErrCodeParseError, "malformed JSON-RPC payload", "parse_error"); writeErr != nil {
				return writeErr
			}
			_ = s.recordEvent(audit.Event{
				EventID:           uuid.NewString(),
				Timestamp:         s.now().UTC(),
				ClientID:          s.opts.ClientIDFallback,
				Server:            s.opts.ServerName,
				Tool:              "<invalid>",
				Decision:          "deny",
				Reason:            "invalid_request",
				RequestExcerpt:    s.redactedExcerpt(string(frame.Payload), s.opts.RequestExcerptBytes),
				ResponseExcerpt:   "",
				LatencyMS:         0,
				ArgHash:           hashValue(nil),
				RedactionsApplied: 0,
			})
		}

		return nil
	}

	tool, args := jsonrpc.ExtractToolAndArgs(req)
	clientID := jsonrpc.ExtractClientID(req.Params, s.opts.ClientIDFallback)
	requestExcerpt, requestRedactions := s.opts.Redactor.Apply(excerpt(string(frame.Payload), s.opts.RequestExcerptBytes))

	event := audit.Event{
		EventID:           uuid.NewString(),
		Timestamp:         s.now().UTC(),
		ClientID:          clientID,
		Server:            s.opts.ServerName,
		Tool:              tool,
		Decision:          "allow",
		Reason:            "allowed",
		LatencyMS:         0,
		ArgHash:           hashValue(args),
		RedactionsApplied: requestRedactions,
		RequestExcerpt:    requestExcerpt,
		ResponseExcerpt:   "",
	}

	decision := s.opts.PolicyEngine.Evaluate(policy.Input{
		Tool:        tool,
		Arguments:   args,
		PayloadSize: len(frame.Payload),
	})
	if !decision.Allowed {
		event.Decision = "deny"
		event.Reason = decision.Reason
		if err := s.maybeRespondDenied(req.ID, frame.ContentLength, clientWriter, decision.Reason); err != nil {
			return err
		}
		return s.recordEvent(event)
	}

	if !s.opts.RateLimiter.Allow(clientID, tool) {
		event.Decision = "deny"
		event.Reason = "rate_limit_exceeded"
		if err := s.maybeRespondDenied(req.ID, frame.ContentLength, clientWriter, event.Reason); err != nil {
			return err
		}
		return s.recordEvent(event)
	}

	if key, hasID := jsonrpc.IDKey(req.ID); hasID {
		s.pendingMu.Lock()
		s.pending[key] = pendingRequest{
			event:    event,
			id:       req.ID,
			deadline: s.now().Add(time.Duration(s.opts.UpstreamTimeoutMS) * time.Millisecond),
			clientCL: frame.ContentLength,
			start:    s.now(),
		}
		s.pendingMu.Unlock()
	} else {
		event.Reason = "forwarded_notification"
		if err := s.recordEvent(event); err != nil {
			return err
		}
	}

	if err := serverWriter.WriteFrame(frame.Payload, s.opts.UpstreamContentLength); err != nil {
		return err
	}

	return nil
}

func (s *Session) handleServerFrame(frame jsonrpc.Frame, clientWriter *jsonrpc.FrameWriter) error {
	response, err := jsonrpc.ParseResponsePayload(frame.Payload)
	if err != nil {
		return clientWriter.WriteFrame(frame.Payload, true)
	}

	if key, ok := jsonrpc.IDKey(response.ID); ok {
		if s.isTimedOut(key) {
			return nil
		}

		var pending pendingRequest
		var exists bool

		s.pendingMu.Lock()
		pending, exists = s.pending[key]
		if exists {
			delete(s.pending, key)
		}
		s.pendingMu.Unlock()

		if exists {
			elapsed := s.now().Sub(pending.start)
			pending.event.LatencyMS = elapsed.Milliseconds()

			responseExcerpt, redactions := s.opts.Redactor.Apply(excerpt(string(frame.Payload), s.opts.ResponseExcerptBytes))
			pending.event.ResponseExcerpt = responseExcerpt
			pending.event.RedactionsApplied += redactions

			if response.Error != nil {
				pending.event.Decision = "error"
				pending.event.Reason = "upstream_error"
			}

			if err := s.recordEvent(pending.event); err != nil {
				return err
			}

			return clientWriter.WriteFrame(frame.Payload, pending.clientCL)
		}
	}

	return clientWriter.WriteFrame(frame.Payload, true)
}

func (s *Session) handleTimeouts(clientWriter *jsonrpc.FrameWriter) error {
	now := s.now()

	expired := make([]pendingRequest, 0)

	s.pendingMu.Lock()
	for key, pending := range s.pending {
		if now.After(pending.deadline) {
			expired = append(expired, pending)
			delete(s.pending, key)

			s.timedOutMu.Lock()
			s.timedOut[key] = now.Add(1 * time.Minute)
			s.timedOutMu.Unlock()
		}
	}
	s.pendingMu.Unlock()

	if len(expired) == 0 {
		s.cleanupTimedOut(now)
		return nil
	}

	for _, pending := range expired {
		pending.event.Decision = "error"
		pending.event.Reason = "upstream_timeout"
		pending.event.LatencyMS = int64(s.opts.UpstreamTimeoutMS)

		if err := s.writeError(clientWriter, pending.clientCL, pending.id, jsonrpc.ErrCodeUpstreamTimeout, "upstream timeout", "retryable"); err != nil {
			return err
		}
		if err := s.recordEvent(pending.event); err != nil {
			return err
		}
	}

	s.cleanupTimedOut(now)
	return nil
}

func (s *Session) cleanupTimedOut(now time.Time) {
	s.timedOutMu.Lock()
	defer s.timedOutMu.Unlock()

	for key, expiry := range s.timedOut {
		if now.After(expiry) {
			delete(s.timedOut, key)
		}
	}
}

func (s *Session) isTimedOut(key string) bool {
	s.timedOutMu.Lock()
	defer s.timedOutMu.Unlock()

	expiry, exists := s.timedOut[key]
	if !exists {
		return false
	}
	if s.now().After(expiry) {
		delete(s.timedOut, key)
		return false
	}
	return true
}

func (s *Session) maybeRespondDenied(id any, contentLength bool, clientWriter *jsonrpc.FrameWriter, reason string) error {
	if id == nil {
		return nil
	}
	return s.writeError(clientWriter, contentLength, id, jsonrpc.ErrCodePolicyDenied, "request denied by policy", reason)
}

func (s *Session) writeError(clientWriter *jsonrpc.FrameWriter, contentLength bool, id any, code int, message string, reason string) error {
	payload, err := jsonrpc.BuildErrorResponse(id, code, message, map[string]any{"reason": reason})
	if err != nil {
		return err
	}
	return clientWriter.WriteFrame(payload, contentLength)
}

func (s *Session) recordEvent(event audit.Event) error {
	if err := s.opts.AuditSink.Write(event); err != nil {
		if s.opts.FailClosed {
			return fmt.Errorf("audit write failed: %w", err)
		}
	}
	return nil
}

func (s *Session) redactedExcerpt(raw string, max int) string {
	cleaned, _ := s.opts.Redactor.Apply(excerpt(raw, max))
	return cleaned
}

func excerpt(raw string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(raw) <= max {
		return raw
	}
	return raw[:max]
}

func hashValue(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		data = []byte(fmt.Sprint(value))
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
