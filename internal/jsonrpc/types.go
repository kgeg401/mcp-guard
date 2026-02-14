package jsonrpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

type Request struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
	ID      any    `json:"id,omitempty"`
}

type Response struct {
	JSONRPC string    `json:"jsonrpc"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
	ID      any       `json:"id,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

const (
	ErrCodeParseError      = -32700
	ErrCodeInvalidReq      = -32600
	ErrCodePolicyDenied    = -32010
	ErrCodeRateLimited     = -32011
	ErrCodeUpstreamTimeout = -32012
)

func ParseRequestPayload(payload []byte) (Request, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return Request{}, err
	}

	methodRaw, ok := envelope["method"]
	if !ok {
		return Request{}, errors.New("payload is not a request")
	}

	var req Request
	if err := json.Unmarshal(payload, &req); err != nil {
		return Request{}, err
	}

	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}

	var method string
	if err := json.Unmarshal(methodRaw, &method); err != nil {
		return Request{}, fmt.Errorf("invalid method: %w", err)
	}
	req.Method = method
	return req, nil
}

func ParseResponsePayload(payload []byte) (Response, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return Response{}, err
	}

	if _, hasResult := envelope["result"]; !hasResult {
		if _, hasError := envelope["error"]; !hasError {
			return Response{}, errors.New("payload is not a response")
		}
	}

	var resp Response
	if err := json.Unmarshal(payload, &resp); err != nil {
		return Response{}, err
	}

	if resp.JSONRPC == "" {
		resp.JSONRPC = "2.0"
	}
	return resp, nil
}

func BuildErrorResponse(id any, code int, message string, data any) ([]byte, error) {
	resp := Response{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
	return json.Marshal(resp)
}

func IDKey(id any) (string, bool) {
	if id == nil {
		return "", false
	}
	bytes, err := json.Marshal(id)
	if err != nil {
		return "", false
	}
	return string(bytes), true
}

func ExtractID(payload []byte) any {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil
	}
	raw, ok := envelope["id"]
	if !ok {
		return nil
	}

	var id any
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil
	}
	return id
}

func ExtractToolAndArgs(req Request) (string, any) {
	if req.Method == "tools/call" {
		if params, ok := req.Params.(map[string]any); ok {
			tool, _ := params["name"].(string)
			return tool, params["arguments"]
		}
	}
	return req.Method, req.Params
}

func ExtractClientID(params any, fallback string) string {
	if paramsMap, ok := params.(map[string]any); ok {
		if rawID, ok := paramsMap["client_id"]; ok {
			switch typed := rawID.(type) {
			case string:
				if typed != "" {
					return typed
				}
			case float64:
				return strconv.FormatFloat(typed, 'f', -1, 64)
			}
		}
	}

	if fallback == "" {
		return "local-client"
	}
	return fallback
}
