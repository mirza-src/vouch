package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"

	"github.com/mirza-src/vouch/internal/tools"
)

const (
	jsonRPCVersion  = "2.0"
	protocolVersion = "2024-11-05"

	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeMethodNotFound = -32601
	errCodeInvalidParams  = -32602
	errCodeInternalError  = -32603
)

// ToolProvider is the subset of tools.Toolbox used by the MCP server.
type ToolProvider interface {
	Definitions() []tools.Definition
	Call(ctx context.Context, name string, rawArgs json.RawMessage) (tools.CallResult, error)
}

// ServerInfo identifies the MCP server during initialization.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Server implements a stdio JSON-RPC 2.0 Model Context Protocol server.
type Server struct {
	tools  ToolProvider
	info   ServerInfo
	logger *log.Logger
}

// NewServer creates a new MCP Server.
func NewServer(tp ToolProvider, info ServerInfo, logger *log.Logger) *Server {
	if info.Name == "" {
		info.Name = "vouch-mcp"
	}
	if info.Version == "" {
		info.Version = "0.1.0"
	}
	return &Server{
		tools:  tp,
		info:   info,
		logger: logger,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Serve reads newline-delimited JSON-RPC 2.0 messages from r and writes responses to w.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		resp, send := s.handleMessage(ctx, line)
		if !send {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return fmt.Errorf("write response: %w", err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	return nil
}

func (s *Server) handleMessage(ctx context.Context, raw []byte) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: errCodeParseError, Message: "parse error"},
		}, true
	}

	if req.JSONRPC != jsonRPCVersion || req.Method == "" {
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: errCodeInvalidRequest, Message: "invalid request"},
		}, true
	}

	// Notifications have no ID and must not receive a response.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		if req.Method == "notifications/initialized" && s.logger != nil {
			s.logger.Printf("client initialized")
		}
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": s.info,
			},
		}, true

	case "ping":
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "tools/list":
		defs := []tools.Definition{}
		if s.tools != nil {
			defs = s.tools.Definitions()
		}
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result: map[string]any{
				"tools": defs,
			},
		}, true

	case "tools/call":
		return s.handleToolCall(ctx, req), true

	default:
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: errCodeMethodNotFound, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func (s *Server) handleToolCall(ctx context.Context, req rpcRequest) rpcResponse {
	if s.tools == nil {
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: errCodeInternalError, Message: "no tools configured"},
		}
	}

	var params toolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: errCodeInvalidParams, Message: "invalid tools/call params"},
		}
	}

	res, err := s.tools.Call(ctx, params.Name, params.Arguments)
	if err != nil {
		return rpcResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: errCodeInvalidParams, Message: err.Error()},
		}
	}

	return rpcResponse{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Result: toolCallResult{
			Content: []textContent{{Type: "text", Text: res.Text}},
			IsError: res.IsError,
		},
	}
}
