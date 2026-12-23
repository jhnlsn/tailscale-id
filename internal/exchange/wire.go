// Package exchange implements the tsid wire protocol: a client POSTs its
// login keys to a server's /v1/exchange endpoint and receives the server's
// host keys plus a receipt saying what was accepted.
package exchange

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jhnlsn/tailscale-id/internal/proof"
)

// Version 1 servers ignore account scope and must never accept v2 publications.
const (
	Proto    = 2
	MinProto = 2
)

// Limits.
const (
	MaxRequestBytes  = 64 << 10
	MaxResponseBytes = 256 << 10
	Path             = "/v1/exchange"
)

// LoginKey is one key a client publishes.
type LoginKey struct {
	Key      string `json:"key"`                 // "type base64"
	Comment  string `json:"comment,omitempty"`   // free text, sanitised by the server
	UserHint string `json:"user_hint,omitempty"` // display only
	// Required for personal grants, presentation signers and servers
	// configured with require_proof.
	Proof *proof.Proof `json:"proof,omitempty"`
}

// Request is the client's half of an exchange.
type Request struct {
	Presentation *proof.Presentation `json:"presentation,omitempty"`
	Account      string              `json:"account"`
	Proto        int                 `json:"proto"`
	NodeID       string              `json:"node_id"`
	LoginKeys    []LoginKey          `json:"login_keys"`
}

// Rejection says why something was not accepted. Key is the fingerprint, or
// empty when the rejection is not about one key.
type Rejection struct {
	Key    string `json:"key,omitempty"`
	Reason string `json:"reason"`
}

// Receipt tells the client exactly what the server did with its keys.
type Receipt struct {
	// Distinguish old servers that silently ignore the optional extension.
	PresentationHandled bool        `json:"presentation_handled,omitempty"`
	AcceptedUsers       []string    `json:"accepted_users"`
	AcceptedKeys        []string    `json:"accepted_keys"` // fingerprints
	Rejected            []Rejection `json:"rejected,omitempty"`
	Shadow              bool        `json:"shadow,omitempty"`
	ExpiresIn           int64       `json:"expires_in_seconds,omitempty"`
}

// Response is the server's half of an exchange.
type Response struct {
	Proto    int      `json:"proto"`
	NodeID   string   `json:"node_id"`
	HostKeys []string `json:"host_keys"`
	Names    []string `json:"names"`
	Receipt  Receipt  `json:"receipt"`
}

// ErrorResponse is returned with a non-200 status.
type ErrorResponse struct {
	Error    string `json:"error"`
	MinProto int    `json:"min_proto,omitempty"`
	MaxProto int    `json:"max_proto,omitempty"`
}

// DecodeRequest reads and sanity-checks a request body. Unknown fields are
// ignored so newer clients can add optional fields.
func DecodeRequest(r io.Reader) (*Request, error) {
	var req Request
	if err := decodeOne(io.LimitReader(r, MaxRequestBytes+1), &req, MaxRequestBytes); err != nil {
		return nil, err
	}
	if req.NodeID == "" {
		return nil, errors.New("node_id missing")
	}
	if len(req.NodeID) > 128 {
		return nil, errors.New("node_id too long")
	}
	return &req, nil
}

// DecodeResponse reads a server response.
func DecodeResponse(r io.Reader) (*Response, error) {
	var resp Response
	if err := decodeOne(io.LimitReader(r, MaxResponseBytes+1), &resp, MaxResponseBytes); err != nil {
		return nil, err
	}
	if resp.NodeID == "" {
		return nil, errors.New("node_id missing")
	}
	return &resp, nil
}

func decodeOne(r io.Reader, v any, limit int64) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("body larger than %d bytes", limit)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("malformed JSON: %v", err)
	}
	return nil
}

// ProtoSupported reports whether p is within the accepted range.
func ProtoSupported(p int) bool { return p >= MinProto && p <= Proto }
