package exchange

import (
	"bytes"
	"strings"
	"testing"
)

func TestWireBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		max    int
		decode func(*bytes.Reader) error
	}{
		{"request", MaxRequestBytes, func(r *bytes.Reader) error { _, err := DecodeRequest(r); return err }},
		{"response", MaxResponseBytes, func(r *bytes.Reader) error { _, err := DecodeResponse(r); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const valid = `{"node_id":"server","proto":2}`
			full := valid + strings.Repeat(" ", tc.max-len(valid))
			if err := tc.decode(bytes.NewReader([]byte(full))); err != nil {
				t.Fatalf("rejected body at size limit: %v", err)
			}
			for _, body := range []string{`{}`, `null`, `[`, valid + valid, full + " "} {
				if err := tc.decode(bytes.NewReader([]byte(body))); err == nil {
					t.Errorf("accepted %.50q (%d bytes)", body, len(body))
				}
			}
		})
	}
	for _, n := range []int{128, 129} {
		_, err := DecodeRequest(strings.NewReader(`{"node_id":"` + strings.Repeat("x", n) + `"}`))
		if (err == nil) != (n == 128) {
			t.Errorf("ID length %d: %v", n, err)
		}
	}
}
