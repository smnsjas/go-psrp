package log

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactingHandler(t *testing.T) {
	const wantRedacted = "[REDACTED]"
	tests := []struct {
		name     string
		attrs    []slog.Attr
		expected map[string]string
	}{
		{
			name: "sensitive keys are redacted",
			attrs: []slog.Attr{
				slog.String("password", "secret123"),
				slog.String("api_token", "abcdef"),
				slog.String("username", "admin"), // safe
			},
			expected: map[string]string{
				"password":  wantRedacted,
				"api_token": wantRedacted,
				"username":  "admin",
			},
		},
		{
			name: "case insensitive matching",
			attrs: []slog.Attr{
				slog.String("UserPassword", "secret"),
				slog.String("AUTH_KEY", "xyz"),
			},
			expected: map[string]string{
				"UserPassword": wantRedacted,
				"AUTH_KEY":     wantRedacted,
			},
		},
		{
			name: "nested groups are redacted",
			attrs: []slog.Attr{
				slog.Group("credentials",
					slog.String("password", "hidden"),
					slog.String("user", "visible"),
				),
			},
			expected: map[string]string{
				"credentials.password": wantRedacted,
				"credentials.user":     "visible",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			h := NewRedactingHandler(slog.NewJSONHandler(&buf, nil))
			logger := slog.New(h)

			logger.LogAttrs(t.Context(), slog.LevelInfo, "test message", tt.attrs...)

			var result map[string]any
			if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			for path, want := range tt.expected {
				if got := logValue(result, path); got != want {
					t.Errorf("%s = %v, want %q", path, got, want)
				}
			}
		})
	}
}

func logValue(value any, path string) any {
	for key := range strings.SplitSeq(path, ".") {
		group, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = group[key]
	}
	return value
}
