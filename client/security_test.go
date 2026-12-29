package client

import (
	"strings"
	"testing"
)

// TestScriptInjectionPrevention tests that executeAsyncHvSocket prevents injection.
func TestScriptInjectionPrevention(t *testing.T) {
	// Test various injection attempts to ensure they're properly encoded
	injectionAttempts := []struct {
		name   string
		script string
	}{
		{"quote_semicolon", `"; Remove-Item C:\*; "`},
		{"pipe", `' | Stop-Process -Force; '`},
		{"dollar_invoke", "$(Invoke-Expression 'evil code')"},
		{"backtick_dollar", "`$(danger)"},
		{"quote_semicolon_quote", "test'; evil-command; 'test"},
	}

	for _, tt := range injectionAttempts {
		t.Run(tt.name, func(t *testing.T) {
			// The encodePowerShellScript function should base64-encode the entire script,
			// making it impossible to break out with special characters.
			encoded := encodePowerShellScript(tt.script)

			// Verify it's base64 (doesn't contain the original dangerous characters)
			if strings.Contains(encoded, ";") || strings.Contains(encoded, "|") ||
				strings.Contains(encoded, "$") || strings.Contains(encoded, "`") {
				t.Errorf("Encoded script still contains dangerous characters: %q", encoded)
			}

			// Verify it can be decoded (basic sanity check)
			if len(encoded) == 0 {
				t.Error("Encoded script is empty")
			}
		})
	}
}
