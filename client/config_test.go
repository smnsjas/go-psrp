package client

import (
	"testing"

	"github.com/smnsjas/go-psrp/wsman"
)

func TestBuildResourceURI(t *testing.T) {
	const (
		jeaConfiguration = "JEAMaintenance"
		jeaURI           = "http://schemas.microsoft.com/powershell/JEAMaintenance"
		explicitURI      = "http://schemas.microsoft.com/powershell/Custom"
	)
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "Default",
			cfg:  Config{},
			want: wsman.ResourceURIPowerShell,
		},
		{
			name: "Custom ConfigurationName",
			cfg: Config{
				ConfigurationName: jeaConfiguration,
			},
			want: jeaURI,
		},
		{
			name: "ResourceURI Override",
			cfg: Config{
				ConfigurationName: jeaConfiguration,
				ResourceURI:       explicitURI,
			},
			want: explicitURI,
		},
		{
			name: "Invalid ConfigurationName with Slash",
			cfg: Config{
				ConfigurationName: "Path/Traversal",
			},
			want: wsman.ResourceURIPowerShell, // fallback
		},
		{
			name: "Invalid ConfigurationName with Backslash",
			cfg: Config{
				ConfigurationName: "Path\\Traversal",
			},
			want: wsman.ResourceURIPowerShell, // fallback
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a client with the config
			c := &Client{config: tt.cfg}
			if got := c.buildResourceURI(); got != tt.want {
				t.Errorf("buildResourceURI() = %v, want %v", got, tt.want)
			}
		})
	}
}
