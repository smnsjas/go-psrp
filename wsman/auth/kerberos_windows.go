//go:build windows

package auth

import "errors"

// NewKerberosProvider creates a provider using Windows SSPI.
func NewKerberosProvider(cfg KerberosProviderConfig) (SecurityProvider, error) {
	if cfg.CCachePath != "" || cfg.KeytabPath != "" {
		return nil, errors.New("credential cache files and keytabs are unsupported by Windows SSPI")
	}
	sspiCfg := SSPIConfig{
		// Default to SSO (use current Windows user credentials)
		UseDefaultCreds: true,
		Negotiate:       cfg.Negotiate,
	}

	// If explicit credentials provided, use them instead of SSO
	if cfg.Credentials != nil && cfg.Credentials.Username != "" {
		sspiCfg.UseDefaultCreds = false
		sspiCfg.Username = cfg.Credentials.Username
		sspiCfg.Password = cfg.Credentials.Password
		sspiCfg.Domain = cfg.Credentials.Domain
	}

	return NewSSPIProvider(sspiCfg, cfg.TargetSPN)
}

// SupportsSSO returns true if the platform supports SSO.
func SupportsSSO() bool {
	return true
}
