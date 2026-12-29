package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// detachedPaths derives all remote paths solely from a typed identifier.
func detachedPaths(id uuid.UUID) string {
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$file = Join-Path $env:TEMP 'psrp_out_%s.xml'
$done = $file + '.done'
$failed = $file + '.failed'
`, id)
}

func (c *Client) launchDetached(ctx context.Context, script string, session context.Context) (string, error) {
	id := uuid.New()
	child := detachedPaths(id) + `try {
  $script = [ScriptBlock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('` + encodePowerShellScript(script) + `')))
  $items = @(& $script)
  Export-Clixml -LiteralPath $file -InputObject $items -Force -ErrorAction Stop
  [IO.File]::WriteAllText($done, 'ok')
} catch {
  [IO.File]::WriteAllText($failed, 'failed')
  exit 1
}`
	launcher := `$ErrorActionPreference = 'Stop'
$exe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
$cmd = '"'+(Join-Path $PSHOME $exe)+'" -NoProfile -NonInteractive -EncodedCommand ` + encodePowerShellScript(child) + `'
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$cmd}
if ($null -eq $r -or $r.ReturnValue -ne 0 -or !$r.ProcessId) { throw 'Detached launch failed' }
`
	res, err := c.executeOnce(ctx, launcher)
	if err != nil {
		return "", err
	}
	if res.HadErrors {
		return "", errors.New("detached launch failed")
	}
	if err := c.rememberJob(session, id.String(), &asyncJob{outputID: id.String()}); err != nil {
		return "", err
	}
	return id.String(), nil
}

func (c *Client) recoverDetached(ctx context.Context, id uuid.UUID) (*Result, error) {
	paths := detachedPaths(id)
	res, err := c.executeOnce(ctx, paths+`if (Test-Path -LiteralPath $failed) { throw 'Detached command failed' }
if (!(Test-Path -LiteralPath $done)) { throw 'Detached output not ready' }
Import-Clixml -LiteralPath $file -ErrorAction Stop
`)
	if err != nil {
		return res, err
	}
	if res.HadErrors {
		return res, errors.New("detached output import failed")
	}
	cleanup, err := c.executeOnce(ctx, paths+`Remove-Item -LiteralPath $file,$done -Force -ErrorAction Stop`)
	if err != nil {
		return res, fmt.Errorf("remove recovered output: %w", err)
	}
	if cleanup.HadErrors {
		return res, errors.New("failed to remove recovered output")
	}
	return res, nil
}
