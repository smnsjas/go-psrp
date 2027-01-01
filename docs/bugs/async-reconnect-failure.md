# Historical report of async reconnect failure

An earlier client could disconnect a PowerShell command and then receive HTTP 500 on reconnect. The Windows PowerShell provider reported missing or invalid client capability and runspace pool information. That response alone did not establish the cause. The old reproduction used only a shell ID and a command ID. It predates the saved-session workflow below.

## Recovering output with the current CLI

Run these commands in PowerShell on Windows using an authorized domain account. Use a WinRM endpoint with a trusted certificate, a private local directory and an unused state filename.

```powershell
$server = 'server.example.com'
$state = Join-Path $env:LOCALAPPDATA 'psrp-example-session.json'
.\psrp-client.exe -server $server -kerberos -async -save-session $state -script 'Start-Sleep -Seconds 10; Get-Date'
```

Wait for the CLI to confirm disconnection. Keep the same endpoint, credentials and PowerShell configuration. A restore with one saved pipeline and no other operation selects that pipeline automatically.

```powershell
.\psrp-client.exe -server $server -kerberos -restore-session $state
```

If more than one pipeline is pending, select one by adding `-recover $pipelineId` to the restore command. Set `$pipelineId` to the **Pipeline ID** printed at startup. The state file maps this PSRP UUID to the remote command. `-recover` requires `-restore-session`. The separate `-reconnect` and `-poolid` pair cannot be combined with a restore.

Recovery consumes output. A connection loss after recovery starts can leave the outcome uncertain. Check the remote result before repeating a command that changes state. Keep the state file private and retain it while other pipelines remain pending.

## What to check if recovery fails

[MS-PSRP runspace pool connection](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/c72e98ec-587e-4b54-811c-9924ba88ee48) describes the `SESSION_CAPABILITY` and `CONNECT_RUNSPACEPOOL` exchange. The [Connect response rules](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/5d709d86-cf26-4ed3-aed3-85e8b7d82081) require the server's capability response. Check that the shell is still available, the configuration matches and the saved file contains the intended pipeline. Avoid posting state files or unredacted traces in a bug report.

See [CLI recovery](../../cmd/psrp-client/recovery.go), [state validation](../../client/session_state.go) and [async pipeline handling](../../client/async.go).
