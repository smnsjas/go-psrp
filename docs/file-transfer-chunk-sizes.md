# File transfer limits

Start with the defaults. The client validates chunk size and concurrency before transferring data. Raising a server quota cannot increase these client limits.

| Transport | Default and largest chunk | Default upload workers | Default download workers | Allowed workers |
| --- | ---: | ---: | ---: | ---: |
| WSMan over HTTPS or HTTP | 262144 bytes (256 KiB) | 4 | 1 | 1–16 |
| PowerShell Direct over HvSocket | 1048576 bytes (1 MiB) | 2 | 1 | 1–2 |

With two PowerShell Direct workers, each transfer opens its worker sessions one at a time. The first worker can transfer data while the second connects. A single worker reuses the original session and avoids the extra connection cost.

In the CLI, omit `-chunk-size` and `-concurrency` or set them to zero to select the defaults. Specify a positive integer in bytes for a custom chunk size. In Go, omit `client.WithChunkSize` and `client.WithMaxConcurrency` to use defaults. Passing zero to either Go option returns a validation error.

## Examples in PowerShell

For a domain account on Windows, set `$server` to the WinRM hostname covered by the trusted server certificate. These examples use the current user's Kerberos credentials and verified HTTPS. Choose existing directories and unused destination names.

```powershell
$server = 'server.example.com'
.\psrp-client.exe -server $server -kerberos -verify -no-overwrite -copy '.\sample.bin=>C:\Temp\sample.bin'
.\psrp-client.exe -server $server -kerberos -verify -no-overwrite -fetch 'C:\Temp\sample.bin=>.\received.bin'
```

For [PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct), run on the Hyper-V host with `$vmId` set to the VM's GUID and `$guestUser` set to the guest username. Supply the guest password at the prompt. This example uses a smaller chunk and one worker.

```powershell
.\psrp-client.exe -hvsocket -vmid $vmId -user $guestUser -chunk-size 524288 -concurrency 1 -verify -no-overwrite -copy '.\sample.bin=>C:\Temp\sample.bin'
```

Quote the whole path pair. The source goes first. A remote path must be absolute. Use one transfer operation per invocation. `-verify` compares SHA-256 digests and `-no-overwrite` protects an existing destination. Both options are off by default.

## Choosing settings

- **Envelope or memory pressure.** Try `-chunk-size 131072 -concurrency 1`. A file chunk can span multiple transport messages. WSMan advertises a 512000-byte SOAP envelope size. Encoded PSRP data and XML share that space. See [MS-WSMV MaxEnvelopeSize](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsmv/8f26b5b8-e49d-4324-951b-6c4d6bbf3ee3). PowerShell Direct bypasses SOAP and splits upload input into pieces of at most 64 KiB.
- **Too many connections.** Use `-concurrency 1` to reuse the connected client. Parallel transfers create separate clients for file ranges and use at most one worker per chunk. `-max-runspaces` controls pipeline concurrency within a session.
- **Large files.** The default file limit is 1 GiB. The Go option `client.WithMaxFileSize` takes bytes. Zero restores the default and -1 disables this client limit. The CLI has no corresponding override.
- **Timeouts.** Chunk operations default to 60 seconds. The CLI uses `-timeout` for connection setup and runs the transfer under the process context. In Go, use `client.WithChunkTimeout` for a per-chunk budget and a context deadline for the whole transfer.

For implementation details see [option validation](../client/filetransfer.go), [worker scheduling](../client/transfer_io.go), [remote transfer operations](../client/transfer_remote.go) and [CLI options](../cmd/psrp-client/options.go).
