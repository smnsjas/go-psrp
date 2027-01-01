# Release software bills of materials

The checked-in CycloneDX 1.6 documents list the dependencies of each
`psrp-client` release binary.

- `sbom-linux-amd64.json`
- `sbom-darwin-arm64.json`
- `sbom-windows-amd64.json`

CI builds the binary for each target with Go 1.27.5 and generates the
corresponding BOM with CycloneDX `cyclonedx-gomod` v1.12.0 using the same Go
build constraints. The generator omits the timestamp and the script normalizes
the Git-derived application version. The script omits the hashes of the
generator executable because they vary by build host. It keeps the generator
name and version and all dependency versions and hashes. The hashes identify
Go module content. They do not verify the compiled executable.

The script compares each binary's embedded dependency list with its BOM. CI
also checks that Git tracks all three inventories and that regeneration
leaves them unchanged.

## Dependency updates

Dependabot checks the root Go module and GitHub Actions every Monday.
Kerberos uses an upstream pseudo-version because v0.1.0 lacks the WinRM session APIs.
Review proposed releases against the Kerberos tests before merging.

When an update changes a binary's dependencies, CI uploads the regenerated
files as the `regenerated-sboms` artifact for seven days. Review the changes
and commit the regenerated files on the update branch. The drift check stays
red until the checked-in files match. CI has read-only repository access.

To regenerate locally, run the following command with Go 1.27.5 and `jq`
installed. The script installs the pinned generator in a temporary directory
and replaces the inventories only after all three binaries pass verification.

```sh
bash scripts/generate-sboms.sh
```
