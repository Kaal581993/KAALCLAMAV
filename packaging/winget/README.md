# WinGet Packaging & Automated Releases

Manifests live under:
`packaging/winget/manifests/k/Kaal581993/KAAL-SHANI-Security/<version>/`

Each version includes the required 3-file multi-file manifest (schema `1.9.0`):
- `Kaal581993.KAAL-SHANI-Security.yaml` (version)
- `Kaal581993.KAAL-SHANI-Security.locale.en-US.yaml` (defaultLocale)
- `Kaal581993.KAAL-SHANI-Security.installer.yaml` (installer, `InstallerType: zip`, `NestedInstallerType: portable`)

## One-Time Initial Submission (on Windows)

Validate and test locally before submitting to `microsoft/winget-pkgs`:

```powershell
$m = "packaging\winget\manifests\k\Kaal581993\KAAL-SHANI-Security\2.1.0"
winget validate --manifest $m
winget settings --enable LocalManifestFiles
winget install --manifest $m
# Optional sandbox verification (from a winget-pkgs checkout):
.\Tools\SandboxTest.ps1 $m
# Submit the initial PR:
wingetcreate submit --prtitle "New package: Kaal581993.KAAL-SHANI-Security version 2.1.0" $m
```

## Automated Updates (`WINGET_TOKEN`)

After the initial manual PR is merged in `microsoft/winget-pkgs`, future GitHub Releases can submit version-update PRs automatically via `.github/workflows/winget-releaser.yml`:

1. Create a **classic** GitHub Personal Access Token (PAT) with the **`public_repo`** scope on the `Kaal581993` account (which has a fork at `Kaal581993/winget-pkgs`).
2. Add it as a repository secret in `Kaal581993/KAAL_SHANI_Security_Agent`:
   - **Settings → Secrets and variables → Actions → New repository secret**
   - Name: `WINGET_TOKEN`
   - Value: your classic PAT
   - Or via CLI: `gh secret set WINGET_TOKEN --repo Kaal581993/KAAL_SHANI_Security_Agent`
3. Publish a release (`v*`) containing `kaal-shani-v<version>-x86_64-pc-windows-msvc.zip` (built automatically by `.github/workflows/release.yml`).
4. `.github/workflows/winget-releaser.yml` runs on `release: [published]` (or manually via `workflow_dispatch`) and opens an update PR in `microsoft/winget-pkgs` for `Kaal581993.KAAL-SHANI-Security`.
   - If `WINGET_TOKEN` is not set, the workflow logs `KC_GAP` and skips cleanly instead of failing.
