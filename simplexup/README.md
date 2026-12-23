# simplexup

Install, update, and manage Simplex with ease.

> `simplexup` installs released builds of this fork, from [ConcatenaLabs/smplx](https://github.com/ConcatenaLabs/smplx). Until this fork publishes a release there is nothing for it to install, and it says so: build Simplex from source as the [README](../README.md#installation) describes.

## Installing

Download simplexup:

```bash
curl -fsSL https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/install | bash
```

## Verification

`simplexup` installs a release's binaries only once it has verified them, and installs nothing when it cannot:

- The release's build provenance attestation, a Sigstore bundle, is checked with [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) or, when `cosign` is not installed, with the [GitHub CLI](https://cli.github.com/) (`gh attestation verify`). One of the two must be installed. The attestation must be signed by this repository's release workflow (`.github/workflows/release.yml`) running on GitHub Actions; with `--repo`, by the release workflow of the repository named.
- Each binary's SHA-256 must be the one the attestation gives for that binary's name.
- A download that fails (an HTTP 404 or 5xx, a release without an attestation) stops the install.

Binaries are unpacked and verified in a temporary directory, and reach `.simplex` only after every one of them has passed. A version that is already installed is verified the same way before it is activated again.

`--insecure-skip-verify` installs without any of these checks. `--force`, which used to skip the hash check, is refused.

## Usage

To install the latest stable Simplex version:

```bash
simplexup
```

To install a specific version (in this case the `v0.1.0` version):

```bash
simplexup --install v0.1.0
```

To install from a specific commit:

```bash
simplexup --commit b122e8d32911c96da47e457a97046269df28c0ca
```

To list all versions installed:

```bash
simplexup --list
```

To switch between different versions:

```bash
simplexup --use v0.1.0
```

To update `simplexup`:

```bash
simplexup --update
```

To install from another repository's releases, verified against that repository's release workflow:

```bash
simplexup --repo <owner>/<name>
```

## Tests

`simplexup/tests/simplexup_test.sh` runs `simplexup` and the install script against a local copy of a release, with stand-ins for `cosign` and `gh`. It needs `bash`, `curl`, `jq` and `python3`.

## Uninstalling

Simplex contains everything in a `.simplex` directory located in `/home/<user>/.simplex/` on Linux and `/Users/<user>/.simplex/` on Macos, where `<user>` is your username.

To uninstall Simplex, just remove the `.simplex` directory.

Optionally remove Simplex from PATH:

```bash
export PATH="$PATH:/home/user/.simplex/bin"
```

## Disclaimer

Simplicity simplified.
