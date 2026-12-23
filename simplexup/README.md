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

A version that is already installed is not trusted for having been verified once. Before its binaries are activated, by an install that finds it there or by `--use`, every one of them is verified again against the release's attestation, as a download is. `--use` therefore needs the same verifier and the network, and refuses a version whose binaries were altered, are not all there, or cannot be verified. It never downloads: install the version again with `--install`.

`--insecure-skip-verify` installs, or activates with `--use`, without any of these checks. `--force`, which used to skip the hash check, is refused.

### Installing whole or not at all

Everything is staged in a directory inside `.simplex`, on the filesystem the binaries are installed in, and is removed when `simplexup` exits:

- A version's binaries are downloaded, unpacked and verified there, and `simplex` is built there when a commit is installed. The version's directory is put in place with one rename, and only once every binary of the version is there: it holds one whole version, never part of one, and never a mixture of two.
- The active binaries are replaced one rename each, from copies made beforehand. Should anything fail on the way, the binaries that were active are all put back, so a failed install or `--use` leaves the installation that worked.
- A version activates its own binaries only: one that an older version does not have is removed, and not left active beside them.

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

`simplex` is then built from the commit, and installed with the other binaries of the release once those are verified. A build is no binary of the release, so `--use` does not verify such a version: it activates it again only with `--insecure-skip-verify`.

To list all versions installed:

```bash
simplexup --list
```

To switch between different versions:

```bash
simplexup --use v0.1.0
```

A version installed from another repository is verified as that repository's: name it again, as in `simplexup --use v0.1.0 --repo <owner>/<name>`.

To update `simplexup`:

```bash
simplexup --update
```

To install from another repository's releases, verified against that repository's release workflow:

```bash
simplexup --repo <owner>/<name>
```

## Tests

`simplexup/tests/simplexup_test.sh` runs `simplexup` and the install script against a local copy of a release, with stand-ins for `cosign` and `gh`, for `git` and `cargo` where a commit is built, and for a `cp` or `mv` that fails at one step. It needs `bash`, `curl`, `jq` and `python3`.

## Uninstalling

Simplex contains everything in a `.simplex` directory located in `/home/<user>/.simplex/` on Linux and `/Users/<user>/.simplex/` on Macos, where `<user>` is your username.

To uninstall Simplex, just remove the `.simplex` directory.

Optionally remove Simplex from PATH:

```bash
export PATH="$PATH:/home/user/.simplex/bin"
```

## Disclaimer

Simplicity simplified.
