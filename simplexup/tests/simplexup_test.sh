#!/usr/bin/env bash
# Tests of simplexup and of its install script.
#
#   simplexup/tests/simplexup_test.sh [test name ...]
#
# Each test runs the real scripts in a sandbox: a home directory of its own, and a PATH that
# holds only the tools the scripts need. `curl` there is the real curl, sent to a local server
# that stands in for GitHub and holds a copy of a release, so an HTTP error is curl's own.
# `cosign` and `gh` there stand in for the real verifiers (see stubs/): a test puts one, the
# other or neither on the PATH. `git` and `cargo` are stood in for where a commit is built, and
# a test can make `cp` or `mv` fail at one step, as a full disk would.
#
# Needs bash, curl, jq, python3 and sha256sum or shasum.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
simplexup="$here/../simplexup"
install_script="$here/../install"

REPO="ConcatenaLabs/smplx"

# The release the helpers publish and check: `the_new_release` unless a test names the old one.
VERSION="v9.9.9"
BINS=(simplex elementsd electrs smplx-nextest)
ATTESTATION_ID=4242

# Every binary some release has.
ALL_BINS=(simplex elementsd electrs smplx-nextest)

# What the scripts under test may find on their PATH, besides curl and a verifier.
TOOLS=(bash sh env git jq tar gzip mktemp head tr grep sed awk cut base64 uname rm mv cp mkdir cat chmod)

real_curl=$(type -P curl)
work=$(mktemp -d)
server_pid=""
port=""

# The sandbox of the test that is running.
name=""
sb=""
home=""
bin=""
state=""
www=""
payload=""
release=""
asset=""
status=""

stop() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
  fi

  rm -rf "$work"
}
trap stop EXIT

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

start_server() {
  local waited=0

  mkdir -p "$work/www"
  python3 "$here/fixture_server.py" "$work/www" "$work/port" &
  server_pid=$!

  until [ -s "$work/port" ]; do
    sleep 0.1
    waited=$((waited + 1))

    if [ "$waited" -gt 100 ]; then
      echo "the fixture server did not start" >&2
      exit 1
    fi
  done

  port=$(cat "$work/port")
}

# Makes the sandbox of the calling test afresh, with the verifiers named ($@: cosign, gh) on its
# PATH.
new_sandbox() {
  local tool

  name=${FUNCNAME[1]#test_}
  sb="$work/sandbox/$name"
  home="$sb/home"
  bin="$sb/bin"
  state="$sb/state"
  www="$work/www/$name"
  payload="$sb/payload"

  rm -rf "$sb" "$www"
  mkdir -p "$home" "$bin" "$state" "$www" "$payload"
  : > "$state/urls"
  : > "$state/curl"
  : > "$sb/output"

  for tool in "${TOOLS[@]}"; do
    ln -s "$(type -P "$tool")" "$bin/$tool"
  done

  for tool in sha256sum shasum; do
    if type -P "$tool" >/dev/null; then
      ln -s "$(type -P "$tool")" "$bin/$tool"
    fi
  done

  for tool in curl "$@"; do
    ln -sf "$here/stubs/$tool" "$bin/$tool"
  done
}

# Makes the tool $1 of the sandbox fail, once, the first time its arguments match the pattern
# $2: a full disk, or a rename that is refused, at that one step.
break_tool() {
  local tool=$1

  type -P "$tool" > "$state/real-$tool"
  printf '%s\n' "$2" > "$state/break-$tool"
  ln -sf "$here/stubs/breakable" "$bin/$tool"
}

# Whether the tool $1, broken with `break_tool`, failed at the step it was to fail at.
expect_broken() {
  [ -s "$state/broken-$1" ] || fail "$1 did not fail where it was to"
}

# The latest release: one from the first version with `smplx-nextest` on.
the_new_release() {
  VERSION="v9.9.9"
  BINS=(simplex elementsd electrs smplx-nextest)
  ATTESTATION_ID=4242
  locate_release
}

# A release from before `smplx-nextest`: it has one binary fewer.
the_old_release() {
  VERSION="v0.0.5"
  BINS=(simplex elementsd electrs)
  ATTESTATION_ID=4141
  locate_release
}

# Where the release of $VERSION of the repository $1 (this one by default) is published, and
# where the binaries it publishes are kept.
locate_release() {
  local repo=${1:-$REPO}

  release="$www/github.com/$repo/releases/download/$VERSION"
  asset="simplex-$VERSION-linux-x86_64"
  payload="$sb/payload/$VERSION"
}

# Prints a Sigstore bundle whose statement names the binaries in $payload, as a release's
# build provenance attestation does.
attestation_bundle() {
  local subjects statement b

  subjects=$(
    for b in "${BINS[@]}"; do
      jq -n --arg name "$b" --arg sha "$(sha256_of "$payload/$b")" '{name: $name, digest: {sha256: $sha}}'
    done | jq -cs .
  )
  statement=$(jq -cn --argjson subject "$subjects" \
    '{_type: "https://in-toto.io/Statement/v1", subject: $subject, predicateType: "https://slsa.dev/provenance/v1", predicate: {}}')

  jq -n --arg payload "$(printf '%s' "$statement" | base64 | tr -d '\n')" \
    '{mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", dsseEnvelope: {payload: $payload, payloadType: "application/vnd.in-toto+json", signatures: [{sig: ""}]}}'
}

# Packs the binaries in $payload into the release's archive.
pack_archive() {
  tar -C "$payload" -czf "$release/$asset.tar.gz" "${BINS[@]}"
}

# Publishes simplexup itself where the scripts look for it.
publish_simplexup() {
  mkdir -p "$www/raw.githubusercontent.com/$REPO/master/simplexup"
  cp "$simplexup" "$www/raw.githubusercontent.com/$REPO/master/simplexup/simplexup"
}

# Publishes a release of the repository $1 (this one by default) on the fixture server: its
# archive, its attestation file and the attestation that file points at, its page, and the
# answer to "which release is the latest", which is the release published last.
publish_release() {
  local repo=${1:-$REPO}
  local b

  locate_release "$repo"

  mkdir -p "$payload" "$release" "$www/github.com/$repo/attestations/$ATTESTATION_ID" \
    "$www/api.github.com/repos/$repo/releases" "$www/github.com/$repo/releases/tag"

  for b in "${BINS[@]}"; do
    printf '#!/bin/sh\necho "%s %s"\n' "$b" "${VERSION#v}" > "$payload/$b"
    chmod +x "$payload/$b"
  done

  attestation_bundle > "$www/github.com/$repo/attestations/$ATTESTATION_ID/download"
  pack_archive
  printf 'https://github.com/%s/attestations/%s\n' "$repo" "$ATTESTATION_ID" > "$release/$asset.attestation.txt"
  printf '{"tag_name": "%s"}\n' "$VERSION" > "$www/api.github.com/repos/$repo/releases/latest"
  printf '%s\n' "$VERSION" > "$www/github.com/$repo/releases/tag/$VERSION"
  publish_simplexup
}

# Runs a script in the sandbox, and keeps its exit status and what it printed.
run() {
  set +e
  env -i HOME="$home" PATH="$bin" SHELL=/bin/bash \
    FIXTURE_URL="http://127.0.0.1:$port/$name" FIXTURE_DIR="$state" REAL_CURL="$real_curl" \
    "$bin/bash" "$@" > "$sb/output" 2>&1
  status=$?
  set -e
}

run_simplexup() {
  run "$simplexup" --platform linux --arch x86_64 "$@"
}

fail() {
  printf '    %s\n' "$*" >&2

  if [ -n "$sb" ] && [ -s "$sb/output" ]; then
    sed 's/^/    | /' "$sb/output" >&2
  fi

  exit 1
}

expect_status() {
  [ "$status" -eq "$1" ] || fail "exit status $status, expected $1"
}

expect_failure() {
  [ "$status" -ne 0 ] || fail "exit status 0, expected a failure"
}

expect_output() {
  grep -qF -- "$1" "$sb/output" || fail "the output does not say: $1"
}

expect_no_output() {
  ! grep -qF -- "$1" "$sb/output" || fail "the output says: $1"
}

expect_in() {
  grep -qF -- "$2" "$1" 2>/dev/null || fail "${1##*/} does not hold: $2"
}

expect_requested() {
  grep -qF -- "$1" "$state/urls" || fail "nothing was requested that matches: $1"
}

expect_not_requested() {
  ! grep -qF -- "$1" "$state/urls" || fail "something was requested that matches: $1"
}

# How many requests matched $1.
requests() {
  grep -cF -- "$1" "$state/urls" || true
}

# Every invocation of curl carried what makes a download safe: HTTPS only (`--proto =https`), TLS
# 1.2 at least, and `-f`, so that an HTTP error fails. $1 is how many invocations there were at
# least.
expect_safe_transport() {
  local line
  local invocations=0

  while IFS= read -r line; do
    invocations=$((invocations + 1))

    [[ " $line " == *" --proto =https "* ]] || fail "curl ran without --proto =https: $line"
    [[ " $line " == *" --tlsv1.2 "* ]] || fail "curl ran without --tlsv1.2: $line"
    # `-f` by itself, or among other short options as in `-fsSL`.
    [[ " $line " =~ \ -[A-Za-z]*f[A-Za-z]*\  ]] || fail "curl ran without -f: $line"
  done < "$state/curl"

  [ "$invocations" -ge "$1" ] || fail "curl ran $invocations times, expected $1 at least"
}

# The version's directory holds every binary of the release as published, and nothing else.
expect_version_installed() {
  local b

  for b in "${BINS[@]}"; do
    cmp -s "$payload/$b" "$home/.simplex/versions/$VERSION/$b" || fail "$b of $VERSION is not installed as published"
  done

  [ "$(find "$home/.simplex/versions/$VERSION" -mindepth 1 | wc -l)" -eq "${#BINS[@]}" ] \
    || fail "the directory of $VERSION holds more than its binaries"
}

# The active binaries are the release's, each as published, with none of another release's
# beside them.
expect_active() {
  local b

  for b in "${ALL_BINS[@]}"; do
    if [[ " ${BINS[*]} " == *" $b "* ]]; then
      cmp -s "$payload/$b" "$home/.simplex/bin/$b" || fail "$b is not active as published in $VERSION"
    elif [ -e "$home/.simplex/bin/$b" ]; then
      fail "$b is active, and $VERSION has none"
    fi
  done
}

# No binary is active.
expect_nothing_active() {
  local b

  for b in "${ALL_BINS[@]}"; do
    [ ! -e "$home/.simplex/bin/$b" ] || fail "$b is active"
  done
}

# Nothing is left of what an install stages: `.simplex` holds its versions and its active
# binaries, and no staging directory nor half-written file beside them.
expect_no_leftovers() {
  local left

  left=$(find "$home/.simplex" -mindepth 1 -maxdepth 1 ! -name bin ! -name versions 2>/dev/null || true)
  [ -z "$left" ] || fail "something was left in .simplex: $left"

  left=$(find "$home/.simplex/bin" -mindepth 1 ! -name simplexup ! -name simplex ! -name elementsd \
    ! -name electrs ! -name smplx-nextest 2>/dev/null || true)
  [ -z "$left" ] || fail "something was left beside the active binaries: $left"
}

# Every binary of the release is the one published, in the version's directory and active.
expect_installed() {
  expect_version_installed
  expect_active
  expect_no_leftovers
}

# No binary was installed, nor left where a later `--use` would activate it.
expect_nothing_installed() {
  local left

  left=$(find "$home/.simplex/versions" -mindepth 1 2>/dev/null || true)
  [ -z "$left" ] || fail "a version was installed: $left"

  left=$(find "$home/.simplex/bin" -type f 2>/dev/null || true)
  [ -z "$left" ] || fail "binaries were installed: $left"

  expect_no_leftovers
}

# Installs the old release and then the new one, which is left active.
install_both_releases() {
  the_old_release
  publish_release
  the_new_release
  publish_release

  run_simplexup --install "v0.0.5"
  expect_status 0
  the_old_release
  expect_installed

  run_simplexup
  expect_status 0
  the_new_release
  expect_installed
}

### The repository the scripts name.

test_the_scripts_name_this_repository() {
  if grep -n "BlockstreamResearch" "$simplexup" "$install_script"; then
    fail "a script still names the upstream repository"
  fi

  expect_in "$simplexup" 'DEFAULT_SIMPLEX_REPO="ConcatenaLabs/smplx"'
  expect_in "$simplexup" 'SIMPLEX_BIN_URL="https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup"'
  expect_in "$install_script" 'BIN_URL="https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup"'
}

test_everything_is_fetched_from_this_repository() {
  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0

  expect_requested "https://api.github.com/repos/ConcatenaLabs/smplx/releases/latest"
  expect_requested "https://github.com/ConcatenaLabs/smplx/releases/download/$VERSION/$asset.attestation.txt"
  expect_requested "https://github.com/ConcatenaLabs/smplx/attestations/$ATTESTATION_ID/download"
  expect_requested "https://github.com/ConcatenaLabs/smplx/releases/download/$VERSION/$asset.tar.gz"
  expect_requested "https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup"

  if grep -vF "ConcatenaLabs/smplx" "$state/urls"; then
    fail "something was fetched from another repository"
  fi
}

### A release that verifies.

test_a_release_that_verifies_is_installed() {
  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0
  expect_installed
  expect_output "simplex verified"
  expect_output "smplx-nextest verified"

  # Each binary's attestation was checked against this repository's release workflow, signing
  # as GitHub Actions.
  [ "$(wc -l < "$state/cosign")" -eq "${#BINS[@]}" ] || fail "cosign did not verify each binary once"
  expect_in "$state/cosign" "--bundle "
  expect_in "$state/cosign" "--new-bundle-format --type slsaprovenance1"
  expect_in "$state/cosign" "--certificate-oidc-issuer https://token.actions.githubusercontent.com"
  expect_in "$state/cosign" '--certificate-identity-regexp ^https://github\.com/ConcatenaLabs/smplx/\.github/workflows/release\.yml@refs/.+$'
}

# cosign 3 reads only Sigstore bundles and has dropped the flag that asks for one.
test_cosign_3_is_not_given_the_flag_it_dropped() {
  new_sandbox cosign
  touch "$state/cosign-3"
  publish_release

  run_simplexup
  expect_status 0
  expect_installed

  if grep -qF -- "--new-bundle-format" "$state/cosign"; then
    fail "cosign 3 was given --new-bundle-format"
  fi

  expect_in "$state/cosign" "--type slsaprovenance1"
}

test_the_github_cli_verifies_when_cosign_is_absent() {
  new_sandbox gh
  publish_release

  run_simplexup
  expect_status 0
  expect_installed
  expect_in "$state/gh" "--repo ConcatenaLabs/smplx --signer-workflow ConcatenaLabs/smplx/.github/workflows/release.yml --bundle "
}

test_another_repository_is_verified_as_itself() {
  new_sandbox cosign
  publish_release other/fork.rs

  run_simplexup --repo other/fork.rs
  expect_status 0
  expect_installed
  expect_in "$state/cosign" '--certificate-identity-regexp ^https://github\.com/other/fork\.rs/\.github/workflows/release\.yml@refs/.+$'
}

test_an_installed_version_is_verified_again_and_not_trusted() {
  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0
  [ "$(requests ".tar.gz")" -eq 1 ] || fail "the archive was not downloaded once"

  # Intact, it is activated without another download.
  run_simplexup
  expect_status 0
  expect_output "already installed and verified"
  expect_output "done!"
  [ "$(requests ".tar.gz")" -eq 1 ] || fail "an installed and verified version was downloaded again"

  # Altered on disk, it is replaced by the release's own.
  echo "echo altered" >> "$home/.simplex/versions/$VERSION/simplex"
  run_simplexup
  expect_status 0
  expect_no_output "already installed and verified"
  [ "$(requests ".tar.gz")" -eq 2 ] || fail "an altered version was not downloaded again"
  expect_installed
}

### Downloads that fail.

test_a_404_for_the_attestation_fails_closed() {
  new_sandbox cosign
  publish_release
  rm "$release/$asset.attestation.txt"

  run_simplexup
  expect_status 1
  expect_output "no attestation found for this release"
  expect_output "refusing to install unverified binaries"
  expect_no_output "skipping SHA verification"
  expect_not_requested ".tar.gz"
  expect_nothing_installed
}

test_a_404_for_the_attestation_bundle_fails_closed() {
  new_sandbox cosign
  publish_release
  rm "$www/github.com/$REPO/attestations/$ATTESTATION_ID/download"

  run_simplexup
  expect_status 1
  expect_output "failed to download the attestation"
  expect_not_requested ".tar.gz"
  expect_nothing_installed
}

test_a_404_for_the_archive_fails_closed() {
  new_sandbox cosign
  publish_release
  rm "$release/$asset.tar.gz"

  run_simplexup
  expect_status 1
  expect_output "failed to download https://github.com/ConcatenaLabs/smplx/releases/download/$VERSION/$asset.tar.gz"
  expect_nothing_installed
}

test_a_404_for_the_archive_fails_closed_without_verification_too() {
  new_sandbox
  publish_release
  rm "$release/$asset.tar.gz"

  run_simplexup --insecure-skip-verify
  expect_status 1
  expect_output "failed to download"
  expect_nothing_installed
}

# A server that answers 200 with an error page: the page is not an attestation.
test_a_not_found_page_for_the_attestation_fails_closed() {
  new_sandbox cosign
  publish_release
  printf 'Not Found' > "$release/$asset.attestation.txt"

  run_simplexup
  expect_status 1
  expect_output "does not link to an attestation of ConcatenaLabs/smplx"
  expect_not_requested ".tar.gz"
  expect_nothing_installed
}

test_an_attestation_of_another_repository_fails_closed() {
  new_sandbox cosign
  publish_release
  printf 'https://github.com/someone/else/attestations/%s\n' "$ATTESTATION_ID" > "$release/$asset.attestation.txt"

  run_simplexup
  expect_status 1
  expect_output "does not link to an attestation of ConcatenaLabs/smplx"
  expect_not_requested "someone/else"
  expect_nothing_installed
}

test_an_attestation_that_names_no_binaries_fails_closed() {
  new_sandbox cosign
  publish_release
  echo '{"dsseEnvelope": {"payload": ""}}' > "$www/github.com/$REPO/attestations/$ATTESTATION_ID/download"

  run_simplexup
  expect_status 1
  expect_output "names no binaries"
  expect_nothing_installed
}

test_no_release_is_an_error() {
  new_sandbox cosign
  publish_simplexup

  run_simplexup
  expect_status 1
  expect_output "no release found in ConcatenaLabs/smplx"
  expect_nothing_installed
}

### Binaries that are not the attested ones.

test_a_tampered_binary_fails_closed() {
  new_sandbox cosign
  publish_release
  echo "echo tampered" >> "$payload/simplex"
  pack_archive

  run_simplexup
  expect_status 1
  expect_output "simplex hash verification failed"
  expect_output "one or more binaries failed verification: none of them was installed"
  expect_nothing_installed
}

test_a_tampered_binary_fails_closed_with_the_github_cli() {
  new_sandbox gh
  publish_release
  echo "echo tampered" >> "$payload/electrs"
  pack_archive

  run_simplexup
  expect_status 1
  expect_output "electrs hash verification failed"
  expect_nothing_installed
}

# Both files are attested ones, so a check of digests alone passes: each must be the binary
# attested under its own name.
test_a_binary_swapped_for_another_attested_one_fails_closed() {
  new_sandbox cosign
  publish_release
  mv "$payload/simplex" "$payload/swap"
  mv "$payload/elementsd" "$payload/simplex"
  mv "$payload/swap" "$payload/elementsd"
  pack_archive

  run_simplexup
  expect_status 1
  expect_output "simplex hash verification failed"
  expect_output "elementsd hash verification failed"
  expect_nothing_installed
}

test_a_binary_missing_from_the_archive_fails_closed() {
  new_sandbox cosign
  publish_release
  tar -C "$payload" -czf "$release/$asset.tar.gz" simplex elementsd electrs

  run_simplexup
  expect_status 1
  expect_nothing_installed
}

# The hashes match, but the attestation's signature does not hold: the hashes prove nothing.
test_an_attestation_whose_signature_does_not_hold_fails_closed() {
  local verifier

  for verifier in cosign gh; do
    new_sandbox "$verifier"
    publish_release
    touch "$state/reject-signature"

    run_simplexup
    expect_status 1
    expect_output "simplex attestation verification failed"
    expect_output "none of them was installed"
    expect_nothing_installed
  done
}

### No verifier.

test_no_verifier_fails_closed() {
  new_sandbox
  publish_release

  run_simplexup
  expect_status 1
  expect_output "cannot verify the release: neither 'cosign' nor a GitHub CLI with 'gh attestation verify' is installed"
  expect_output "--insecure-skip-verify"
  expect_not_requested ".attestation.txt"
  expect_not_requested ".tar.gz"
  expect_nothing_installed
}

test_a_github_cli_without_attestations_is_no_verifier() {
  new_sandbox gh
  touch "$state/gh-without-attestations"
  publish_release

  run_simplexup
  expect_status 1
  expect_output "cannot verify the release"
  expect_not_requested ".tar.gz"
  expect_nothing_installed
}

test_insecure_skip_verify_installs_without_a_verifier() {
  new_sandbox
  publish_release

  run_simplexup --insecure-skip-verify
  expect_status 0
  expect_output "--insecure-skip-verify is set"
  expect_output "WITHOUT verifying"
  expect_not_requested ".attestation.txt"
  expect_installed
}

# The old name of the flag said nothing of what it skipped: it is refused, and skips nothing.
test_force_does_not_skip_verification() {
  local flag

  for flag in --force -f; do
    new_sandbox
    publish_release

    run_simplexup "$flag"
    expect_status 1
    expect_output "--force no longer skips verification"
    expect_not_requested ".tar.gz"
    expect_nothing_installed
  done
}

test_a_repository_that_is_not_one_is_refused() {
  local repo

  for repo in "ConcatenaLabs" "a/b/c" "a/b?x=" "../etc" "a/.." "a/." 'a/b.*' "a.b/c"; do
    new_sandbox cosign
    publish_simplexup

    run_simplexup --repo "$repo"
    expect_status 1
    expect_output "invalid repository"
    expect_not_requested "releases"
  done
}

test_a_version_that_is_not_one_is_refused() {
  local version

  for version in ".." "../v1" "v1/../.." "-v1" "v1 x"; do
    new_sandbox cosign
    publish_release

    run_simplexup --install "$version"
    expect_status 1
    expect_output "invalid version"
    expect_not_requested ".tar.gz"
    expect_nothing_installed
  done
}

### A version that is installed, activated with `--use`.

test_use_activates_a_version_that_verifies() {
  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0

  # Nothing of it is active, so what is active afterwards is what `--use` activated.
  rm -f "$home/.simplex/bin/simplex" "$home/.simplex/bin/elementsd" "$home/.simplex/bin/electrs" "$home/.simplex/bin/smplx-nextest"
  : > "$state/cosign"

  run "$simplexup" --use "$VERSION" --platform linux --arch x86_64
  expect_status 0
  expect_installed
  expect_output "simplex verified"
  expect_output "elementsd verified"
  expect_output "electrs verified"
  expect_output "smplx-nextest verified"
  expect_output "- simplex 9.9.9"

  # Every binary of the version was verified against the release's attestation, and nothing was
  # downloaded again for it.
  [ "$(wc -l < "$state/cosign")" -eq "${#BINS[@]}" ] || fail "cosign did not verify each binary of the version once"
  expect_in "$state/cosign" '--certificate-identity-regexp ^https://github\.com/ConcatenaLabs/smplx/\.github/workflows/release\.yml@refs/.+$'
  [ "$(requests ".attestation.txt")" -eq 2 ] || fail "the attestation was not fetched to activate the version"
  [ "$(requests ".tar.gz")" -eq 1 ] || fail "a version that verifies was downloaded again"

  # The version may be named without its `v`.
  run_simplexup --use "${VERSION#v}"
  expect_status 0
  expect_installed
}

# `--use` once activated a version while the options were still being read: with the binaries of
# no version resolved it copied `simplex` alone, and verified nothing.
test_use_switches_between_releases_with_different_binaries() {
  new_sandbox cosign
  install_both_releases

  # The old release has no `smplx-nextest`: the new one's is not left active beside its binaries.
  : > "$state/cosign"
  run_simplexup --use "v0.0.5"
  expect_status 0
  the_old_release
  expect_installed
  expect_output "- simplex 0.0.5"
  expect_no_output "smplx-nextest"
  [ "$(wc -l < "$state/cosign")" -eq 3 ] || fail "cosign did not verify the old release's three binaries"
  expect_requested "https://github.com/ConcatenaLabs/smplx/releases/download/v0.0.5/simplex-v0.0.5-linux-x86_64.attestation.txt"

  : > "$state/cosign"
  run_simplexup --use "v9.9.9"
  expect_status 0
  the_new_release
  expect_installed
  expect_output "- simplex 9.9.9"
  expect_output "smplx-nextest verified"
  [ "$(wc -l < "$state/cosign")" -eq 4 ] || fail "cosign did not verify the new release's four binaries"

  # Both versions are still installed whole.
  the_old_release
  expect_version_installed
  the_new_release
  expect_version_installed
  [ "$(requests ".tar.gz")" -eq 2 ] || fail "switching versions downloaded one again"
}

test_use_refuses_a_version_altered_on_disk() {
  local verifier altered

  for verifier in cosign gh; do
    for altered in simplex electrs; do
      new_sandbox "$verifier"
      install_both_releases

      echo "echo altered" >> "$home/.simplex/versions/v0.0.5/$altered"

      run_simplexup --use "v0.0.5"
      expect_status 1
      expect_output "$altered hash verification failed"
      expect_output "version v0.0.5 does not verify against its release's attestation: it was not activated"

      # The new release's binaries are all still the active ones.
      the_new_release
      expect_active
      expect_no_leftovers
    done
  done
}

# Both files are attested ones of the release: each must be the one attested under its name.
test_use_refuses_a_version_whose_binaries_are_swapped() {
  new_sandbox cosign
  install_both_releases

  mv "$home/.simplex/versions/v0.0.5/elementsd" "$home/.simplex/versions/v0.0.5/swap"
  mv "$home/.simplex/versions/v0.0.5/electrs" "$home/.simplex/versions/v0.0.5/elementsd"
  mv "$home/.simplex/versions/v0.0.5/swap" "$home/.simplex/versions/v0.0.5/electrs"

  run_simplexup --use "v0.0.5"
  expect_status 1
  expect_output "elementsd hash verification failed"
  expect_output "electrs hash verification failed"
  expect_output "it was not activated"
  the_new_release
  expect_active
}

test_use_refuses_a_version_whose_signature_does_not_hold() {
  new_sandbox cosign
  install_both_releases
  touch "$state/reject-signature"

  run_simplexup --use "v0.0.5"
  expect_status 1
  expect_output "simplex attestation verification failed"
  expect_output "it was not activated"
  the_new_release
  expect_active
}

test_use_refuses_a_version_that_is_not_whole() {
  new_sandbox cosign
  install_both_releases

  rm "$home/.simplex/versions/v0.0.5/electrs"

  run_simplexup --use "v0.0.5"
  expect_status 1
  expect_output "version v0.0.5 is not wholly installed: it was not activated"
  the_new_release
  expect_active
  expect_no_leftovers

  # Not verifying is no leave to activate half a version.
  run_simplexup --use "v0.0.5" --insecure-skip-verify
  expect_status 1
  expect_output "version v0.0.5 is not wholly installed: it was not activated"
  expect_active
}

# A version installed with --insecure-skip-verify was never verified. `--use` does not take its
# being there for its being verified, and says so unless told not to verify either.
test_use_refuses_a_version_that_cannot_be_verified() {
  new_sandbox
  publish_release
  echo "echo not what was attested" >> "$payload/elementsd"
  pack_archive

  run_simplexup --insecure-skip-verify
  expect_status 0
  expect_installed

  clear_active() {
    rm -f "$home/.simplex/bin/simplex" "$home/.simplex/bin/elementsd" "$home/.simplex/bin/electrs" "$home/.simplex/bin/smplx-nextest"
  }

  # With nothing to verify it with.
  clear_active
  run_simplexup --use "$VERSION"
  expect_status 1
  expect_output "cannot verify the release: neither 'cosign' nor a GitHub CLI with 'gh attestation verify' is installed"
  expect_nothing_active
  expect_no_leftovers

  # With a verifier: one of its binaries is not the attested one.
  ln -s "$here/stubs/cosign" "$bin/cosign"
  run_simplexup --use "$VERSION"
  expect_status 1
  expect_output "elementsd hash verification failed"
  expect_output "it was not activated"
  expect_output "--insecure-skip-verify"
  expect_nothing_active
  expect_no_leftovers

  # With a release that has no attestation.
  rm "$release/$asset.attestation.txt"
  run_simplexup --use "$VERSION"
  expect_status 1
  expect_output "no attestation found for this release"
  expect_nothing_active
  expect_no_leftovers

  # Told not to verify, wherever on the command line, it activates what is there, and says what
  # it did not do.
  : > "$state/cosign"
  : > "$state/urls"
  run_simplexup --use "$VERSION" --insecure-skip-verify
  expect_status 0
  expect_output "--insecure-skip-verify is set"
  expect_output "WITHOUT verifying"
  expect_active
  expect_no_leftovers
  [ ! -s "$state/cosign" ] || fail "the verifier was run under --insecure-skip-verify"
  [ ! -s "$state/urls" ] || fail "something was fetched under --insecure-skip-verify"
}

# The repository is read from the whole command line before a version is activated, and the
# version is verified as that repository's.
test_use_verifies_a_version_as_the_repository_named() {
  new_sandbox cosign
  publish_release other/fork.rs

  run_simplexup --repo other/fork.rs
  expect_status 0
  : > "$state/cosign"

  run_simplexup --use "$VERSION" --repo other/fork.rs
  expect_status 0
  expect_installed
  expect_in "$state/cosign" '--certificate-identity-regexp ^https://github\.com/other/fork\.rs/\.github/workflows/release\.yml@refs/.+$'

  # It is no release of this repository, and is not activated as one.
  rm -f "$home/.simplex/bin/simplex"
  run_simplexup --use "$VERSION"
  expect_status 1
  expect_output "no attestation found for this release"
  [ ! -e "$home/.simplex/bin/simplex" ] || fail "the version was activated as a release of this repository"
}

test_use_refuses_what_is_not_an_installed_version() {
  local version

  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0

  run_simplexup --use "v1.2.3"
  expect_status 1
  expect_output "version v1.2.3 not installed"
  expect_installed

  for version in ".." "../$VERSION" "$VERSION/../$VERSION" "-v1"; do
    run_simplexup --use "$version"
    expect_status 1
    expect_output "invalid version"
    expect_installed
  done

  run_simplexup --use
  expect_status 1
  expect_output "no version provided"
}

### An install that fails on the way.

# The new release does not verify: the old one stays installed and active, whole.
test_a_release_that_fails_verification_leaves_the_installation_that_worked() {
  new_sandbox cosign
  the_old_release
  publish_release

  run_simplexup
  expect_status 0
  expect_installed

  the_new_release
  publish_release
  echo "echo tampered" >> "$payload/smplx-nextest"
  pack_archive

  run_simplexup
  expect_status 1
  expect_output "smplx-nextest hash verification failed"
  expect_output "none of them was installed"
  [ ! -e "$home/.simplex/versions/v9.9.9" ] || fail "the release that failed verification was installed"

  the_old_release
  expect_installed
  [ "$(find "$home/.simplex/versions" -mindepth 1 -maxdepth 1 | wc -l)" -eq 1 ] || fail "more than the old version is installed"
}

# Everything is staged inside `.simplex`, on the filesystem of the places it is installed in,
# and not in the system's temporary directory, from where a move is a copy: what is downloaded,
# and the binaries as they are verified.
test_everything_is_staged_inside_the_simplex_directory() {
  local line

  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0
  expect_installed

  [ "$(grep -cF -- " -o $home/.simplex/staging." "$state/curl")" -eq 3 ] \
    || fail "the attestation file, the attestation and the archive were not all downloaded into a staging directory"

  if grep -F -- " -o " "$state/curl" | grep -vF -- " -o $home/.simplex/staging."; then
    fail "something was downloaded outside a staging directory in .simplex"
  fi

  # The bundle each binary is verified with, and the binary, which is the last argument.
  while IFS= read -r line; do
    [[ "$line" == *"--bundle $home/.simplex/staging."* ]] || fail "the attestation was not staged in .simplex: $line"
    [[ "${line##* }" == "$home/.simplex/staging."*"/version/"* ]] || fail "a binary was not staged in .simplex: $line"
  done < "$state/cosign"
}

# No room for the copies that are activated: nothing is put in place.
test_a_failure_before_anything_is_in_place_installs_nothing() {
  new_sandbox cosign
  the_old_release
  publish_release

  run_simplexup
  expect_status 0

  the_new_release
  publish_release
  break_tool cp "*/version/electrs */activation/electrs"

  run_simplexup
  expect_status 1
  expect_broken cp
  expect_output "none of them was installed"
  [ ! -e "$home/.simplex/versions/v9.9.9" ] || fail "a version was installed by an install that failed"

  the_old_release
  expect_installed
}

# The third of four renames fails, after two binaries of the new release have taken the place
# of the old one's: the old release's are all put back, and the new one's fourth is not added.
test_a_failure_while_activating_puts_the_active_binaries_back() {
  new_sandbox cosign
  the_old_release
  publish_release

  run_simplexup
  expect_status 0

  the_new_release
  publish_release
  break_tool mv "*/activation/electrs */bin/electrs"

  run_simplexup
  expect_status 1
  expect_broken mv
  expect_output "the activation failed: the binaries that were active before are back in place"
  expect_no_output "done!"

  the_old_release
  expect_installed

  # The new version is installed whole, though not active, and is activated when asked again.
  the_new_release
  expect_version_installed

  run_simplexup
  expect_status 0
  expect_output "already installed and verified"
  expect_installed
  [ "$(requests "v9.9.9/$asset.tar.gz")" -eq 1 ] || fail "the new release was downloaded again"
}

# The same, for `--use`.
test_a_failure_while_switching_versions_puts_the_active_binaries_back() {
  new_sandbox cosign
  install_both_releases
  break_tool mv "*/activation/elementsd */bin/elementsd"

  run_simplexup --use "v0.0.5"
  expect_status 1
  expect_broken mv
  expect_output "the binaries that were active before are back in place"

  the_new_release
  expect_installed

  run_simplexup --use "v0.0.5"
  expect_status 0
  the_old_release
  expect_installed
}

# A version already installed is replaced whole or not at all: here the rename that puts the new
# directory in place fails, after the old one was moved aside.
test_a_failure_while_replacing_a_version_puts_it_back() {
  new_sandbox cosign
  publish_release

  run_simplexup
  expect_status 0

  # Altered, so that it is installed again.
  echo "echo altered" >> "$home/.simplex/versions/$VERSION/simplex"
  cp -R "$home/.simplex/versions/$VERSION" "$sb/altered"
  break_tool mv "*/staging.*/version */versions/$VERSION"

  run_simplexup
  expect_status 1
  expect_broken mv

  # The directory is the one that was there, with every binary it had, and the active binaries
  # are untouched.
  diff -r "$sb/altered" "$home/.simplex/versions/$VERSION" > /dev/null || fail "the version that was installed was not put back whole"
  expect_active
  expect_no_leftovers

  run_simplexup
  expect_status 0
  expect_installed
}

### A build from a commit.

# `simplex` built from a commit used to be moved into the version's directory before the
# release's other binaries were downloaded or verified, so a failure left the directory with the
# new `simplex` beside the old binaries, where `--use` would activate the mixture.
test_a_commit_build_is_installed_with_the_release_binaries_or_not_at_all() {
  local b

  new_sandbox cosign git cargo
  publish_release
  cp -R "$payload" "$sb/published"

  run_simplexup
  expect_status 0
  expect_installed

  # The release's binaries do not verify.
  echo "echo tampered" >> "$payload/electrs"
  pack_archive

  run_simplexup --commit abc123
  expect_status 1
  expect_output "electrs hash verification failed"
  expect_output "none of them was installed"
  [ ! -e "$state/cargo" ] || fail "simplex was built though the release's binaries did not verify"

  # The build fails.
  cp "$sb/published/electrs" "$payload/electrs"
  pack_archive
  touch "$state/cargo-fails"

  run_simplexup --commit abc123
  expect_status 1
  expect_in "$state/cargo" "build --release"

  # Either way the version and the active binaries are the release's, as they were.
  expect_installed
  rm "$state/cargo-fails"

  # The build is installed with the release's other binaries, verified in the same run.
  : > "$state/cosign"
  run_simplexup --commit abc123
  expect_status 0
  expect_output "Successfully compiled simplex from commit: abc123"
  expect_output "- simplex built from a commit"
  expect_in "$state/git" "clone --revision=abc123 --depth=1 https://github.com/ConcatenaLabs/smplx $home/.simplex/staging."
  [ "$(wc -l < "$state/cosign")" -eq 3 ] || fail "cosign did not verify the release's three other binaries"

  for b in elementsd electrs smplx-nextest; do
    cmp -s "$payload/$b" "$home/.simplex/versions/$VERSION/$b" || fail "$b is not installed as published"
    cmp -s "$payload/$b" "$home/.simplex/bin/$b" || fail "$b is not active as published"
  done

  expect_in "$home/.simplex/versions/$VERSION/simplex" "built from a commit"
  expect_in "$home/.simplex/bin/simplex" "built from a commit"
  expect_no_leftovers

  # A build is no binary of the release: `--use` says so, and activates it only unverified.
  run_simplexup --use "$VERSION"
  expect_status 1
  expect_output "simplex hash verification failed"
  expect_output "it was not activated"

  run_simplexup --use "$VERSION" --insecure-skip-verify
  expect_status 0
  expect_in "$home/.simplex/bin/simplex" "built from a commit"
}

### How curl is run.

# The stand-in for curl drops the options that make it refuse the plain HTTP of the fixture
# server, so that they are passed at all is checked here: by every download simplexup makes.
test_simplexup_downloads_over_https_only_and_fails_on_an_http_error() {
  new_sandbox cosign
  the_old_release
  publish_release
  the_new_release
  publish_release

  # A version that is not the latest: its page is asked for too.
  run_simplexup --install "v0.0.5"
  expect_status 0

  expect_in "$state/curl" "https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup"
  expect_in "$state/curl" "https://api.github.com/repos/ConcatenaLabs/smplx/releases/latest"
  expect_in "$state/curl" "-I https://github.com/ConcatenaLabs/smplx/releases/tag/v0.0.5"
  expect_in "$state/curl" "https://github.com/ConcatenaLabs/smplx/releases/download/v0.0.5/simplex-v0.0.5-linux-x86_64.attestation.txt"
  expect_in "$state/curl" "https://github.com/ConcatenaLabs/smplx/attestations/4141/download"
  expect_in "$state/curl" "https://github.com/ConcatenaLabs/smplx/releases/download/v0.0.5/simplex-v0.0.5-linux-x86_64.tar.gz"
  expect_safe_transport 6

  : > "$state/curl"
  run_simplexup --use "v0.0.5"
  expect_status 0
  expect_safe_transport 2

  : > "$state/curl"
  mkdir -p "$home/.simplex/bin"
  run "$simplexup" --update
  expect_status 0
  expect_safe_transport 1

  # Every option is passed as written in the script: the first invocation, whole.
  : > "$state/curl"
  run_simplexup --use "v0.0.5"
  expect_status 0
  [[ "$(head -n1 "$state/curl")" == "--proto =https --tlsv1.2 -fsSL -o "*" https://github.com/"* ]] \
    || fail "curl was not run as expected: $(head -n1 "$state/curl")"
}

test_install_downloads_over_https_only_and_fails_on_an_http_error() {
  new_sandbox
  publish_simplexup

  run "$install_script"
  expect_status 0
  expect_safe_transport 1
  [ "$(wc -l < "$state/curl")" -eq 1 ] || fail "the install script ran curl more than once"
  [[ "$(cat "$state/curl")" == "--proto =https --tlsv1.2 -fsSL https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup -o "* ]] \
    || fail "curl was not run as expected: $(cat "$state/curl")"
}

### Updating simplexup.

# Publishes a simplexup of a later version than the one under test.
publish_newer_simplexup() {
  publish_simplexup
  sed 's/^SIMPLEXUP_INSTALLER_VERSION=.*/SIMPLEXUP_INSTALLER_VERSION="99.0.0"/' "$simplexup" \
    > "$www/raw.githubusercontent.com/$REPO/master/simplexup/simplexup"
}

test_update_puts_the_new_simplexup_in_place_whole() {
  new_sandbox
  publish_newer_simplexup
  mkdir -p "$home/.simplex/bin"
  echo "the simplexup in place" > "$home/.simplex/bin/simplexup"

  run "$simplexup" --update
  expect_status 0
  expect_output "successfully updated simplexup"
  cmp -s "$www/raw.githubusercontent.com/$REPO/master/simplexup/simplexup" "$home/.simplex/bin/simplexup" \
    || fail "simplexup was not updated to the one published"
  [ -x "$home/.simplex/bin/simplexup" ] || fail "simplexup is not executable"
  expect_no_leftovers

  # It was downloaded beside its place, from where taking it is one rename.
  expect_in "$state/curl" "-o $home/.simplex/bin/simplexup."
}

test_update_leaves_the_simplexup_in_place_when_it_fails() {
  new_sandbox
  mkdir -p "$home/.simplex/bin"
  echo "the simplexup in place" > "$home/.simplex/bin/simplexup"

  # Nothing is published: a 404.
  run "$simplexup" --update
  expect_status 1
  expect_output "failed to download"
  [ "$(cat "$home/.simplex/bin/simplexup")" = "the simplexup in place" ] || fail "the simplexup in place was overwritten"
  expect_no_leftovers

  # The rename into place fails.
  publish_newer_simplexup
  break_tool mv "*/bin/simplexup.* */bin/simplexup"

  run "$simplexup" --update
  expect_status 1
  expect_broken mv
  [ "$(cat "$home/.simplex/bin/simplexup")" = "the simplexup in place" ] || fail "the simplexup in place was overwritten"
  expect_no_leftovers
}

### The install script.

test_install_fetches_simplexup_from_this_repository() {
  new_sandbox
  publish_simplexup

  run "$install_script"
  expect_status 0
  expect_requested "https://raw.githubusercontent.com/ConcatenaLabs/smplx/master/simplexup/simplexup"
  [ "$(wc -l < "$state/urls")" -eq 1 ] || fail "the install script fetched more than simplexup"
  cmp -s "$simplexup" "$home/.simplex/bin/simplexup" || fail "simplexup was not installed as published"
  [ -x "$home/.simplex/bin/simplexup" ] || fail "simplexup is not executable"
}

test_install_fails_closed_on_a_404() {
  new_sandbox

  run "$install_script"
  expect_failure
  expect_output "failed to download"
  expect_nothing_installed
}

# A page served with 200 in place of the script is not installed as simplexup.
test_install_refuses_what_is_not_simplexup() {
  new_sandbox
  mkdir -p "$www/raw.githubusercontent.com/$REPO/master/simplexup"
  printf 'Not Found' > "$www/raw.githubusercontent.com/$REPO/master/simplexup/simplexup"

  run "$install_script"
  expect_failure
  expect_output "is not simplexup"
  expect_nothing_installed
}

test_install_leaves_the_simplexup_in_place_when_it_fails() {
  new_sandbox
  mkdir -p "$home/.simplex/bin"
  echo "the simplexup in place" > "$home/.simplex/bin/simplexup"

  run "$install_script"
  expect_failure
  [ "$(cat "$home/.simplex/bin/simplexup")" = "the simplexup in place" ] || fail "the simplexup in place was overwritten"
  [ "$(find "$home/.simplex/bin" -type f | wc -l)" -eq 1 ] || fail "a partial download was left behind"
}

main() {
  local tests=("$@")
  local failed=0
  local t

  if [ "${#tests[@]}" -eq 0 ]; then
    while read -r t; do
      tests+=("$t")
    done < <(declare -F | awk '{print $3}' | grep '^test_')
  fi

  start_server

  for t in "${tests[@]}"; do
    t="test_${t#test_}"

    if ! declare -F "$t" >/dev/null; then
      echo "no such test: ${t#test_}" >&2
      exit 2
    fi

    # A subshell of its own, so a failed expectation ends the test and not the run.
    set +e
    (
      set -e
      "$t"
    )
    local result=$?
    set -e

    if [ "$result" -eq 0 ]; then
      printf 'ok    %s\n' "${t#test_}"
    else
      printf 'FAIL  %s\n' "${t#test_}"
      failed=$((failed + 1))
    fi
  done

  printf '\n%d tests, %d failed\n' "${#tests[@]}" "$failed"

  [ "$failed" -eq 0 ]
}

main "$@"
