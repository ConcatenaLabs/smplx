#!/usr/bin/env bash
# Tests of simplexup and of its install script.
#
#   simplexup/tests/simplexup_test.sh [test name ...]
#
# Each test runs the real scripts in a sandbox: a home directory of its own, and a PATH that
# holds only the tools the scripts need. `curl` there is the real curl, sent to a local server
# that stands in for GitHub and holds a copy of a release, so an HTTP error is curl's own.
# `cosign` and `gh` there stand in for the real verifiers (see stubs/): a test puts one, the
# other or neither on the PATH.
#
# Needs bash, curl, jq, python3 and sha256sum or shasum.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
simplexup="$here/../simplexup"
install_script="$here/../install"

REPO="ConcatenaLabs/smplx"
VERSION="v9.9.9"
BINS=(simplex elementsd electrs smplx-nextest)
ATTESTATION_ID=4242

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
    ln -s "$here/stubs/$tool" "$bin/$tool"
  done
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
# archive, its attestation file and the attestation that file points at, and the answer to
# "which release is the latest".
publish_release() {
  local repo=${1:-$REPO}
  local b

  release="$www/github.com/$repo/releases/download/$VERSION"
  asset="simplex-$VERSION-linux-x86_64"

  mkdir -p "$release" "$www/github.com/$repo/attestations/$ATTESTATION_ID" "$www/api.github.com/repos/$repo/releases"

  for b in "${BINS[@]}"; do
    printf '#!/bin/sh\necho "%s %s"\n' "$b" "${VERSION#v}" > "$payload/$b"
    chmod +x "$payload/$b"
  done

  attestation_bundle > "$www/github.com/$repo/attestations/$ATTESTATION_ID/download"
  pack_archive
  printf 'https://github.com/%s/attestations/%s\n' "$repo" "$ATTESTATION_ID" > "$release/$asset.attestation.txt"
  printf '{"tag_name": "%s"}\n' "$VERSION" > "$www/api.github.com/repos/$repo/releases/latest"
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

# Every binary of the release is the one published, in the version's directory and active.
expect_installed() {
  local b

  for b in "${BINS[@]}"; do
    cmp -s "$payload/$b" "$home/.simplex/versions/$VERSION/$b" || fail "$b is not installed as published"
    cmp -s "$payload/$b" "$home/.simplex/bin/$b" || fail "$b is not active as published"
  done
}

# No binary was installed, nor left where a later `--use` would activate it.
expect_nothing_installed() {
  local left

  left=$(find "$home/.simplex/versions" "$home/.simplex/bin" -type f 2>/dev/null || true)

  [ -z "$left" ] || fail "binaries were installed: $left"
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
