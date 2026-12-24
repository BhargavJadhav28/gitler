#!/usr/bin/env bash
set -euo pipefail

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
temp_dir=$(mktemp -d "${TMPDIR:-/tmp}/gitler-install-test.XXXXXX")
trap 'rm -rf "$temp_dir"' EXIT HUP INT TERM

fixture_dir=$temp_dir/fixture
mock_bin=$temp_dir/mock-bin
install_dir="$temp_dir/install with spaces and 'quote'"
home_dir="$temp_dir/home"
mkdir -p "$fixture_dir" "$mock_bin" "$home_dir"

cat > "$mock_bin/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -m) printf '%s\n' x86_64 ;;
    *) printf '%s\n' Linux ;;
esac
EOF

cat > "$mock_bin/curl" <<'EOF'
#!/bin/sh
set -eu
output=''
url=''
write_status=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o|--connect-timeout|--max-time|--retry|--retry-delay)
            if [ "$#" -lt 2 ]; then exit 2; fi
            if [ "$1" = '-o' ]; then output=$2; fi
            shift 2
            ;;
        -w)
            if [ "$#" -lt 2 ]; then exit 2; fi
            write_status=1
            shift 2
            ;;
        --proto|--proto-redir)
            shift 2
            ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
[ -n "$output" ] || exit 2
if [ -n "${MOCK_CURL_LOG:-}" ]; then
    printf '%s\n' "$url" >> "$MOCK_CURL_LOG"
fi
status=200
case "$url" in
    *releases/latest)
        cp "$FIXTURE_DIR/${MOCK_RELEASE_FILE:-release.json}" "$output"
        ;;
    *releases/tags/v0.1.0)
        if [ -n "${MOCK_API_STATUS:-}" ]; then
            status=$MOCK_API_STATUS
            printf '{"message":"API rate limit exceeded"}\n' > "$output"
        else
            cp "$FIXTURE_DIR/${MOCK_RELEASE_FILE:-release.json}" "$output"
        fi
        ;;
    *releases/tags/v0.2.0)
        if [ -n "${MOCK_API_STATUS:-}" ]; then
            status=$MOCK_API_STATUS
            printf '{"message":"API rate limit exceeded"}\n' > "$output"
        else
            cp "$FIXTURE_DIR/${MOCK_RELEASE_FILE:-release-0.2.0.json}" "$output"
        fi
        ;;
    *releases/download/v0.1.0/SHA256SUMS)
        cp "$FIXTURE_DIR/SHA256SUMS" "$output"
        ;;
    *releases/download/v0.2.0/SHA256SUMS)
        cp "$FIXTURE_DIR/SHA256SUMS-0.2.0" "$output"
        ;;
    *gitler-v0.1.0-linux-x86_64-gnu)
        cp "$FIXTURE_DIR/gitler-v0.1.0-linux-x86_64-gnu" "$output"
        if [ "${MOCK_CORRUPT_BINARY:-0}" = '1' ]; then
            printf 'corrupted\n' >> "$output"
        fi
        ;;
    *gitler-v0.2.0-linux-x86_64-gnu)
        cp "$FIXTURE_DIR/gitler-v0.2.0-linux-x86_64-gnu" "$output"
        if [ "${MOCK_CORRUPT_BINARY:-0}" = '1' ]; then
            printf 'corrupted\n' >> "$output"
        fi
        ;;
    *) exit 22 ;;
esac
if [ "$write_status" -eq 1 ]; then
    printf '%s' "$status"
fi
EOF

cat > "$fixture_dir/gitler-v0.1.0-linux-x86_64-gnu" <<'EOF'
#!/bin/sh
case "${1:-}" in
    --version) printf '%s\n' 'gitler 0.1.0' ;;
    --help) printf '%s\n' 'fixture help' ;;
    *) exit 0 ;;
esac
EOF
cat > "$fixture_dir/gitler-v0.2.0-linux-x86_64-gnu" <<'EOF'
#!/bin/sh
case "${1:-}" in
    --version) printf '%s\n' 'gitler 0.2.0' ;;
    --help) printf '%s\n' 'fixture help 0.2.0' ;;
    *) exit 0 ;;
esac
EOF
chmod 755 "$fixture_dir/gitler-v0.1.0-linux-x86_64-gnu" "$fixture_dir/gitler-v0.2.0-linux-x86_64-gnu" "$mock_bin/uname" "$mock_bin/curl"
printf '#!/bin/sh\nprintf install\n' > "$fixture_dir/install.sh"
printf 'Write-Output install\n' > "$fixture_dir/install.ps1"

write_manifest() {
    local ver=$1
    local out=$2
    (
        cd "$fixture_dir"
        for name in \
            "gitler-v${ver}-linux-x86_64-gnu" \
            "gitler-v${ver}-macos-aarch64" \
            "gitler-v${ver}-macos-x86_64" \
            "gitler-v${ver}-windows-x86_64.exe" \
            install.ps1 \
            install.sh; do
            if [ ! -f "$name" ]; then
                printf 'fixture-only\n' > "$name"
            fi
            hash=$(sha256sum "$name" | awk '{ print $1 }')
            printf '%s  %s\n' "$hash" "$name"
        done
    ) | LC_ALL=C sort -k2,2 > "$out"
}

write_manifest 0.1.0 "$fixture_dir/SHA256SUMS"
write_manifest 0.2.0 "$fixture_dir/SHA256SUMS-0.2.0"

cat > "$fixture_dir/release.json" <<'EOF'
{"tag_name":"v0.1.0","draft":false,"prerelease":false,"assets":[{"name":"gitler-v0.1.0-windows-x86_64.exe"},{"name":"gitler-v0.1.0-macos-x86_64"},{"name":"gitler-v0.1.0-macos-aarch64"},{"name":"gitler-v0.1.0-linux-x86_64-gnu"},{"name":"install.sh"},{"name":"install.ps1"},{"name":"SHA256SUMS"}]}
EOF
cat > "$fixture_dir/release-0.2.0.json" <<'EOF'
{"tag_name":"v0.2.0","draft":false,"prerelease":false,"assets":[{"name":"gitler-v0.2.0-windows-x86_64.exe"},{"name":"gitler-v0.2.0-macos-x86_64"},{"name":"gitler-v0.2.0-macos-aarch64"},{"name":"gitler-v0.2.0-linux-x86_64-gnu"},{"name":"install.sh"},{"name":"install.ps1"},{"name":"SHA256SUMS"}]}
EOF
sed 's/"draft":false/"draft":true/' "$fixture_dir/release.json" > "$fixture_dir/release-draft.json"

curl_log=$temp_dir/curl.log
: > "$curl_log"
PATH="$mock_bin:$PATH" HOME="$home_dir" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" MOCK_CURL_LOG="$curl_log" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$install_dir" >/dev/null

test -f "$install_dir/gitler"
test -f "$home_dir/.bashrc"
grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$home_dir/.bashrc"
bash -n "$home_dir/.bashrc"
test -f "$install_dir/.gitler-install-state"

# Idempotent reinstall skips binary download when version and hash match.
: > "$curl_log"
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" MOCK_CURL_LOG="$curl_log" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$install_dir" >/dev/null
grep -Fq 'SHA256SUMS' "$curl_log"
if grep -Fq 'gitler-v0.1.0-linux-x86_64-gnu' "$curl_log"; then
    printf 'idempotent reinstall unexpectedly re-downloaded binary\n' >&2
    exit 1
fi

printf '%s\n' '# changed managed file' >> "$install_dir/gitler"
if PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$install_dir" >/dev/null 2>&1; then
    printf 'same-version modified install unexpectedly succeeded\n' >&2
    exit 1
fi

PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --force --install-dir "$install_dir" >/dev/null

PATH="$mock_bin:$PATH" HOME="$home_dir" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --remove-path --install-dir "$install_dir" >/dev/null
if grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$home_dir/.bashrc"; then
    printf 'PATH marker was not removed\n' >&2
    exit 1
fi

PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$install_dir" >/dev/null

[ ! -e "$install_dir" ]

draft_install_dir="$temp_dir/draft-install"
if PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" MOCK_RELEASE_FILE=release-draft.json \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$draft_install_dir" >/dev/null 2>&1; then
    printf 'explicit draft release unexpectedly installed\n' >&2
    exit 1
fi
[ ! -e "$draft_install_dir" ]

latest_install_dir="$temp_dir/latest-install"
PATH="$mock_bin:$PATH" HOME="$home_dir" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --install-dir "$latest_install_dir" >/dev/null
test -f "$latest_install_dir/gitler"
PATH="$mock_bin:$PATH" HOME="$home_dir" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --remove-path --install-dir "$latest_install_dir" >/dev/null
[ ! -e "$latest_install_dir" ]

no_path_dir="$temp_dir/no-path-install"
no_path_home="$temp_dir/no-path-home"
mkdir -p "$no_path_home"
no_path_output=$(PATH="$mock_bin:$PATH" HOME="$no_path_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --no-modify-path --install-dir "$no_path_dir" 2>&1)
printf '%s\n' "$no_path_output" | grep -Fq 'For this terminal, run: export PATH='
[ ! -e "$no_path_home/.bashrc" ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$no_path_dir" >/dev/null

fallback_dir="$temp_dir/fallback-install"
fallback_home="$temp_dir/fallback-home"
mkdir -p "$fallback_home"
fallback_output=$(PATH="$mock_bin:$PATH" HOME="$fallback_home" SHELL=/bin/unknown FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --install-dir "$fallback_dir" 2>&1)
printf '%s\n' "$fallback_output" | grep -Fq 'Automatic PATH setup was not completed'
printf '%s\n' "$fallback_output" | grep -Fq 'For this terminal, run: export PATH='
[ ! -e "$fallback_home/.bashrc" ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$fallback_dir" >/dev/null

real_parent="$temp_dir/real-parent"
symlink_parent="$temp_dir/symlink-parent"
mkdir -p "$real_parent"
ln -s "$real_parent" "$symlink_parent"
if [ -L "$symlink_parent" ]; then
    symlink_install_dir="$symlink_parent/install"
    if PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
        "$repo_root/install.sh" --version v0.1.0 --install-dir "$symlink_install_dir" >/dev/null 2>&1; then
        printf 'symlinked parent install unexpectedly succeeded\n' >&2
        exit 1
    fi
    [ ! -e "$real_parent/install" ]
fi

# Downgrade refusal preserves newer version; --allow-downgrade permits it.
dg_dir="$temp_dir/downgrade-install"
dg_home="$temp_dir/downgrade-home"
mkdir -p "$dg_home"
PATH="$mock_bin:$PATH" HOME="$dg_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.2.0 --no-modify-path --install-dir "$dg_dir" >/dev/null
[ "$("$dg_dir/gitler" --version)" = 'gitler 0.2.0' ]
if PATH="$mock_bin:$PATH" HOME="$dg_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --no-modify-path --install-dir "$dg_dir" >/dev/null 2>&1; then
    printf 'downgrade without --allow-downgrade unexpectedly succeeded\n' >&2
    exit 1
fi
[ "$("$dg_dir/gitler" --version)" = 'gitler 0.2.0' ]
PATH="$mock_bin:$PATH" HOME="$dg_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --allow-downgrade --no-modify-path --install-dir "$dg_dir" >/dev/null
[ "$("$dg_dir/gitler" --version)" = 'gitler 0.1.0' ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$dg_dir" >/dev/null

# Bad SHA-256 hash rejection preserves existing binary intact.
bad_hash_dir="$temp_dir/bad-hash-install"
bad_hash_home="$temp_dir/bad-hash-home"
mkdir -p "$bad_hash_home"
PATH="$mock_bin:$PATH" HOME="$bad_hash_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --no-modify-path --install-dir "$bad_hash_dir" >/dev/null
orig_hash=$(sha256sum "$bad_hash_dir/gitler" | awk '{ print $1 }')
if PATH="$mock_bin:$PATH" HOME="$bad_hash_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" MOCK_CORRUPT_BINARY=1 \
    "$repo_root/install.sh" --version v0.2.0 --no-modify-path --install-dir "$bad_hash_dir" >/dev/null 2>&1; then
    printf 'corrupted binary upgrade unexpectedly succeeded\n' >&2
    exit 1
fi
[ "$(sha256sum "$bad_hash_dir/gitler" | awk '{ print $1 }')" = "$orig_hash" ]
[ "$("$bad_hash_dir/gitler" --version)" = 'gitler 0.1.0' ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$bad_hash_dir" >/dev/null

bad_fresh_dir="$temp_dir/bad-fresh-install"
if PATH="$mock_bin:$PATH" HOME="$bad_hash_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" MOCK_CORRUPT_BINARY=1 \
    "$repo_root/install.sh" --version v0.1.0 --no-modify-path --install-dir "$bad_fresh_dir" >/dev/null 2>&1; then
    printf 'corrupted fresh install unexpectedly succeeded\n' >&2
    exit 1
fi
[ ! -e "$bad_fresh_dir" ]

# --dry-run creates zero files, edits no PATH, and performs zero network calls.
dry_dir="$temp_dir/dry-run-install"
dry_home="$temp_dir/dry-run-home"
mkdir -p "$dry_home"
: > "$curl_log"
PATH="$mock_bin:$PATH" HOME="$dry_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" MOCK_CURL_LOG="$curl_log" \
    "$repo_root/install.sh" --dry-run --version v0.1.0 --install-dir "$dry_dir" >/dev/null
[ ! -e "$dry_dir" ]
[ ! -e "$dry_home/.bashrc" ]
[ ! -s "$curl_log" ]

# Profile lacking a trailing newline gets a newline before the PATH marker and removes cleanly.
no_nl_dir="$temp_dir/no-nl-install"
no_nl_home="$temp_dir/no-nl-home"
mkdir -p "$no_nl_home"
printf 'export FOO=1' > "$no_nl_home/.bashrc"
PATH="$mock_bin:$PATH" HOME="$no_nl_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$no_nl_dir" >/dev/null
bash -n "$no_nl_home/.bashrc"
[ "$(sed -n '1p' "$no_nl_home/.bashrc")" = 'export FOO=1' ]
[ "$(sed -n '2p' "$no_nl_home/.bashrc")" = '# >>> gitler installer PATH (do not edit) >>>' ]
PATH="$mock_bin:$PATH" HOME="$no_nl_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --remove-path --install-dir "$no_nl_dir" >/dev/null
bash -n "$no_nl_home/.bashrc"
if grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$no_nl_home/.bashrc"; then
    printf 'PATH marker was not removed from profile lacking trailing newline\n' >&2
    exit 1
fi
[ "$(cat "$no_nl_home/.bashrc")" = 'export FOO=1' ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$no_nl_dir" >/dev/null

# Best-effort PATH failure (symlinked .bashrc) exits 0 with fallback instructions;
# explicit --modify-path exits non-zero.
sym_rc_home="$temp_dir/sym-rc-home"
sym_rc_target="$temp_dir/real-bashrc"
sym_rc_dir="$temp_dir/sym-rc-install"
sym_rc_req_dir="$temp_dir/sym-rc-req-install"
mkdir -p "$sym_rc_home"
printf 'export EXISTING=1\n' > "$sym_rc_target"
ln -s "$sym_rc_target" "$sym_rc_home/.bashrc"
sym_output=$(PATH="$mock_bin:$PATH" HOME="$sym_rc_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$sym_rc_dir" 2>&1)
printf '%s\n' "$sym_output" | grep -Fq 'Automatic PATH setup was not completed'
printf '%s\n' "$sym_output" | grep -Fq 'For this terminal, run: export PATH='
test -f "$sym_rc_dir/gitler"
[ "$(cat "$sym_rc_target")" = 'export EXISTING=1' ]
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$sym_rc_dir" >/dev/null

if PATH="$mock_bin:$PATH" HOME="$sym_rc_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --modify-path --install-dir "$sym_rc_req_dir" >/dev/null 2>&1; then
    printf '--modify-path with symlinked .bashrc unexpectedly succeeded\n' >&2
    exit 1
fi
[ "$(cat "$sym_rc_target")" = 'export EXISTING=1' ]
if [ -e "$sym_rc_req_dir" ]; then
    PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
        "$repo_root/install.sh" --uninstall --install-dir "$sym_rc_req_dir" >/dev/null
fi

# zsh (~/.zshrc) install + --remove-path lifecycle.
zsh_dir="$temp_dir/zsh-install"
zsh_home="$temp_dir/zsh-home"
mkdir -p "$zsh_home"
PATH="$mock_bin:$PATH" HOME="$zsh_home" SHELL=/bin/zsh FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$zsh_dir" >/dev/null
test -f "$zsh_home/.zshrc"
grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$zsh_home/.zshrc"
PATH="$mock_bin:$PATH" HOME="$zsh_home" SHELL=/bin/zsh FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --remove-path --install-dir "$zsh_dir" >/dev/null
if grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$zsh_home/.zshrc"; then
    printf 'zsh PATH marker was not removed\n' >&2
    exit 1
fi
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$zsh_dir" >/dev/null
[ ! -e "$zsh_dir" ]

# fish (~/.config/fish/conf.d/gitler.fish) install + --remove-path lifecycle.
fish_dir="$temp_dir/fish-install"
fish_home="$temp_dir/fish-home"
fish_profile="$fish_home/.config/fish/conf.d/gitler.fish"
mkdir -p "$fish_home"
PATH="$mock_bin:$PATH" HOME="$fish_home" SHELL=/usr/bin/fish FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --version v0.1.0 --install-dir "$fish_dir" >/dev/null
test -f "$fish_profile"
grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$fish_profile"
grep -Fq 'fish_add_path --path --move' "$fish_profile"
PATH="$mock_bin:$PATH" HOME="$fish_home" SHELL=/usr/bin/fish FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --remove-path --install-dir "$fish_dir" >/dev/null
if grep -Fq '# >>> gitler installer PATH (do not edit) >>>' "$fish_profile"; then
    printf 'fish PATH marker was not removed\n' >&2
    exit 1
fi
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$fish_dir" >/dev/null
[ ! -e "$fish_dir" ]

# Rate-limit (HTTP 403 on /releases/tags/v0.1.0) falls back to direct release download URLs.
rl_dir="$temp_dir/rate-limit-install"
rl_home="$temp_dir/rate-limit-home"
mkdir -p "$rl_home"
: > "$curl_log"
rl_output=$(PATH="$mock_bin:$PATH" HOME="$rl_home" SHELL=/bin/bash FIXTURE_DIR="$fixture_dir" \
    MOCK_API_STATUS=403 MOCK_CURL_LOG="$curl_log" \
    "$repo_root/install.sh" --version v0.1.0 --no-modify-path --install-dir "$rl_dir" 2>&1)
printf '%s\n' "$rl_output" | grep -Fq 'HTTP 403'
test -f "$rl_dir/gitler"
[ "$("$rl_dir/gitler" --version)" = 'gitler 0.1.0' ]
grep -Fq 'releases/download/v0.1.0/SHA256SUMS' "$curl_log"
grep -Fq 'releases/download/v0.1.0/gitler-v0.1.0-linux-x86_64-gnu' "$curl_log"
PATH="$mock_bin:$PATH" FIXTURE_DIR="$fixture_dir" \
    "$repo_root/install.sh" --uninstall --install-dir "$rl_dir" >/dev/null

printf 'POSIX installer lifecycle fixtures passed.\n'
