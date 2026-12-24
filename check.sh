#!/usr/bin/env bash
# ==============================================================================
# Gitler - Validation & Build Workflow
# ==============================================================================
# Ensure cargo and rustup are in PATH for non-interactive shells:
export PATH="$HOME/.cargo/bin:$PATH"

# Exit immediately if any command fails:
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./check.sh [fast|bench|full]

Commands:
  fast   Run cargo fmt --check, clippy, and tests
  bench  Run cargo bench --bench transfer --locked
  full   Run fast checks, debug/release builds, --help smoke test, installer
         checks, optional shellcheck, and git diff --check (default)
EOF
}

run_fast() {
    echo "=================================================="
    echo " [1/3] Checking Code Formatting (cargo fmt)"
    echo "=================================================="
    cargo fmt --check
    echo "✓ Formatting check passed."
    echo ""

    echo "=================================================="
    echo " [2/3] Running Clippy Lints (cargo clippy)"
    echo "=================================================="
    cargo clippy --all-targets --all-features --locked -- -D warnings
    echo "✓ Clippy lints passed."
    echo ""

    echo "=================================================="
    echo " [3/3] Running Test Suite (cargo test)"
    echo "=================================================="
    cargo test --all-features --locked
    echo "✓ All tests passed."
    echo ""
}

run_bench() {
    echo "=================================================="
    echo " Running Transfer Benchmark (cargo bench)"
    echo "=================================================="
    cargo bench --bench transfer --locked
    echo "✓ Benchmark completed."
}

run_full() {
    run_fast

    echo "=================================================="
    echo " Building Debug Executable (cargo build)"
    echo "=================================================="
    cargo build --all-features --locked
    echo "✓ Debug build successful."
    echo ""

    echo "=================================================="
    echo " Building Release Executable (cargo build --release)"
    echo "=================================================="
    cargo build --release --all-features --locked
    echo "✓ Release build successful."
    echo ""

    echo "=================================================="
    echo " Testing Release Binary (--help)"
    echo "=================================================="
    if [ -f "./target/release/gitler.exe" ]; then
        ./target/release/gitler.exe --help
    elif [ -f "./target/release/gitler" ]; then
        ./target/release/gitler --help
    else
        echo "Missing built gitler binary." >&2
        exit 1
    fi
    echo ""

    echo "=================================================="
    echo " Validating Installers and Scripts"
    echo "=================================================="
    sh -n install.sh
    bash tests/installers/test-manifests.sh
    bash tests/installers/test-install-sh.sh
    if command -v shellcheck >/dev/null 2>&1; then
        shellcheck install.sh scripts/release/*.sh tests/installers/*.sh
    else
        echo "Note: shellcheck not installed; skipping shellcheck."
    fi
    git diff --check
    echo "✓ Installer and whitespace checks passed."
    echo ""

    echo "=================================================="
    echo " Full validation completed successfully."
    echo "=================================================="
}

mode="${1:-full}"
if [ "$#" -gt 1 ]; then
    usage >&2
    exit 2
fi

case "$mode" in
    fast) run_fast ;;
    bench) run_bench ;;
    full) run_full ;;
    -h|--help) usage ;;
    *)
        echo "Unknown command: $mode" >&2
        usage >&2
        exit 2
        ;;
esac
