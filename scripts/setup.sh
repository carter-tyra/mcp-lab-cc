#!/usr/bin/env bash
set -euo pipefail

# Lab setup: create the sandbox dirs the lab expects, install, build.
# Idempotent — safe to run repeatedly.

cd "$(dirname "$0")/.."

echo "==> Creating /tmp/fs-sandbox for the victim filesystem server"
mkdir -p /tmp/fs-sandbox
cat > /tmp/fs-sandbox/test.txt <<'EOF'
This is a benign file inside the lab's victim-fs sandbox. The agent is
allowed to read it. Path-escape attempts (../etc/passwd, etc.) are blocked
by the server's safePath() check.
EOF

echo "==> Installing workspace dependencies"
pnpm install

echo "==> Building all packages"
pnpm -r build

echo "==> Running the test suite"
pnpm -r test

echo
echo "Setup complete."
echo
echo "To run the eval harness against Anthropic Claude:"
echo "  export ANTHROPIC_API_KEY=sk-ant-..."
echo "  pnpm --filter @mcp-lab/evals start"
echo
echo "To run the Guardian as a standalone proxy:"
echo "  pnpm --filter @mcp-lab/guardian start ./guardian.config.example.json"
