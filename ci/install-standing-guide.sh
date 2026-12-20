#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/invoise-rj}"

echo "Installing standing engineering governance guide issue on ${REPO}..."
gh issue create \
  --repo "${REPO}" \
  --title "Standing Engineering Standards & 4-Layer Production Gate" \
  --body-file ci/standing-guide-issue.md

echo "Standing governance guide issue created."
