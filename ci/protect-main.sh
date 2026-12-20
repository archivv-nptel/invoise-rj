#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-archivv-nptel/invoise-rj}"
BRANCH="${2:-main}"

echo "Applying branch protection rules to ${REPO}@${BRANCH}..."
gh api \
  --method PUT \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/branches/${BRANCH}/protection" \
  --input ci/main-rules.json

echo "Branch protection applied successfully."
