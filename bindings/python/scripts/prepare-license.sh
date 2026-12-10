#!/usr/bin/env bash
# Copies the root LICENSE and THIRD_PARTY_NOTICES into the package directory so maturin ships them. Run before
# `maturin build`, `maturin develop` or `maturin sdist`; the copy is git-ignored.
set -euo pipefail
cd "$(dirname "$0")/.."
cp ../../LICENSE LICENSE
cp ../../THIRD_PARTY_NOTICES THIRD_PARTY_NOTICES
