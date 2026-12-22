#!/usr/bin/env bash
set -euo pipefail

version=$(cargo metadata --locked --no-deps --format-version 1 |
  jq -er '.packages[] | select(.name == "ExeViewer") | .version')
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::Expected a stable Cargo version (X.Y.Z)." >&2
  exit 1
fi
tag="v$version"
existing=$(git ls-remote --refs origin "refs/tags/$tag")
if [[ -n "$existing" ]]; then
  echo "::error::$tag already exists. Update Cargo.toml and Cargo.lock on dev." >&2
  exit 1
fi
echo "tag=$tag"
