#!/usr/bin/env bash

# Called by prepare.sh: copies the files in this folder to the given folder (x509 or c509).
# Files which are already there are not overwritten.

set -euo pipefail

target_dir="$(cd -- "$1" >/dev/null 2>&1 && pwd -P)"
cd -- "$(dirname "$0")"
echo "Copy $(pwd -P) to $target_dir"

find . -type f ! -name copy-shared.sh ! -name .DS_Store -print0 \
    | while IFS= read -r -d '' file; do
  if [ ! -e "$target_dir/$file" ]; then
    mkdir -p "$target_dir/$(dirname "$file")"
    cp -p "$file" "$target_dir/$file"
  fi
done

# prepare.sh copies the files only once: files changed or removed later must not be restored
touch "$target_dir/.shared-copied"
