#!/bin/sh

set -e

DIR="$( cd -- "$(dirname "$0")" >/dev/null 2>&1 ; pwd -P )"
#DIR=`dirname $0`

echo "working dir: ${DIR}"

cd ${DIR}/..

cloc --exclude-dir=example,sample,test,target,qa \
  --fullpath --not-match-d='pki-admin-ui/(dist|node_modules|coverage|\.vite)' \
  --not-match-f='pki-admin-ui/(package-lock\.json|[^/]*\.tsbuildinfo|\.eslintcache)$' .
