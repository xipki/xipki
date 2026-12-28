#!/usr/bin/env bash

set -e

SCRIPT_DIR="$(cd -- "$(dirname "$0")" >/dev/null 2>&1 && pwd -P)"
. "$SCRIPT_DIR/../setup/install-common.sh"

TOMCAT_DIR=
parse_tomcat_target "$@"
require_no_conflicting_wars \
  ca "CA is running in $TOMCAT_DIR, please use other tomcat instance." \
  ocsp "OCSP responder is running in $TOMCAT_DIR, please use other tomcat instance." \
  gw "Protocol gateway is running in $TOMCAT_DIR, please use other tomcat instance."
require_no_conflicting_paths \
  xipki/etc/ca "CA is running in $TOMCAT_DIR, please use other tomcat instance." \
  xipki/etc/ocsp "OCSP responder is running in $TOMCAT_DIR, please use other tomcat instance." \
  xipki/etc/mtclog "mtclog is running in $TOMCAT_DIR, please use other tomcat instance." \
  xipki/etc/gateway.json "Protocol gateway is running in $TOMCAT_DIR, please use other tomcat instance."

TOMCAT_MAJOR="$(resolve_tomcat_major)"
if [ "$TOMCAT_MAJOR" -lt 10 ]; then
  echo "Unsupported tomcat major version $TOMCAT_MAJOR"
  exit 1
fi

create_backup_layout
backup_common_tomcat_files

if [ -f "$TOMCAT_DIR/webapps/pki-admin.war" ]; then
  mv "$TOMCAT_DIR/webapps/pki-admin.war" "$BACKUP_DIR/webapps"
fi
rm -rf "$TOMCAT_DIR/webapps/pki-admin"

# copies also webapps/pki-admin.war, lib (JDBC drivers), conf/server.xml and xipki
copy_tomcat_tree
