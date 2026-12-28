#!/usr/bin/env bash

set -e

SCRIPT_DIR="$(cd -- "$(dirname "$0")" >/dev/null 2>&1 && pwd -P)"
. "$SCRIPT_DIR/../setup/install-common.sh"

TOMCAT_DIR=
parse_tomcat_target "$@"
require_no_conflicting_wars \
  ca "CA is running in $TOMCAT_DIR, please use other tomcat instance." \
  gw "Protocol gateway is running in $TOMCAT_DIR, please use other tomcat instance." \
  pki-admin "PKI Admin is running in $TOMCAT_DIR, please use other tomcat instance."
require_no_conflicting_paths \
  xipki/etc/ca "CA is running in $TOMCAT_DIR, please use other tomcat instance." \
  xipki/etc/gateway.json "Protocol gateway is running in $TOMCAT_DIR, please use other tomcat instance."

TOMCAT_MAJOR="$(resolve_tomcat_major)"
if [ "$TOMCAT_MAJOR" -lt 10 ]; then
  echo "Unsupported tomcat major version $TOMCAT_MAJOR"
  exit 1
fi

# In the tomcat of the OCSP responder: only the web application and its configuration are installed.
# server.xml, setenv.sh, the JDBC drivers and xipki/security are the ones of the OCSP responder.
WITH_OCSP=false
if [ -f "$TOMCAT_DIR/webapps/ocsp.war" ] || [ -e "$TOMCAT_DIR/xipki/etc/ocsp" ]; then
  WITH_OCSP=true
fi

create_backup_layout
if [ "$WITH_OCSP" = "true" ]; then
  cp -r "$TOMCAT_DIR/xipki" "$BACKUP_DIR"
else
  backup_common_tomcat_files
fi

if [ -f "$TOMCAT_DIR/webapps/mtclog.war" ]; then
  mv "$TOMCAT_DIR/webapps/mtclog.war" "$BACKUP_DIR/webapps"
fi
rm -rf "$TOMCAT_DIR/webapps/mtclog"

if [ "$WITH_OCSP" = "true" ]; then
  echo "install mtclog in the tomcat of the OCSP responder"
  cp "$SCRIPT_DIR/tomcat/webapps/mtclog.war" "$TOMCAT_DIR/webapps"
  mkdir -p "$TOMCAT_DIR/xipki/etc"
  cp -r "$SCRIPT_DIR/tomcat/xipki/etc/mtclog" "$TOMCAT_DIR/xipki/etc"
else
  copy_tomcat_tree
fi
