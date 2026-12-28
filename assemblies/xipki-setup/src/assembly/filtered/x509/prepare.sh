#!/usr/bin/env bash

set -e

# copy_key_material <target dir> <file>...
copy_key_material() {
  local target_dir="$1"
  shift
  mkdir -p "$target_dir"
  cp "$@" "$target_dir"
}

script_dir="$(cd -- "$(dirname "$0")" >/dev/null 2>&1 && pwd -P)"

# get the files common to X.509 and C509
if [ ! -f "$script_dir/.shared-copied" ]; then
  bash "$script_dir/../shared/copy-shared.sh" "$script_dir"
fi
jars_dir="$script_dir"/setup/jars

cd "$script_dir"
echo "change to folder: $(pwd)"

echo "Copy JDBC and crypto jars to xipki-mgmt-cli"

cp "$jars_dir"/jdbc/*.jar \
   "$jars_dir"/crypto/*   \
   xipki-mgmt-cli/lib/

echo "Replace Configuration and generate Key & Certificates"

java_exec="${JAVA_HOME:+$JAVA_HOME/bin/}java"

# Native access via the foreign function & memory API (restricted methods).
# Without --enable-native-access the JDK prints a warning. The option is only known since Java 17.
java_opts=""
java_major=$("$java_exec" -version 2>&1 | sed -n 's/.* version "\([0-9]*\)\.\{0,1\}\([0-9]*\).*/\1 \2/p' | head -n 1)
case "$java_major" in
  "1 "*) java_major=${java_major#1 } ;;
  *) java_major=${java_major%% *} ;;
esac
if [ -n "$java_major" ] && [ "$java_major" -ge 17 ] 2>/dev/null; then
  java_opts="--enable-native-access=ALL-UNNAMED"
fi

classpath="xipki-mgmt-cli/lib/*"

"$java_exec" $java_opts -cp "$classpath" org.xipki.util.misc.BatchReplace setup/conf.json

kc_dir="$script_dir"/setup/keycerts
"$java_exec" $java_opts -cp "$classpath" org.xipki.pkix.util.GenerateCerts setup/keycerts.json "$kc_dir"

echo "Copy xipki-mgmt-cli's folders lib to xipki-cli"
cp xipki-mgmt-cli/lib/* xipki-cli/lib

rm -f xipki-cli/lib/org.xipki.pki.ca-*-*.jar \
      xipki-cli/lib/org.xipki.pki.shell.xipki-mgmt-cli-*.jar \
      xipki-cli/lib/org.xipki.pki.shell.ca-mgmt-shell-*.jar \
      xipki-cli/lib/org.xipki.pki.shell.demo-shell-*.jar

echo "Prepare tomcat"

echo "1. Copy JDBC and bouncycastle jars to the tomcat's lib folder"

for component in xipki-ca xipki-ocsp xipki-mtclog xipki-gateway xipki-pki-admin; do
  mkdir -p "$script_dir/$component/tomcat/lib"
  cp "$jars_dir"/jdbc/*.jar "$script_dir/$component/tomcat/lib/"
  cp "$jars_dir"/crypto/org.bouncycastle.*.jar "$script_dir/$component/tomcat/lib/" 2>/dev/null \
    || true
done

echo "2. Add the crypto backend jars to war files"

rm -rf "$script_dir"/war-common

mkdir -p "$script_dir"/war-common/WEB-INF/lib

cp "$jars_dir"/crypto/*.jar \
   "$script_dir"/war-common/WEB-INF/lib

# the bouncycastle jars are in the tomcat's lib folder
rm -f "$script_dir"/war-common/WEB-INF/lib/org.bouncycastle.*.jar

cd "$script_dir"/war-common

for war in xipki-ca/tomcat/webapps/ca.war xipki-ocsp/tomcat/webapps/ocsp.war \
    xipki-mtclog/tomcat/webapps/mtclog.war \
    xipki-gateway/tomcat/webapps/ROOT.war xipki-pki-admin/tomcat/webapps/pki-admin.war; do
  zip -r "$script_dir/$war" .
done

cd "$script_dir"
rm -rf "$script_dir"/war-common

echo "Prepare key and certificates for internal communication"

ks_dir="$kc_dir/certstore"

echo "1. Copying generated keys to the XiPKI component xipki-ca"
copy_key_material "$script_dir/xipki-ca/tomcat/xipki/keycerts" \
  "$kc_dir"/ca-server/* \
  "$kc_dir"/ca-mgmt-client/*-cert.pem \
  "$ks_dir"/ca-client-certstore.p12

echo "2. Copying generated keys to the XiPKI component xipki-gateway"
copy_key_material "$script_dir/xipki-gateway/tomcat/xipki/keycerts" \
  "$kc_dir"/gateway-server/* \
  "$kc_dir"/ra-sdk-client/* \
  "$kc_dir"/cmp-client/*-cert.pem \
  "$kc_dir"/est-client/*-cert.pem \
  "$kc_dir"/rest-client/*-cert.pem \
  "$kc_dir"/ca-server/ca-server-cert.pem \
  "$ks_dir"/gateway-client-ca-certstore.p12 \
  "$kc_dir"/dh-pop/dh-pop.p12

echo "3. Copying generated keys to the XiPKI component xipki-cli"
copy_key_material "$script_dir/xipki-cli/xipki/keycerts" \
  "$kc_dir"/cmp-client/* \
  "$kc_dir"/est-client/* \
  "$kc_dir"/rest-client/* \
  "$kc_dir"/gateway-server/gateway-server-cert.pem \
  "$kc_dir"/dh-pop/dh-pop-certs.pem

echo "4. Copying generated keys to the XiPKI component xipki-mgmt-cli"
copy_key_material "$script_dir/xipki-mgmt-cli/xipki/keycerts" \
  "$kc_dir"/cmp-client/* \
  "$kc_dir"/est-client/* \
  "$kc_dir"/rest-client/* \
  "$kc_dir"/gateway-server/gateway-server-cert.pem \
  "$kc_dir"/dh-pop/dh-pop-certs.pem \
  "$kc_dir"/ra-sdk-client/ra-sdk-client-cert.pem \
  "$kc_dir"/ca-mgmt-client/*.p12 \
  "$kc_dir"/ca-mgmt-client/*-cert.pem \
  "$kc_dir"/ca-server/ca-server-cert.pem

echo "5. Copying generated keys to the XiPKI component xipki-pki-admin"
copy_key_material "$script_dir/xipki-pki-admin/tomcat/xipki/keycerts" \
  "$kc_dir"/pki-admin-server/* \
  "$kc_dir"/ca-mgmt-client/ca-mgmt-client.p12 \
  "$kc_dir"/ca-server/ca-server-cert.pem \
  "$kc_dir"/ra-sdk-client/ra-sdk-client-cert.pem

