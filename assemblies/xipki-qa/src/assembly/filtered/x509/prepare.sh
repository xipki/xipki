#!/usr/bin/env bash

set -e

TBDIR=~/test/xipki
DATABASE_TYPE=h2
TOMCAT_MAJOR_VERSION=10

script_dir="$(cd -- "$(dirname "$0")" >/dev/null 2>&1 && pwd -P)"

# get the files common to X.509 and C509
if [ ! -f "$script_dir/.shared-copied" ]; then
  bash "$script_dir/../shared/copy-shared.sh" "$script_dir"
fi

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

java_debug=""
#java_debug="-agentlib:jdwp=transport=dt_socket,server=y,suspend=y,address=*:5005"

find_tomcat_version() {
  local base_dir="$1"
  local major="$2"
  if ls "$base_dir"/apache-tomcat-"$major"*.tar.gz >/dev/null 2>&1; then
    local file
    file="$(ls "$base_dir"/apache-tomcat-"$major".*.tar.gz | tail -n 1)"
    basename "$file" | cut -d '-' -f 3 | cut -d '.' -f 1-3
  else
    curl --silent "http://dlcdn.apache.org/tomcat/tomcat-${major}/" \
      | grep "v${major}" | tail -n 1 \
      | awk '{split($5,c,">v"); split(c[2],d,"/"); print d[1]}'
  fi
}

shutdown_tomcat() {
  local name="$1"
  sh "$TBDIR/$name/bin/shutdown.sh" >/dev/null 2>&1 || true
}

if [ "$TOMCAT_MAJOR_VERSION" -lt 10 ]; then
  echo "Unsupported tomcat major version ${TOMCAT_MAJOR_VERSION}"
  exit 1
fi

mkdir -p "$TBDIR"
tomcat_version="$(find_tomcat_version "$TBDIR" "$TOMCAT_MAJOR_VERSION")"
echo "Tomcat ${tomcat_version}"

tomcat_dir="apache-tomcat-${tomcat_version}"
tomcat_binary="${tomcat_dir}.tar.gz"

echo "working dir: ${script_dir}"

if [ -d "$TBDIR/jdk-tomcat" ]; then
  tomcat_java_home="--env JAVA_HOME=${TBDIR}/jdk-tomcat"
else
  tomcat_java_home=""
fi

cd "$TBDIR"
echo "change to folder: $(pwd)"

if [ -f "$tomcat_binary" ]; then
  echo "Use local ${tomcat_binary}"
else
  echo "Download ${tomcat_binary}"
  wget --no-check-certificate "https://dlcdn.apache.org/tomcat/tomcat-${TOMCAT_MAJOR_VERSION}/v${tomcat_version}/bin/${tomcat_binary}"
fi

shutdown_tomcat ca-tomcat
shutdown_tomcat ocsp-tomcat
shutdown_tomcat gateway-tomcat
shutdown_tomcat dummy-tomcat

echo "Create new tomcat instances ca-tomcat ocsp-tomcat gateway-tomcat dummy-tomcat"

rm -rf ca-tomcat ocsp-tomcat gateway-tomcat dummy-tomcat "$tomcat_dir"
tar xf "$tomcat_binary"
rm -rf "$tomcat_dir/webapps"/*

cp -r "$tomcat_dir" ca-tomcat
cp -r "$tomcat_dir" ocsp-tomcat
cp -r "$tomcat_dir" gateway-tomcat
mv "$tomcat_dir" dummy-tomcat

cd "$script_dir"
echo "change to folder: $(pwd)"

jars_dir="$script_dir"/setup/jars

echo "Copy jars to xipki-qa"

cp "$jars_dir"/jdbc/*.jar \
   "$jars_dir"/crypto/*   \
   xipki-qa-cli/lib/

echo "Replace Configuration and generate Key & Certificates"

classpath="xipki-qa-cli/lib/*"

"$java_exec" $java_opts -cp "$classpath" \
  -Ddatabase.type="$DATABASE_TYPE" -Dtest.basedir="$TBDIR" \
  -Dtomcat.java.home="$tomcat_java_home" \
  org.xipki.util.misc.BatchReplace setup/conf.json

"$java_exec" $java_opts $java_debug -cp "$classpath" org.xipki.pkix.util.GenerateCerts \
  setup/keycerts.json setup/keycerts

echo "Prepare tomcat"

echo "1. Copy JDBC and bouncycastle jars to the tomcat's lib folder"

mkdir -p "$script_dir"/xipki-ocsp/tomcat/lib
mkdir -p "$script_dir"/xipki-ca/tomcat/lib
mkdir -p "$script_dir"/xipki-gateway/tomcat/lib
mkdir -p "$script_dir"/xipki-dummy/tomcat/lib

cp "$jars_dir"/jdbc/*.jar \
   "$script_dir"/xipki-ocsp/tomcat/lib/

cp "$jars_dir"/jdbc/*.jar \
   "$script_dir"/xipki-ca/tomcat/lib/

cp "$jars_dir"/jdbc/*.jar \
   "$script_dir"/xipki-gateway/tomcat/lib/

cp "$jars_dir"/jdbc/*.jar \
   "$script_dir"/xipki-dummy/tomcat/lib/

cp "$jars_dir"/crypto/org.bouncycastle.*.jar \
   "$script_dir"/xipki-ocsp/tomcat/lib/ 2>/dev/null || true

cp "$jars_dir"/crypto/org.bouncycastle.*.jar \
   "$script_dir"/xipki-ca/tomcat/lib/ 2>/dev/null || true

cp "$jars_dir"/crypto/org.bouncycastle.*.jar \
   "$script_dir"/xipki-gateway/tomcat/lib/ 2>/dev/null || true

cp "$jars_dir"/crypto/org.bouncycastle.*.jar \
   "$script_dir"/xipki-dummy/tomcat/lib/ 2>/dev/null || true

echo "2. Add the crypto backend jars to war files"

rm -rf "$script_dir"/war-common

mkdir -p "$script_dir"/war-common/WEB-INF/lib

cp $jars_dir/crypto/*.jar \
   "$script_dir"/war-common/WEB-INF/lib

rm -rf "$script_dir"/war-common/WEB-INF/lib/org.bouncycastle.*.jar

cd "$script_dir"/war-common

zip -r "$script_dir"/xipki-ocsp/tomcat/webapps/ocsp.war .

zip -r "$script_dir"/xipki-ca/tomcat/webapps/ca.war .

zip -r "$script_dir"/xipki-gateway/tomcat/webapps/ROOT.war .

zip -r "$script_dir"/xipki-dummy/tomcat/webapps/dummy.war .

zip -r "$script_dir"/xipki-dummy/tomcat/webapps/mtc.war .

zip -r "$script_dir"/xipki-mtclog/tomcat/webapps/mtclog.war .

cd "$script_dir"
rm -rf "$script_dir"/war-common

echo "Prepare key and certificates for internal communication"

kc_dir="$script_dir"/setup/keycerts
ks_dir="$kc_dir"/certstore

mkdir -p "$script_dir"/xipki-ca/tomcat/xipki/keycerts
cp "$kc_dir"/ca-server/* \
   "$kc_dir"/ca-mgmt-client/ca-mgmt-client-cert.pem \
   "$kc_dir"/dummy-server/dummy-server-cert.pem \
   "$ks_dir"/ca-client-certstore.p12 \
   "$script_dir"/xipki-ca/tomcat/xipki/keycerts

mkdir -p "$script_dir"/xipki-ocsp/tomcat/xipki/keycerts

mkdir -p "$script_dir"/xipki-gateway/tomcat/xipki/keycerts
cp "$kc_dir"/gateway-server/* \
   "$kc_dir"/ra-sdk-client/* \
   "$kc_dir"/ca-server/ca-server-cert.pem \
   "$ks_dir"/gateway-client-ca-certstore.p12 \
   "$kc_dir"/dh-pop/dh-pop.p12 \
   "$kc_dir"/cmp-client/cmp-client-cert.pem \
   "$kc_dir"/est-client/est-client-cert.pem \
   "$kc_dir"/rest-client/rest-client-cert.pem \
   "$script_dir"/xipki-gateway/tomcat/xipki/keycerts

mkdir -p "$script_dir"/xipki-dummy/tomcat/xipki/keycerts
cp "$kc_dir"/dummy-server/* \
   "$script_dir"/xipki-dummy/tomcat/xipki/keycerts

# public keys of the dummy CT logs: the CA verifies the SCTs (ctLog.keydir)
mkdir -p "$script_dir"/xipki-ca/tomcat/xipki/ctlog
cp "$script_dir"/xipki-qa-cli/xipki/ctlog/*.pem \
   "$script_dir"/xipki-ca/tomcat/xipki/ctlog

mkdir -p "$script_dir"/xipki-qa-cli/xipki/keycerts
cp "$kc_dir"/ca-mgmt-client/* \
   "$kc_dir"/cmp-client/* \
   "$kc_dir"/est-client/* \
   "$kc_dir"/rest-client/* \
   "$kc_dir"/ocsp-client/* \
   "$kc_dir"/ca-server/* \
   "$kc_dir"/gateway-server/* \
   "$kc_dir"/dh-pop/dh-pop-certs.pem \
   "$kc_dir"/ra-sdk-client/ra-sdk-client.p12 \
   "$kc_dir"/ra-sdk-client/ra-sdk-client-cert.pem \
   "$script_dir"/xipki-qa-cli/xipki/keycerts

tomcat_dir_ca="$TBDIR"/ca-tomcat
tomcat_dir_ocsp="$TBDIR"/ocsp-tomcat
tomcat_dir_gateway="$TBDIR"/gateway-tomcat
tomcat_dir_dummy="$TBDIR"/dummy-tomcat

for tomcat_dir in "$tomcat_dir_ca" "$tomcat_dir_ocsp" \
    "$tomcat_dir_gateway" "$tomcat_dir_dummy"; do
  echo "tomcat dir: ${tomcat_dir}"
  rm -rf "$tomcat_dir"/webapps "$tomcat_dir"/logs/* "$tomcat_dir"/xipki
  rm -rf "$tomcat_dir"/lib/org.bouncycastle.*.jar \
         "$tomcat_dir"/lib/org.xipki.*.jar \
         "$tomcat_dir"/lib/*mariadb-java-client-*.jar \
         "$tomcat_dir"/lib/*postgresql-*.jar \
         "$tomcat_dir"/lib/org.h2database.h2-*.jar \
         "$tomcat_dir"/lib/h2-*.jar
done

cp -r "$script_dir"/xipki-ca/tomcat/* "$tomcat_dir_ca"/
cp -r "$script_dir"/xipki-ocsp/tomcat/* "$tomcat_dir_ocsp"/
cp -r "$script_dir"/xipki-gateway/tomcat/* "$tomcat_dir_gateway"/
# The issuance logs are served by the dummy tomcat: it is started when the Merkle Tree CA exists
mkdir -p "$tomcat_dir_dummy"/webapps "$tomcat_dir_dummy"/xipki/etc
cp "$script_dir"/xipki-mtclog/tomcat/webapps/mtclog.war "$tomcat_dir_dummy"/webapps/
cp -r "$script_dir"/xipki-mtclog/tomcat/xipki/etc/mtclog "$tomcat_dir_dummy"/xipki/etc/
cp "$tomcat_dir_dummy"/xipki/etc/mtclog/database/"$DATABASE_TYPE"/mtc-db.properties \
   "$tomcat_dir_dummy"/xipki/etc/mtclog/database/
cp -r "$script_dir"/xipki-dummy/tomcat/* "$tomcat_dir_dummy"/

rm -rf ~/.xipki/db/h2/

cp "$script_dir"/xipki-ca/tomcat/xipki/etc/ca/database/"$DATABASE_TYPE"/* \
   "$tomcat_dir_ca"/xipki/etc/ca/database/

mkdir -p "$tomcat_dir_dummy"/xipki/etc/ca/database/
cp "$script_dir"/xipki-ca/tomcat/xipki/etc/ca/database/"$DATABASE_TYPE"/ca-db.properties \
   "$tomcat_dir_dummy"/xipki/etc/ca/database/

cp "$script_dir"/xipki-ocsp/tomcat/xipki/etc/ocsp/database/"$DATABASE_TYPE"/* \
   "$tomcat_dir_ocsp"/xipki/etc/ocsp/database/
cp "$tomcat_dir_ocsp"/xipki/etc/ocsp/database/h2/ocsp-cache-db.properties \
   "$tomcat_dir_ocsp"/xipki/etc/ocsp/database/

cp "$script_dir"/xipki-gateway/tomcat/xipki/etc/acme/database/"$DATABASE_TYPE"/* \
   "$tomcat_dir_gateway"/xipki/etc/acme/database/

cd "$script_dir"/xipki-qa-cli
echo "change to folder: $(pwd)"

bin/xipki
