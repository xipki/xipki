// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.ocsp.*;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.ocsp.api.CertStatusInfo;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.Securities;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.audit.Audits;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.password.Passwords;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Integration test of {@link OcspServer} with the store type {@code xipki-ca-db} on an
 * in-memory H2 CA database, initialized with the SQL script of the distribution. The CAs and
 * certificate entries are inserted directly into the database.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspServerH2Test {

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/ca-init.h2.sql";

  private static final String PASSWORD = "CHANGEIT";

  private static final BigInteger SN_GOOD = BigInteger.valueOf(0x1001);

  private static final BigInteger SN_REVOKED = BigInteger.valueOf(0x1002);

  private static final BigInteger SN_ON_HOLD = BigInteger.valueOf(0x1003);

  private static final BigInteger SN_EXPIRED = BigInteger.valueOf(0x1004);

  private static final BigInteger SN_NOT_ISSUED = BigInteger.valueOf(0x1999);

  private static final BigInteger SN_OF_REVOKED_CA = BigInteger.valueOf(0x2001);

  /** Revocation time of {@link #SN_REVOKED}, in seconds. */
  private static final Instant REVOCATION_TIME =
      Instant.now().minus(2, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);

  private static Path workDir;

  private static DataSourceWrapper datasource;

  private static Securities securities;

  private static OcspServer server;

  private static Responder responder;

  /** CA 1, also the OCSP signer. */
  private static C509Cert ca1Cert;

  /** CA 2, revoked. */
  private static C509Cert ca2Cert;

  @BeforeClass
  public static void init() throws Exception {
    workDir = Files.createTempDirectory("xipki-ocsp-h2-test");
    Passwords.init(workDir.toString());
    Audits.init("noop", new ConfPairs(), workDir.toString());

    Path dbConf = writeDbConf("ca_" + UUID.randomUUID().toString().replace("-", ""));
    datasource = createDatasource(dbConf);
    ScriptRunner.runScript(datasource, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("ca-init.log"), workDir.resolve("ca-init.error.log"));

    byte[] ca1Keystore = newKeystore();
    ca1Cert = certOf(ca1Keystore);
    ca2Cert = certOf(newKeystore());

    Instant now = Instant.now();
    Instant notBefore = now.minus(30, ChronoUnit.DAYS);
    Instant notAfter = now.plus(30, ChronoUnit.DAYS);
    try (Connection conn = datasource.getConnection()) {
      exec(conn, "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')");
      exec(conn, "INSERT INTO PROFILE (ID,NAME) VALUES (1,'profile1')");
      exec(conn, "INSERT INTO REQUESTOR (ID,NAME) VALUES (1,'requestor1')");
      addCa(conn, 1, "ca1", ca1Cert, null);
      addCa(conn, 2, "ca2", ca2Cert, new CertRevocationInfo(CrlReason.CA_COMPROMISE,
          now.minus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS), null));

      addCert(conn, 1, 1, SN_GOOD, notBefore, notAfter, null);
      addCert(conn, 2, 1, SN_REVOKED, notBefore, notAfter,
          new CertRevocationInfo(CrlReason.KEY_COMPROMISE, REVOCATION_TIME, null));
      addCert(conn, 3, 1, SN_ON_HOLD, notBefore, notAfter,
          new CertRevocationInfo(CrlReason.CERTIFICATE_HOLD, REVOCATION_TIME, null));
      addCert(conn, 4, 1, SN_EXPIRED, notBefore, now.minus(1, ChronoUnit.DAYS), null);
      addCert(conn, 5, 2, SN_OF_REVOKED_CA, notBefore, notAfter, null);
    }

    securities = new Securities();
    securities.init(null, workDir.toString());

    server = new OcspServer(workDir.toString());
    server.setSecurityFactory(securities.securityFactory());
    server.setConfFile(writeResponderConf(dbConf, ca1Keystore).toString());
    server.init(true);
    responder = server.getResponder("responder1");
    Assert.assertNotNull("responder1", responder);
  }

  @AfterClass
  public static void shutdown() {
    if (server != null) {
      server.close();
    }
    if (datasource != null) {
      datasource.close();
    }
    if (securities != null) {
      securities.close();
    }
  }

  @Test
  public void goodCertificate() throws Exception {
    Assert.assertEquals(C509CertStatus.Kind.GOOD, status(ca1Cert, SN_GOOD).kind());
  }

  @Test
  public void revokedCertificate() throws Exception {
    C509CertStatus status = status(ca1Cert, SN_REVOKED);
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, status.kind());
    Assert.assertEquals(REVOCATION_TIME, status.revocationTime());
    Assert.assertEquals(CrlReason.KEY_COMPROMISE.code(), status.reason());
  }

  @Test
  public void certificateOnHold() throws Exception {
    C509CertStatus status = status(ca1Cert, SN_ON_HOLD);
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, status.kind());
    Assert.assertEquals(CrlReason.CERTIFICATE_HOLD.code(), status.reason());
  }

  @Test
  public void notIssuedSerialNumber() throws Exception {
    // unknownCertBehaviour = notIssued
    Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED,
        status(ca1Cert, SN_NOT_ISSUED).kind());
  }

  @Test
  public void expiredCertificateIsIgnored() throws Exception {
    // ignoreExpiredCert = true: an expired certificate is treated as not issued
    Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED, status(ca1Cert, SN_EXPIRED).kind());
  }

  @Test
  public void revocationOfCaIsInherited() throws Exception {
    // inheritCaRevocation = true: a certificate of a revoked CA is revoked
    C509CertStatus status = status(ca2Cert, SN_OF_REVOKED_CA);
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, status.kind());
    Assert.assertEquals(CrlReason.CA_COMPROMISE.code(), status.reason());
  }

  @Test
  public void simpleRequest() throws Exception {
    C509OCSPRequestBuilder builder = newRequestBuilder();
    byte[] request = builder.buildSimple(ca1Cert.getCert(), SN_REVOKED, null).getEncoded();
    Map<BigInteger, C509CertStatus> statuses = statuses(answer(request));
    Assert.assertEquals(1, statuses.size());
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, statuses.get(SN_REVOKED).kind());
  }

  @Test
  public void severalCertificatesInOneRequest() throws Exception {
    C509OCSPRequestBuilder builder = newRequestBuilder();
    builder.forIssuer(ca1Cert.getCert(), null).query(SN_GOOD).query(SN_REVOKED);
    Map<BigInteger, C509CertStatus> statuses =
        statuses(answer(builder.buildUnsigned().getEncoded()));
    Assert.assertEquals(2, statuses.size());
    Assert.assertEquals(C509CertStatus.Kind.GOOD, statuses.get(SN_GOOD).kind());
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, statuses.get(SN_REVOKED).kind());
  }

  @Test
  public void responseIsSignedByTheResponder() throws Exception {
    C509OCSPResponse resp = answer(unsignedRequest(ca1Cert, SN_GOOD));
    Assert.assertEquals(C509OCSPResponse.Kind.BASIC, resp.kind());
    Assert.assertTrue("response signature", ((C509BasicOCSPResponse) resp).verify(
        securities.securityFactory().getContentVerifierFactory(CertVariant.ofC509(ca1Cert))));
  }

  @Test
  public void unknownIssuerIsRejected() throws Exception {
    // unknownIssuerBehaviour = malformedRequest
    C509Cert otherIssuer = certOf(newKeystore());
    assertError(C509ResponseStatus.malformedRequest,
        answer(unsignedRequest(otherIssuer, SN_GOOD)));
  }

  @Test
  public void malformedRequestIsRejected() throws Exception {
    assertError(C509ResponseStatus.malformedRequest, answer(new byte[] {(byte) 0x84, 0x01}));
  }

  /** Whatever the request contains, it is answered with an OCSP response, not an exception. */
  @Test
  public void damagedRequestsAreAnswered() throws Exception {
    byte[][] requests = {unsignedRequest(ca1Cert, SN_GOOD),
        newRequestBuilder().buildSimple(ca1Cert.getCert(), SN_GOOD, null).getEncoded()};
    for (byte[] request : requests) {
      for (int len = 0; len < request.length; len++) {
        assertAnswered(Arrays.copyOf(request, len));
      }

      for (int i = 0; i < request.length; i++) {
        // other CBOR types, small and large lengths, null
        for (int b : new int[]{0x00, 0x1b, 0x20, 0x3b, 0x40, 0x5b, 0x60, 0x80, 0x9b, 0x9f, 0xa0,
            0xc2, 0xf6, 0xff, request[i] ^ 0x01}) {
          byte[] damaged = request.clone();
          damaged[i] = (byte) b;
          assertAnswered(damaged);
        }
      }
    }
  }

  private static void assertAnswered(byte[] request) {
    try {
      Assert.assertNotNull(answer(request));
    } catch (Exception ex) {
      throw new AssertionError("request " + Hex.encode(request), ex);
    }
  }

  @Test
  public void hashAlgorithmNotConfiguredIsRejected() throws Exception {
    // hashAlgorithms = SHA1, SHA256
    for (HashAlgo algo : new HashAlgo[]{HashAlgo.SHA384, HashAlgo.SHA512}) {
      C509OCSPRequestBuilder builder =
          new C509OCSPRequestBuilder(algo.c509AlgId(), 16, null);
      builder.forIssuer(ca1Cert.getCert(), null).query(SN_GOOD);
      assertError(C509ResponseStatus.malformedRequest,
          answer(builder.buildUnsigned().getEncoded()));
    }
  }

  /** The store needs more than one second: thisUpdate must not be after producedAt. */
  @Test
  public void slowStore() throws Exception {
    OcspStore store = responder.stores().get(0);
    responder.stores().set(0, new SlowStore(store));
    try {
      Assert.assertEquals(C509CertStatus.Kind.GOOD, status(ca1Cert, SN_GOOD).kind());
      byte[] simple = newRequestBuilder().buildSimple(ca1Cert.getCert(), SN_GOOD, null)
          .getEncoded();
      Assert.assertEquals(C509CertStatus.Kind.GOOD,
          statuses(answer(simple)).get(SN_GOOD).kind());
    } finally {
      responder.stores().set(0, store);
    }
  }

  @Test
  public void healthCheck() {
    Assert.assertTrue(server.healthCheck(responder));
  }

  // ----- helpers -----

  /** Returns the status of the underlying store with a delay. */
  private static class SlowStore extends OcspStore {

    private final OcspStore store;

    SlowStore(OcspStore store) {
      this.store = store;
    }

    @Override
    public boolean knowsIssuer(RequestIssuer reqIssuer) {
      return store.knowsIssuer(reqIssuer);
    }

    @Override
    public CertVariant getIssuerCert(RequestIssuer reqIssuer) {
      return store.getIssuerCert(reqIssuer);
    }

    @Override
    protected CertStatusInfo getCertStatus0(Instant time, RequestIssuer reqIssuer,
        BigInteger serialNumber, boolean includeCertHash, boolean includeRit,
        boolean inheritCaRevocation) throws OcspStoreException {
      try {
        Thread.sleep(1100);
      } catch (InterruptedException ex) {
        throw new OcspStoreException("interrupted", ex);
      }
      return store.getCertStatus(time, reqIssuer, serialNumber,
          includeCertHash, includeRit, inheritCaRevocation);
    }

    @Override
    public void init(JsonMap sourceConf, DataSourceWrapper datasource) {
    }

    @Override
    public boolean isHealthy() {
      return store.isHealthy();
    }

    @Override
    public void close() {
    }

  }

  private static void assertError(C509ResponseStatus expected, C509OCSPResponse resp) {
    Assert.assertEquals(C509OCSPResponse.Kind.ERROR, resp.kind());
    Assert.assertEquals(expected, ((C509ErrorOCSPResponse) resp).status());
  }

  private static C509CertStatus status(C509Cert issuer, BigInteger serial) throws Exception {
    Map<BigInteger, C509CertStatus> statuses = statuses(answer(unsignedRequest(issuer, serial)));
    Assert.assertEquals(1, statuses.size());
    C509CertStatus status = statuses.get(serial);
    Assert.assertNotNull("status of " + serial, status);
    return status;
  }

  /** Returns the statuses of a successful response, by serial number. */
  private static Map<BigInteger, C509CertStatus> statuses(C509OCSPResponse resp) {
    Map<BigInteger, C509CertStatus> statuses = new LinkedHashMap<>();
    if (resp.kind() == C509OCSPResponse.Kind.SIMPLE) {
      C509SingleCertResponse answer = ((C509SimpleOCSPResponse) resp).answer();
      statuses.put(answer.serialNumber(), answer.status());
    } else {
      Assert.assertEquals(C509OCSPResponse.Kind.BASIC, resp.kind());
      for (C509PerIssuerOCSPResponse perIssuer : ((C509BasicOCSPResponse) resp).responses()) {
        for (C509SingleCertResponse answer : perIssuer.answers()) {
          statuses.put(answer.serialNumber(), answer.status());
        }
      }
    }
    return statuses;
  }

  private static C509OCSPResponse answer(byte[] request) throws Exception {
    return C509OCSPResponse.parse(
        server.answer(OcspType.C509, responder, request, false).response());
  }

  private static C509OCSPRequestBuilder newRequestBuilder() throws Exception {
    return new C509OCSPRequestBuilder(HashAlgo.SHA256.c509AlgId(), 16, null);
  }

  private static byte[] unsignedRequest(C509Cert issuer, BigInteger serial) throws Exception {
    C509OCSPRequestBuilder builder = newRequestBuilder();
    C509PerIssuerOCSPRequestBuilder perIssuer = builder.forIssuer(issuer.getCert(), null);
    perIssuer.query(serial);
    return builder.buildUnsigned().getEncoded();
  }

  private static byte[] newKeystore() throws Exception {
    KeystoreGenerationParameters params =
        new KeystoreGenerationParameters(PASSWORD.toCharArray());
    return KeyUtil.generateC509KeyPair3(KeySpec.P256, params).keystore();
  }

  private static C509Cert certOf(byte[] keystore) throws Exception {
    try (InputStream in = new ByteArrayInputStream(keystore)) {
      return KeypairWithCert.fromPKCS12Keystore(in, PASSWORD.toCharArray(), null,
          PASSWORD.toCharArray(), (CertVariant) null).certChain()[0].c509();
    }
  }

  private static void addCa(Connection conn, int id, String name, C509Cert cert,
                            CertRevocationInfo revInfo) throws Exception {
    try (PreparedStatement ps = conn.prepareStatement(
        "INSERT INTO CA (ID,NAME,SUBJECT,REV_INFO,CERT) VALUES (?,?,?,?,?)")) {
      ps.setInt(1, id);
      ps.setString(2, name);
      ps.setString(3, cert.subjectText());
      ps.setString(4, revInfo == null ? null : revInfo.encode());
      ps.setString(5, Base64.encodeToString(cert.getEncoded()));
      ps.executeUpdate();
    }
  }

  private static void addCert(Connection conn, long id, int caId, BigInteger serial,
                              Instant notBefore, Instant notAfter, CertRevocationInfo revInfo)
      throws Exception {
    // the certificate itself is not evaluated by the store: use a placeholder
    byte[] placeholder = serial.toByteArray();
    try (PreparedStatement ps = conn.prepareStatement("INSERT INTO CERT "
        + "(ID,CA_ID,SN,PID,RID,FP_S,LUPDATE,NBEFORE,NAFTER,REV,RR,RT,EE,SUBJECT,CRL_SCOPE,"
        + "SHA1,CERT) VALUES (?,?,?,1,1,?,?,?,?,?,?,?,1,?,0,?,?)")) {
      int idx = 1;
      ps.setLong(idx++, id);
      ps.setInt(idx++, caId);
      ps.setString(idx++, serial.toString(16));
      ps.setLong(idx++, id); // FP_S
      ps.setLong(idx++, Instant.now().getEpochSecond());
      ps.setLong(idx++, notBefore.getEpochSecond());
      ps.setLong(idx++, notAfter.getEpochSecond());
      ps.setInt(idx++, revInfo == null ? 0 : 1);
      if (revInfo == null) {
        ps.setNull(idx++, Types.SMALLINT);
        ps.setNull(idx++, Types.BIGINT);
      } else {
        ps.setInt(idx++, revInfo.reason().code());
        ps.setLong(idx++, revInfo.revocationTime().getEpochSecond());
      }
      ps.setString(idx++, "CN=ee-" + serial.toString(16));
      ps.setString(idx++, Base64.encodeToString(HashAlgo.SHA1.hash(placeholder)));
      ps.setString(idx, Base64.encodeToString(placeholder));
      ps.executeUpdate();
    }
  }

  private static void exec(Connection conn, String sql) throws Exception {
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.executeUpdate();
    }
  }

  private static Path writeDbConf(String dbName) throws IOException {
    String conf = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:" + dbName + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n";
    Path file = workDir.resolve("ca-db.properties");
    Files.writeString(file, conf);
    return file;
  }

  private static DataSourceWrapper createDatasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(conf)) {
      props.load(in);
    }
    return new DataSourceFactory().createDataSource("ocsp-test", props);
  }

  private static Path writeResponderConf(Path dbConf, byte[] signerKeystore) throws IOException {
    String dbConfPath = dbConf.toAbsolutePath().toString().replace("\\", "/");
    String conf = "{\n"
        + "  \"master\": true,\n"
        + "  \"unknownIssuerBehaviour\": \"malformedRequest\",\n"
        + "  \"datasources\": [{\"name\": \"datasource1\","
        + " \"conf\": {\"file\": \"" + dbConfPath + "\"}}],\n"
        + "  \"requestOptions\": [{\n"
        + "    \"name\": \"request1\",\n"
        + "    \"hashAlgorithms\": [\"SHA1\", \"SHA256\"],\n"
        + "    \"maxRequestListCount\": 10,\n"
        + "    \"maxRequestSize\": 4096,\n"
        + "    \"nonce\": {\"maxLen\": 32, \"minLen\": 4, \"occurrence\": \"optional\"},\n"
        + "    \"signatureRequired\": false,\n"
        + "    \"supportsHttpGet\": true,\n"
        + "    \"validateSignature\": false\n"
        + "  }],\n"
        + "  \"responders\": [{\n"
        + "    \"name\": \"responder1\",\n"
        + "    \"inheritCaRevocation\": true,\n"
        + "    \"mode\": \"RFC2560\",\n"
        + "    \"request\": \"request1\",\n"
        + "    \"response\": \"response1\",\n"
        + "    \"servletPaths\": [\"/\"],\n"
        + "    \"signer\": \"signer1\",\n"
        + "    \"stores\": [\"store1\"]\n"
        + "  }],\n"
        + "  \"responseOptions\": [{\"name\": \"response1\", \"embedCertsMode\": \"CERT\",\n"
        + "    \"includeRevReason\": true}],\n"
        + "  \"signers\": [{\n"
        + "    \"name\": \"signer1\",\n"
        + "    \"type\": \"pkcs12\",\n"
        + "    \"key\": \"password=" + PASSWORD + ",keystore=base64:"
        + Base64.encodeToString(signerKeystore) + "\"\n"
        + "  }],\n"
        + "  \"stores\": [{\n"
        + "    \"name\": \"store1\",\n"
        + "    \"ignoreExpiredCert\": true,\n"
        + "    \"ignoreNotYetValidCert\": true,\n"
        + "    \"minNextUpdatePeriod\": \"1d\",\n"
        + "    \"unknownCertBehaviour\": \"notIssued\",\n"
        + "    \"updateInterval\": \"10m\",\n"
        + "    \"source\": {\"datasource\": \"datasource1\", \"type\": \"xipki-ca-db\","
        + " \"conf\": {}}\n"
        + "  }]\n"
        + "}\n";
    Path file = workDir.resolve("ocsp-responder.json");
    Files.writeString(file, conf);
    return file;
  }

}
