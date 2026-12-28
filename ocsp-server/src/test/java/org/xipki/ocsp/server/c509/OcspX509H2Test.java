// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.ocsp.C509BasicOCSPRequest;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509CertChainVariant;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509ErrorOCSPResponse;
import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.c509.ocsp.C509OCSPRequestBuilder;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509ResponseStatus;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * The C509 OCSP server for X.509 certificates: the databases have no DBSCHEMA entry CERTFORMAT,
 * which means X.509. The stores of all types are tested, each by its own server.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspX509H2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static CertVariant caCert;

  /** Store xipki-ca-db, X.509 responder certificate, validates signed requests. */
  private static OcspServer caDbServer;

  /** Store xipki-db, C509 responder certificate, with response cache. */
  private static OcspServer ocspDbServer;

  /** Store crl, X.509 responder certificate. */
  private static OcspServer crlServer;

  private static String requestorConf;

  private static CertVariant requestorCert;

  private static BigInteger good;

  private static BigInteger revoked;

  /** Revoked, with an invalidity time before the revocation time. */
  private static BigInteger invalid;

  private static Instant invalidityTime;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(CertFormat.X509)
        .extraDatabases("ocsp"));
    caManager = env.caManager();
    caCert = env.caCertVariant();
    caManager.addPublisher(new PublisherEntry(new NameId(null, "ocsp-publisher"), "ocsp",
        "datasource=ocsp,publish.goodcerts=true"));
    caManager.addPublisherToCa("ocsp-publisher", CA);

    good = issue("good.example.org");
    revoked = issue("revoked.example.org");
    invalid = issue("invalid.example.org");
    caManager.revokeCertificate(CA, revoked, CrlReason.KEY_COMPROMISE);
    invalidityTime = Instant.now().minus(3, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    caManager.revokeCertificate(CA, invalid, CrlReason.SUPERSEDED, invalidityTime);

    requestorConf = keystoreConf();
    ConcurrentSigner requestor = requestor();
    requestorCert = requestor.cert();

    // store xipki-ca-db
    Path conf = OcspTestUtil.writeResponderConf(env.workDir(), env.caDbConf(),
        source("xipki-ca-db", "{}"), "notIssued", "", x509Signer());
    Files.writeString(conf, Files.readString(conf).replace("\"validateSignature\": false",
        "\"validateSignature\": true, \"certpathValidation\": {\"validationModel\": \"PKIX\","
            + " \"trustanchors\": {\"certs\": [{\"binary\": \""
            + Base64.encodeToString(requestorCert.getEncoded()) + "\"}]}}"));
    caDbServer = newServer(conf);

    // store xipki-db
    Path cacheDb = env.newDatabase("ocsp-cache", "ocsp-cache-init.h2.sql");
    ocspDbServer = newServer(OcspTestUtil.writeResponderConf(env.workDir(), env.ocspDbConf(),
        source("xipki-db", "{}"), "notIssued",
        ",\n  \"responseCache\": {\"validity\": \"1d\", \"datasource\": {\"name\": \"cache\","
            + " \"conf\": {\"file\": \"" + path(cacheDb) + "\"}}}"));

    // store crl
    Path crlsDir = env.workDir().resolve("crls");
    Path crlDir = crlsDir.resolve("crl-" + CA);
    Files.createDirectories(crlDir);
    Files.write(crlDir.resolve("ca.crt"), caCert.getEncoded());
    Files.write(crlDir.resolve("ca.crl"), caManager.generateCrlOnDemand(CA).getEncoded());
    Path updateMe = Files.createFile(crlDir.resolve("UPDATEME"));
    Path crlDb = env.newDatabase("ocsp-crl", "ocsp-init.h2.sql");
    crlServer = newServer(OcspTestUtil.writeResponderConf(env.workDir(), crlDb,
        source("crl", "{\"dir\": \"" + path(crlsDir) + "\", \"startupDelay\": 0}"),
        "good", "", x509Signer()));

    long deadline = System.currentTimeMillis() + 30_000;
    while (Files.exists(updateMe) && System.currentTimeMillis() < deadline) {
      Thread.sleep(100);
    }
    Assert.assertTrue("CRL imported",
        Files.exists(crlDir.resolve(".generated").resolve("UPDATEME.SUCC")));
  }

  @AfterClass
  public static void shutdown() {
    for (OcspServer server : new OcspServer[]{caDbServer, ocspDbServer, crlServer}) {
      if (server != null) {
        server.close();
      }
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void caDbStore() throws Exception {
    assertStatuses(caDbServer);
    Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED,
        status(caDbServer, BigInteger.valueOf(0x8f01)).kind());
  }

  @Test
  public void ocspDbStore() throws Exception {
    assertStatuses(ocspDbServer);
    Assert.assertEquals(C509CertStatus.Kind.NOT_ISSUED,
        status(ocspDbServer, BigInteger.valueOf(0x8f01)).kind());
  }

  @Test
  public void crlStore() throws Exception {
    assertStatuses(crlServer);
  }

  @Test
  public void responseIsCached() throws Exception {
    byte[] request = OcspTestUtil.request(caCert, good, null);
    byte[] first = answer(ocspDbServer, request);
    Assert.assertArrayEquals(first, answer(ocspDbServer, request));
  }

  /** The responder certificate is an X.509 certificate: embedded as [0, COSE_X509]. */
  @Test
  public void x509Responder() throws Exception {
    C509BasicOCSPResponse resp = (C509BasicOCSPResponse) C509OCSPResponse.parse(
        answer(caDbServer, OcspTestUtil.request(caCert, good, null)));
    List<byte[]> certs = resp.responderCerts().x509();
    Assert.assertNotNull("X.509 responder certificates", certs);
    Assert.assertEquals(1, certs.size());
    Assert.assertTrue("responderCertHash",
        resp.responderHash().match(HashAlgo.SHA256.hash(certs.get(0))));
    Assert.assertTrue("signature", resp.verify(env.securities().securityFactory()
        .getContentVerifierFactory(CertUtil.parseCert(certs.get(0)))));
  }

  /** A C509 responder certificate for X.509 certificates: embedded as [4, COSE_C509]. */
  @Test
  public void c509Responder() throws Exception {
    C509BasicOCSPResponse resp = (C509BasicOCSPResponse) C509OCSPResponse.parse(
        answer(ocspDbServer, OcspTestUtil.request(caCert, good, null)));
    Assert.assertNotNull("C509 responder certificates", resp.responderCerts().c509());
  }

  /** X.509 serial number with the most significant bit set: no leading zero byte. */
  @Test
  public void serialNumberWithoutLeadingZero() throws Exception {
    byte[] request = newBuilder().buildSimple(caCert.getEncoded(), BigInteger.valueOf(0x8f01),
        null).getEncoded();
    Assert.assertTrue(Hex.encode(request).contains("428f01"));
  }

  @Test
  public void invalidSerialNumberIsRejected() throws Exception {
    String hex = Hex.encode(newBuilder().buildSimple(caCert.getEncoded(),
        BigInteger.valueOf(0x8f01), null).getEncoded());
    // leading zero byte, empty
    for (String serial : new String[]{"43008f01", "40"}) {
      assertError(C509ResponseStatus.malformedRequest,
          answer(caDbServer, Hex.decode(hex.replace("428f01", serial))));
    }

    // 21 bytes, in simple and basic request
    BigInteger tooLong = BigInteger.ONE.shiftLeft(160);
    assertError(C509ResponseStatus.malformedRequest, answer(caDbServer,
        newBuilder().buildSimple(caCert.getEncoded(), tooLong, null).getEncoded()));
    assertError(C509ResponseStatus.malformedRequest, answer(caDbServer,
        OcspTestUtil.request(caCert, tooLong, null)));
  }

  @Test
  public void requestSignedByX509Requestor() throws Exception {
    C509BasicOCSPRequest request = signedRequest();
    Assert.assertNotNull("X.509 requestor certificates", request.requestorCerts().x509());
    C509OCSPResponse resp = C509OCSPResponse.parse(answer(caDbServer, request.getEncoded()));
    Assert.assertEquals(C509OCSPResponse.Kind.BASIC, resp.kind());
  }

  @Test
  public void requestorHashOfOtherCertificateIsRejected() throws Exception {
    C509BasicOCSPRequest req = signedRequest();
    C509HashedId otherHash = C509HashedId.truncate(
        HashAlgo.SHA256.hash(caCert.getEncoded()), 16);
    C509BasicOCSPRequest bad = new C509BasicOCSPRequest(req.hashAlgorithm(), req.nonce(),
        req.extensions(), req.requests(), req.signatureAlgorithm(), otherHash,
        C509CertChainVariant.ofX509(req.requestorCerts().x509()),
        requestor().asC509Signer().c509Sign(new byte[]{1}));
    assertError(C509ResponseStatus.malformedRequest, answer(caDbServer, bad.getEncoded()));
  }

  /** The CERTFORMAT of the database is C509, but the certificates are X.509 certificates. */
  @Test
  public void certFormatMismatch() throws Exception {
    Path db = env.newDatabase("ocsp-mismatch", "ocsp-init.h2.sql");
    try (var datasource = OcspTestUtil.datasource(db);
         var conn = datasource.getConnection();
         var stmt = conn.createStatement()) {
      stmt.executeUpdate("INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('CERTFORMAT', 'C509')");
      stmt.executeUpdate("INSERT INTO ISSUER (ID,SUBJECT,NBEFORE,NAFTER,S1C,CERT) VALUES (1,"
          + "'ca',0,0,'" + HashAlgo.SHA1.base64Hash(caCert.getEncoded()) + "','"
          + Base64.encodeToString(caCert.getEncoded()) + "')");
    }

    try (OcspServer server = newServer(OcspTestUtil.writeResponderConf(env.workDir(), db,
        source("xipki-db", "{}"), "notIssued", ""))) {
      // unknownIssuerBehaviour = malformedRequest
      assertError(C509ResponseStatus.malformedRequest,
          answer(server, OcspTestUtil.request(caCert, good, null)));
    }
  }

  // ---------------------------------------------------------------- helpers

  private static void assertStatuses(OcspServer server) throws Exception {
    Assert.assertEquals(C509CertStatus.Kind.GOOD, status(server, good).kind());

    C509CertStatus status = status(server, revoked);
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, status.kind());
    Assert.assertEquals(CrlReason.KEY_COMPROMISE.code(), status.reason());

    // the invalidity time is before the revocation time
    status = status(server, invalid);
    Assert.assertEquals(CrlReason.SUPERSEDED.code(), status.reason());
    Assert.assertEquals(invalidityTime, status.revocationTime());
  }

  private static C509BasicOCSPRequest signedRequest() throws Exception {
    C509OCSPRequestBuilder builder = newBuilder();
    builder.forIssuer(caCert.getEncoded(), null).query(good);
    return builder.buildSigned(requestor().asC509Signer(), EmbedCertsMode.CERT);
  }

  private static C509OCSPRequestBuilder newBuilder() throws Exception {
    return new C509OCSPRequestBuilder(HashAlgo.SHA256.c509AlgId(), 16, null);
  }

  private static void assertError(C509ResponseStatus expected, byte[] resp) throws Exception {
    C509OCSPResponse parsed = C509OCSPResponse.parse(resp);
    Assert.assertEquals(C509OCSPResponse.Kind.ERROR, parsed.kind());
    Assert.assertEquals(expected, ((C509ErrorOCSPResponse) parsed).status());
  }

  private static byte[] answer(OcspServer server, byte[] request) {
    return server.answer(OcspType.C509, responder(server), request, false).response();
  }

  private static C509CertStatus status(OcspServer server, BigInteger serial) throws Exception {
    return OcspTestUtil.status(server, responder(server), caCert, serial);
  }

  private static Responder responder(OcspServer server) {
    return server.getResponder("responder1");
  }

  private static OcspServer newServer(Path conf) throws Exception {
    OcspServer server = new OcspServer(env.workDir().toString());
    server.setSecurityFactory(env.securities().securityFactory());
    server.setConfFile(conf.toString());
    server.init(true);
    Assert.assertNotNull("responder1", responder(server));
    return server;
  }

  private static ConcurrentSigner requestor() throws Exception {
    return env.securities().securityFactory().createSigner("pkcs12",
        new SignerConf(requestorConf), (CertVariant) null);
  }

  private static String x509Signer() throws Exception {
    return "\"type\": \"pkcs12\",\n    \"key\": \"" + keystoreConf() + "\"";
  }

  /** The signer configuration with a new key and X.509 certificate. */
  private static String keystoreConf() throws Exception {
    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters("CHANGEIT".toCharArray())).keystore();
    return "password=CHANGEIT,keystore=base64:" + Base64.encodeToString(keystore);
  }

  private static String source(String type, String conf) {
    return "{\"datasource\": \"ocspdb\", \"type\": \"" + type + "\", \"conf\": " + conf + "}";
  }

  private static String path(Path path) {
    return path.toAbsolutePath().toString().replace("\\", "/");
  }

  private static BigInteger issue(String commonName) throws Exception {
    return CertUtil.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert()).serialNumber();
  }

}
