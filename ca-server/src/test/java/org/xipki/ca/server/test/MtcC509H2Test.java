// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.ext.C509MtcCertificationAuthority;
import org.xipki.c509.ext.C509MtcTlogPrefixURLs;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.sdk.MtcCertResponse;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.ca.server.mtc.MtcLog;
import org.xipki.codec.Base64;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.NameId;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Merkle Tree CA with C509 certificates (draft-liao-cose-c509-additions), see {@link MtcH2Test}
 * for X.509 and for the parts which do not depend on the certificate format.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcC509H2Test {

  private static final long INDEX_MASK = 0xFFFFFFFFFFFFL;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static DataSourceWrapper mtcDatasource;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv(CertFormat.C509, "mtc");
    caManager = env.caManager();
    mtcDatasource = caManager.getMtcDataSource("mtc");
    Assert.assertNotNull("MTC datasource", mtcDatasource);
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void caCertificate() throws Exception {
    String ca = newMtcCa("mtc-cacert", "32473.11", "");
    C509Cert caCert = caManager.getCaCerts(ca).get(0).c509();
    TrustAnchorId caId = TrustAnchorId.ofText("32473.11");

    Assert.assertEquals(caId.toC509Name(), caCert.subject());
    Assert.assertTrue(caCert.isSelfSigned());
    Assert.assertArrayEquals("SKI is the CA ID", caId.binary(), caCert.subjectKeyId());
    Assert.assertEquals("unsigned", ConstSignatureAlgorithm.unsigned,
        caCert.getCert().signatureAlgorithm());
    Assert.assertEquals("empty signature", 0,
        ((org.xipki.codec.c509.BytesSignatureValue) caCert.getCert().signature()).value().length);
    Assert.assertTrue("cA", caCert.basicConstraints() >= 0);

    Assert.assertTrue("critical", caCert.getCert()
        .getExtension(ConstExtensionId.mtcCertificationAuthority_SHA256).isCritical());
    C509MtcCertificationAuthority mtcCa = caCert.getCert().extension(
        ConstExtensionId.mtcCertificationAuthority_SHA256, C509MtcCertificationAuthority.class);
    Assert.assertEquals(ConstSignatureAlgorithm.ecdsa_with_SHA256, mtcCa.sigAlg());
    Assert.assertEquals(BigInteger.ONE.shiftLeft(48), mtcCa.minSerial());
    Assert.assertEquals(MtcControl.MAX_SERIAL, mtcCa.maxSerial());
  }

  @Test
  public void subjectMustBeTheTrustAnchorId() throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry("mtc-badsubject", CertFormat.C509);
    entry.base().setMtcControl(new MtcControl("caid=32473.12"));
    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateRootCa(entry, "rootca",
        "CN=mtc-badsubject,O=myorg,C=DE", null, "1", null, null));
  }

  /** Extension mtcTlogPrefixURLs (TBD32 of draft-liao-cose-c509-additions). */
  @Test
  public void tlogPrefixUrls() throws Exception {
    // not configured
    CertVariant without = caManager.getCaCerts(newMtcCa("mtc-nourl", "32473.61", "")).get(0);
    Assert.assertNull(without.c509().getCert().getExtension(ConstExtensionId.mtcTlogPrefixURLs));
    Assert.assertTrue(SelfSignedCertBuilder.hasTlogPrefixUrls(
        without, new MtcControl("caid=32473.61")));

    // the profile mtc-tlog requires ML-DSA-44
    CaEntry p256 = CaH2TestEnv.newCaEntry("mtc-url-p256", CertFormat.C509);
    p256.base().setMtcControl(new MtcControl(
        "caid=32473.62,tlog.prefix.urls=http://a.org/32473.62"));
    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class, () -> caManager
        .generateRootCa(p256, "rootca", "trustAnchorID=32473.62", null, "1", null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("ML-DSA-44"));

    byte[] keystore = KeyUtil.generateC509KeyPair3(KeySpec.MLDSA44,
        new KeystoreGenerationParameters("CHANGEIT".toCharArray())).keystore();
    CaEntry entry = CaH2TestEnv.newCaEntry("mtc-url", "pkcs12",
        "algo=MLDSA44,password=CHANGEIT,keystore=base64:" + Base64.encodeToString(keystore));
    entry.base().setMtcControl(new MtcControl("caid=32473.63,tlog.prefix.urls="
        + "http://a.org/32473.63  https://b.org/x/32473.63"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=32473.63", null, "1", null, null);

    CertVariant caCert = caManager.getCaCerts("mtc-url").get(0);
    Assert.assertFalse(caCert.c509().getCert()
        .getExtension(ConstExtensionId.mtcTlogPrefixURLs).isCritical());
    Assert.assertEquals(List.of("http://a.org/32473.63", "https://b.org/x/32473.63"),
        caCert.c509().getCert().extension(ConstExtensionId.mtcTlogPrefixURLs,
            C509MtcTlogPrefixURLs.class).urls());

    Assert.assertTrue(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, entry.base().mtcControl()));
    Assert.assertFalse(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, new MtcControl("caid=32473.63")));
    Assert.assertFalse(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, new MtcControl("caid=32473.63,tlog.prefix.urls=http://a.org/32473.63")));
  }

  @Test
  public void issueRevokeAndRestart() throws Exception {
    String ca = newMtcCa("mtc-issue", "32473.13", "");
    CertVariant caCert = caManager.getCaCerts(ca).get(0);
    MtcVerifier verifier = MtcCaCert.of(caCert).newVerifier();

    // concurrent requests: several entries per batch
    List<C509Cert> certs = issueConcurrently(ca, 6);
    Set<Long> indexes = new HashSet<>();
    for (C509Cert cert : certs) {
      Assert.assertEquals(C509TBSCertificate.TYPE_NATIVE, cert.getCert().type());
      Assert.assertEquals(ConstSignatureAlgorithm.mtcProof, cert.getCert().signatureAlgorithm());
      Assert.assertEquals(caCert.c509().subject(), cert.issuer());
      Assert.assertArrayEquals("AKI is the CA ID", caCert.subjectKeyId(), cert.authorityKeyId());
      Assert.assertEquals("log number 1", 1, cert.serialNumber().shiftRight(48).intValue());

      MtcVerifier.Info info = verifier.verify(cert);
      Assert.assertEquals(index(cert), info.index());
      Assert.assertEquals(1, info.proof().signatures().size());
      indexes.add(info.index());
      Assert.assertTrue("validity period exceeds max.cert.lifetime",
          cert.notAfter().getEpochSecond() - cert.notBefore().getEpochSecond() + 1
              <= Duration.ofDays(1).getSeconds());
    }
    Assert.assertEquals("distinct indexes", certs.size(), indexes.size());
    Assert.assertEquals("entry type c509_tbs_cert_entry", 6L, longValue(
        "SELECT COUNT(*) FROM MTC_ENTRY WHERE ETYPE=2 AND LOG_ID=" + logIdSql("32473.13")));

    // the certificate is stored and can be revoked
    BigInteger serial = certs.get(0).serialNumber();
    caManager.revokeCertificate(ca, serial, CrlReason.KEY_COMPROMISE, null);
    CertWithRevocationInfo revInfo = caManager.getCert(ca, serial);
    Assert.assertTrue(revInfo.isRevoked());
    Assert.assertArrayEquals(certs.get(0).getEncoded(), revInfo.cert().cert().getEncoded());
    Assert.assertNotNull("CRL", caManager.generateCrlOnDemand(ca));

    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    C509Cert cert = issue(ca, "c.example.org");
    Assert.assertEquals("index continues", 6, index(cert));
    verifier.verify(cert);

    // new log
    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    cert = issue(ca, "d.example.org");
    Assert.assertEquals(BigInteger.valueOf(2).shiftLeft(48), cert.serialNumber());
    verifier.verify(cert);
  }

  @Test
  public void landmark() throws Exception {
    String ca = newMtcCa("mtc-landmark", "32473.17", "");
    C509Cert cert = issue(ca, "a.example.org");
    Ca caInstance = caManager.getCaInstance(ca);
    MtcCertResponse resp = caInstance.getMtcLandmarkCert(cert.serialNumber());
    Assert.assertNull("no landmark yet", resp.cert());
    Assert.assertTrue(resp.retryAfter() > 0);

    Assert.assertTrue(caInstance.mtcLog().allocateLandmark());
    resp = caInstance.getMtcLandmarkCert(cert.serialNumber());
    Assert.assertEquals(1, resp.logNumber());
    Assert.assertEquals(1, resp.landmarkNumber());

    // differs from the standalone certificate only in issuerSignatureValue
    C509Cert lmCert = new C509Cert(C509Certificate.parse(resp.cert()), resp.cert());
    Assert.assertArrayEquals(cert.getCert().body().getEncoded(),
        lmCert.getCert().body().getEncoded());
    MtcProof lmProof = MtcProof.decode(MtcVerifier.proofBytes(lmCert.getCert()));
    Assert.assertTrue("no signatures", lmProof.signatures().isEmpty());

    // relying party with the landmark subtree as trusted subtree, without cosigner keys
    MtcVerifier.Info info =
        MtcCaCert.of(caManager.getCaCerts(ca).get(0)).newVerifier().verify(cert);
    byte[] subtreeHash = MerkleTree.evaluateInclusionProof(lmProof.start(), lmProof.end(),
        info.index(), info.entryHash(), lmProof.inclusionProof());
    TrustAnchorId caId = TrustAnchorId.ofText("32473.17");
    new MtcVerifier(caId, null, null)
        .addTrustedSubtree(1, lmProof.start(), lmProof.end(), subtreeHash).verify(lmCert);
    Assert.assertThrows(MtcVerifier.MtcVerificationException.class,
        () -> new MtcVerifier(caId, null, null).verify(lmCert));

    caManager.revokeCertificate(ca, cert.serialNumber(), CrlReason.KEY_COMPROMISE, null);
    Assert.assertThrows(OperationException.class,
        () -> caInstance.getMtcLandmarkCert(cert.serialNumber()));
  }

  @Test
  public void subjectOfTheCaIsRejected() throws Exception {
    // subject equal to the issuer: the issuer would be null in the certificate
    String ca = newMtcCa("mtc-casubject", "32473.18", "");
    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateKeyCert(ca,
        CaH2TestEnv.PROFILE_TLS, "trustAnchorID=32473.18", null, null));
    Assert.assertEquals(0, index(issue(ca, "a.example.org")));
  }

  @Test
  public void failedBatchRequestRevokesInsteadOfRemoving() throws Exception {
    String ca = newMtcCa("mtc-batchreq", "32473.24", "");
    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));

    CertTemplateData ok = new CertTemplateData(
        CertFormatTests.name(CertFormat.C509, "CN=ok.example.org,O=myorg,C=DE"),
        CertFormatTests.newKey(CertFormat.C509, KeySpec.P256), null, null, null,
        CaH2TestEnv.PROFILE_TLS);
    // notBefore after the capped notAfter: the second template fails
    CertTemplateData bad = new CertTemplateData(
        CertFormatTests.name(CertFormat.C509, "CN=bad.example.org,O=myorg,C=DE"),
        CertFormatTests.newKey(CertFormat.C509, KeySpec.P256),
        Instant.now().plus(Duration.ofDays(2)), null, null, CaH2TestEnv.PROFILE_TLS);

    Assert.assertThrows(OperationException.class, () -> caManager.getCaInstance(ca)
        .generateCerts(requestor, Arrays.asList(ok, bad), null));

    CertWithRevocationInfo info = caManager.getCert(ca, BigInteger.ONE.shiftLeft(48));
    Assert.assertNotNull("first certificate kept", info);
    Assert.assertTrue("first certificate revoked", info.isRevoked());
  }

  @Test
  public void tooLargeCertIsRejectedBeforeLogging() throws Exception {
    String ca = newMtcCa("mtc-maxsize", "32473.28", "");
    String profileName = "tls-ec-small";
    String conf;
    try (InputStream in = getClass().getResourceAsStream(
        "/certprofile/certprofile-" + CaH2TestEnv.PROFILE_TLS + ".json")) {
      conf = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
    Assert.assertTrue(conf.contains("\"maxSize\": 8400"));
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, profileName), "xijson",
        conf.replace("\"maxSize\": 8400", "\"maxSize\": 300")));
    caManager.addCertprofileToCa(profileName, ca);

    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
        () -> caManager.generateKeyCert(ca, profileName, "CN=big.example.org,O=myorg,C=DE",
            null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("would exceed"));

    // the reserved index 0 is filled with null_entry, no certificate is recorded
    Assert.assertEquals(1, index(issue(ca, "a.example.org")));
    Assert.assertNull(caManager.getCert(ca, BigInteger.ONE.shiftLeft(48)));
    Assert.assertEquals(0L, longValue("SELECT ETYPE FROM MTC_ENTRY WHERE IDX=0 AND LOG_ID="
        + logIdSql("32473.28")));
  }

  @Test
  public void crashWindowIsReconciled() throws Exception {
    String ca = newMtcCa("mtc-reconcile", "32473.29", "");
    issue(ca, "a.example.org");
    C509Cert b = issue(ca, "b.example.org");
    C509Cert c = issue(ca, "c.example.org");
    awaitPendingCount("32473.29", 0);

    // crash between the storage of the entries and of the certificates b and c; no signed
    // subtree for c (as if the CA had crashed before the cosigning)
    int caId = caManager.idNameMap().getCa(ca).id();
    try (Connection conn = env.caDatasource().getConnection();
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN IN ('"
          + b.serialNumber().toString(16) + "','" + c.serialNumber().toString(16) + "')");
    }
    update("DELETE FROM MTC_SUBTREE WHERE START2=2 AND LOG_ID=" + logIdSql("32473.29"));
    for (C509Cert cert : Arrays.asList(b, c)) {
      update("INSERT INTO MTC_PENDING (LOG_ID,IDX,SPKI,PID,RID,TID) VALUES ("
          + logIdSql("32473.29") + "," + index(cert) + ",'"
          + Base64.encodeToString(cert.subjectPublicKeyInfo().getEncoded()) + "',"
          + caManager.idNameMap().getCertprofile(CaH2TestEnv.PROFILE_TLS).id() + ","
          + caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA).id() + ",NULL)");
    }
    Assert.assertNull(caManager.getCert(ca, b.serialNumber()));

    // the restarted CA records b and c as revoked
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));

    CertWithRevocationInfo bInfo = caManager.getCert(ca, b.serialNumber());
    Assert.assertNotNull("b recorded", bInfo);
    Assert.assertTrue("b revoked", bInfo.isRevoked());
    // rebuilt from the entry, the stored public key and the signed subtree
    Assert.assertArrayEquals(b.getEncoded(), bInfo.cert().cert().getEncoded());

    CertWithRevocationInfo cInfo = caManager.getCert(ca, c.serialNumber());
    Assert.assertNotNull("c recorded", cInfo);
    Assert.assertTrue("c revoked", cInfo.isRevoked());
    C509Certificate cCert = cInfo.cert().cert().c509().getCert();
    Assert.assertArrayEquals(c.getCert().body().getEncoded(), cCert.body().getEncoded());
    Assert.assertTrue("placeholder proof",
        MtcProof.decode(MtcVerifier.proofBytes(cCert)).signatures().isEmpty());
    Assert.assertFalse("a not revoked",
        caManager.getCert(ca, BigInteger.ONE.shiftLeft(48)).isRevoked());
    awaitPendingCount("32473.29", 0);
  }

  @Test
  public void staleEntryIsReconciled() throws Exception {
    String ca = newMtcCa("mtc-rc-stale", "32473.31", "");
    C509TBSCertificate t = issue(ca, "a.example.org").getCert().body();
    MtcLog log = caManager.getCaInstance(ca).mtcLog();

    // an entry whose certificate is not recorded by the CA, e.g. because its storage failed
    long[] reserved = log.reserve();
    BigInteger serial = BigInteger.valueOf(reserved[0]).shiftLeft(48)
        .or(BigInteger.valueOf(reserved[1]));
    C509TBSCertificate tbs = new C509TBSCertificate(t.type(), serial, t.signatureAlgorithm(),
        t.issuer(), t.subject(), t.notBefore(), t.notAfter(), t.subjectPublicKey(),
        t.extensions());
    MtcLog.EntryMeta meta = new MtcLog.EntryMeta(t.subjectPublicKey().getEncoded(),
        caManager.idNameMap().getCertprofile(CaH2TestEnv.PROFILE_TLS).id(),
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA).id(), null);
    log.submit((int) reserved[0], reserved[1], MtcLogEntry.ofC509TbsCertEntry(
        Collections.emptyList(), C509TBSCertificateLogEntry.ofTbsCertificate(tbs.getEncoded())
            .getEncoded()), meta).get(10, TimeUnit.SECONDS);
    awaitPendingCount("32473.31", 1);

    Assert.assertEquals(1, log.reconcileStale(Duration.ZERO));
    CertWithRevocationInfo info = caManager.getCert(ca, serial);
    Assert.assertNotNull("recorded", info);
    Assert.assertTrue("revoked", info.isRevoked());
    MtcCaCert.of(caManager.getCaCerts(ca).get(0)).newVerifier().verify(info.cert().cert());
    awaitPendingCount("32473.31", 0);
  }

  @Test
  public void externalCosignaturesAreInTheProof() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.991");
         TestMirror m1 = new TestMirror("32473.992")) {
      Path file = Files.createTempFile("mtc-cosigners", ".json");
      file.toFile().deleteOnExit();
      Files.writeString(file, "{\"timeout\":\"5s\",\"cosigners\":[" + w1.json() + ","
          + m1.json() + "]}");
      String ca = newMtcCa("mtc-mirror", "32473.55",
          ",cosigners.mirrors.min=1,cosigners=" + file);
      MtcCaCert caCert = MtcCaCert.of(caManager.getCaCerts(ca).get(0));
      w1.trust(caCert.cosignerKey());
      m1.trust(caCert.cosignerKey());

      MtcVerifier verifier = caCert.newVerifier().setRequiredCosignatures(3);
      for (TestCosigner w : new TestCosigner[]{w1, m1}) {
        verifier.addCosigner(w.id(),
            new MtcVerifier.Cosigner(w.key().publicKey(), w.key().sigAlg()));
      }

      C509Cert cert = issue(ca, "a.example.org");
      Assert.assertEquals(3, verifier.verify(cert).proof().signatures().size());

      // the mirror has stored the C509 entry
      TrustAnchorId logId = TrustAnchorId.ofText("32473.55").logId(1);
      Assert.assertTrue(m1.storedEntries(logId) > index(cert));
      Assert.assertNull(m1.lastError());
      Assert.assertNull(w1.lastError());
    }
  }

  // ---------------------------------------------------------------- helpers

  private static long index(C509Cert cert) {
    return cert.serialNumber().longValue() & INDEX_MASK;
  }

  private static String logIdSql(String caTaid) {
    return "(SELECT ID FROM MTC_LOG WHERE CA_TAID='" + caTaid + "' AND LOG_NO=1)";
  }

  /** @param extra additional MTC control entries, each starting with a comma. */
  private static String newMtcCa(String name, String caId, String extra) throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry(name, CertFormat.C509);
    entry.base().setMtcControl(new MtcControl("caid=" + caId
        + ",batch.interval=50ms,max.cert.lifetime=1d,landmark.interval=1h" + extra));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + caId, null, "1", null, null);
    caManager.addCertprofileToCa(CaH2TestEnv.PROFILE_TLS, name);
    Assert.assertTrue("CA " + name + " started", caManager.getSuccessfulCaNames().contains(name));
    return name;
  }

  private static C509Cert issue(String ca, String commonName) throws Exception {
    return CertUtil.parseCert(caManager.generateKeyCert(ca, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert()).c509();
  }

  private static List<C509Cert> issueConcurrently(String ca, int n) throws Exception {
    ExecutorService executor = Executors.newFixedThreadPool(n);
    try {
      List<Future<C509Cert>> futures = new ArrayList<>(n);
      for (int i = 0; i < n; i++) {
        String cn = "c" + i + ".example.org";
        futures.add(executor.submit(() -> issue(ca, cn)));
      }

      List<C509Cert> certs = new ArrayList<>(n);
      for (Future<C509Cert> f : futures) {
        certs.add(f.get());
      }
      return certs;
    } finally {
      executor.shutdownNow();
    }
  }

  private static void awaitPendingCount(String caTaid, long count) throws Exception {
    String sql = "SELECT COUNT(*) FROM MTC_PENDING WHERE LOG_ID=" + logIdSql(caTaid);
    long deadline = System.currentTimeMillis() + 5000;
    while (longValue(sql) != count && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    Assert.assertEquals(count, longValue(sql));
  }

  private static long longValue(String sql) throws Exception {
    try (Connection conn = mtcDatasource.getConnection();
         Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery(sql)) {
      Assert.assertTrue(rs.next());
      return rs.getLong(1);
    }
  }

  private static void update(String sql) throws Exception {
    try (Connection conn = mtcDatasource.getConnection();
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate(sql);
    }
  }

}
