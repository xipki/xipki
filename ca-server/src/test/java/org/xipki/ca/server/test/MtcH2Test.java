// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.pkix.mtc.Cosignature;
import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.MtcCertResponse;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.CertSizeEstimator;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.ca.server.mtc.MtcLog;
import org.xipki.ca.server.mtc.MtcStore;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.MtcOIDs;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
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
import java.util.HashSet;
import java.util.List;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Merkle Tree CA (draft-ietf-plants-merkle-tree-certs): CA certificate, issuance of standalone
 * certificates in batches, restart, incident detection, new log, landmarks.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcH2Test {

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static DataSourceWrapper mtcDatasource;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv("mtc");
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
    String ca = newMtcCa("mtc-cacert", "32473.11");
    X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
    TrustAnchorId caId = TrustAnchorId.ofText("32473.11");

    Assert.assertEquals(caId.toX500Name(), caCert.subject());
    Assert.assertEquals(caCert.subject(), caCert.issuer());
    Assert.assertArrayEquals("SKI is the CA ID", caId.binary(), caCert.subjectKeyId());
    Assert.assertEquals("unsigned (RFC 9925)", AlgorithmOIDs.id_alg_unsigned,
        caCert.getCert().getSignatureAlgorithm().getAlgorithm());
    Assert.assertTrue("cA", caCert.basicConstraints() >= 0);

    Extension extn = caCert.getCert().getExtension(
        ExtensionOIDs.id_pe_mtcCertificationAuthority_SHA256);
    Assert.assertNotNull("MTCCertificationAuthority", extn);
    Assert.assertTrue("critical", extn.isCritical());
    MTCCertificationAuthority mtcCa = extn.getMtcCertificationAuthority();
    Assert.assertEquals(BigInteger.ONE.shiftLeft(48), mtcCa.minSerial());
    Assert.assertEquals(MtcControl.MAX_SERIAL, mtcCa.maxSerial());
  }

  /** Extension mtcTlogPrefixURLs of C2SP mtc-tlog. */
  @Test
  public void tlogPrefixUrls() throws Exception {
    String key = MtcControl.KEY_TLOG_PREFIX_URLS;
    for (String url : new String[] {"example.org/mtc", "ftp://example.org", "http://",
        "https://example.org/mtc/", "https://ex\u00e4mple.org/mtc"}) {
      Assert.assertThrows(url, InvalidConfException.class,
          () -> new MtcControl("caid=32473.60," + key + "=" + url));
    }

    // not configured
    X509Cert without = caManager.getCaCerts(newMtcCa("mtc-nourl", "32473.61")).get(0).x509();
    Assert.assertNull(without.getCert().getExtension(MtcOIDs.id_mtcTlogPrefixURLs));

    // the profile mtc-tlog requires ML-DSA-44
    CaEntry p256 = CaH2TestEnv.newCaEntry("mtc-url-p256");
    p256.base().setMtcControl(new MtcControl("caid=32473.62," + key + "=http://a.org/32473.62"));
    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class, () -> caManager
        .generateRootCa(p256, "rootca", "trustAnchorID=32473.62", null, "1", null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("ML-DSA-44"));

    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.MLDSA44,
        new KeystoreGenerationParameters("CHANGEIT".toCharArray())).keystore();
    CaEntry entry = CaH2TestEnv.newCaEntry("mtc-url", "pkcs12",
        "algo=MLDSA44,password=CHANGEIT,keystore=base64:" + Base64.encodeToString(keystore));
    entry.base().setMtcControl(new MtcControl("caid=32473.63," + key
        + "=http://a.org/32473.63  https://b.org/x/32473.63"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=32473.63", null, "1", null, null);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains("mtc-url"));

    CertVariant caCert = caManager.getCaCerts("mtc-url").get(0);
    Extension extn = caCert.x509().getCert().getExtension(MtcOIDs.id_mtcTlogPrefixURLs);
    Assert.assertFalse(extn.isCritical());
    Asn1Sequence seq = Asn1Sequence.fromEncoded(extn.getExtnValue().getOctets());
    Assert.assertEquals(2, seq.size());
    Assert.assertEquals("http://a.org/32473.63", seq.getIA5StringAt(0).getString());
    Assert.assertEquals("https://b.org/x/32473.63", seq.getIA5StringAt(1).getString());

    Assert.assertTrue(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, entry.base().mtcControl()));
    Assert.assertFalse(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, new MtcControl("caid=32473.63")));
    Assert.assertFalse(SelfSignedCertBuilder.hasTlogPrefixUrls(
        caCert, new MtcControl("caid=32473.63," + key + "=http://a.org/32473.63")));
  }

  @Test
  public void subjectMustBeTheTrustAnchorId() throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry("mtc-badsubject");
    entry.base().setMtcControl(new MtcControl("caid=32473.12"));
    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateRootCa(entry, "rootca",
        "CN=mtc-badsubject,O=myorg,C=DE", null, "1", null, null));
  }

  @Test
  public void issueInBatches() throws Exception {
    String ca = newMtcCa("mtc-issue", "32473.13");
    X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
    MtcVerifier verifier = verifier(caCert);

    // concurrent requests: several entries per batch
    List<X509Cert> certs = issueConcurrently(ca, 6);
    Set<Long> indexes = new HashSet<>();
    for (X509Cert cert : certs) {
      Assert.assertEquals(MtcOIDs.id_alg_mtcProof,
          cert.getCert().getSignatureAlgorithm().getAlgorithm());
      Assert.assertEquals(caCert.subject(), cert.issuer());
      Assert.assertArrayEquals("AKI is the CA ID", caCert.subjectKeyId(), cert.authorityKeyId());

      BigInteger serial = cert.serialNumber();
      Assert.assertEquals("log number 1", 1, serial.shiftRight(48).intValue());

      MtcVerifier.Info info = verifier.verify(cert.getCert());
      Assert.assertEquals(1, info.logNumber());
      Assert.assertEquals(serial.longValue() & ((1L << 48) - 1), info.index());
      Assert.assertEquals(1, info.proof().signatures().size());
      Assert.assertTrue(MerkleTree.isValidSubtree(info.proof().start(), info.proof().end(),
          info.proof().end()));
      indexes.add(info.index());

      // lifetime is capped by max.cert.lifetime, notBefore and notAfter inclusive
      Assert.assertFalse(cert.notAfter().isAfter(Instant.now().plus(Duration.ofDays(1))));
      Assert.assertTrue("validity period exceeds max.cert.lifetime",
          cert.notAfter().getEpochSecond() - cert.notBefore().getEpochSecond() + 1
              <= Duration.ofDays(1).getSeconds());
    }
    Assert.assertEquals("distinct indexes", certs.size(), indexes.size());

    // the certificate is stored and can be revoked, the CRL is signed by the CA key
    BigInteger serial = certs.get(0).serialNumber();
    caManager.revokeCertificate(ca, serial, CrlReason.KEY_COMPROMISE, null);
    CertWithRevocationInfo revInfo = caManager.getCert(ca, serial);
    Assert.assertTrue(revInfo.isRevoked());
    java.security.cert.X509CRL crl = (java.security.cert.X509CRL)
        java.security.cert.CertificateFactory.getInstance("X.509").generateCRL(
            new java.io.ByteArrayInputStream(caManager.generateCrlOnDemand(ca).getEncoded()));
    crl.verify(caCert.publicKey());
    Assert.assertNotNull("revoked in CRL", crl.getRevokedCertificate(serial));

    // state of the log
    String info = caManager.getMtcInfo(ca);
    Assert.assertTrue(info, info.contains("entries:         6"));
    Assert.assertTrue(info, info.contains("checkpoint size: 6"));
    Assert.assertEquals("one checkpoint row", 6L,
        longValue("SELECT TREE_SIZE FROM MTC_LOG WHERE CA_TAID='32473.13'"));
  }

  @Test
  public void restartReloadsTheLog() throws Exception {
    String ca = newMtcCa("mtc-restart", "32473.14");
    issue(ca, "a.example.org");
    issue(ca, "b.example.org");

    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));

    X509Cert cert = issue(ca, "c.example.org");
    Assert.assertEquals("index continues", 2, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
    verifier(caManager.getCaCerts(ca).get(0).x509()).verify(cert.getCert());
  }

  @Test
  public void inconsistentLogIsDetected() throws Exception {
    String ca = newMtcCa("mtc-incident", "32473.15");
    issue(ca, "a.example.org");

    // modify an entry: the recomputed tree does not match the cosigned checkpoint
    update("UPDATE MTC_ENTRY SET LHASH='" + org.xipki.codec.Base64.encodeToString(new byte[32])
        + "' WHERE LOG_ID=(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.15' AND ACTIVE=1)");
    caManager.restartCa(ca);
    Assert.assertFalse("CA started", caManager.getSuccessfulCaNames().contains(ca));
    Assert.assertTrue(caManager.getFailedCaNames().contains(ca));

    // recovery: new log, the CA starts again
    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    X509Cert cert = issue(ca, "b.example.org");
    Assert.assertEquals(BigInteger.valueOf(2).shiftLeft(48), cert.serialNumber());
  }

  @Test
  public void newLog() throws Exception {
    String ca = newMtcCa("mtc-newlog", "32473.16");
    issue(ca, "a.example.org");

    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    X509Cert cert = issue(ca, "b.example.org");
    Assert.assertEquals(BigInteger.valueOf(2).shiftLeft(48), cert.serialNumber());
    verifier(caManager.getCaCerts(ca).get(0).x509()).verify(cert.getCert());
  }

  /** The log of another CA instance is not replaced, whether the CA runs here or not. */
  @Test
  public void newLogNeedsTheLease() throws Exception {
    String ca = newMtcCa("mtc-newlog-lease", "32473.70");
    issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    String sqlLogNo = "SELECT LOG_NO FROM MTC_LOG WHERE CA_TAID='32473.70' AND ACTIVE=1";

    update("UPDATE MTC_LEASE SET OWNER='other-instance',EXPIRY=" + Long.MAX_VALUE
        + " WHERE CA_TAID='32473.70'");
    MtcStore store = new MtcStore(mtcDatasource);
    IllegalStateException ex = Assert.assertThrows(IllegalStateException.class,
        () -> MtcLog.createNextLog("32473.70", store));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("another CA instance"));
    Assert.assertNull(store.createNextLog("32473.70", "me", Long.MAX_VALUE));
    Assert.assertThrows(CaMgmtException.class, () -> caManager.startNewMtcLog(ca));
    Assert.assertEquals(1L, longValue(sqlLogNo));

    // the lease of the other instance has expired
    log.renewLease();
    Assert.assertFalse(log.isHealthy());
    update("UPDATE MTC_LEASE SET EXPIRY=1 WHERE CA_TAID='32473.70'");
    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    Assert.assertTrue(log.isHealthy());
    issue(ca, "b.example.org");
  }

  /** The tasks of a CA which could not be started are stopped. */
  @Test
  public void failedStartLeavesNoTasks() throws Exception {
    String ca = newMtcCa("mtc-tasks", "32473.71");
    issue(ca, "a.example.org");
    caManager.restartCa(ca);
    int tasks = caManager.scheduledThreadPoolExecutor().getQueue().size();

    update("UPDATE MTC_ENTRY SET LHASH='" + org.xipki.codec.Base64.encodeToString(new byte[32])
        + "' WHERE LOG_ID=(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.71' AND ACTIVE=1)");
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getFailedCaNames().contains(ca));
    int tasksFailed = caManager.scheduledThreadPoolExecutor().getQueue().size();
    Assert.assertTrue(tasksFailed + " < " + tasks, tasksFailed < tasks);
    caManager.restartCa(ca);
    Assert.assertEquals(tasksFailed, caManager.scheduledThreadPoolExecutor().getQueue().size());

    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    Assert.assertEquals(tasks, caManager.scheduledThreadPoolExecutor().getQueue().size());
  }

  /** A restart does not postpone the next landmark by a complete interval. */
  @Test
  public void restartKeepsTheLandmarkSchedule() throws Exception {
    String ca = newMtcCa("mtc-lm-restart", "32473.72");
    issue(ca, "a.example.org");
    Thread.sleep(3000);
    caManager.restartCa(ca);
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    long secs = log.secondsToNextLandmark();
    Assert.assertTrue("seconds " + secs, secs > 3000 && secs <= 3598);

    // after a landmark, the certificates issued since then count
    Assert.assertTrue(log.allocateLandmark());
    caManager.restartCa(ca);
    secs = caManager.getCaInstance(ca).mtcLog().secondsToNextLandmark();
    Assert.assertTrue("seconds " + secs, secs > 3598);
  }

  @Test
  public void landmark() throws Exception {
    String ca = newMtcCa("mtc-landmark", "32473.17");
    X509Cert cert1 = issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();

    Assert.assertNull("no landmark yet", log.getLandmarkProof(1, 0));
    Assert.assertTrue(log.allocateLandmark());
    Assert.assertFalse("tree did not grow", log.allocateLandmark());

    X509Cert cert2 = issue(ca, "b.example.org");
    MtcLog.LandmarkProof proof = log.getLandmarkProof(1, 0);
    Assert.assertNotNull(proof);
    Assert.assertEquals(1, proof.landmarkNumber());
    Assert.assertNull("index 1 is not covered", log.getLandmarkProof(1, 1));

    // the landmark subtree hash evaluates from the entry and the proof
    MtcVerifier.Info info = verifier(caManager.getCaCerts(ca).get(0).x509())
        .verify(cert1.getCert());
    byte[] subtreeHash = MerkleTree.evaluateInclusionProof(proof.subtree().start(),
        proof.subtree().end(), 0, info.entryHash(), proof.inclusionProof());
    Assert.assertNotNull(subtreeHash);

    // landmark-relative certificate of cert1
    Ca caInstance = caManager.getCaInstance(ca);
    MtcCertResponse resp = caInstance.getMtcLandmarkCert(cert1.serialNumber());
    Assert.assertNotNull(resp.cert());
    Assert.assertEquals(1, resp.logNumber());
    Assert.assertEquals(1, resp.landmarkNumber());
    X509Certificate lmCert = X509Certificate.fromEncoded(resp.cert());
    Assert.assertArrayEquals(cert1.getCert().getTBSCertificate().getEncoded(),
        lmCert.getTBSCertificate().getEncoded());
    MtcProof lmProof = MtcProof.decode(lmCert.getSignature().getOctets());
    Assert.assertTrue("no signatures", lmProof.signatures().isEmpty());

    // relying party with the landmark subtree as trusted subtree, without cosigner keys
    X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
    MtcVerifier rp = new MtcVerifier(TrustAnchorId.ofText("32473.17"),
        BigInteger.ONE.shiftLeft(48), MtcControl.MAX_SERIAL)
        .addTrustedSubtree(1, proof.subtree().start(), proof.subtree().end(), subtreeHash);
    rp.verify(lmCert);
    // without the trusted subtree and without cosigner key, the certificate is not accepted
    MtcVerifier rp0 = new MtcVerifier(TrustAnchorId.ofText("32473.17"),
        BigInteger.ONE.shiftLeft(48), MtcControl.MAX_SERIAL);
    Assert.assertThrows(MtcVerifier.MtcVerificationException.class, () -> rp0.verify(lmCert));

    // cert2 is not covered by a landmark yet
    MtcCertResponse resp2 = caInstance.getMtcLandmarkCert(cert2.serialNumber());
    Assert.assertNull(resp2.cert());
    Assert.assertTrue(resp2.retryAfter() > 0);
    Assert.assertNotNull(caCert);
  }

  @Test
  public void revokedCertGetsNoLandmarkCert() throws Exception {
    String ca = newMtcCa("mtc-lmrevoked", "32473.18");
    X509Cert cert = issue(ca, "a.example.org");
    Ca caInstance = caManager.getCaInstance(ca);
    Assert.assertTrue(caInstance.mtcLog().allocateLandmark());
    Assert.assertNotNull(caInstance.getMtcLandmarkCert(cert.serialNumber()).cert());

    caManager.revokeCertificate(ca, cert.serialNumber(), CrlReason.KEY_COMPROMISE, null);
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> caInstance.getMtcLandmarkCert(cert.serialNumber()));
    Assert.assertEquals(ErrorCode.CERT_REVOKED, ex.errorCode());
  }

  @Test
  public void notBeforeAfterCappedNotAfterIsRejected() throws Exception {
    String ca = newMtcCa("mtc-notbefore", "32473.19");
    // max.cert.lifetime=1d: notAfter is capped before the requested notBefore
    Instant notBefore = Instant.now().plus(Duration.ofDays(2));
    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateKeyCert(ca,
        CaH2TestEnv.PROFILE_TLS, "CN=future.example.org,O=myorg,C=DE", notBefore, null));

    // nothing has been reserved: the next certificate has index 0
    X509Cert cert = issue(ca, "a.example.org");
    Assert.assertEquals(0, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
  }

  @Test
  public void caIdIsNormalized() throws Exception {
    Assert.assertEquals("32473.20", new MtcControl("caid=32473.020").caId());
    Assert.assertEquals("0.7", new MtcControl("caid=00.07").caId());
    Assert.assertThrows(InvalidConfException.class, () -> new MtcControl("caid=1..2"));
  }

  @Test
  public void certsMustBeSaved() throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry("mtc-nosave");
    entry.base().setMtcControl(new MtcControl("caid=32473.21"));
    entry.base().setSaveCert(false);
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=32473.21", null, "1", null, null);
    Assert.assertFalse("CA started", caManager.getSuccessfulCaNames().contains("mtc-nosave"));
  }

  @Test
  public void closedLogFailsAtOnce() throws Exception {
    String ca = newMtcCa("mtc-closed", "32473.22");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    long[] reserved = log.reserve();
    log.close();

    CompletableFuture<MtcLog.Inclusion> f = log.submit((int) reserved[0], reserved[1],
        MtcLogEntry.ofNullEntry(), null);
    Assert.assertTrue("completed at once", f.isCompletedExceptionally());
    ExecutionException ex = Assert.assertThrows(ExecutionException.class, f::get);
    Assert.assertTrue(ex.getCause() instanceof MtcLog.NotLoggedException);
    Assert.assertThrows(IllegalStateException.class, log::reserve);

    // the restarted CA continues the log
    caManager.restartCa(ca);
    X509Cert cert = issue(ca, "a.example.org");
    Assert.assertEquals(0, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
  }

  @Test
  public void failedBatchRequestRevokesInsteadOfRemoving() throws Exception {
    String ca = newMtcCa("mtc-batchreq", "32473.24");
    Ca caInstance = caManager.getCaInstance(ca);
    NameId byCa = caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA);
    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(byCa);

    CertTemplateData ok = new CertTemplateData(
        CertFormatTests.name(CertFormat.X509, "CN=ok.example.org,O=myorg,C=DE"),
        CertFormatTests.newKey(CertFormat.X509, KeySpec.P256), null, null, null,
        CaH2TestEnv.PROFILE_TLS);
    // notBefore after the capped notAfter: the second template fails
    CertTemplateData bad = new CertTemplateData(
        CertFormatTests.name(CertFormat.X509, "CN=bad.example.org,O=myorg,C=DE"),
        CertFormatTests.newKey(CertFormat.X509, KeySpec.P256),
        Instant.now().plus(Duration.ofDays(2)), null, null, CaH2TestEnv.PROFILE_TLS);

    Assert.assertThrows(OperationException.class,
        () -> caInstance.generateCerts(requestor, Arrays.asList(ok, bad), null));

    // the first certificate is in the log: it is kept and revoked
    BigInteger serial = BigInteger.ONE.shiftLeft(48);
    CertWithRevocationInfo info = caManager.getCert(ca, serial);
    Assert.assertNotNull("first certificate kept", info);
    Assert.assertTrue("first certificate revoked", info.isRevoked());
    Assert.assertEquals(CrlReason.CESSATION_OF_OPERATION, info.revInfo().reason());
  }

  @Test
  public void transientDatabaseErrorIsRetried() throws Exception {
    String ca = newMtcCa("mtc-retry", "32473.25");
    issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();

    update("ALTER TABLE MTC_ENTRY RENAME TO MTC_ENTRY_X");
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Future<X509Cert> f = executor.submit(() -> issue(ca, "b.example.org"));
      Thread.sleep(500);
      Assert.assertFalse("waiting for the database", f.isDone());
      Assert.assertTrue("not failed during the retries", log.isHealthy());

      update("ALTER TABLE MTC_ENTRY_X RENAME TO MTC_ENTRY");
      X509Cert cert = f.get(30, TimeUnit.SECONDS);
      Assert.assertEquals(1, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
      verifier(caManager.getCaCerts(ca).get(0).x509()).verify(cert.getCert());
      Assert.assertTrue(log.isHealthy());
    } finally {
      executor.shutdownNow();
      update("ALTER TABLE IF EXISTS MTC_ENTRY_X RENAME TO MTC_ENTRY");
    }
  }

  @Test
  public void leaseAllowsOnlyOneWriter() throws Exception {
    String ca = newMtcCa("mtc-lease", "32473.26");
    Ca caInstance = caManager.getCaInstance(ca);
    MtcControl control = caInstance.caInfo().mtcControl();

    // a second writer of the same log does not get the lease
    MtcLog second = new MtcLog(TrustAnchorId.ofText("32473.26"), control,
        new MtcStore(mtcDatasource), caInstance.caInfo().getSigner(null));
    second.setLeaseWait(Duration.ofMillis(200));
    IllegalStateException ex = Assert.assertThrows(IllegalStateException.class,
        () -> second.init((serial, entry, meta, inclusion) -> false));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("another CA instance"));
    second.close();
    // the failed second writer does not release the lease of the first one
    Assert.assertEquals(1L, longValue("SELECT COUNT(*) FROM MTC_LEASE WHERE CA_TAID='32473.26'"));
    issue(ca, "a.example.org");

    // restart: the lease is released and acquired again
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    issue(ca, "b.example.org");

    // the lease is taken over by another instance: the log fails at the next renewal
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    update("UPDATE MTC_LEASE SET OWNER='other-instance' WHERE CA_TAID='32473.26'");
    log.renewLease();
    Assert.assertFalse(log.isHealthy());
    Assert.assertThrows(CaMgmtException.class, () -> issue(ca, "c.example.org"));
  }

  /** The cause of a failed insertion of the lease is reported. */
  @Test
  public void leaseInsertErrorIsReported() {
    DataAccessException ex = Assert.assertThrows(DataAccessException.class,
        () -> new MtcStore(mtcDatasource).acquireLease("32473.80", "x".repeat(300), 1, 2));
    Assert.assertNotNull(ex.getMessage(), ex.getCause());
    Assert.assertFalse(ex.getMessage(), ex.getMessage().contains("concurrent modifications"));
  }

  /**
   * A batch must write neither entries nor the checkpoint if the lease has been lost in the
   * meantime.
   */
  @Test
  public void nothingIsSavedWithoutLease() throws Exception {
    String ca = newMtcCa("mtc-lease-lost", "32473.39");
    issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    String sqlTreeSize = "SELECT TREE_SIZE FROM MTC_LOG WHERE CA_TAID='32473.39' AND ACTIVE=1";
    long treeSize = longValue(sqlTreeSize);
    int logId = (int) longValue("SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.39' AND ACTIVE=1");
    String sqlEntries = "SELECT COUNT(*) FROM MTC_ENTRY WHERE LOG_ID=" + logId;
    long entries = longValue(sqlEntries);

    // taken over by another instance, not yet noticed by the renewal
    update("UPDATE MTC_LEASE SET OWNER='other-instance' WHERE CA_TAID='32473.39'");
    Assert.assertThrows(CaMgmtException.class, () -> issue(ca, "b.example.org"));
    Assert.assertFalse(log.isHealthy());
    Assert.assertEquals("no entry stored", entries, longValue(sqlEntries));

    // lost after the entries have been stored
    Assert.assertFalse(new MtcStore(mtcDatasource).saveCheckpoint("32473.39", "me",
        Long.MAX_VALUE, logId, treeSize + 1, 1, new byte[32], new byte[1],
        Collections.emptyList()));
    Assert.assertEquals("checkpoint not overwritten", treeSize, longValue(sqlTreeSize));
    Assert.assertEquals("lease of the other instance is kept", 1L, longValue(
        "SELECT COUNT(*) FROM MTC_LEASE WHERE CA_TAID='32473.39' AND OWNER='other-instance'"));
  }

  @Test
  public void slaveDoesNotIssueMtcCerts() throws Exception {
    String ca = newMtcCa("mtc-slave", "32473.27");
    X509Cert cert = issue(ca, "a.example.org");

    CaManagerImpl slave = env.newSlaveCaManager();
    try {
      Ca slaveCa = slave.getCaInstance(ca);
      Assert.assertNotNull("CA loaded by the slave", slaveCa);
      Assert.assertNull("no log in slave mode", slaveCa.mtcLog());

      NameId byCa = slave.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA);
      RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(byCa);
      CertTemplateData template = new CertTemplateData(
          CertFormatTests.name(CertFormat.X509, "CN=slave.example.org,O=myorg,C=DE"),
          CertFormatTests.newKey(CertFormat.X509, KeySpec.P256), null, null, null,
          CaH2TestEnv.PROFILE_TLS);
      OperationException ex = Assert.assertThrows(OperationException.class,
          () -> slaveCa.generateCert(requestor, template, null));
      Assert.assertEquals(ErrorCode.NOT_PERMITTED, ex.errorCode());

      ex = Assert.assertThrows(OperationException.class,
          () -> slaveCa.getMtcLandmarkCert(cert.serialNumber()));
      Assert.assertEquals(ErrorCode.NOT_PERMITTED, ex.errorCode());
    } finally {
      slave.close();
    }

    // the master is not affected by the slave
    Assert.assertTrue(caManager.getCaInstance(ca).mtcLog().isHealthy());
    issue(ca, "b.example.org");
  }

  @Test
  public void tooLargeCertIsRejectedBeforeLogging() throws Exception {
    String ca = newMtcCa("mtc-maxsize", "32473.28");
    String profileName = "tls-ec-small";
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, profileName), "xijson",
        profileConf(CaH2TestEnv.PROFILE_TLS).replace("\"maxSize\": 8400", "\"maxSize\": 600")));
    caManager.addCertprofileToCa(profileName, ca);

    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class, () -> X509Util.parseCert(
        caManager.generateKeyCert(ca, profileName, "CN=big.example.org,O=myorg,C=DE", null, null)
            .cert()));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("would exceed"));

    // the reserved index 0 is filled with null_entry, no certificate is recorded
    X509Cert cert = issue(ca, "a.example.org");
    Assert.assertEquals(1, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
    Assert.assertNull(caManager.getCert(ca, BigInteger.ONE.shiftLeft(48)));
    Assert.assertEquals(0L, longValue("SELECT ETYPE FROM MTC_ENTRY WHERE IDX=0 AND LOG_ID="
        + "(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.28' AND ACTIVE=1)"));
  }

  @Test
  public void profileWithoutExpirationIsRejected() throws Exception {
    String ca = newMtcCa("mtc-undefined", "32473.35");
    String conf = profileConf(CaH2TestEnv.PROFILE_TLS);
    String undefinedConf = conf.replace("\"validity\": \"5y\"", "\"validity\": \"UNDEFINED\"");
    Assert.assertNotEquals(conf, undefinedConf);

    // not associated with a Merkle Tree CA
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, "tls-undefined"), "xijson",
        undefinedConf));
    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
        () -> caManager.addCertprofileToCa("tls-undefined", ca));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("well-defined expiration"));
    // but with a normal CA
    caManager.addCertprofileToCa("tls-undefined", CaH2TestEnv.CA_NAME);

    // a profile changed after the association is rejected at issuance, nothing is logged
    caManager.addCertprofile(new CertprofileEntry(new NameId(null, "tls-changed"), "xijson",
        conf));
    caManager.addCertprofileToCa("tls-changed", ca);
    caManager.changeCertprofile("tls-changed", null, undefinedConf);
    ex = Assert.assertThrows(CaMgmtException.class, () -> caManager.generateKeyCert(ca,
        "tls-changed", "CN=undefined.example.org,O=myorg,C=DE", null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("well-defined expiration"));

    X509Cert cert = issue(ca, "a.example.org");
    Assert.assertEquals(0, cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
  }

  @Test
  public void landmarkExpiryCoversTheNotAfterOfItsEntries() throws Exception {
    String ca = newMtcCa("mtc-lmexpiry", "32473.36");
    issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    Assert.assertTrue(log.allocateLandmark());
    long expiry1 = log.landmarks().get(0).expiry();

    // issued with max.cert.lifetime=1d, covered by the next landmark
    X509Cert b = issue(ca, "b.example.org");
    long notAfterB = b.notAfter().getEpochSecond();

    // max.cert.lifetime decreased; the CA is restarted and reads the entries since landmark 1
    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, ca));
    change.setMtcControl("caid=32473.36,batch.interval=50ms,max.cert.lifetime=1h,"
        + "landmark.interval=1h");
    caManager.changeCa(change);
    log = caManager.getCaInstance(ca).mtcLog();

    Assert.assertTrue(log.allocateLandmark());
    long expiry2 = log.landmarks().get(1).expiry();
    Assert.assertTrue("not before notAfter of b", expiry2 >= notAfterB);
    Assert.assertTrue("not before landmark 1", expiry2 >= expiry1);

    // notAfter capped at 1h; the expiry is not before that of landmark 2
    X509Cert c = issue(ca, "c.example.org");
    Assert.assertTrue(c.notAfter().isBefore(Instant.now().plus(Duration.ofHours(2))));
    Assert.assertTrue(log.allocateLandmark());
    Assert.assertEquals(expiry2, log.landmarks().get(2).expiry());
  }

  @Test
  public void emptyBatchKeepsTheCheckpoint() throws Exception {
    String ca = newMtcCa("mtc-emptybatch", "32473.37");
    issue(ca, "a.example.org");
    String where = " FROM MTC_LOG WHERE CA_TAID='32473.37' AND ACTIVE=1";
    long cpTime = longValue("SELECT CP_TIME" + where);
    long subtrees = longValue("SELECT COUNT(*) FROM MTC_SUBTREE WHERE LOG_ID=(SELECT ID"
        + where + ")");

    // many batch intervals (50ms) without new entries, CP_TIME is in seconds
    Thread.sleep(2100);
    Assert.assertEquals(1, longValue("SELECT TREE_SIZE" + where));
    Assert.assertEquals("checkpoint not signed again", cpTime, longValue("SELECT CP_TIME" + where));
    Assert.assertEquals(subtrees, longValue("SELECT COUNT(*) FROM MTC_SUBTREE WHERE LOG_ID="
        + "(SELECT ID" + where + ")"));
  }

  @Test
  public void maxWaitTimeCoversReservationTimeout() throws Exception {
    String ca = newMtcCa("mtc-wait", "32473.23");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    // reservation timeout (60s) + retries (60s) + 2 batches
    Assert.assertTrue(log.maxWaitTime().compareTo(Duration.ofSeconds(120)) > 0);
    // proof size: indexes, empty extensions, one hash at least and the cosignature
    Assert.assertTrue(log.estimatedProofSize(0) >= 2 + 8 + 8 + 2 + 32 + 2 + 1);
  }

  @Test
  public void proofSizeOfANewLogIsNotUnderestimated() throws Exception {
    String ca = newMtcCa("mtc-estimate", "32473.38");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    // before the first signature of the log
    int estimated = log.estimatedProofSize(0);

    X509Cert cert = issue(ca, "a.example.org");
    int actual = cert.getCert().getSignature().getOctets().length;
    Assert.assertTrue("estimated " + estimated + " < actual " + actual, estimated >= actual);

    // the encoded proof with two hashes and the largest signature of the CA
    int maxSig = CertSizeEstimator.maxSignatureSize(
        caManager.getCaInstance(ca).caInfo().caKeySpec());
    Assert.assertEquals(new MtcProof(Collections.emptyList(), 0, 1,
        List.of(new byte[32], new byte[32]), List.of(new Cosignature(
            TrustAnchorId.ofText("32473.38"), new byte[maxSig]))).encode().length, estimated);
  }

  @Test
  public void maxSignatureSize() {
    Assert.assertEquals(2420, CertSizeEstimator.maxSignatureSize(KeySpec.MLDSA44));
    Assert.assertEquals(4627, CertSizeEstimator.maxSignatureSize(KeySpec.MLDSA87));
    Assert.assertEquals(64, CertSizeEstimator.maxSignatureSize(KeySpec.ED25519));
    Assert.assertEquals(256, CertSizeEstimator.maxSignatureSize(KeySpec.RSA2048));
    // DER ECDSA: SEQUENCE header + 2 INTEGERs of at most fieldSize + 1 bytes
    Assert.assertEquals(72, CertSizeEstimator.maxSignatureSize(KeySpec.P256));
    Assert.assertEquals(141, CertSizeEstimator.maxSignatureSize(KeySpec.P521));
    Assert.assertEquals(2420 + 64, CertSizeEstimator.maxSignatureSize(KeySpec.MLDSA44_ED25519));
    Assert.assertEquals(0, CertSizeEstimator.maxSignatureSize(KeySpec.MLKEM768));
    Assert.assertEquals(0, CertSizeEstimator.maxSignatureSize(null));
    // C509: ECDSA r || s
    Assert.assertEquals(64, CertSizeEstimator.maxC509SignatureSize(KeySpec.P256));
    Assert.assertEquals(2420, CertSizeEstimator.maxC509SignatureSize(KeySpec.MLDSA44));
  }

  @Test
  public void crashWindowIsReconciled() throws Exception {
    String ca = newMtcCa("mtc-reconcile", "32473.29");
    issue(ca, "a.example.org");
    X509Cert b = issue(ca, "b.example.org");
    X509Cert c = issue(ca, "c.example.org");
    Assert.assertEquals(2, c.serialNumber().longValue() & 0xFFFFFFFFFFFFL);

    // the pending rows are deleted once the certificates are recorded
    awaitPendingCount("32473.29", 0);

    // crash between the storage of the entries and of the certificates b and c; no signed
    // subtree for c (as if the CA had crashed before the cosigning)
    int caId = caManager.idNameMap().getCa(ca).id();
    caUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN IN ('"
        + b.serialNumber().toString(16) + "','" + c.serialNumber().toString(16) + "')");
    update("DELETE FROM MTC_SUBTREE WHERE START2=2 AND LOG_ID=(SELECT ID FROM MTC_LOG "
        + "WHERE CA_TAID='32473.29')");
    String logIdSql = "(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.29' AND LOG_NO=1)";
    insertPending(logIdSql, 1, b);
    insertPending(logIdSql, 2, c);
    Assert.assertNull(caManager.getCert(ca, b.serialNumber()));

    // the restarted CA records b and c as revoked
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));

    CertWithRevocationInfo bInfo = caManager.getCert(ca, b.serialNumber());
    Assert.assertNotNull("b recorded", bInfo);
    Assert.assertTrue("b revoked", bInfo.isRevoked());
    Assert.assertEquals(CrlReason.CESSATION_OF_OPERATION, bInfo.revInfo().reason());
    // rebuilt from the entry, the stored public key and the signed subtree
    Assert.assertArrayEquals(b.getEncoded(), bInfo.cert().cert().getEncoded());

    CertWithRevocationInfo cInfo = caManager.getCert(ca, c.serialNumber());
    Assert.assertNotNull("c recorded", cInfo);
    Assert.assertTrue("c revoked", cInfo.isRevoked());
    X509Certificate cCert = cInfo.cert().cert().x509().getCert();
    Assert.assertArrayEquals(c.getCert().getTBSCertificate().getEncoded(),
        cCert.getTBSCertificate().getEncoded());
    MtcProof proof = MtcProof.decode(cCert.getSignature().getOctets());
    Assert.assertTrue("placeholder proof", proof.signatures().isEmpty());

    Assert.assertFalse("a not revoked",
        caManager.getCert(ca, BigInteger.ONE.shiftLeft(48)).isRevoked());
    Assert.assertEquals(0, pendingCount("32473.29"));
  }

  @Test
  public void inactiveLogIsReconciledAfterIncident() throws Exception {
    String ca = newMtcCa("mtc-rc-incident", "32473.30");
    issue(ca, "a.example.org");
    X509Cert b = issue(ca, "b.example.org");
    awaitPendingCount("32473.30", 0);

    // crash before b is recorded, and the entry a is corrupted: the CA does not start
    int caId = caManager.idNameMap().getCa(ca).id();
    caUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN='"
        + b.serialNumber().toString(16) + "'");
    String logIdSql = "(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.30' AND LOG_NO=1)";
    insertPending(logIdSql, 1, b);
    update("UPDATE MTC_ENTRY SET LHASH='" + org.xipki.codec.Base64.encodeToString(new byte[32])
        + "' WHERE IDX=0 AND LOG_ID=" + logIdSql);
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getFailedCaNames().contains(ca));

    // offline recovery: the restarted CA reconciles the cosigned part of the old log
    Assert.assertEquals(2, caManager.startNewMtcLog(ca));
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));

    CertWithRevocationInfo bInfo = caManager.getCert(ca, b.serialNumber());
    Assert.assertNotNull("b recorded", bInfo);
    Assert.assertTrue("b revoked", bInfo.isRevoked());
    // the subtree of b is consistent with the entries: b is rebuilt with its real proof
    Assert.assertArrayEquals(b.getEncoded(), bInfo.cert().cert().getEncoded());
    Assert.assertFalse("a not revoked",
        caManager.getCert(ca, BigInteger.ONE.shiftLeft(48)).isRevoked());
    Assert.assertEquals(0, pendingCount("32473.30"));
  }

  @Test
  public void staleEntryIsReconciled() throws Exception {
    String ca = newMtcCa("mtc-rc-stale", "32473.31");
    X509Cert template = issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();

    // an entry whose certificate is not recorded by the CA, e.g. because its storage failed
    long[] reserved = log.reserve();
    BigInteger serial = BigInteger.valueOf(reserved[0]).shiftLeft(48)
        .or(BigInteger.valueOf(reserved[1]));
    X509TBSCertificate t = template.getCert().getTBSCertificate();
    X509TBSCertificate tbs = new X509TBSCertificate(2, new Asn1Integer(serial), t.getSignature(),
        t.getIssuer(), t.getValidity(), t.getSubject(), t.getSubjectPublicKeyInfo(),
        t.getExtensions());
    MtcLog.EntryMeta meta = new MtcLog.EntryMeta(
        t.getSubjectPublicKeyInfo().getEncoded(Asn1Encoding.DER),
        caManager.idNameMap().getCertprofile(CaH2TestEnv.PROFILE_TLS).id(),
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA).id(), null);
    log.submit((int) reserved[0], reserved[1], MtcLogEntry.ofTbsCertEntry(
        Collections.emptyList(), TBSCertificateLogEntry.of(tbs)), meta).get(10, TimeUnit.SECONDS);

    // not yet stale
    Assert.assertEquals(0, log.reconcileStale(Duration.ofHours(1)));
    Assert.assertNull(caManager.getCert(ca, serial));
    awaitPendingCount("32473.31", 1);

    Assert.assertEquals(1, log.reconcileStale(Duration.ZERO));
    CertWithRevocationInfo info = caManager.getCert(ca, serial);
    Assert.assertNotNull("recorded", info);
    Assert.assertTrue("revoked", info.isRevoked());
    verifier(caManager.getCaCerts(ca).get(0).x509()).verify(info.cert().cert().x509().getCert());

    // nothing left
    Assert.assertEquals(0, log.reconcileStale(Duration.ZERO));
    Assert.assertEquals(0, pendingCount("32473.31"));
  }

  /**
   * Rejects the next {@code failInserts} insertions and all updates of the table CERT, i.e.
   * a stored certificate cannot be revoked afterwards.
   */
  public static final class CertTableTrigger implements org.h2.api.Trigger {

    private static volatile int failInserts;

    @Override
    public void fire(Connection conn, Object[] oldRow, Object[] newRow)
        throws java.sql.SQLException {
      if (oldRow != null) {
        throw new java.sql.SQLException("update rejected by the test");
      }
      if (failInserts > 0) {
        failInserts--;
        throw new java.sql.SQLException("insertion rejected by the test");
      }
    }

  }

  private static void createCertTrigger(int failInserts) throws Exception {
    CertTableTrigger.failInserts = failInserts;
    caUpdate("CREATE TRIGGER TEST_CERT_TRIGGER BEFORE INSERT, UPDATE ON CERT FOR EACH ROW CALL '"
        + CertTableTrigger.class.getName() + "'");
  }

  /** The reconciled certificate is never valid, even if it cannot be revoked afterwards. */
  @Test
  public void reconciledCertIsSavedAsRevoked() throws Exception {
    String ca = newMtcCa("mtc-rc-atomic", "32473.86");
    X509Cert a = issue(ca, "a.example.org");
    awaitPendingCount("32473.86", 0);
    int caId = caManager.idNameMap().getCa(ca).id();
    caUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN='"
        + a.serialNumber().toString(16) + "'");
    insertPending("(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.86')", 0, a);

    createCertTrigger(0);
    try {
      caManager.restartCa(ca);
    } finally {
      caUpdate("DROP TRIGGER TEST_CERT_TRIGGER");
    }

    assertRevokedAsUndelivered(caManager.getCert(ca, a.serialNumber()));
    Assert.assertEquals(0, pendingCount("32473.86"));
  }

  /** As above, for a certificate whose issuance fails after its entry has been logged. */
  @Test
  public void undeliveredCertIsSavedAsRevoked() throws Exception {
    String ca = newMtcCa("mtc-undelivered", "32473.87");
    X509Cert a = issue(ca, "a.example.org");

    createCertTrigger(1);
    try {
      Assert.assertThrows(CaMgmtException.class, () -> issue(ca, "b.example.org"));
    } finally {
      caUpdate("DROP TRIGGER TEST_CERT_TRIGGER");
    }

    assertRevokedAsUndelivered(caManager.getCert(ca, a.serialNumber().add(BigInteger.ONE)));
    Assert.assertFalse("a not revoked", caManager.getCert(ca, a.serialNumber()).isRevoked());
  }

  /** The pending row of a delivered certificate may still exist after a restart. */
  @Test
  public void deliveredCertWithPendingRowIsNotRevoked() throws Exception {
    String ca = newMtcCa("mtc-rc-delivered", "32473.88");
    X509Cert a = issue(ca, "a.example.org");
    awaitPendingCount("32473.88", 0);
    insertPending("(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.88')", 0, a);

    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    Assert.assertFalse(caManager.getCert(ca, a.serialNumber()).isRevoked());
    Assert.assertEquals(0, pendingCount("32473.88"));
  }

  private static void assertRevokedAsUndelivered(CertWithRevocationInfo info) {
    Assert.assertNotNull("recorded", info);
    Assert.assertTrue("revoked", info.isRevoked());
    Assert.assertEquals(CrlReason.CESSATION_OF_OPERATION, info.revInfo().reason());
    Assert.assertNotNull(info.revInfo().revocationTime());
    Assert.assertNull(info.revInfo().invalidityTime());
  }

  @Test
  public void onlyTheTuningOfTheMtcControlCanBeChanged() throws Exception {
    String ca = newMtcCa("mtc-change", "32473.32");
    String base = "caid=32473.32,batch.interval=50ms,max.cert.lifetime=1d";

    for (String conf : new String[] {"NULL", "caid=32473.33,batch.interval=50ms",
        base + ",datasource=other"}) {
      ChangeCaEntry change = new ChangeCaEntry(new NameId(null, ca));
      change.setMtcControl(conf);
      Assert.assertThrows(conf, CaMgmtException.class, () -> caManager.changeCa(change));
    }

    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, ca));
    change.setMtcControl(base + ",landmark.interval=2h");
    caManager.changeCa(change);
    Assert.assertEquals(Duration.ofHours(2),
        caManager.getCa(ca).base().mtcControl().landmarkInterval());
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    issue(ca, "a.example.org");

    // a normal CA does not become a Merkle Tree CA
    ChangeCaEntry add = new ChangeCaEntry(new NameId(null, CaH2TestEnv.CA_NAME));
    add.setMtcControl("caid=32473.34");
    Assert.assertThrows(CaMgmtException.class, () -> caManager.changeCa(add));
  }

  private static long pendingCount(String caTaid) throws Exception {
    return longValue("SELECT COUNT(*) FROM MTC_PENDING WHERE LOG_ID IN "
        + "(SELECT ID FROM MTC_LOG WHERE CA_TAID='" + caTaid + "')");
  }

  private static void awaitPendingCount(String caTaid, long count) throws Exception {
    long deadline = System.currentTimeMillis() + 5000;
    while (pendingCount(caTaid) != count && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    Assert.assertEquals(count, pendingCount(caTaid));
  }

  /**
   * Inserts the pending row of a certificate, as left by a crash before the certificate has
   * been recorded.
   */
  private static void insertPending(String logIdSql, long index, X509Cert cert)
      throws Exception {
    String spki = org.xipki.codec.Base64.encodeToString(
        cert.getCert().getTBSCertificate().getSubjectPublicKeyInfo().getEncoded(Asn1Encoding.DER));
    update("INSERT INTO MTC_PENDING (LOG_ID,IDX,SPKI,PID,RID,TID) VALUES (" + logIdSql + ","
        + index + ",'" + spki + "',"
        + caManager.idNameMap().getCertprofile(CaH2TestEnv.PROFILE_TLS).id() + ","
        + caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA).id() + ",NULL)");
  }

  // ---------------------------------------------------------------- helpers

  private static void caUpdate(String sql) throws Exception {
    try (Connection conn = env.caDatasource().getConnection();
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate(sql);
    }
  }

  @Test
  public void externalCosignaturesAreInTheProof() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.951");
         TestWitness w2 = new TestWitness("32473.95")) {
      String ca = newMtcCa("mtc-cosign", "32473.50", null, w1, w2);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcVerifier verifier = verifier(caCert, w1, w2).setRequiredCosignatures(3);
      Assert.assertTrue(caManager.getMtcInfo(ca),
          caManager.getMtcInfo(ca).contains("32473.951"));

      for (X509Cert cert : issueConcurrently(ca, 4)) {
        List<Cosignature> sigs = verifier.verify(cert.getCert()).proof().signatures();
        // sorted by the cosigner ID: shorter first, then lexicographic
        Assert.assertEquals(Arrays.asList("32473.50", "32473.95", "32473.951"),
            Arrays.asList(sigs.get(0).cosignerId().text(), sigs.get(1).cosignerId().text(),
                sigs.get(2).cosignerId().text()));
      }

      // the CA knows the cosigned tree size: consistency proof, no conflict
      verifier.verify(issue(ca, "x.example.org").getCert());
      Assert.assertEquals(0, w1.conflicts());

      // the witness has lost its state: 409, then again with its tree size
      w1.forget();
      X509Cert y = issue(ca, "y.example.org");
      verifier.verify(y.getCert());
      Assert.assertEquals(1, w1.conflicts());
      Assert.assertNull(w1.lastError(), w1.lastError());
      Assert.assertNull(w2.lastError(), w2.lastError());
      awaitPendingCount("32473.50", 0);

      // crash before the certificate is recorded: rebuilt with the stored cosignatures
      int caId = caManager.idNameMap().getCa(ca).id();
      caUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN='"
          + y.serialNumber().toString(16) + "'");
      insertPending("(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.50' AND LOG_NO=1)",
          y.serialNumber().longValue() & 0xFFFFFFFFFFFFL, y);
      caManager.restartCa(ca);
      Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
      CertWithRevocationInfo yInfo = caManager.getCert(ca, y.serialNumber());
      Assert.assertNotNull("y recorded", yInfo);
      Assert.assertArrayEquals(y.getEncoded(), yInfo.cert().cert().getEncoded());

      // after the restart the CA does not know the cosigned sizes: 409
      verifier.verify(issue(ca, "z.example.org").getCert());
      Assert.assertEquals(2, w1.conflicts());
      Assert.assertNull(w1.lastError(), w1.lastError());
    }
  }

  @Test
  public void unavailableCosignerWithMinimum() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.961");
         TestWitness w2 = new TestWitness("32473.962")) {
      String ca = newMtcCa("mtc-cosign-min", "32473.51", 1, w1, w2);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      w2.setAvailable(false);

      X509Cert cert = issue(ca, "a.example.org");
      MtcProof proof = verifier(caCert, w1, w2).setRequiredCosignatures(2)
          .verify(cert.getCert()).proof();
      Assert.assertEquals(2, proof.signatures().size());
      Assert.assertEquals("32473.961", proof.signatures().get(1).cosignerId().text());
    }
  }

  @Test
  public void batchWaitsForTheRequiredCosigners() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.971");
         TestWitness w2 = new TestWitness("32473.972")) {
      // cosigners.min defaults to all cosigners
      String ca = newMtcCa("mtc-cosign-all", "32473.52", null, w1, w2);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      w1.setAvailable(false);

      ExecutorService executor = Executors.newSingleThreadExecutor();
      try {
        Future<X509Cert> future = executor.submit(() -> issue(ca, "a.example.org"));
        Thread.sleep(1000);
        Assert.assertFalse("issued without all cosignatures", future.isDone());

        w1.setAvailable(true);
        X509Cert cert = future.get(30, TimeUnit.SECONDS);
        Assert.assertEquals(3, verifier(caCert, w1, w2).setRequiredCosignatures(3)
            .verify(cert.getCert()).proof().signatures().size());
      } finally {
        executor.shutdownNow();
      }
    }
  }

  /** A cosigner which sends only the response headers does not take the threads for ever. */
  @Test
  public void stalledCosignerDoesNotBlockTheOthers() throws Exception {
    try (TestWitness stalled = new TestWitness("32473.982");
         TestWitness w1 = new TestWitness("32473.983")) {
      String ca = newMtcCa("mtc-cosign-stall", "32473.73", 1, stalled, w1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      // three times: 2 add-checkpoint and 2 sign-subtree requests of at most 5 seconds each
      Assert.assertTrue(log.maxWaitTime().compareTo(Duration.ofSeconds(120 + 3 * 20)) > 0);

      stalled.stallBody();
      for (int i = 0; i < 3; i++) {
        Assert.assertEquals(2, verifier(caCert, w1).setRequiredCosignatures(2)
            .verify(issue(ca, "c" + i + ".example.org").getCert()).proof().signatures().size());
      }
      Assert.assertTrue(log.isHealthy());
    }
  }

  /** The entries stored before a restart are cosigned externally at the start. */
  @Test
  public void storedEntriesAreCosignedAtTheStart() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.984")) {
      String ca = newMtcCa("mtc-cosign-start", "32473.74", null, w1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      issue(ca, "a.example.org");
      w1.setAvailable(false);
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      addNullEntries(log, 300);
      String sql = " FROM MTC_LOG WHERE CA_TAID='32473.74' AND ACTIVE=1";
      long deadline = System.currentTimeMillis() + 20_000;
      while (longValue("SELECT COUNT(*) FROM MTC_ENTRY WHERE LOG_ID=(SELECT ID" + sql + ")") < 301
          && System.currentTimeMillis() < deadline) {
        Thread.sleep(50);
      }
      Assert.assertEquals(1, longValue("SELECT TREE_SIZE" + sql));

      w1.setAvailable(true);
      caManager.restartCa(ca);
      Assert.assertEquals(301, longValue("SELECT TREE_SIZE" + sql));
      verifier(caCert, w1).setRequiredCosignatures(2)
          .verify(issue(ca, "b.example.org").getCert());
      Assert.assertNull(w1.lastError(), w1.lastError());
    }
  }

  /** The commit of a landmark succeeded, but the CA got an error. */
  @Test
  public void landmarkStoredInSpiteOfAnError() throws Exception {
    String ca = newMtcCa("mtc-lm-lost", "32473.75");
    issue(ca, "a.example.org");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    long expiry = Instant.now().plus(Duration.ofDays(1)).getEpochSecond();
    update("INSERT INTO MTC_LANDMARK (LOG_ID,LM_NO,TREE_SIZE,EXPIRY) VALUES ((SELECT ID FROM "
        + "MTC_LOG WHERE CA_TAID='32473.75'),1,1," + expiry + ")");
    Assert.assertTrue(log.allocateLandmark());
    Assert.assertEquals(1, log.landmarks().size());

    issue(ca, "b.example.org");
    Assert.assertTrue(log.allocateLandmark());
    Assert.assertEquals(2, log.landmarks().get(1).number());
    Assert.assertEquals(2, log.landmarks().get(1).treeSize());
  }

  /** A pending entry whose certificate cannot be recorded does not prevent the start. */
  @Test
  public void unknownProfileOfAPendingEntryDoesNotPreventTheStart() throws Exception {
    String ca = newMtcCa("mtc-rc-profile", "32473.76");
    X509Cert a = issue(ca, "a.example.org");
    awaitPendingCount("32473.76", 0);
    int caId = caManager.idNameMap().getCa(ca).id();
    caUpdate("DELETE FROM CERT WHERE CA_ID=" + caId + " AND SN='"
        + a.serialNumber().toString(16) + "'");
    insertPending("(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.76')", 0, a);
    String where = " WHERE LOG_ID=(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.76')";
    long pid = longValue("SELECT PID FROM MTC_PENDING" + where);
    update("UPDATE MTC_PENDING SET PID=9999" + where);

    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    issue(ca, "b.example.org");
    awaitPendingCount("32473.76", 1);
    Assert.assertNull(caManager.getCert(ca, a.serialNumber()));

    // retried while the CA is running
    update("UPDATE MTC_PENDING SET PID=" + pid + where);
    caManager.getCaInstance(ca).mtcLog().reconcileStale(Duration.ZERO);
    Assert.assertTrue(caManager.getCert(ca, a.serialNumber()).isRevoked());
    Assert.assertEquals(0, pendingCount("32473.76"));
  }

  @Test
  public void slowCosignerDoesNotBlockTheLog() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.981")) {
      String ca = newMtcCa("mtc-cosign-slow", "32473.54", null, w1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      w1.hold();

      ExecutorService executor = Executors.newFixedThreadPool(3);
      try {
        Future<X509Cert> a = executor.submit(() -> issue(ca, "a.example.org"));
        Assert.assertTrue("batch calls the witness", w1.awaitHeldRequest(20));

        // the witness call holds no lock of the log: reserve, info and a further request
        Future<long[]> reserved = executor.submit(log::reserve);
        long[] r = reserved.get(5, TimeUnit.SECONDS);
        log.cancel((int) r[0], r[1]);
        Assert.assertTrue(executor.submit(log::info).get(5, TimeUnit.SECONDS)
            .contains("cosigners"));
        Future<X509Cert> b = executor.submit(() -> issue(ca, "b.example.org"));
        Thread.sleep(500);
        Assert.assertFalse("issued without the cosignature", a.isDone() || b.isDone());

        w1.release();
        for (Future<X509Cert> f : List.of(a, b)) {
          Assert.assertEquals(2, verifier(caCert, w1).setRequiredCosignatures(2)
              .verify(f.get(30, TimeUnit.SECONDS).getCert()).proof().signatures().size());
        }
        Assert.assertNull(w1.lastError());
      } finally {
        w1.release();
        executor.shutdownNow();
      }
    }
  }

  @Test
  public void tilesAreStoredAndChecked() throws Exception {
    String ca = newMtcCa("mtc-tiles", "32473.60");
    MtcLog log = caManager.getCaInstance(ca).mtcLog();
    int n = 65536 + 300;
    for (CompletableFuture<MtcLog.Inclusion> f : addNullEntries(log, n)) {
      f.get(120, TimeUnit.SECONDS);
    }
    X509Cert a = issue(ca, "a.example.org");
    Assert.assertEquals(n, a.serialNumber().longValue() & 0xFFFFFFFFFFFFL);

    // n + 1 entries: tile 1/0 complete, 1/1 with 1 hash, 2/0 with 1 hash
    String logIdSql = "(SELECT ID FROM MTC_LOG WHERE CA_TAID='32473.60' AND ACTIVE=1)";
    String tileCount = "SELECT COUNT(*) FROM MTC_TILE WHERE LOG_ID=" + logIdSql;
    Assert.assertEquals(3, longValue(tileCount));
    String result = caManager.checkMtcLog(ca, false);
    Assert.assertTrue(result, result.startsWith("OK"));
    Assert.assertTrue(result, result.contains("3 checked"));

    // restart: from the right edge of the tiles
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
    verifier(caCert).verify(a.getCert());
    X509Cert b = issue(ca, "b.example.org");
    Assert.assertEquals(n + 1, b.serialNumber().longValue() & 0xFFFFFFFFFFFFL);
    verifier(caCert).verify(b.getCert());

    // a wrong complete tile: found by the check and replaced
    String base64Zeros = org.xipki.codec.Base64.encodeToString(new byte[256 * 32]);
    update("UPDATE MTC_TILE SET HASHES='" + base64Zeros + "' WHERE TLEVEL=1 AND TIDX=0 "
        + "AND LOG_ID=" + logIdSql);
    result = caManager.checkMtcLog(ca, false);
    Assert.assertTrue(result, result.startsWith("INCONSISTENT"));
    Assert.assertTrue(result, result.contains("1/0 different"));
    result = caManager.checkMtcLog(ca, true);
    Assert.assertTrue(result, result.startsWith("OK"));
    Assert.assertTrue(result, result.contains("1 of 1 tiles replaced"));
    Assert.assertTrue(caManager.checkMtcLog(ca, false).startsWith("OK"));

    // a wrong tile of the right edge: rebuilt from the leaf hashes at the start
    update("UPDATE MTC_TILE SET HASHES='" + org.xipki.codec.Base64.encodeToString(new byte[32])
        + "' WHERE TLEVEL=2 AND TIDX=0 AND LOG_ID=" + logIdSql);
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    Assert.assertTrue(caManager.checkMtcLog(ca, false).startsWith("OK"));

    // tiles which cannot be decoded: replaced by the check, or rebuilt at the start
    String corrupt = "UPDATE MTC_TILE SET HASHES='AAAA' WHERE LOG_ID=" + logIdSql;
    update(corrupt);
    result = caManager.checkMtcLog(ca, true);
    Assert.assertTrue(result, result.contains("3 of 3 tiles replaced"));
    Assert.assertTrue(result, result.contains("1/0 invalid"));
    update(corrupt);
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    Assert.assertTrue(caManager.checkMtcLog(ca, false).startsWith("OK"));

    // missing tiles: rebuilt at the start
    update("DELETE FROM MTC_TILE WHERE LOG_ID=" + logIdSql);
    caManager.restartCa(ca);
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(ca));
    Assert.assertEquals(3, longValue(tileCount));
    Assert.assertTrue(caManager.checkMtcLog(ca, false).startsWith("OK"));
    X509Cert c = issue(ca, "c.example.org");
    verifier(caCert).verify(c.getCert());

    // a wrong leaf hash: reported, the tiles are not replaced
    String where = " WHERE IDX=5 AND LOG_ID=" + logIdSql;
    String origLeafHash = stringValue("SELECT LHASH FROM MTC_ENTRY" + where);
    update("UPDATE MTC_ENTRY SET LHASH='" + org.xipki.codec.Base64.encodeToString(new byte[32])
        + "'" + where);
    try {
      result = caManager.checkMtcLog(ca, true);
      Assert.assertTrue(result, result.startsWith("INCONSISTENT"));
      Assert.assertTrue(result, result.contains("(first index 5)"));
      Assert.assertTrue(result, result.contains("NOT consistent with the leaf hashes"));
      Assert.assertTrue(result, result.contains("not done"));
    } finally {
      update("UPDATE MTC_ENTRY SET LHASH='" + origLeafHash + "'" + where);
    }
    Assert.assertTrue(caManager.checkMtcLog(ca, false).startsWith("OK"));
  }

  @Test
  public void mirrorCosignatureIsInTheProof() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.991");
         TestMirror m1 = new TestMirror("32473.992")) {
      String ca = newMtcCaWith("mtc-mirror", "32473.55", ",cosigners.mirrors.min=1", w1, m1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      X509Cert cert = issue(ca, "a.example.org");
      MtcVerifier.Info result = verifier(caCert, w1, m1).setRequiredCosignatures(3)
          .verify(cert.getCert());
      Assert.assertEquals(3, result.proof().signatures().size());

      // the mirror has stored the entries of the log, compressed upload
      TrustAnchorId logId = TrustAnchorId.ofText("32473.55").logId(1);
      long index = cert.serialNumber().longValue() & 0xFFFFFFFFFFFFL;
      Assert.assertTrue(m1.storedEntries(logId) > index);
      Assert.assertNotNull(m1.entry(logId, (int) index));
      Assert.assertTrue(m1.gzipped());
      Assert.assertNull(m1.lastError());
      Assert.assertTrue(caManager.getCaInstance(ca).mtcLog().info(),
          caManager.getCaInstance(ca).mtcLog().info().contains("32473.992 (mirror)"));
    }
  }

  @Test
  public void mirrorCatchesUpAcrossPackages() throws Exception {
    try (TestMirror m1 = new TestMirror("32473.993")) {
      String ca = newMtcCaWith("mtc-mirror-catchup", "32473.56", "", m1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      TrustAnchorId logId = TrustAnchorId.ofText("32473.56").logId(1);

      // the mirror misses the first entries: it is a new mirror of a log with entries
      m1.setAvailable(false);
      List<CompletableFuture<MtcLog.Inclusion>> futures = addNullEntries(log, 600);
      Thread.sleep(500);
      // one package per request: 202 with the next entry
      m1.setMaxPackages(1);
      m1.setAvailable(true);
      for (CompletableFuture<MtcLog.Inclusion> f : futures) {
        f.get(60, TimeUnit.SECONDS);
      }

      X509Cert cert = issue(ca, "a.example.org");
      Assert.assertEquals(2, verifier(caCert, m1).setRequiredCosignatures(2)
          .verify(cert.getCert()).proof().signatures().size());
      Assert.assertTrue(m1.storedEntries(logId) > 600);
      Assert.assertTrue("several requests: " + m1.uploadRequests(), m1.uploadRequests() >= 3);
      Assert.assertNull(m1.lastError());
    }
  }

  /** A mirror which is not required catches up in the background. */
  @Test
  public void optionalMirrorDoesNotDelayTheBatches() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.996");
         TestMirror m1 = new TestMirror("32473.997")) {
      String ca = newMtcCaWith("mtc-mirror-optional", "32473.77", ",cosigners.min=1", w1, m1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      TrustAnchorId logId = TrustAnchorId.ofText("32473.77").logId(1);
      // each upload takes 3 seconds: probe, 3 requests with one package each
      m1.setUploadDelayMs(3000);
      m1.setMaxPackages(1);
      for (CompletableFuture<MtcLog.Inclusion> f : addNullEntries(log, 600)) {
        f.get(30, TimeUnit.SECONDS);
      }

      long start = System.nanoTime();
      for (int i = 0; i < 3; i++) {
        verifier(caCert, w1).setRequiredCosignatures(2)
            .verify(issue(ca, "c" + i + ".example.org").getCert());
      }
      long ms = (System.nanoTime() - start) / 1_000_000;
      Assert.assertTrue("mirror still busy", m1.storedEntries(logId) < 600);
      // not the number of uploaded entries
      String info = log.info();
      Assert.assertTrue(info, info.contains("mirrored tree size unknown"));
      Assert.assertTrue("duration " + ms, ms < 5000);

      // the mirror catches up, then its cosignatures are in the certificates
      m1.setUploadDelayMs(0);
      m1.setMaxPackages(0);
      long deadline = System.currentTimeMillis() + 40_000;
      int count = 0;
      while (count < 3 && System.currentTimeMillis() < deadline) {
        Thread.sleep(500);
        count = verifier(caCert, w1, m1).verify(issue(ca, "d.example.org").getCert())
            .proof().signatures().size();
      }
      Assert.assertEquals(3, count);
      Assert.assertNull(m1.lastError(), m1.lastError());
    }
  }

  /** The CA notices that a required mirror has lost its entries, and uploads them again. */
  @Test
  public void mirrorWithLostStateGetsAllEntriesAgain() throws Exception {
    try (TestMirror m1 = new TestMirror("32473.998")) {
      String ca = newMtcCaWith("mtc-mirror-lost", "32473.78", "", m1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      MtcLog log = caManager.getCaInstance(ca).mtcLog();
      TrustAnchorId logId = TrustAnchorId.ofText("32473.78").logId(1);
      for (CompletableFuture<MtcLog.Inclusion> f : addNullEntries(log, 2000)) {
        f.get(30, TimeUnit.SECONDS);
      }

      // more requests than one batch may send: continued by the next batches
      m1.forget();
      m1.setMaxPackages(1);
      X509Cert cert = issue(ca, "a.example.org");
      verifier(caCert, m1).setRequiredCosignatures(2).verify(cert.getCert());
      Assert.assertEquals(2001, m1.storedEntries(logId));
      Assert.assertTrue(log.isHealthy());
      Assert.assertNull(m1.lastError(), m1.lastError());
    }
  }

  @Test
  public void mtcControlShowsTheCosigners() throws Exception {
    String text = new MtcControl("caid=32473.79,cosigners=c.json,cosigners.min=2,"
        + "cosigners.mirrors.min=1").toString();
    Assert.assertTrue(text, text.contains("c.json, at least 2, at least 1 mirrors"));
    text = new MtcControl("caid=32473.79,cosigners=c.json").toString();
    Assert.assertTrue(text, text.contains("c.json, at least all"));
    Assert.assertFalse(new MtcControl("caid=32473.79").toString().contains("cosigners"));
  }

  @Test
  public void batchWaitsForTheRequiredMirror() throws Exception {
    try (TestWitness w1 = new TestWitness("32473.994");
         TestMirror m1 = new TestMirror("32473.995")) {
      // one cosignature suffices, but it must come from a mirror
      String ca = newMtcCaWith("mtc-mirror-required", "32473.57",
          ",cosigners.min=1,cosigners.mirrors.min=1", w1, m1);
      X509Cert caCert = caManager.getCaCerts(ca).get(0).x509();
      m1.setAvailable(false);

      ExecutorService executor = Executors.newSingleThreadExecutor();
      try {
        Future<X509Cert> future = executor.submit(() -> issue(ca, "a.example.org"));
        Thread.sleep(1000);
        Assert.assertFalse("issued without the mirror", future.isDone());

        m1.setAvailable(true);
        X509Cert cert = future.get(30, TimeUnit.SECONDS);
        Assert.assertEquals(3, verifier(caCert, w1, m1).setRequiredCosignatures(3)
            .verify(cert.getCert()).proof().signatures().size());
      } finally {
        executor.shutdownNow();
      }
    }
  }

  @Test
  public void invalidMirrorConfigurationsAreRejected() throws Exception {
    Assert.assertThrows(InvalidConfException.class,
        () -> new MtcControl("caid=32473.58,cosigners.mirrors.min=1"));
    Assert.assertThrows(InvalidConfException.class,
        () -> new MtcControl("caid=32473.58,cosigners=x.json,cosigners.min=1,"
            + "cosigners.mirrors.min=2"));
    Assert.assertThrows(InvalidConfException.class,
        () -> new MtcControl("caid=32473.58,cosigners=x.json,cosigners.mirrors.min=-1"));

    try (TestWitness w1 = new TestWitness("32473.996")) {
      // a mirror is required, but only a witness is configured
      Path file = Files.createTempFile("mtc-cosigners", ".json");
      try {
        Files.writeString(file, "{\"cosigners\":[" + w1.json() + "]}");
        CaEntry entry = CaH2TestEnv.newCaEntry("mtc-mirror-bad");
        entry.base().setMtcControl(new MtcControl("caid=32473.58,cosigners=" + file
            + ",cosigners.mirrors.min=1"));
        caManager.generateRootCa(entry, "rootca", "trustAnchorID=32473.58", null, "1", null,
            null);
        Assert.assertFalse("CA without mirror started",
            caManager.getSuccessfulCaNames().contains("mtc-mirror-bad"));

        // unknown type
        Files.writeString(file, "{\"cosigners\":["
            + w1.json().replace("{\"id\"", "{\"type\":\"monitor\",\"id\"") + "]}");
        CaEntry entry2 = CaH2TestEnv.newCaEntry("mtc-mirror-type");
        entry2.base().setMtcControl(new MtcControl("caid=32473.59,cosigners=" + file));
        caManager.generateRootCa(entry2, "rootca", "trustAnchorID=32473.59", null, "1", null,
            null);
        Assert.assertFalse("CA with unknown cosigner type started",
            caManager.getSuccessfulCaNames().contains("mtc-mirror-type"));
      } finally {
        Files.deleteIfExists(file);
      }
    }
  }

  /** Adds null entries to the log, returns the futures of their inclusion. */
  private static List<CompletableFuture<MtcLog.Inclusion>> addNullEntries(MtcLog log, int n) {
    List<CompletableFuture<MtcLog.Inclusion>> ret = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      long[] reserved = log.reserve();
      ret.add(log.submit((int) reserved[0], reserved[1], MtcLogEntry.ofNullEntry(), null));
    }
    return ret;
  }

  @Test
  public void invalidCosignersAreRejected() throws Exception {
    Path file = Files.createTempFile("mtc-cosigners", ".json");
    try {
      Files.writeString(file, "{\"cosigners\":[]}");
      Assert.assertThrows(InvalidConfException.class,
          () -> new MtcControl("caid=32473.53,cosigners.min=1"));
      CaEntry entry = CaH2TestEnv.newCaEntry("mtc-cosign-bad");
      entry.base().setMtcControl(new MtcControl("caid=32473.53,cosigners=" + file));
      caManager.generateRootCa(entry, "rootca", "trustAnchorID=32473.53", null, "1", null,
          null);
      Assert.assertFalse("CA without cosigners started",
          caManager.getSuccessfulCaNames().contains("mtc-cosign-bad"));
    } finally {
      Files.deleteIfExists(file);
    }
  }

  private static String newMtcCa(String name, String caId, Integer min, TestCosigner... witnesses)
      throws Exception {
    return newMtcCaWith(name, caId, min == null ? "" : ",cosigners.min=" + min, witnesses);
  }

  /**
   * A Merkle Tree CA with the given external cosigners.
   * @param extra additional MTC control entries, each starting with a comma.
   */
  private static String newMtcCaWith(String name, String caId, String extra,
                                     TestCosigner... witnesses) throws Exception {
    StringBuilder json = new StringBuilder("{\"timeout\":\"5s\",\"cosigners\":[");
    for (int i = 0; i < witnesses.length; i++) {
      json.append(i == 0 ? "" : ",").append(witnesses[i].json());
    }
    json.append("]}");
    Path file = Files.createTempFile("mtc-cosigners", ".json");
    file.toFile().deleteOnExit();
    Files.writeString(file, json);

    CaEntry entry = CaH2TestEnv.newCaEntry(name);
    entry.base().setMtcControl(new MtcControl("caid=" + caId + ",batch.interval=50ms,"
        + "max.cert.lifetime=1d,landmark.interval=1h,cosigners=" + file + extra));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + caId, null, "1", null, null);
    caManager.addCertprofileToCa(CaH2TestEnv.PROFILE_TLS, name);
    Assert.assertTrue("CA " + name + " started", caManager.getSuccessfulCaNames().contains(name));

    X509Cert caCert = caManager.getCaCerts(name).get(0).x509();
    MTCCertificationAuthority mtcCa = caCert.getCert().getExtension(
        ExtensionOIDs.id_pe_mtcCertificationAuthority_SHA256).getMtcCertificationAuthority();
    CosignerKey caKey = new CosignerKey(TrustAnchorId.ofText(caId), caCert.publicKey(),
        mtcCa.getSigAlg());
    for (TestCosigner w : witnesses) {
      w.trust(caKey);
    }
    return name;
  }

  private static MtcVerifier verifier(X509Cert caCert, TestCosigner... witnesses)
      throws Exception {
    MtcVerifier verifier = verifier(caCert);
    for (TestCosigner w : witnesses) {
      verifier.addCosigner(w.id(), new MtcVerifier.Cosigner(w.key().publicKey(),
          w.key().sigAlg()));
    }
    return verifier;
  }

  private static String newMtcCa(String name, String caId) throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry(name);
    entry.base().setMtcControl(new MtcControl(
        "caid=" + caId + ",batch.interval=50ms,max.cert.lifetime=1d,landmark.interval=1h"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + caId, null, "1", null, null);
    caManager.addCertprofileToCa(CaH2TestEnv.PROFILE_TLS, name);
    Assert.assertTrue("CA " + name + " started", caManager.getSuccessfulCaNames().contains(name));
    return name;
  }

  private static MtcVerifier verifier(X509Cert caCert) throws Exception {
    TrustAnchorId caId = TrustAnchorId.fromX500Name(caCert.subject());
    MTCCertificationAuthority mtcCa = caCert.getCert().getExtension(
        ExtensionOIDs.id_pe_mtcCertificationAuthority_SHA256).getMtcCertificationAuthority();
    return new MtcVerifier(caId, mtcCa.minSerial(), mtcCa.maxSerial())
        .addCosigner(caId, new MtcVerifier.Cosigner(caCert.publicKey(), mtcCa.getSigAlg()));
  }

  private static X509Cert issue(String ca, String commonName) throws Exception {
    return X509Util.parseCert(caManager.generateKeyCert(ca, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert());
  }

  private static List<X509Cert> issueConcurrently(String ca, int n) throws Exception {
    ExecutorService executor = Executors.newFixedThreadPool(n);
    try {
      List<Future<X509Cert>> futures = new ArrayList<>(n);
      for (int i = 0; i < n; i++) {
        String cn = "c" + i + ".example.org";
        futures.add(executor.submit(() -> issue(ca, cn)));
      }

      List<X509Cert> certs = new ArrayList<>(n);
      for (Future<X509Cert> f : futures) {
        certs.add(f.get());
      }
      return certs;
    } finally {
      executor.shutdownNow();
    }
  }

  private static String profileConf(String name) throws Exception {
    try (InputStream in = MtcH2Test.class.getResourceAsStream(
        "/certprofile/certprofile-" + name + ".json")) {
      Assert.assertNotNull("profile " + name, in);
      String conf = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      Assert.assertTrue(conf.contains("\"maxSize\": 8400"));
      return conf;
    }
  }

  private static long longValue(String sql) throws Exception {
    try (Connection conn = mtcDatasource.getConnection();
         Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery(sql)) {
      Assert.assertTrue(rs.next());
      return rs.getLong(1);
    }
  }

  private static String stringValue(String sql) throws Exception {
    try (Connection conn = mtcDatasource.getConnection();
         Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery(sql)) {
      Assert.assertTrue(rs.next());
      return rs.getString(1);
    }
  }

  private static void update(String sql) throws Exception {
    try (Connection conn = mtcDatasource.getConnection();
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate(sql);
    }
  }

}
