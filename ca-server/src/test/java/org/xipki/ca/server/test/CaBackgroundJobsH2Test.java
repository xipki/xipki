// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.NameId;

import java.io.Reader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Properties;
import java.util.Set;

/**
 * The background jobs of the CA on in-memory H2 databases: revocation of certificates
 * suspended for too long, removal of expired certificates, and delta CRLs. The jobs are
 * scheduled (hourly, daily, by the CRL control); the test runs them directly.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CaBackgroundJobsH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    caManager = env.caManager();

    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
    change.setRevokeSuspendedControl("enabled=true,targetReason=cessationOfOperation,"
        + "unchangedSince=1h");
    change.setKeepExpiredCertDays(10);
    caManager.changeCa(change);
    enableDeltaCrl(caManager);
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  // ---------------------------------------------------------------- suspended certificates

  @Test
  public void certificatesSuspendedForTooLongAreRevoked() throws Exception {
    BigInteger old = issue("suspended-old.example.org");
    BigInteger recent = issue("suspended-recent.example.org");
    caManager.revokeCertificate(CA, old, CrlReason.CERTIFICATE_HOLD, null);
    caManager.revokeCertificate(CA, recent, CrlReason.CERTIFICATE_HOLD, null);
    // last change 2 hours ago, longer than unchangedSince=1h
    setColumn(old, "LUPDATE", Instant.now().minus(2, ChronoUnit.HOURS).getEpochSecond());

    runJob("revokerModule", "SuspendedCertsRevoker");

    Assert.assertEquals(CrlReason.CESSATION_OF_OPERATION,
        caManager.getCert(CA, old).revInfo().reason());
    Assert.assertEquals(CrlReason.CERTIFICATE_HOLD,
        caManager.getCert(CA, recent).revInfo().reason());
  }

  // ---------------------------------------------------------------- expired certificates

  @Test
  public void expiredCertificatesAreRemoved() throws Exception {
    BigInteger longExpired = issue("expired-long.example.org");
    BigInteger shortExpired = issue("expired-short.example.org");
    BigInteger valid = issue("expired-not.example.org");
    // keepExpiredCertDays=10
    setColumn(longExpired, "NAFTER", Instant.now().minus(20, ChronoUnit.DAYS).getEpochSecond());
    setColumn(shortExpired, "NAFTER", Instant.now().minus(2, ChronoUnit.DAYS).getEpochSecond());

    runJob("removerModule", "ExpiredCertsRemover");

    Assert.assertNull("removed", caManager.getCert(CA, longExpired));
    Assert.assertNotNull("kept, expired only 2 days ago", caManager.getCert(CA, shortExpired));
    Assert.assertNotNull("kept, not expired", caManager.getCert(CA, valid));
  }

  /**
   * A certificate whose removal cannot be published remains in the CA. It must neither block the
   * other certificates nor let the job run endlessly.
   */
  @Test(timeout = 60_000)
  public void expiredCertificateWhichCannotBeRemovedIsTriedOnce() throws Exception {
    CaH2TestEnv env2 = new CaH2TestEnv(format, "ocsp");
    try {
      CaManagerImpl caManager2 = env2.caManager();
      ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
      change.setKeepExpiredCertDays(10);
      caManager2.changeCa(change);
      caManager2.addPublisher(new PublisherEntry(new NameId(null, "ocsp-publisher"), "ocsp",
          "datasource=ocsp,publish.goodcerts=true"));
      caManager2.addPublisherToCa("ocsp-publisher", CA);

      BigInteger blocked = issue(caManager2, "expired-blocked.example.org");
      BigInteger other = issue(caManager2, "expired-other.example.org");
      long notAfter = Instant.now().minus(20, ChronoUnit.DAYS).getEpochSecond();
      setColumn(env2, blocked, "NAFTER", notAfter);
      setColumn(env2, other, "NAFTER", notAfter);

      Properties props = new Properties();
      try (Reader reader = Files.newBufferedReader(env2.extraDbConf("ocsp"))) {
        props.load(reader);
      }
      try (Connection conn = DriverManager.getConnection(
               props.getProperty("dataSource.url"), "sa", "");
           Statement stmt = conn.createStatement()) {
        // the foreign key prevents the publisher from deleting the certificate
        stmt.execute("CREATE TABLE BLOCKER (ID BIGINT, FOREIGN KEY (ID) REFERENCES CERT (ID))");
        Assert.assertEquals("certificate in the OCSP database", 1, stmt.executeUpdate(
            "INSERT INTO BLOCKER SELECT ID FROM CERT WHERE SN='" + blocked.toString(16) + "'"));

        runJob(caManager2, "removerModule", "ExpiredCertsRemover");
        Assert.assertNotNull("not removed", caManager2.getCert(CA, blocked));
        Assert.assertNull("removed", caManager2.getCert(CA, other));

        // the next run tries it again
        stmt.execute("DROP TABLE BLOCKER");
        runJob(caManager2, "removerModule", "ExpiredCertsRemover");
        Assert.assertNull("removed by the next run", caManager2.getCert(CA, blocked));
      }
    } finally {
      env2.close();
    }
  }

  // ---------------------------------------------------------------- delta CRL

  @Test
  public void deltaCrlContainsTheRevocationsSinceTheFullCrl() throws Exception {
    BigInteger before = issue("delta-before.example.org");
    caManager.revokeCertificate(CA, before, CrlReason.KEY_COMPROMISE, null);
    CrlVariant fullCrl = caManager.generateCrlOnDemand(CA);
    Assert.assertTrue(CertFormatTests.revokedSerials(fullCrl).contains(before));

    BigInteger after = issue("delta-after.example.org");
    caManager.revokeCertificate(CA, after, CrlReason.KEY_COMPROMISE, null);
    CrlVariant deltaCrl = generateDeltaCrl();

    Assert.assertTrue("delta CRL", CertFormatTests.isDelta(deltaCrl));
    Assert.assertEquals(fullCrl.crlNumber(), deltaCrl.baseCrlNumber());
    Assert.assertTrue("delta CRL number after the full CRL",
        deltaCrl.crlNumber().compareTo(fullCrl.crlNumber()) > 0);

    Set<BigInteger> serials = CertFormatTests.revokedSerials(deltaCrl);
    Assert.assertTrue("revoked after the full CRL", serials.contains(after));
    Assert.assertFalse("already in the full CRL", serials.contains(before));
  }

  @Test
  public void deltaCrlOfAnEmptyFullCrl() throws Exception {
    // own CA, without any revoked certificate
    CaH2TestEnv env2 = new CaH2TestEnv(format);
    try {
      CaManagerImpl caManager2 = env2.caManager();
      enableDeltaCrl(caManager2);
      CrlVariant fullCrl = caManager2.generateCrlOnDemand(CA);
      Assert.assertEquals(Set.of(), CertFormatTests.revokedSerials(fullCrl));

      CrlVariant deltaCrl = generateDeltaCrl(caManager2);
      Assert.assertEquals(fullCrl.crlNumber(), deltaCrl.baseCrlNumber());
      Assert.assertEquals(Set.of(), CertFormatTests.revokedSerials(deltaCrl));

      BigInteger serial = issue(caManager2, "delta-empty.example.org");
      caManager2.revokeCertificate(CA, serial, CrlReason.KEY_COMPROMISE, null);
      Assert.assertEquals(Set.of(serial),
          CertFormatTests.revokedSerials(generateDeltaCrl(caManager2)));
    } finally {
      env2.close();
    }
  }

  // ---------------------------------------------------------------- helpers

  private static void enableDeltaCrl(CaManagerImpl caManager) throws Exception {
    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
    change.setCrlControl("interval.hours=24,fullcrl.intervals=7,deltacrl.intervals=1,"
        + "overlap=90d,interval.time=02:00");
    caManager.changeCa(change);
  }

  private static BigInteger issue(String commonName) throws Exception {
    return issue(caManager, commonName);
  }

  private static BigInteger issue(CaManagerImpl caManager, String commonName) throws Exception {
    return CertUtil.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert()).serialNumber();
  }

  private static void setColumn(BigInteger serial, String column, long value) throws Exception {
    setColumn(env, serial, column, value);
  }

  private static void setColumn(CaH2TestEnv env, BigInteger serial, String column, long value)
      throws Exception {
    try (Connection conn = env.caDatasource().getConnection();
         PreparedStatement ps = conn.prepareStatement(
             "UPDATE CERT SET " + column + "=? WHERE SN=?")) {
      ps.setLong(1, value);
      ps.setString(2, serial.toString(16));
      Assert.assertEquals("updated rows", 1, ps.executeUpdate());
    }
  }

  /** Runs the private scheduled job (inner Runnable class) of a module of the CA. */
  private static void runJob(String moduleField, String jobClass) throws Exception {
    runJob(caManager, moduleField, jobClass);
  }

  private static void runJob(CaManagerImpl caManager, String moduleField, String jobClass)
      throws Exception {
    Object module = field(caManager.getCaInstance(CA), moduleField);
    Class<?> clazz = Class.forName(module.getClass().getName() + "$" + jobClass);
    Constructor<?> constructor = clazz.getDeclaredConstructor(module.getClass());
    constructor.setAccessible(true);
    ((Runnable) constructor.newInstance(module)).run();
  }

  private static CrlVariant generateDeltaCrl() throws Exception {
    return generateDeltaCrl(caManager);
  }

  private static CrlVariant generateDeltaCrl(CaManagerImpl caManager) throws Exception {
    Ca ca = caManager.getCaInstance(CA);
    Object crlModule = field(ca, "crlModule");
    Method method = crlModule.getClass().getDeclaredMethod("generateCrl", boolean.class,
        RequestorInfo.class, boolean.class, Instant.class, Instant.class);
    method.setAccessible(true);
    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));
    Instant now = Instant.now();
    return (CrlVariant) method.invoke(crlModule, false, requestor, true, now,
        now.plus(1, ChronoUnit.DAYS));
  }

  private static Object field(Object obj, String name) throws Exception {
    Field field = obj.getClass().getDeclaredField(name);
    field.setAccessible(true);
    return field.get(obj);
  }

}
