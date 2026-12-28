// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.CaIdNameMap;
import org.xipki.ca.server.CertRevInfoWithSerial;
import org.xipki.ca.server.CertStore.CertStatus;
import org.xipki.ca.server.CertStore.SerialWithId;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.db.DbCaConfStore;
import org.xipki.ca.server.db.DbCertStore;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.NameId;
import org.xipki.util.misc.UniqueIdGenerator;

import java.math.BigInteger;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/**
 * Integration test of {@link DbCertStore} on in-memory H2 databases. The certificates are
 * issued by the CA system, and read back through a separate {@link DbCertStore} instance on
 * the same database.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class DbCertStoreH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static DbCertStore certstore;

  private static NameId caIdent;

  private static CaIdNameMap idNameMap;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    caManager = env.caManager();
    idNameMap = caManager.idNameMap();
    caIdent = idNameMap.getCa(CA);
    // shard id 1: must differ from the one of the CA system (0) on the same database
    certstore = new DbCertStore(env.caDatasource(),
        new DbCaConfStore(env.caconfDatasource(), null), new UniqueIdGenerator(0, 1));
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void certIsFoundBySerialAndId() throws Exception {
    CertVariant cert = issue("lookup.example.org");
    BigInteger serial = cert.serialNumber();

    long id = certstore.getCertId(caIdent, serial);
    Assert.assertTrue(id > 0);

    CertWithRevocationInfo bySerial =
        certstore.getCertWithRevocationInfo(caIdent.id(), serial, idNameMap);
    Assert.assertEquals(cert, bySerial.cert().cert());
    Assert.assertEquals(id, (long) bySerial.cert().certId());
    Assert.assertEquals(CaH2TestEnv.PROFILE_TLS, bySerial.certprofile());

    CertWithRevocationInfo byId = certstore.getCertWithRevocationInfo(id, idNameMap);
    Assert.assertEquals(cert, byId.cert().cert());

    Assert.assertEquals(0, certstore.getCertId(caIdent, BigInteger.valueOf(Long.MAX_VALUE)));
  }

  /** The old certificate of a re-enrollment is identified by its subject and SubjectAltName. */
  @Test
  public void certIsFoundBySubjectAndSan() throws Exception {
    CertVariant cert = issue("by-subject.example.org");
    ExtensionVariant extn = cert.getExtension(ExtensionID.subjectAlternativeName);
    byte[] san = extn.hasX509() ? extn.x509().extnValue() : extn.c509().value().getEncoded();

    CertWithRevocationInfo found = certstore.getCertWithRevocationInfoBySubject(
        caIdent.id(), cert.subject(), san, idNameMap);
    Assert.assertEquals(cert, found.cert().cert());

    // the SubjectAltName must match
    Assert.assertNull(certstore.getCertWithRevocationInfoBySubject(
        caIdent.id(), cert.subject(), null, idNameMap));

    // a certificate without SubjectAltName
    long id = certstore.getCertId(caIdent, cert.serialNumber());
    try (Connection conn = env.caDatasource().getConnection();
        Statement stmt = conn.createStatement()) {
      Assert.assertEquals(1,
          stmt.executeUpdate("UPDATE CERT SET FP_SAN=NULL WHERE ID=" + id));
    }
    found = certstore.getCertWithRevocationInfoBySubject(
        caIdent.id(), cert.subject(), null, idNameMap);
    Assert.assertEquals(cert, found.cert().cert());
    Assert.assertNull(certstore.getCertWithRevocationInfoBySubject(
        caIdent.id(), cert.subject(), san, idNameMap));
  }

  @Test
  public void certStatusForSubject() throws Exception {
    CertVariant good = issue("status-good.example.org");
    CertVariant revoked = issue("status-revoked.example.org");
    caManager.revokeCertificate(CA, revoked.serialNumber(), CrlReason.SUPERSEDED, null);

    Assert.assertEquals(CertStatus.GOOD,
        certstore.getCertStatusForSubject(caIdent, good.subject()));
    Assert.assertEquals(CertStatus.REVOKED,
        certstore.getCertStatusForSubject(caIdent, revoked.subject()));
  }

  @Test
  public void countsAndSerialNumbers() throws Exception {
    long all = certstore.getCountOfCerts(caIdent, false);
    long revoked = certstore.getCountOfCerts(caIdent, true);

    CertVariant cert1 = issue("count1.example.org");
    CertVariant cert2 = issue("count2.example.org");
    caManager.revokeCertificate(CA, cert2.serialNumber(), CrlReason.CESSATION_OF_OPERATION, null);

    Assert.assertEquals(all + 2, certstore.getCountOfCerts(caIdent, false));
    Assert.assertEquals(revoked + 1, certstore.getCountOfCerts(caIdent, true));

    List<BigInteger> allSerials = serials(certstore.getSerialNumbers(caIdent, 0, 1000, false));
    Assert.assertTrue(allSerials.contains(cert1.serialNumber()));
    Assert.assertTrue(allSerials.contains(cert2.serialNumber()));

    List<BigInteger> revokedSerials =
        serials(certstore.getSerialNumbers(caIdent, 0, 1000, true));
    Assert.assertFalse(revokedSerials.contains(cert1.serialNumber()));
    Assert.assertTrue(revokedSerials.contains(cert2.serialNumber()));
  }

  @Test
  public void revokedAndSuspendedCerts() throws Exception {
    CertVariant revoked = issue("rev.example.org");
    CertVariant onHold = issue("hold2.example.org");
    caManager.revokeCertificate(CA, revoked.serialNumber(), CrlReason.KEY_COMPROMISE, null);
    caManager.revokeCertificate(CA, onHold.serialNumber(), CrlReason.CERTIFICATE_HOLD, null);

    CertRevInfoWithSerial revokedInfo = null;
    for (CertRevInfoWithSerial info : certstore.getRevokedCerts(caIdent, Instant.now(), 0, 1000)) {
      if (info.serial().equals(revoked.serialNumber())) {
        revokedInfo = info;
      }
    }
    Assert.assertNotNull(revokedInfo);
    Assert.assertEquals(CrlReason.KEY_COMPROMISE, revokedInfo.reason());

    List<BigInteger> suspended = serials(
        certstore.getSuspendedCertSerials(caIdent, Instant.now().plusSeconds(60), 1000));
    Assert.assertTrue(suspended.contains(onHold.serialNumber()));
    Assert.assertFalse(suspended.contains(revoked.serialNumber()));
  }

  @Test
  public void listCerts() throws Exception {
    CertVariant cert = issue("list.example.org");
    List<CertListInfo> list = certstore.listCerts(caIdent, null, null, null,
        CertListOrderBy.NOT_BEFORE_DESC, 1000);
    boolean found = false;
    for (CertListInfo info : list) {
      if (info.serialNumber().equals(cert.serialNumber())) {
        found = true;
        Assert.assertEquals(cert.notAfter(), info.notAfter());
      }
    }
    Assert.assertTrue("issued certificate is listed", found);
  }

  /** X.509 and C509 patterns lead to the same query on the column SUBJECT. */
  @Test
  public void listCertsWithSubjectPattern() throws Exception {
    CertVariant cert = issue("pattern.example.org");
    for (String text : new String[]{"CN=pattern.example.org", "CN=pattern.*",
        "O=myorg,CN=pattern.example.org"}) {
      List<CertListInfo> list = listCerts(text);
      Assert.assertEquals(text, 1, list.size());
      Assert.assertEquals(text, cert.serialNumber(), list.get(0).serialNumber());
    }

    Assert.assertEquals(0, listCerts("CN=no-such.example.org").size());
    Assert.assertThrows(OperationException.class, () -> listCerts("CN=a%b"));
  }

  private static List<CertListInfo> listCerts(String pattern) throws OperationException {
    return certstore.listCerts(caIdent, pattern, null, null,
        CertListOrderBy.NOT_BEFORE_DESC, 1000);
  }

  @Test
  public void removeCert() throws Exception {
    CertVariant cert = issue("rm.example.org");
    long id = certstore.getCertId(caIdent, cert.serialNumber());
    certstore.removeCert(id);
    Assert.assertEquals(0, certstore.getCertId(caIdent, cert.serialNumber()));
  }

  @Test
  public void crlsAreStoredAndCleanedUp() throws Exception {
    CrlVariant crl1 = caManager.generateCrlOnDemand(CA);
    CrlVariant crl2 = caManager.generateCrlOnDemand(CA);
    long crlNo2 = crl2.crlNumber().longValueExact();

    Assert.assertEquals(crlNo2, certstore.getMaxCrlNumber(caIdent));
    Assert.assertEquals(crlNo2, certstore.getMaxFullCrlNumber(caIdent));
    Assert.assertArrayEquals(crl1.getEncoded(),
        certstore.getEncodedCrl(caIdent, crl1.crlNumber().longValueExact()));
    // without CRL number: the latest one
    Assert.assertArrayEquals(crl2.getEncoded(), certstore.getEncodedCrl(caIdent, null));

    // keep only the latest CRL
    Assert.assertTrue(certstore.cleanupCrls(caIdent, 1) >= 1);
    Assert.assertNull(certstore.getEncodedCrl(caIdent, crl1.crlNumber().longValueExact()));
    Assert.assertArrayEquals(crl2.getEncoded(), certstore.getEncodedCrl(caIdent, crlNo2));
  }

  /** The certificates are read in pages of 1000: none is missing or returned twice. */
  @Test
  public void deltaCrlWithSeveralPages() throws Exception {
    long baseCrlNumber = caManager.generateCrlOnDemand(CA).crlNumber().longValueExact();
    long templateId = certstore.getCertId(caIdent, issue("delta.example.org").serialNumber());

    int num = 2100;
    long now = Instant.now().getEpochSecond();
    try (Connection conn = env.caDatasource().getConnection();
        Statement stmt = conn.createStatement()) {
      Assert.assertEquals(num, stmt.executeUpdate("INSERT INTO CERT (ID,CA_ID,SN,PID,RID,FP_S,"
          + "LUPDATE,NBEFORE,NAFTER,REV,RR,RT,EE,SUBJECT,CRL_SCOPE,SHA1,CERT) SELECT X,CA_ID,"
          + "CAST(10000000+X AS VARCHAR),PID,RID,FP_S," + now + ",NBEFORE,NAFTER,1,1," + now
          + ",EE,'delta-pages',CRL_SCOPE,SHA1,CERT FROM CERT,SYSTEM_RANGE(1," + num
          + ") WHERE ID=" + templateId));
    }

    try {
      List<Long> ids = new ArrayList<>();
      for (CertRevInfoWithSerial info
          : certstore.getCertsForDeltaCrl(caIdent, baseCrlNumber, Instant.now())) {
        if (info.id() <= num) {
          ids.add(info.id());
        }
      }
      Assert.assertEquals("different certificates", num, new HashSet<>(ids).size());
      Assert.assertEquals("entries", num, ids.size());
    } finally {
      try (Connection conn = env.caDatasource().getConnection();
          Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("DELETE FROM CERT WHERE SUBJECT='delta-pages'");
      }
    }
  }

  /** The new certificate is issued by another CA: its subject is stored, not its issuer. */
  @Test
  public void subjectOfChangedCaCertificate() throws Exception {
    String name = "change-cert-ca";
    CaEntry entry = CaH2TestEnv.newCaEntry(name, format);
    CertVariant oldCert = caManager.generateRootCa(entry, "rootca",
        "CN=" + name + ",O=myorg,C=DE", null, "1", null, null);

    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        idNameMap.getRequestor(RequestorInfo.NAME_BY_CA));
    CertVariant newCert = caManager.getCaInstance(CA).generateCert(requestor,
        new CertTemplateData(CertFormatTests.name(format, "CN=changed.example.org,O=myorg,C=DE"),
            oldCert.subjectPublicKeyInfo(), null, null, null, CaH2TestEnv.PROFILE_TLS), null)
        .cert().cert();
    Assert.assertNotEquals(newCert.subjectText(), newCert.issuerText());

    ChangeCaEntry change = new ChangeCaEntry(idNameMap.getCa(name));
    change.setEncodedCert(newCert.getEncoded());
    new DbCaConfStore(env.caconfDatasource(), null).changeCa(change, entry.base(),
        env.securities().securityFactory());
    assertCaCert(env.caconfDatasource(), name, newCert);
  }

  /**
   * The CA certificate can be replaced until the CA has issued certificates. It is replaced in
   * both databases (caconf and certstore), so that the CA system starts again.
   */
  @Test
  public void changeCaCertificate() throws Exception {
    String name = "renew-ca";
    CaH2TestEnv env2 = new CaH2TestEnv(format);
    try {
      CaManagerImpl manager = env2.caManager();
      CaEntry entry = CaH2TestEnv.newCaEntry(name, format);
      manager.generateRootCa(entry, "rootca", "CN=" + name + ",O=myorg,C=DE", null, "1",
          null, null);

      // another certificate for the same key
      String tmpName = "renew-ca-tmp";
      CertVariant newCert = manager.generateRootCa(
          CaH2TestEnv.newCaEntry(tmpName, entry.base().signerType(), entry.signerConf()),
          "rootca", "CN=renewed,O=myorg,C=DE", null, "2", null, null);
      manager.removeCa(tmpName);

      ChangeCaEntry change = new ChangeCaEntry(new NameId(null, name));
      change.setEncodedCert(newCert.getEncoded());
      manager.changeCa(change);
      Assert.assertEquals(newCert, manager.getCaInstance(name).caInfo().cert());
      assertCaCert(env2.caconfDatasource(), name, newCert);
      assertCaCert(env2.caDatasource(), name, newCert);

      // the CA issues certificates with the new name
      manager.addCertprofileToCa(CaH2TestEnv.PROFILE_TLS, name);
      CertVariant issued = CertUtil.parseCert(manager.generateKeyCert(name,
          CaH2TestEnv.PROFILE_TLS, "CN=renewed.example.org,O=myorg,C=DE", null, null).cert());
      Assert.assertEquals(newCert.subject(), issued.issuer());

      // from now on, the certificate cannot be replaced
      CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
          () -> manager.changeCa(change));
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("has issued certificates"));

      manager.close();
      CaManagerImpl restarted = env2.newMasterCaManager();
      try {
        Assert.assertEquals(newCert, restarted.getCaInstance(name).caInfo().cert());
      } finally {
        restarted.close();
      }
    } finally {
      env2.close();
    }
  }

  /**
   * The certificate was changed in the caconf, but not in the certstore (e.g. a database error):
   * since the CA has no issued certificates, the start of the CA takes the one of the caconf.
   */
  @Test
  public void changeCaCertificateInterrupted() throws Exception {
    String name = "renew-ca2";
    CaH2TestEnv env2 = new CaH2TestEnv(format);
    try {
      CaManagerImpl manager = env2.caManager();
      CaEntry entry = CaH2TestEnv.newCaEntry(name, format);
      CertVariant oldCert = manager.generateRootCa(entry, "rootca",
          "CN=" + name + ",O=myorg,C=DE", null, "1", null, null);

      String tmpName = "renew-ca2-tmp";
      CertVariant newCert = manager.generateRootCa(
          CaH2TestEnv.newCaEntry(tmpName, entry.base().signerType(), entry.signerConf()),
          "rootca", "CN=renewed2,O=myorg,C=DE", null, "2", null, null);
      manager.removeCa(tmpName);

      ChangeCaEntry change = new ChangeCaEntry(new NameId(null, name));
      change.setEncodedCert(newCert.getEncoded());
      manager.changeCa(change);
      manager.close();

      // simulate the missing update of the certstore
      try (Connection conn = env2.caDatasource().getConnection();
           Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("UPDATE CA SET SUBJECT='" + oldCert.subjectText() + "',CERT='"
            + Base64.encodeToString(oldCert.getEncoded()) + "' WHERE NAME='" + name + "'");
      }
      assertCaCert(env2.caDatasource(), name, oldCert);

      CaManagerImpl restarted = env2.newMasterCaManager();
      try {
        Assert.assertEquals(newCert, restarted.getCaInstance(name).caInfo().cert());
      } finally {
        restarted.close();
      }
      assertCaCert(env2.caDatasource(), name, newCert);
    } finally {
      env2.close();
    }
  }

  private static void assertCaCert(DataSourceWrapper datasource, String caName,
                                   CertVariant expected) throws Exception {
    try (Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(
            "SELECT SUBJECT,CERT FROM CA WHERE NAME='" + caName + "'")) {
      Assert.assertTrue(rs.next());
      Assert.assertEquals(expected.subjectText(), rs.getString("SUBJECT"));
      Assert.assertArrayEquals(expected.getEncoded(), Base64.decode(rs.getString("CERT")));
    }
  }

  @Test
  public void isHealthy() {
    Assert.assertTrue(certstore.isHealthy());
  }

  private static CertVariant issue(String commonName) throws Exception {
    KeyCertBytesPair keyCert = caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null);
    return CertUtil.parseCert(keyCert.cert());
  }

  private static List<BigInteger> serials(List<SerialWithId> list) {
    List<BigInteger> serials = new ArrayList<>(list.size());
    for (SerialWithId entry : list) {
      serials.add(entry.serial());
    }
    return serials;
  }

}
