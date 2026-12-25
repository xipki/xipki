// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.api.CaUris;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.CertificateInfo;
import org.xipki.ca.api.NameId;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.ca.api.publisher.CertPublisher;
import org.xipki.ca.api.publisher.CertPublisherFactory;
import org.xipki.ca.certprofile.xijson.CertprofileFactoryImpl;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.OldCertInfo;
import org.xipki.ca.sdk.SdkResponse;
import org.xipki.ca.sdk.X500NameType;
import org.xipki.ca.server.db.DbCaConfStore;
import org.xipki.ca.server.db.DbCertStore;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.security.Securities;
import org.xipki.security.pkix.CertRevocationInfo;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.pkix.X509Crl;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Base64;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceMap;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.extra.audit.Audits;
import org.xipki.util.extra.http.XiHttpRequest;
import org.xipki.util.extra.type.Validity;
import org.xipki.util.io.XipkiBaseDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Integration test of the CA system on in-memory H2 databases, with separate databases for the
 * configuration (caconf) and the certificates (ca).
 *
 * @author Lijun Liao (xipki)
 */
public class CaManagerH2Test {

  private static final String CA = "rootca1";

  private static final String PROFILE = "tls-ec";

  private static final String PASSWORD = "CHANGEIT";

  private static final String ASSEMBLIES = "../assemblies/";

  private static final String SQL_DIR = ASSEMBLIES
      + "xipki-setup/src/assembly/unfiltered/xipki-mgmt-cli/xipki/sql/h2/";

  private static final String PROFILE_DIR = ASSEMBLIES
      + "xipki-qa/src/assembly/unfiltered/xipki-qa-cli/qa/certprofile/";

  private static Path workDir;

  private static String origBasedir;

  private static Securities securities;

  private static DataSourceWrapper caDatasource;

  private static DataSourceWrapper caconfDatasource;

  private static CaManagerImpl caManager;

  private static SdkResponder responder;

  private static X509Certificate requestorCert;

  @BeforeClass
  public static void init() throws Exception {
    workDir = Files.createTempDirectory("xipki-ca-h2-test");
    origBasedir = setBasedir(workDir.toString());
    Audits.init("noop", new ConfPairs());

    caDatasource = newDatabase("ca");
    caconfDatasource = newDatabase("caconf");
    securities = new Securities();
    securities.init(Securities.SecurityConf.DEFAULT);

    caManager = newCaManager();
    caManager.addCertprofile(profile("rootca"));
    caManager.addCertprofile(profile(PROFILE));
    generateRootCa(newCaEntry(CA), "CN=" + CA + ",O=myorg,C=DE", "1");
    caManager.addCertprofileToCa(PROFILE, CA);

    requestorCert = newCert(newKeyPair());
    NameId requestor = new NameId(null, "ra");
    caManager.addRequestor(new RequestorEntry(requestor, RequestorEntry.TYPE_CERT,
        Base64.encodeToString(requestorCert.getEncoded())));
    caManager.addRequestorToCa(new CaHasRequestorEntry(requestor,
        new Permissions(PermissionConstants.ALL), List.of("all")), CA);
    responder = new SdkResponder("NO", caManager);
  }

  @AfterClass
  public static void shutdown() throws Exception {
    if (responder != null) {
      responder.close();
    }
    if (caManager != null) {
      caManager.close();
    }
    if (securities != null) {
      securities.close();
    }
    if (caDatasource != null) {
      caDatasource.close();
    }
    if (caconfDatasource != null) {
      caconfDatasource.close();
    }
    setBasedir(origBasedir);
  }

  // ---------------------------------------------------------------- delta CRL

  /** The certificates are read in pages of 1000: none is missing or returned twice. */
  @Test
  public void deltaCrlWithSeveralPages() throws Exception {
    BigInteger baseCrlNumber = caManager.generateCrlOnDemand(CA).crlNumber();
    X509Cert template = enroll("enroll", "delta.example.org", null);

    int num = 2100;
    long now = Instant.now().getEpochSecond();
    try (Connection conn = caDatasource.getConnection(); Statement stmt = conn.createStatement()) {
      Assert.assertEquals(num, stmt.executeUpdate("INSERT INTO CERT (ID,CA_ID,SN,PID,RID,FP_S,"
          + "LUPDATE,NBEFORE,NAFTER,REV,RR,RT,EE,SUBJECT,CRL_SCOPE,SHA1,CERT) SELECT X,CA_ID,"
          + "CAST(10000000+X AS VARCHAR),PID,RID,FP_S," + now + ",NBEFORE,NAFTER,1,1," + now
          + ",EE,'delta-pages',CRL_SCOPE,SHA1,CERT FROM CERT,SYSTEM_RANGE(1," + num
          + ") WHERE SN='" + template.serialNumber().toString(16) + "'"));
    }

    try {
      CertStore certstore = new DbCertStore(caDatasource, new DbCaConfStore(caconfDatasource),
          new UniqueIdGenerator(0, 1));
      List<Long> ids = new ArrayList<>();
      for (CertRevInfoWithSerial info : certstore.getCertsForDeltaCrl(
          caManager.idNameMap().getCa(CA), baseCrlNumber, Instant.now())) {
        if (info.id() <= num) {
          ids.add(info.id());
        }
      }
      Assert.assertEquals("different certificates", num, new HashSet<>(ids).size());
      Assert.assertEquals("entries", num, ids.size());
    } finally {
      try (Connection conn = caDatasource.getConnection();
          Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("DELETE FROM CERT WHERE SUBJECT='delta-pages'");
      }
    }
  }

  // ---------------------------------------------------------------- change of the CA certificate

  /** The new certificate is issued by another CA: its subject is stored, not its issuer. */
  @Test
  public void subjectOfChangedCaCertificate() throws Exception {
    String name = "change-cert-ca";
    CaEntry entry = newCaEntry(name);
    X509Cert oldCert = generateRootCa(entry, "CN=" + name + ",O=myorg,C=DE", "1");

    RequestorInfo requestor = new RequestorInfo.ByCaRequestorInfo(
        caManager.idNameMap().getRequestor(RequestorInfo.NAME_BY_CA));
    X509Cert newCert = caManager.getX509Ca(CA).generateCert(requestor,
        new CertTemplateData(new X500Name("CN=changed.example.org,O=myorg,C=DE"),
            oldCert.subjectPublicKeyInfo(), null, null, null, PROFILE), null).cert().cert();
    Assert.assertNotEquals(newCert.subject(), newCert.issuer());

    ChangeCaEntry change = new ChangeCaEntry(caManager.idNameMap().getCa(name));
    change.setEncodedCert(newCert.getEncoded());
    new DbCaConfStore(caconfDatasource).changeCa(change, entry.base(),
        securities.securityFactory());
    try {
      assertCaCert(caconfDatasource, name, newCert);
    } finally {
      // the CA system must be able to start again
      change.setEncodedCert(oldCert.getEncoded());
      new DbCaConfStore(caconfDatasource).changeCa(change, entry.base(),
          securities.securityFactory());
    }
  }

  /**
   * The CA certificate can be replaced until the CA has issued certificates. It is replaced in
   * both databases (caconf and ca), so that the CA system starts again.
   */
  @Test
  public void changeCaCertificate() throws Exception {
    String name = "renew-ca";
    CaEntry entry = newCaEntry(name);
    generateRootCa(entry, "CN=" + name + ",O=myorg,C=DE", "1");

    // another certificate for the same key
    String tmpName = "renew-ca-tmp";
    X509Cert newCert = generateRootCa(newCaEntry(tmpName, entry.signerConf()),
        "CN=renewed,O=myorg,C=DE", "2");
    caManager.removeCa(tmpName);

    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, name));
    change.setEncodedCert(newCert.getEncoded());
    caManager.changeCa(change);
    Assert.assertEquals(newCert, caManager.getX509Ca(name).caInfo().cert());
    assertCaCert(caconfDatasource, name, newCert);
    assertCaCert(caDatasource, name, newCert);

    // the CA issues certificates with the new name
    caManager.addCertprofileToCa(PROFILE, name);
    X509Cert issued = X509Util.parseCert(caManager.generateKeyCert(name, PROFILE,
        "CN=renewed.example.org,O=myorg,C=DE", null, null).cert());
    Assert.assertEquals(newCert.subject(), issued.issuer());

    // from now on, the certificate cannot be replaced
    CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
        () -> caManager.changeCa(change));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("has issued certificates"));

    // a further CA system on the same databases starts
    CaManagerImpl restarted = newCaManager();
    try {
      Assert.assertEquals(newCert, restarted.getX509Ca(name).caInfo().cert());
    } finally {
      restarted.close();
    }
  }

  /**
   * The certificate was changed in the caconf, but not in the certstore (e.g. a database error):
   * since the CA has no issued certificates, the start of the CA takes the one of the caconf.
   */
  @Test
  public void changeCaCertificateInterrupted() throws Exception {
    String name = "renew-ca2";
    CaEntry entry = newCaEntry(name);
    X509Cert oldCert = generateRootCa(entry, "CN=" + name + ",O=myorg,C=DE", "1");

    String tmpName = "renew-ca2-tmp";
    X509Cert newCert = generateRootCa(newCaEntry(tmpName, entry.signerConf()),
        "CN=renewed2,O=myorg,C=DE", "2");
    caManager.removeCa(tmpName);

    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, name));
    change.setEncodedCert(newCert.getEncoded());
    caManager.changeCa(change);

    // simulate the missing update of the certstore
    try (Connection conn = caDatasource.getConnection();
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate("UPDATE CA SET SUBJECT='" + oldCert.subjectText() + "',CERT='"
          + Base64.encodeToString(oldCert.getEncoded()) + "' WHERE NAME='" + name + "'");
    }
    assertCaCert(caDatasource, name, oldCert);

    CaManagerImpl restarted = newCaManager();
    try {
      Assert.assertEquals(newCert, restarted.getX509Ca(name).caInfo().cert());
    } finally {
      restarted.close();
    }
    assertCaCert(caDatasource, name, newCert);
  }

  // ---------------------------------------------------------------- re-enrollment

  /** Same subject, no SubjectAltName in the request: the old one is taken over. */
  @Test
  public void reenrollKeepsTheSubjectAltName() throws Exception {
    X509Cert oldCert = enroll("enroll", "reenroll-san.example.org", null,
        san("alt1.example.org"));
    assertSan(oldCert, "reenroll-san.example.org", "alt1.example.org");

    // with the subject in the request, and with the subject of the old certificate
    assertSan(enroll("reenroll", "reenroll-san.example.org", oldCert),
        "reenroll-san.example.org", "alt1.example.org");
    assertSan(enroll("reenroll", null, oldCert),
        "reenroll-san.example.org", "alt1.example.org");
  }

  /** The SubjectAltName in the request takes precedence over the old one. */
  @Test
  public void reenrollWithNewSubjectAltName() throws Exception {
    X509Cert oldCert = enroll("enroll", "reenroll-newsan.example.org", null,
        san("alt1.example.org"));
    assertSan(enroll("reenroll", null, oldCert, san("alt2.example.org")),
        "reenroll-newsan.example.org", "alt2.example.org");
  }

  /** The old SubjectAltName belongs to the old subject. */
  @Test
  public void reenrollWithNewSubjectDropsTheSubjectAltName() throws Exception {
    X509Cert oldCert = enroll("enroll", "reenroll-old.example.org", null,
        san("alt1.example.org"), clientAuth());
    X509Cert renewed = enroll("reenroll", "reenroll-new.example.org", oldCert);
    assertSan(renewed, "reenroll-new.example.org");
    // the other extensions are taken over
    Assert.assertTrue(hasClientAuth(renewed));
  }

  /** The profile has the optional usage clientAuth: it is kept if the old certificate has it. */
  @Test
  public void reenrollKeepsTheOptionalKeyUsage() throws Exception {
    X509Cert with = enroll("enroll", "reenroll-eku1.example.org", null, clientAuth());
    Assert.assertTrue(hasClientAuth(with));
    Assert.assertTrue(hasClientAuth(enroll("reenroll", null, with)));

    X509Cert without = enroll("enroll", "reenroll-eku2.example.org", null);
    Assert.assertFalse(hasClientAuth(without));
    Assert.assertFalse(hasClientAuth(enroll("reenroll", null, without)));
  }

  /** Nothing can be taken over from an old certificate without extensions. */
  @Test
  public void reenrollOfCertificateWithoutExtensions() throws Exception {
    X509Cert oldCert = enroll("enroll", "reenroll-noextn.example.org", null);
    byte[] noExtnCert = new X509v3CertificateBuilder(oldCert.issuer(), oldCert.serialNumber(),
        Date.from(oldCert.notBefore()), Date.from(oldCert.notAfter()), oldCert.subject(),
        oldCert.subjectPublicKeyInfo())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(newKeyPair().getPrivate()))
        .getEncoded();
    updateCert(oldCert, "CERT", Base64.encodeToString(noExtnCert));

    assertSan(enroll("reenroll", null, oldCert), "reenroll-noextn.example.org");
  }

  // ---------------------------------------------------------------- expired certificates

  /**
   * A certificate whose removal cannot be published remains in the CA. It must neither block the
   * other certificates nor let the job run endlessly.
   */
  @Test(timeout = 60_000)
  public void expiredCertificateWhichCannotBeRemovedIsTriedOnce() throws Exception {
    String name = "remove-ca";
    CaEntry entry = newCaEntry(name);
    entry.base().setKeepExpiredCertDays(10);
    generateRootCa(entry, "CN=" + name + ",O=myorg,C=DE", "1");
    caManager.addCertprofileToCa(PROFILE, name);
    caManager.addPublisher(new PublisherEntry(new NameId(null, "test-publisher"),
        TestPublisher.TYPE, null));
    caManager.addPublisherToCa("test-publisher", name);

    X509Cert blocked = issue(name, "expired-blocked.example.org");
    X509Cert other = issue(name, "expired-other.example.org");
    X509Cert valid = issue(name, "expired-not.example.org");
    long notAfter = Instant.now().minus(20, ChronoUnit.DAYS).getEpochSecond();
    updateCert(blocked, "NAFTER", notAfter);
    updateCert(other, "NAFTER", notAfter);

    TestPublisher.blockedSerial = blocked.serialNumber();
    try {
      removeExpiredCerts(name);
      Assert.assertTrue("not removed", isInDatabase(blocked));
      Assert.assertFalse("removed", isInDatabase(other));
      Assert.assertTrue("not expired", isInDatabase(valid));
    } finally {
      TestPublisher.blockedSerial = null;
    }

    // the next run tries it again
    removeExpiredCerts(name);
    Assert.assertFalse("removed by the next run", isInDatabase(blocked));
    Assert.assertTrue("not expired", isInDatabase(valid));
  }

  /** Runs the scheduled job of the CA. */
  private static void removeExpiredCerts(String caName) throws Exception {
    Field field = X509Ca.class.getDeclaredField("removerModule");
    field.setAccessible(true);
    Object module = field.get(caManager.getX509Ca(caName));
    Constructor<?> constructor = Class.forName(X509RemoverModule.class.getName()
        + "$ExpiredCertsRemover").getDeclaredConstructor(X509RemoverModule.class);
    constructor.setAccessible(true);
    ((Runnable) constructor.newInstance(module)).run();
  }

  // ---------------------------------------------------------------- helpers

  private static X509Cert issue(String caName, String commonName) throws Exception {
    return X509Util.parseCert(caManager.generateKeyCert(caName, PROFILE,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert());
  }

  private static void updateCert(X509Cert cert, String column, Object value) throws Exception {
    try (Connection conn = caDatasource.getConnection();
        PreparedStatement ps = conn.prepareStatement(
            "UPDATE CERT SET " + column + "=? WHERE SN=?")) {
      ps.setObject(1, value);
      ps.setString(2, cert.serialNumber().toString(16));
      Assert.assertEquals("updated rows", 1, ps.executeUpdate());
    }
  }

  private static boolean isInDatabase(X509Cert cert) throws Exception {
    try (Connection conn = caDatasource.getConnection();
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT ID FROM CERT WHERE SN='"
            + cert.serialNumber().toString(16) + "'")) {
      return rs.next();
    }
  }

  /** A publisher which cannot remove the certificate {@link #blockedSerial}. */
  private static final class TestPublisher extends CertPublisher {

    static final String TYPE = "test";

    static volatile BigInteger blockedSerial;

    @Override
    public void initialize(String conf, DataSourceMap datasourceConfs) {
    }

    @Override
    public boolean publishsGoodCert() {
      return true;
    }

    @Override
    public boolean caAdded(X509Cert caCert) {
      return true;
    }

    @Override
    public boolean certificateAdded(CertificateInfo certInfo) {
      return true;
    }

    @Override
    public boolean certificateRevoked(X509Cert caCert, CertWithDbId cert, String certprofile,
                                      CertRevocationInfo revInfo) {
      return true;
    }

    @Override
    public boolean certificateUnrevoked(X509Cert caCert, CertWithDbId cert) {
      return true;
    }

    @Override
    public boolean certificateRemoved(X509Cert caCert, CertWithDbId cert) {
      return !cert.cert().serialNumber().equals(blockedSerial);
    }

    @Override
    public boolean crlAdded(X509Cert caCert, X509Crl crl) {
      return true;
    }

    @Override
    public boolean caRevoked(X509Cert caCert, CertRevocationInfo revInfo) {
      return true;
    }

    @Override
    public boolean caUnrevoked(X509Cert caCert) {
      return true;
    }

    @Override
    public boolean isHealthy() {
      return true;
    }

  }

  private static final class TestPublisherFactory implements CertPublisherFactory {

    @Override
    public Set<String> getSupportedTypes() {
      return Set.of(TestPublisher.TYPE);
    }

    @Override
    public boolean canCreatePublisher(String type) {
      return TestPublisher.TYPE.equals(type);
    }

    @Override
    public CertPublisher newPublisher(String type) {
      return new TestPublisher();
    }

  }

  /**
   * Enrolls or re-enrolls a certificate whose key is generated by the CA.
   * @param commonName {@code null} for a request without subject.
   * @param oldCert {@code null} for the command enroll.
   */
  private static X509Cert enroll(String command, String commonName, X509Cert oldCert,
                                 Extension... extensions) throws Exception {
    EnrollCertsRequest.Entry entry = new EnrollCertsRequest.Entry();
    entry.setCertReqId(BigInteger.ONE);
    entry.setCertprofile(PROFILE);
    if (commonName != null) {
      entry.setSubject(new X500NameType(
          new X500Name("CN=" + commonName + ",O=myorg,C=DE")));
    }
    if (extensions.length > 0) {
      entry.extensions(new Extensions(extensions));
    }
    if (oldCert != null) {
      entry.setOldCertInfo(new OldCertInfo(false, new OldCertInfo.ByIssuerAndSerial(
          new X500NameType(oldCert.issuer()), oldCert.serialNumber())));
    }

    EnrollCertsRequest request = new EnrollCertsRequest();
    request.setEntries(new EnrollCertsRequest.Entry[]{entry});
    SdkResponse resp = responder.service("/" + CA + "/" + command, request.encode(),
        new Request());
    Assert.assertTrue(String.valueOf(resp), resp instanceof EnrollOrPollCertsResponse);
    EnrollOrPollCertsResponse.Entry issued = ((EnrollOrPollCertsResponse) resp).entries()[0];
    Assert.assertNull(String.valueOf(issued.error()), issued.error());
    return X509Util.parseCert(issued.cert());
  }

  private static Extension san(String dnsName) throws Exception {
    return Extension.create(Extension.subjectAlternativeName, false,
        new GeneralNames(new GeneralName(GeneralName.dNSName, dnsName)));
  }

  private static Extension clientAuth() throws Exception {
    return Extension.create(Extension.extendedKeyUsage, false,
        new ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth));
  }

  private static boolean hasClientAuth(X509Cert cert) {
    return ExtendedKeyUsage.fromExtensions(cert.getCertHolder().getExtensions())
        .hasKeyPurposeId(KeyPurposeId.id_kp_clientAuth);
  }

  private static void assertSan(X509Cert cert, String... expected) {
    Set<String> names = new HashSet<>();
    for (GeneralName name : GeneralNames.fromExtensions(cert.getCertHolder().getExtensions(),
        Extension.subjectAlternativeName).getNames()) {
      names.add(name.getName().toString());
    }
    Assert.assertEquals(Set.of(expected), names);
  }

  private static void assertCaCert(DataSourceWrapper datasource, String caName,
                                   X509Cert expected) throws Exception {
    try (Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(
            "SELECT SUBJECT,CERT FROM CA WHERE NAME='" + caName + "'")) {
      Assert.assertTrue(rs.next());
      Assert.assertEquals(expected.subjectText(), rs.getString("SUBJECT"));
      Assert.assertArrayEquals(expected.getEncoded(), Base64.decode(rs.getString("CERT")));
    }
  }

  private static CaManagerImpl newCaManager() throws Exception {
    Path conf = workDir.resolve("ca.json");
    Files.writeString(conf, "{\"master\": true, \"noLock\": true, \"shardId\": 0,"
        + "\"datasources\": ["
        + "{\"name\": \"ca\", \"conf\": {\"file\": \"" + dbConf("ca") + "\"}},"
        + "{\"name\": \"caconf\", \"conf\": {\"file\": \"" + dbConf("caconf") + "\"}}],"
        + "\"audit\": {\"type\": \"noop\"}}");

    CaManagerImpl manager = new CaManagerImpl();
    manager.setSecurityFactory(securities.securityFactory());
    manager.setP11CryptServiceFactory(securities.p11CryptServiceFactory());
    CertprofileFactoryRegister profileRegister = new CertprofileFactoryRegister();
    profileRegister.registFactory(new CertprofileFactoryImpl());
    manager.setCertprofileFactoryRegister(profileRegister);
    CertPublisherFactoryRegister publisherRegister = new CertPublisherFactoryRegister();
    publisherRegister.registFactory(new TestPublisherFactory());
    manager.setCertPublisherFactoryRegister(publisherRegister);
    manager.setKeyPairGeneratorFactories(Collections.emptySet());
    manager.setCaServerConf(CaServerConf.readConfFromFile(conf.toString()));
    manager.startCaSystem();
    return manager;
  }

  private static X509Cert generateRootCa(CaEntry entry, String subject, String serialNumber)
      throws Exception {
    return caManager.generateRootCa(entry, "rootca", subject, null, serialNumber, null, null);
  }

  private static CaEntry newCaEntry(String name) throws Exception {
    KeyPair keyPair = newKeyPair();
    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, null);
    ks.setKeyEntry("main", keyPair.getPrivate(), PASSWORD.toCharArray(),
        new Certificate[]{newCert(keyPair)});
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ks.store(out, PASSWORD.toCharArray());
    return newCaEntry(name, "algo=SHA256withECDSA,password=" + PASSWORD + ",keystore=base64:"
        + Base64.encodeToString(out.toByteArray()));
  }

  private static CaEntry newCaEntry(String name, String signerConf) throws Exception {
    BaseCaInfo base = new BaseCaInfo("pkcs12", new Permissions(PermissionConstants.ALL));
    base.setSnSize(20);
    base.setNextCrlNo(1);
    base.setNumCrls(30);
    base.setExpirationPeriod(365);
    base.setStatus(CaStatus.active);
    base.setValidityMode(ValidityMode.CUTOFF);
    base.setMaxValidity(Validity.getInstance("10y"));
    base.setCaUris(new CaUris(List.of("http://example.org/" + name + ".der"),
        List.of("http://example.org/ocsp"), List.of("http://example.org/" + name + ".crl"),
        null));
    base.setCrlControl(new CrlControl(
        "interval.hours=24,fullcrl.intervals=7,overlap=90d,interval.time=02:00"));
    base.setKeypairGenNames(List.of("software"));
    return new CaEntry(base, new NameId(null, name), signerConf);
  }

  private static KeyPair newKeyPair() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return kpGen.generateKeyPair();
  }

  /** A self-signed certificate. */
  private static X509Certificate newCert(KeyPair keyPair) throws Exception {
    X500Name name = new X500Name("CN=dummy");
    Instant now = Instant.now();
    return new JcaX509CertificateConverter().getCertificate(
        new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(now),
            Date.from(now.plus(1, ChronoUnit.DAYS)), name, keyPair.getPublic())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));
  }

  private static CertprofileEntry profile(String name) throws Exception {
    return new CertprofileEntry(new NameId(null, name), "xijson",
        Files.readString(Paths.get(PROFILE_DIR + "certprofile-" + name + ".json")));
  }

  private static String dbConf(String name) {
    return workDir.resolve(name + "-db.properties").toString().replace("\\", "/");
  }

  /** Creates the database and its configuration file. */
  private static DataSourceWrapper newDatabase(String name) throws Exception {
    // the database is kept until the JVM exits
    String conf = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:" + name + "_"
        + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n";
    Files.writeString(Paths.get(dbConf(name)), conf);

    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(conf));
    DataSourceWrapper datasource =
        new DataSourceFactory().createDataSource(name + "-test", props);
    ScriptRunner.runScript(datasource,
        Paths.get(SQL_DIR + name + "-init.h2.sql").toAbsolutePath().toString(),
        workDir.resolve(name + ".log"), workDir.resolve(name + ".error.log"));
    return datasource;
  }

  /** Sets the base directory, returns the old one. */
  private static String setBasedir(String basedir) throws Exception {
    Field field = XipkiBaseDir.class.getDeclaredField("basedir");
    field.setAccessible(true);
    String old = (String) field.get(null);
    field.set(null, basedir);
    return old;
  }

  /** The request of the requestor, authenticated by its TLS certificate. */
  private static final class Request implements XiHttpRequest {

    @Override
    public String getHeader(String headerName) {
      return null;
    }

    @Override
    public String getParameter(String paramName) {
      return null;
    }

    @Override
    public String getMethod() {
      return "POST";
    }

    @Override
    public String getServletPath() {
      return "";
    }

    @Override
    public String getContentType() {
      return "application/cbor";
    }

    @Override
    public Object getAttribute(String name) {
      return null;
    }

    @Override
    public String getRequestURI() {
      return "";
    }

    @Override
    public InputStream getInputStream() {
      return new ByteArrayInputStream(new byte[0]);
    }

    @Override
    public void setAttribute(String name, String value) {
    }

    @Override
    public String getContextPath() {
      return "";
    }

    @Override
    public X509Certificate[] getCertificateChain() {
      return new X509Certificate[]{requestorCert};
    }

  }

}
