// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.ca.api.CaUris;
import org.xipki.ca.api.NameId;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaConf;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.security.Securities;
import org.xipki.security.exception.OperationException;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.util.X509Util;
import org.xipki.util.conf.ConfPairs;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Test of {@link SelfSignedCertBuilder}: generates a self-signed root CA certificate with
 * the extensions SubjectAltName, IssuerAltName, AuthorityInfoAccess, CRLDistributionPoints
 * and FreshestCRL.
 *
 * @author Lijun Liao (xipki)
 */
public class SelfSignedCertBuilderTest {

  private static final String PASSWORD = "123456";

  private static final String SUBJECT = "C=DE,O=example,CN=Root CA";

  private static final String SAN_DNS = "ca.example.com";

  private static final String SAN_URI = "http://example.com";

  private static final String OCSP_URI = "http://example.com/ocsp";

  private static final String CRL_URI = "http://example.com/crl/rootca.crl";

  private static final String DELTA_CRL_URI = "http://example.com/crl/rootca-delta.crl";

  private static final CaUris CA_URIS = new CaUris(null, List.of(OCSP_URI),
      List.of(CRL_URI), List.of(DELTA_CRL_URI));

  @ClassRule
  public static final TemporaryFolder TMP = new TemporaryFolder();

  private static Securities securities;

  private static IdentifiedCertprofile certprofile;

  private static IdentifiedCertprofile ianCertprofile;

  private static IdentifiedCertprofile sanIanRequiredCertprofile;

  private static final String IAN_URI = "https://iaca.example.org";

  private static final String IAN_EMAIL = "pki@example.org";

  private static final String CA_SAN_CONF = "[uri]" + IAN_URI + " | [rfc822]" + IAN_EMAIL;

  private static final List<String> CA_SANS = List.of("[uri]" + IAN_URI, "[rfc822]" + IAN_EMAIL);

  private static String signerConf;

  @BeforeClass
  public static void init() throws Exception {
    securities = new Securities();
    securities.init(Securities.SecurityConf.DEFAULT);

    certprofile = loadCertprofile(1, "rootca", "certprofile-rootca-san-crldp.json");
    ianCertprofile = loadCertprofile(2, "iaca", "certprofile-rootca-ian.json");

    // SubjectAltName and IssuerAltName required
    String conf = readResource("certprofile-rootca-san-crldp.json");
    String optionalIan = "\"type\": \"IssuerAltName\",\n      \"required\": false";
    Assert.assertTrue(conf.contains(optionalIan));
    sanIanRequiredCertprofile = toCertprofile(3, "rootca-ian-required",
        conf.replace(optionalIan, optionalIan.replace("false", "true")));

    File keystoreFile = TMP.newFile("rootca.p12");
    createKeystore(keystoreFile);
    signerConf = "password=" + PASSWORD + ",keystore=file:" + keystoreFile.getAbsolutePath()
        + ",algo=SHA256withECDSA";
  }

  @AfterClass
  public static void shutdown() {
    if (securities != null) {
      securities.close();
    }
  }

  @Test
  public void testGenerate() throws Exception {
    X509Cert cert = generate(List.of("[dns]" + SAN_DNS, "[uri]" + SAN_URI), CA_URIS);

    // save the certificate for manual inspection
    Path certFile = Paths.get("target", "selfsigned", "rootca-san-crldp.pem");
    Files.createDirectories(certFile.getParent());
    Files.write(certFile, X509Util.toPemCert(cert).getBytes(StandardCharsets.UTF_8));

    X509CertificateHolder holder = cert.getCertHolder();
    Assert.assertEquals(new X500Name(SUBJECT), holder.getSubject());
    Assert.assertEquals(holder.getSubject(), holder.getIssuer());
    Assert.assertTrue("signature invalid", holder.isSignatureValid(
        new JcaContentVerifierProviderBuilder().build(cert.publicKey())));

    Extensions extns = holder.getExtensions();

    // SubjectAltName
    GeneralName[] sans = GeneralNames.getInstance(
        extns.getExtensionParsedValue(Extension.subjectAlternativeName)).getNames();
    Assert.assertEquals(2, sans.length);
    Assert.assertEquals(new GeneralName(GeneralName.dNSName, SAN_DNS), sans[0]);
    Assert.assertEquals(new GeneralName(GeneralName.uniformResourceIdentifier, SAN_URI),
        sans[1]);

    // AuthorityInfoAccess
    AccessDescription[] ads = AuthorityInformationAccess.getInstance(
        extns.getExtensionParsedValue(Extension.authorityInfoAccess)).getAccessDescriptions();
    Assert.assertEquals(1, ads.length);
    Assert.assertEquals(AccessDescription.id_ad_ocsp, ads[0].getAccessMethod());
    Assert.assertEquals(uriName(OCSP_URI), ads[0].getAccessLocation());

    // CRLDistributionPoints and FreshestCRL
    Assert.assertEquals(List.of(uriName(CRL_URI)),
        distPointNames(extns, Extension.cRLDistributionPoints));
    Assert.assertEquals(List.of(uriName(DELTA_CRL_URI)),
        distPointNames(extns, Extension.freshestCRL));
  }

  @Test
  public void testIssuerAltNameFromSubjectAltName() throws Exception {
    // self-signed: the IssuerAltName is the SubjectAltName of the certificate itself
    X509Cert cert = generate(List.of("[dns]" + SAN_DNS, "[uri]" + SAN_URI), CA_URIS);
    Extensions extns = cert.getCertHolder().getExtensions();
    Assert.assertNotNull(extns.getExtension(Extension.issuerAlternativeName));
    Assert.assertEquals(
        extns.getExtensionParsedValue(Extension.subjectAlternativeName),
        extns.getExtensionParsedValue(Extension.issuerAlternativeName));
  }

  @Test
  public void testRequiredIssuerAltNameFromSubjectAltName() throws Exception {
    X509Cert cert = generate(sanIanRequiredCertprofile,
        List.of("[dns]" + SAN_DNS, "[uri]" + SAN_URI), CA_URIS, null);
    Extensions extns = cert.getCertHolder().getExtensions();
    Assert.assertEquals(
        extns.getExtensionParsedValue(Extension.subjectAlternativeName),
        extns.getExtensionParsedValue(Extension.issuerAlternativeName));
  }

  @Test
  public void testExtraControlSubjectAltNameNotUsed() throws Exception {
    // the root CA certificate takes its SubjectAltName and IssuerAltName from the
    // specified subjectAltNames, not from the SAN in the extraControl.
    X509Cert cert = generate(certprofile, List.of("[dns]" + SAN_DNS), CA_URIS,
        subjectAltNameControl(CA_SAN_CONF));
    Extensions extns = cert.getCertHolder().getExtensions();
    GeneralNames expected = new GeneralNames(new GeneralName(GeneralName.dNSName, SAN_DNS));
    Assert.assertEquals(expected,
        GeneralNames.getInstance(extns.getExtensionParsedValue(Extension.subjectAlternativeName)));
    Assert.assertEquals(expected,
        GeneralNames.getInstance(extns.getExtensionParsedValue(Extension.issuerAlternativeName)));
  }

  @Test
  public void testIacaWithoutSubjectAltName() throws Exception {
    // ISO/IEC 18013-5 IACA: IssuerAltName required, no SubjectAltName extension in the
    // certprofile; the specified subjectAltNames go only to the IssuerAltName.
    X509Cert cert = generate(ianCertprofile, CA_SANS, CA_URIS, null);

    Path certFile = Paths.get("target", "selfsigned", "iaca-ian.pem");
    Files.createDirectories(certFile.getParent());
    Files.write(certFile, X509Util.toPemCert(cert).getBytes(StandardCharsets.UTF_8));

    Extensions extns = cert.getCertHolder().getExtensions();
    Assert.assertNull(extns.getExtension(Extension.subjectAlternativeName));
    assertIssuerAltName(cert);
    Assert.assertEquals(List.of(uriName(CRL_URI)),
        distPointNames(extns, Extension.cRLDistributionPoints));
  }

  @Test
  public void testIacaWithoutIssuerAltName() {
    assertFailure(ianCertprofile, null, CA_URIS, null,
        "could not add required extension IssuerAlternativeName");
    // the SAN in the extraControl is not used for the root CA certificate
    assertFailure(ianCertprofile, null, CA_URIS, subjectAltNameControl(CA_SAN_CONF),
        "could not add required extension IssuerAlternativeName");
  }

  @Test
  public void testInvalidConfiguredSubjectAltName() {
    assertFailure(ianCertprofile, null, CA_URIS, subjectAltNameControl("[unknown]x"),
        "invalid extraControl SAN");
    assertFailure(ianCertprofile, null, CA_URIS, subjectAltNameControl(" | "),
        "invalid extraControl SAN");
  }

  @Test
  public void testLoadConf() throws Exception {
    // the configuration as in load-conf. The SAN in extraControl (a JSON
    // object) is for the certificates issued by the CA, the subjectAltNames in
    // genSelfIssued for the root CA certificate.
    String caconf = "{\"cas\":[{\"name\":\"iaca\",\"caInfo\":{"
        + "\"caUris\":{\"crlUris\":[\"" + CRL_URI + "\"]},"
        + "\"extraControl\":{\"SAN\":"
        + "\"[uri]" + IAN_URI + "|[rfc822]" + IAN_EMAIL + "\"},"
        + "\"expirationPeriod\":365,"
        + "\"genSelfIssued\":{\"subject\":\"" + SUBJECT + "\",\"profile\":\"iaca\","
        + "\"subjectAltNames\":[\"[uri]" + IAN_URI + "\",\"[rfc822]" + IAN_EMAIL + "\"]},"
        + "\"keepExpiredCertDays\":-1,\"maxValidity\":\"10y\",\"nextCrlNo\":2,"
        + "\"permissions\":[\"all\"],\"saveCert\":true,\"saveKeypair\":false,"
        + "\"signerType\":\"PKCS12\",\"signerConf\":{\"value\":\"dummy\"},"
        + "\"snSize\":20,\"status\":\"active\",\"validityMode\":\"cutoff\"}}]}";

    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    try (ZipOutputStream zip = new ZipOutputStream(bout)) {
      zip.putNextEntry(new ZipEntry("caconf.json"));
      zip.write(caconf.getBytes(StandardCharsets.UTF_8));
      zip.closeEntry();
    }

    CaConf.SingleCa ca = new CaConf(new ByteArrayInputStream(bout.toByteArray()),
        securities.securityFactory()).getCa("iaca");
    BaseCaInfo base = ca.caEntry().base();
    CaConf.GenSelfIssued gsi = ca.genSelfIssued();

    // as Ca2Manager.generateRootCa
    X509Cert cert = SelfSignedCertBuilder.generateSelfSigned(securities.securityFactory(),
        base.signerType(), signerConf, ianCertprofile, gsi.subject(), gsi.subjectAltNames(),
        base.caUris(), base.extraControl(), gsi.serialNumber(), gsi.notBefore(),
        gsi.notAfter());

    Extensions extns = cert.getCertHolder().getExtensions();
    Assert.assertNull(extns.getExtension(Extension.subjectAlternativeName));
    assertIssuerAltName(cert);
    Assert.assertEquals(List.of(uriName(CRL_URI)),
        distPointNames(extns, Extension.cRLDistributionPoints));
  }

  @Test
  public void testWithoutSubjectAltNames() {
    assertFailure(null, CA_URIS, "SubjectAlternativeName");
  }

  @Test
  public void testWithoutCaUris() {
    assertFailure(List.of("[dns]" + SAN_DNS), null, "AuthorityInfoAccess");
  }

  @Test
  public void testInvalidSubjectAltName() {
    assertFailure(List.of("[unknown]" + SAN_DNS), CA_URIS, "invalid subjectAltNames");
  }

  private static void assertFailure(List<String> sans, CaUris caUris, String expectedText) {
    assertFailure(certprofile, sans, caUris, null, expectedText);
  }

  private static void assertFailure(
      IdentifiedCertprofile profile, List<String> sans, CaUris caUris,
      ConfPairs extraControl, String expectedText) {
    try {
      generate(profile, sans, caUris, extraControl);
      Assert.fail("OperationException expected");
    } catch (Exception ex) {
      Assert.assertTrue(ex.toString(), ex instanceof OperationException);
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(expectedText));
    }
  }

  private static X509Cert generate(List<String> subjectAltNames, CaUris caUris)
      throws Exception {
    return generate(certprofile, subjectAltNames, caUris, null);
  }

  private static X509Cert generate(
      IdentifiedCertprofile profile, List<String> subjectAltNames, CaUris caUris,
      ConfPairs extraControl) throws Exception {
    return SelfSignedCertBuilder.generateSelfSigned(securities.securityFactory(), "PKCS12",
        signerConf, profile, SUBJECT, subjectAltNames, caUris, extraControl, "1", null, null);
  }

  private static ConfPairs subjectAltNameControl(String value) {
    // encode and decode to verify that the value survives the ConfPairs escaping
    ConfPairs pairs = new ConfPairs("other", "a,b=c");
    pairs.putPair(PublicCaInfo.EXTRA_CONTROL_SAN, value);
    return new ConfPairs(pairs.getEncoded());
  }

  private static void assertIssuerAltName(X509Cert cert) {
    Extension extn = cert.getCertHolder().getExtensions()
        .getExtension(Extension.issuerAlternativeName);
    Assert.assertNotNull("IssuerAltName is absent", extn);
    Assert.assertFalse("IssuerAltName is critical", extn.isCritical());
    GeneralName[] names = GeneralNames.getInstance(extn.getParsedValue()).getNames();
    Assert.assertEquals(2, names.length);
    Assert.assertEquals(uriName(IAN_URI), names[0]);
    Assert.assertEquals(new GeneralName(GeneralName.rfc822Name, IAN_EMAIL), names[1]);
  }

  private static IdentifiedCertprofile loadCertprofile(int id, String name, String file)
      throws Exception {
    return toCertprofile(id, name, readResource(file));
  }

  private static String readResource(String file) throws Exception {
    try (InputStream is = SelfSignedCertBuilderTest.class.getResourceAsStream(
        "/selfsigned/" + file)) {
      return new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  private static IdentifiedCertprofile toCertprofile(int id, String name, String conf)
      throws Exception {
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(conf);
    return new IdentifiedCertprofile(
        new CertprofileEntry(new NameId(id, name), "xijson", conf), profile);
  }

  private static GeneralName uriName(String uri) {
    return new GeneralName(GeneralName.uniformResourceIdentifier, uri);
  }

  private static List<GeneralName> distPointNames(Extensions extns,
      org.bouncycastle.asn1.ASN1ObjectIdentifier type) {
    List<GeneralName> ret = new ArrayList<>();
    for (DistributionPoint dp : CRLDistPoint.getInstance(
        extns.getExtensionParsedValue(type)).getDistributionPoints()) {
      for (GeneralName name
          : GeneralNames.getInstance(dp.getDistributionPoint().getName()).getNames()) {
        ret.add(name);
      }
    }
    return ret;
  }

  private static void createKeystore(File file) throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpGen.generateKeyPair();

    // dummy certificate, only used to store the key in the keystore.
    X500Name name = new X500Name("CN=dummy");
    Instant now = Instant.now();
    X509CertificateHolder dummy = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
        Date.from(now), Date.from(now.plus(1, ChronoUnit.DAYS)), name, kp.getPublic())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate()));

    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, null);
    ks.setKeyEntry("main", kp.getPrivate(), PASSWORD.toCharArray(),
        new Certificate[]{new JcaX509CertificateConverter().getCertificate(dummy)});
    try (OutputStream os = Files.newOutputStream(file.toPath())) {
      ks.store(os, PASSWORD.toCharArray());
    }
  }

}
