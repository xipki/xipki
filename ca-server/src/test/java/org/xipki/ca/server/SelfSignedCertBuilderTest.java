// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaConf;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.codec.Base64;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.Securities;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.NameId;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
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
@RunWith(Parameterized.class)
public class SelfSignedCertBuilderTest {

  private static final String PASSWORD = "CHANGEIT";

  private static final String SUBJECT = "C=DE,O=example,CN=Root CA";

  private static final String SAN_DNS = "ca.example.com";

  private static final String SAN_URI = "http://example.com";

  private static final String OCSP_URI = "http://example.com/ocsp";

  private static final String CRL_URI = "http://example.com/crl/rootca.crl";

  private static final String DELTA_CRL_URI = "http://example.com/crl/rootca-delta.crl";

  private static final CaUris CA_URIS = new CaUris(null, List.of(OCSP_URI),
      List.of(CRL_URI), List.of(DELTA_CRL_URI));

  private static final String IAN_URI = "https://iaca.example.org";

  private static final String IAN_EMAIL = "pki@example.org";

  private static final String CA_SAN_CONF = "[uri]" + IAN_URI + " | [rfc822]" + IAN_EMAIL;

  private static final List<String> CA_SANS = List.of("[uri]" + IAN_URI, "[rfc822]" + IAN_EMAIL);

  private static final String OPTIONAL_IAN =
      "\"type\": \"IssuerAltName\",\n      \"required\": false";

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  private static Securities securities;

  private static String profileConf;

  private static String ianProfileConf;

  @BeforeClass
  public static void init() throws Exception {
    securities = new Securities();
    securities.init();

    profileConf = readResource("certprofile-rootca-san-crldp.json");
    Assert.assertTrue(profileConf.contains(OPTIONAL_IAN));
    ianProfileConf = readResource("certprofile-rootca-ian.json");
  }

  @AfterClass
  public static void shutdown() {
    if (securities != null) {
      securities.close();
    }
  }

  @Test
  public void testGenerate() throws Exception {
    CertVariant cert = generate(List.of("[dns]" + SAN_DNS, "[uri]" + SAN_URI), CA_URIS);

    // save the certificate for manual inspection
    Path certFile = Paths.get("target", "selfsigned",
        "rootca-san-crldp-" + format.name().toLowerCase() + ".pem");
    Files.createDirectories(certFile.getParent());
    Files.write(certFile, cert.pemEncode());

    Assert.assertEquals(CertFormatTests.name(format, SUBJECT), cert.subject());
    Assert.assertEquals(cert.subject(), cert.issuer());
    cert.verify(cert.publicKey());

    Assert.assertEquals(List.of(SAN_DNS, SAN_URI), CertFormatTests.subjectAltNames(cert));
    // self-signed: the IssuerAltName is the SubjectAltName of the certificate itself
    Assert.assertEquals(List.of(SAN_DNS, SAN_URI), CertFormatTests.issuerAltNames(cert));
    Assert.assertEquals(List.of("ocsp " + OCSP_URI), CertFormatTests.accessDescriptions(cert));
    Assert.assertEquals(List.of(CRL_URI),
        CertFormatTests.crlUris(cert, ExtensionID.crlDistributionPoints));
    Assert.assertEquals(List.of(DELTA_CRL_URI),
        CertFormatTests.crlUris(cert, ExtensionID.freshestCRL));
  }

  @Test
  public void testRequiredIssuerAltNameFromSubjectAltName() throws Exception {
    String conf = profileConf.replace(OPTIONAL_IAN, OPTIONAL_IAN.replace("false", "true"));
    CertVariant cert = generate(conf, List.of("[dns]" + SAN_DNS, "[uri]" + SAN_URI),
        CA_URIS, null);
    Assert.assertEquals(List.of(SAN_DNS, SAN_URI), CertFormatTests.issuerAltNames(cert));
  }

  @Test
  public void testExtraControlSubjectAltNameNotUsed() throws Exception {
    // the root CA certificate takes its SubjectAltName and IssuerAltName from the specified
    // subjectAltNames, not from the SAN in the extraControl.
    CertVariant cert = generate(profileConf, List.of("[dns]" + SAN_DNS), CA_URIS,
        subjectAltNameControl(CA_SAN_CONF));
    Assert.assertEquals(List.of(SAN_DNS), CertFormatTests.subjectAltNames(cert));
    Assert.assertEquals(List.of(SAN_DNS), CertFormatTests.issuerAltNames(cert));
  }

  @Test
  public void testIacaWithoutSubjectAltName() throws Exception {
    // ISO/IEC 18013-5 IACA: IssuerAltName required, no SubjectAltName extension in the
    // certprofile; the specified subjectAltNames go only to the IssuerAltName.
    CertVariant cert = generate(ianProfileConf, CA_SANS, CA_URIS, null);

    Path certFile = Paths.get("target", "selfsigned",
        "iaca-ian-" + format.name().toLowerCase() + ".pem");
    Files.createDirectories(certFile.getParent());
    Files.write(certFile, cert.pemEncode());

    Assert.assertNull(cert.getExtension(ExtensionID.subjectAlternativeName));
    assertIssuerAltName(cert);
    Assert.assertEquals(List.of(CRL_URI),
        CertFormatTests.crlUris(cert, ExtensionID.crlDistributionPoints));
  }

  @Test
  public void testIacaWithoutIssuerAltName() {
    assertFailure(ianProfileConf, null, CA_URIS, null,
        "could not add required extension IssuerAltName");
    // the SAN in the extraControl is not used for the root CA certificate
    assertFailure(ianProfileConf, null, CA_URIS, subjectAltNameControl(CA_SAN_CONF),
        "could not add required extension IssuerAltName");
  }

  @Test
  public void testInvalidConfiguredSubjectAltName() {
    assertFailure(ianProfileConf, null, CA_URIS, subjectAltNameControl("[unknown]x"),
        "invalid extraControl SAN");
    assertFailure(ianProfileConf, null, CA_URIS, subjectAltNameControl(" | "),
        "invalid extraControl SAN");
  }

  @Test
  public void testLoadConf() throws Exception {
    // the configuration as in load-conf. The SAN in extraControl (a JSON object) is for the
    // certificates issued by the CA, the subjectAltNames in genSelfIssued for the root CA
    // certificate.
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
    Assert.assertNotNull(PublicCaInfo.parseSubjectAltName(format, base.extraControl()));

    // as Ca2Manager.generateRootCa
    CertVariant cert = SelfSignedCertBuilder.generateSelfSigned(format,
        securities.securityFactory(), base.signerType(), newSignerConf(), certprofile(
        ianProfileConf), gsi.subject(), gsi.subjectAltNames(), base.caUris(),
        base.extraControl(), gsi.serialNumber(), gsi.notBefore(), gsi.notAfter());

    Assert.assertNull(cert.getExtension(ExtensionID.subjectAlternativeName));
    assertIssuerAltName(cert);
    Assert.assertEquals(List.of(CRL_URI),
        CertFormatTests.crlUris(cert, ExtensionID.crlDistributionPoints));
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
  public void testNotAfterBeforeNotBefore() {
    Instant notBefore = Instant.now();
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> SelfSignedCertBuilder.generateSelfSigned(format, securities.securityFactory(),
            "PKCS12", newSignerConf(), certprofile(profileConf), SUBJECT,
            List.of("[dns]" + SAN_DNS), CA_URIS, null, "1", notBefore,
            notBefore.minusSeconds(86400)));
    Assert.assertEquals(ErrorCode.BAD_CERT_TEMPLATE, ex.errorCode());
  }

  @Test
  public void testInvalidSubjectAltName() {
    assertFailure(List.of("[unknown]" + SAN_DNS), CA_URIS, "invalid subjectAltNames");
  }

  private void assertFailure(List<String> sans, CaUris caUris, String expectedText) {
    assertFailure(profileConf, sans, caUris, null, expectedText);
  }

  private void assertFailure(
      String conf, List<String> sans, CaUris caUris, ConfPairs extraControl,
      String expectedText) {
    OperationException ex = Assert.assertThrows(OperationException.class,
        () -> generate(conf, sans, caUris, extraControl));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(expectedText));
  }

  private CertVariant generate(List<String> subjectAltNames, CaUris caUris) throws Exception {
    return generate(profileConf, subjectAltNames, caUris, null);
  }

  private CertVariant generate(
      String conf, List<String> subjectAltNames, CaUris caUris, ConfPairs extraControl)
      throws Exception {
    return SelfSignedCertBuilder.generateSelfSigned(format, securities.securityFactory(),
        "PKCS12", newSignerConf(), certprofile(conf), SUBJECT, subjectAltNames, caUris,
        extraControl, "1", null, null);
  }

  private IdentifiedCertprofile certprofile(String conf) throws Exception {
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(format, conf);
    return new IdentifiedCertprofile(format,
        new CertprofileEntry(new NameId(1, "rootca"), "xijson", conf), profile);
  }

  private String newSignerConf() throws Exception {
    KeystoreGenerationParameters params =
        new KeystoreGenerationParameters(PASSWORD.toCharArray());
    byte[] keystore = format == CertFormat.C509
        ? KeyUtil.generateC509KeyPair3(KeySpec.P256, params).keystore()
        : KeyUtil.generateX509KeyPair3(KeySpec.P256, params).keystore();
    return "algo=SHA256withECDSA,password=" + PASSWORD + ",keystore=base64:"
        + Base64.encodeToString(keystore);
  }

  private static ConfPairs subjectAltNameControl(String value) {
    // encode and decode to verify that the value survives the ConfPairs escaping
    ConfPairs pairs = new ConfPairs("other", "a,b=c");
    pairs.putPair(PublicCaInfo.EXTRA_CONTROL_SAN, value);
    return new ConfPairs(pairs.getEncoded());
  }

  private static void assertIssuerAltName(CertVariant cert) throws Exception {
    Assert.assertFalse("IssuerAltName is critical",
        cert.getExtension(ExtensionID.issuerAltName).isCritical());
    Assert.assertEquals(List.of(IAN_URI, IAN_EMAIL), CertFormatTests.issuerAltNames(cert));
  }

  private static String readResource(String file) throws Exception {
    try (InputStream is = SelfSignedCertBuilderTest.class.getResourceAsStream(
        "/selfsigned/" + file)) {
      return new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

}
