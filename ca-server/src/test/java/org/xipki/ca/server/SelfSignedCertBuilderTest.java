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
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.server.mgmt.SelfSignedCertBuilder;
import org.xipki.security.Securities;
import org.xipki.security.exception.OperationException;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.util.X509Util;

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

/**
 * Test of {@link SelfSignedCertBuilder}: generates a self-signed root CA certificate with
 * the extensions SubjectAltName, AuthorityInfoAccess, CRLDistributionPoints and FreshestCRL.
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

  private static String signerConf;

  @BeforeClass
  public static void init() throws Exception {
    securities = new Securities();
    securities.init(Securities.SecurityConf.DEFAULT);

    String conf;
    try (InputStream is = SelfSignedCertBuilderTest.class.getResourceAsStream(
        "/selfsigned/certprofile-rootca-san-crldp.json")) {
      conf = new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }

    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(conf);
    certprofile = new IdentifiedCertprofile(
        new CertprofileEntry(new NameId(1, "rootca"), "xijson", conf), profile);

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
    try {
      generate(sans, caUris);
      Assert.fail("OperationException expected");
    } catch (Exception ex) {
      Assert.assertTrue(ex.toString(), ex instanceof OperationException);
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(expectedText));
    }
  }

  private static X509Cert generate(List<String> subjectAltNames, CaUris caUris)
      throws Exception {
    return SelfSignedCertBuilder.generateSelfSigned(securities.securityFactory(), "PKCS12",
        signerConf, certprofile, SUBJECT, subjectAltNames, caUris, null, "1", null, null);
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
