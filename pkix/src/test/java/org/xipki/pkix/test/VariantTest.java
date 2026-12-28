// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.*;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509TextAttrValue;
import org.xipki.c509.ext.C509AccessDescription;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509CRLDistributionPoints;
import org.xipki.c509.ext.C509CertificatePolicies;
import org.xipki.c509.ext.C509DistributionPointName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509ExtnValue;
import org.xipki.c509.ext.C509InfoAccess;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.X509OIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.*;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Tests of the Variant classes: the X.509 and the C509 choice give the same answers.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class VariantTest {

  private static final String NAME = "C=DE,O=myorg,OU=ou1,OU=ou2,CN=a.example.org";

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static Object[] formats() {
    return CertFormat.values();
  }

  private NameVariant name(String text) {
    return NameVariant.of(format, text);
  }

  private boolean c509() {
    return format == CertFormat.C509;
  }

  private ExtensionVariant extension(ExtensionID id, Asn1Encodable x509, C509ExtnValue c509)
      throws Exception {
    return c509()
        ? ExtensionVariant.ofC509(new C509Extension(id.id().nonNullLongId(), true, c509))
        : ExtensionVariant.ofX509(Extension.create(id.id().nonNullOid(), true, x509));
  }

  @Test
  public void nameFactories() throws Exception {
    NameVariant name = name(NAME);
    Assert.assertEquals(c509(), name.hasC509());
    Assert.assertEquals(name, NameVariant.parse(format, name.getEncoded()));
  }

  @Test
  public void nameAttributes() {
    NameVariant name = name(NAME);
    Assert.assertEquals("a.example.org", name.commonName());
    Assert.assertNull(name("C=DE").commonName());

    Assert.assertEquals(Set.of(RDNAttributeType.country, RDNAttributeType.organization,
        RDNAttributeType.organizationalUnit, RDNAttributeType.commonName),
        name.attributeTypes());

    Assert.assertEquals(2, name.attributeCount(RDNAttributeType.organizationalUnit));
    Assert.assertEquals(0, name.attributeCount(RDNAttributeType.street));
    Assert.assertEquals(Set.of("ou1", "ou2"),
        new HashSet<>(name.attributeTexts(RDNAttributeType.organizationalUnit)));
    Assert.assertEquals(List.of(), name.attributeTexts(RDNAttributeType.street));
  }

  @Test
  public void nameRdnTexts() {
    NameVariant name = name(NAME);
    List<String> texts = name.rdnTexts();
    Assert.assertEquals(5, texts.size());
    String nameText = name.nameText();
    for (String text : texts) {
      Assert.assertTrue(text + " in " + nameText, nameText.contains(text));
    }
  }

  @Test
  public void removeEmptyRdnsX509() {
    NameVariant name = NameVariant.ofX509(new X500Name("CN=cn,C=DE"));
    // nothing to remove: the same instance is returned
    Assert.assertSame(name, name.removeEmptyRdns());

    NameVariant withEmpty = NameVariant.ofX509(
        new X500Name(new RDN(X500Name.C, new Asn1Utf8String("DE")),
          new RDN(X500Name.OU, new Asn1Utf8String("")),
          new RDN(X500Name.CN, new Asn1Utf8String("cn"))));
    NameVariant cleaned = withEmpty.removeEmptyRdns();
    Assert.assertEquals(2, cleaned.size());
    Assert.assertTrue(cleaned.x509().getRDNs(X500Name.OU).isEmpty());
  }

  @Test
  public void removeEmptyRdnsC509() {
    NameVariant name = NameVariant.ofC509("CN=cn,C=DE");
    // nothing to remove: the same instance is returned
    Assert.assertSame(name, name.removeEmptyRdns());

    NameVariant cleaned = NameVariant.ofC509(new C509Name(
        new C509RdnAttribute(ConstRDNAttributeType.country, "DE"),
        new C509RdnAttribute(ConstRDNAttributeType.organizationalUnit, ""),
        new C509RdnAttribute(ConstRDNAttributeType.commonName, "cn")))
        .removeEmptyRdns();
    Assert.assertEquals(2, cleaned.size());
    Assert.assertFalse(
        cleaned.c509().hasAttribute(ConstRDNAttributeType.organizationalUnit));
  }
  @Test
  public void publicKeyInfo() throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(new ECGenParameterSpec("secp256r1"));
    PublicKey publicKey = gen.generateKeyPair().getPublic();
    SubjectPublicKeyInfo x509 = KeyUtil.createX509SubjectPublicKeyInfo(publicKey);

    SubjectPublicKeyInfoVariant spki = SubjectPublicKeyInfoVariant.of(format, x509);
    Assert.assertEquals(c509(), spki.hasC509());
    Assert.assertEquals(KeySpec.P256, spki.keySpec());
    Assert.assertArrayEquals(publicKey.getEncoded(), spki.publicKey().getEncoded());
    Assert.assertArrayEquals(
        c509() ? ((C509BytesSubjectPublicKeyInfo) spki.c509()).publicKeyData()
               : x509.subjectPublicKey(),
        spki.publicKeyData());
  }

  @Test
  public void subjectAltName() throws Exception {
    AltNameVariant names = c509()
        ? AltNameVariant.ofC509(C509AltName.of(C509GeneralName.dns("a.example.org"),
            C509GeneralName.ip("192.0.2.1")))
        : AltNameVariant.ofX509(new GeneralNames(GeneralName.ofDnsName("a.example.org"),
            GeneralName.ofIPAddress("192.0.2.1")));

    GeneralNameVariant dns = names.get(0);
    Assert.assertEquals("a.example.org", dns.dnsName());
    Assert.assertNull(dns.ipAddress());
    GeneralNameVariant ip = names.get(1);
    Assert.assertNull(ip.dnsName());
    Assert.assertArrayEquals(new byte[]{(byte) 192, 0, 2, 1}, ip.ipAddress());

    ExtensionValueVariant value = names.toExtensionValue();
    ExtensionVariant extn = extension(ExtensionID.subjectAlternativeName,
        c509() ? null : value.x509(), c509() ? value.c509() : null);
    Assert.assertEquals(value, extn.value());
    Assert.assertArrayEquals(value.getEncoded(), extn.encodedValue());

    AltNameVariant names2 = extn.subjectAltName();
    Assert.assertEquals(2, names2.size());
    Assert.assertEquals("a.example.org", names2.get(0).dnsName());

    ExtensionsVariant extns = ExtensionsVariant.of(format, List.of(extn));
    Assert.assertEquals(c509(), extns.hasC509());
    Assert.assertEquals(List.of(ExtensionID.subjectAlternativeName), extns.getExtensionIDs());
    Assert.assertEquals(extn, extns.getExtension(ExtensionID.subjectAlternativeName));
    Assert.assertNull(extns.getExtension(ExtensionID.keyUsage));
  }

  @Test
  public void keyUsages() throws Exception {
    Set<KeyUsage> usages = Set.of(KeyUsage.digitalSignature, KeyUsage.keyAgreement);
    ExtensionVariant extn = extension(ExtensionID.keyUsage,
        X509Util.createKeyUsage(usages), C509Util.createKeyUsage(usages));
    for (KeyUsage usage : KeyUsage.values()) {
      Assert.assertEquals(usage.name(), usages.contains(usage), extn.hasKeyUsage(usage));
    }

    ExtendedKeyUsageID[] ids = {ExtendedKeyUsageID.serverAuth, ExtendedKeyUsageID.clientAuth};
    extn = extension(ExtensionID.extendedKeyUsage,
        X509Util.createExtendedUsage(List.of(ids[0].id().nonNullOid())),
        C509Util.createExtendedUsage(List.of(ids[0].id().nonNullLongId())));
    Assert.assertTrue(extn.hasExtKeyUsage(ids[0]));
    Assert.assertFalse(extn.hasExtKeyUsage(ids[1]));
  }

  @Test
  public void basicConstraints() throws Exception {
    // the path length is ignored for an end entity
    checkBasicConstraints(false, 3, null);
    checkBasicConstraints(true, 2, 2);
    checkBasicConstraints(true, 0, 0);
    checkBasicConstraints(true, null, null);
  }

  private void checkBasicConstraints(boolean ca, Integer pathLen, Integer expectedPathLen)
      throws Exception {
    ExtensionVariant extn = extension(ExtensionID.basicConstraints,
        ExtensionValueVariant.ofBasicConstraints(format, ca, pathLen));
    Assert.assertEquals(ca, extn.isCa());
    Assert.assertEquals(expectedPathLen, extn.pathLenConstraint());
  }

  private ExtensionVariant extension(ExtensionID id, ExtensionValueVariant value)
      throws Exception {
    return c509() ? extension(id, null, value.c509()) : extension(id, value.x509(), null);
  }

  @Test
  public void extensionValueFactories() throws Exception {
    ExtensionVariant extn = extension(ExtensionID.keyUsage, ExtensionValueVariant.ofKeyUsage(
        format, Set.of(KeyUsage.digitalSignature, KeyUsage.keyAgreement)));
    Assert.assertTrue(extn.hasKeyUsage(KeyUsage.digitalSignature));
    Assert.assertTrue(extn.hasKeyUsage(KeyUsage.keyAgreement));
    Assert.assertFalse(extn.hasKeyUsage(KeyUsage.keyCertSign));

    extn = extension(ExtensionID.extendedKeyUsage, ExtensionValueVariant.ofExtendedKeyUsage(
        format, List.of(ExtendedKeyUsageID.serverAuth)));
    Assert.assertTrue(extn.hasExtKeyUsage(ExtendedKeyUsageID.serverAuth));
    Assert.assertFalse(extn.hasExtKeyUsage(ExtendedKeyUsageID.timestamping));

    byte[] keyId = {1, 2, 3, 4};
    // OCTET STRING in DER, byte string in CBOR
    Assert.assertArrayEquals(new byte[] {(byte) (c509() ? 0x44 : 4), (byte) (c509() ? 1 : 4)},
        Arrays.copyOf(ExtensionValueVariant.ofSubjectKeyIdentifier(format, keyId).getEncoded(),
            2));

    Assert.assertArrayEquals(c509() ? new byte[] {(byte) 0xf6} : new byte[] {5, 0},
        ExtensionValueVariant.ofNull(format).getEncoded());
  }

  @Test
  public void authorityInfoAccess() throws Exception {
    String caUri = "http://example.org/ca.der";
    String ocsp1 = "http://example.org/ocsp1";
    String ocsp2 = "http://example.org/ocsp2";
    List<String> expected = List.of("caIssuers " + caUri, "ocsp " + ocsp1, "ocsp " + ocsp2);
    Assert.assertEquals(expected, accessDescriptions(
        ExtensionValueVariant.ofAuthorityInfoAccess(format, List.of(caUri),
            List.of(ocsp1, ocsp2))));
    Assert.assertEquals(expected.subList(1, 2), accessDescriptions(
        ExtensionValueVariant.ofAuthorityInfoAccess(format, null, List.of(ocsp1))));
    Assert.assertEquals(expected.subList(0, 1), accessDescriptions(
        ExtensionValueVariant.ofAuthorityInfoAccess(format, List.of(caUri), null)));

    Assert.assertThrows(IllegalArgumentException.class,
        () -> ExtensionValueVariant.ofAuthorityInfoAccess(format, null, List.of()));
  }

  private List<String> accessDescriptions(ExtensionValueVariant value) throws Exception {
    List<String> ret = new ArrayList<>();
    if (c509()) {
      for (C509AccessDescription m : ((C509InfoAccess) value.c509()).entries()) {
        ret.add((m.method() == ConstAccessMethod.ocsp ? "ocsp " : "caIssuers ") + m.uri());
      }
    } else {
      for (AccessDescription m : AuthorityInfoAccessSyntax.fromAsn1(
          value.x509().asSequence()).getEntries()) {
        ret.add((m.getAccessMethod().equals(X509OIDs.id_ad_ocsp) ? "ocsp " : "caIssuers ")
            + m.getAccessLocation().uri());
      }
    }
    return ret;
  }

  @Test
  public void crlDistributionPoints() throws Exception {
    NameVariant ca = name("CN=ca,C=DE");
    NameVariant crlSigner = name("CN=crlsigner,C=DE");
    Assert.assertNull(crlIssuer(ca, null));
    // the CRL signer is the CA itself: no cRLIssuer
    Assert.assertNull(crlIssuer(ca, name("CN=ca,C=DE")));
    // indirect CRL
    Assert.assertEquals(crlSigner, crlIssuer(ca, crlSigner));

    Assert.assertThrows(IllegalArgumentException.class,
        () -> ExtensionValueVariant.ofCrlDistributionPoints(format, List.of(), ca, null));
  }

  private NameVariant crlIssuer(NameVariant ca, NameVariant crlSigner) throws Exception {
    List<String> uris = List.of("http://example.org/1.crl", "http://example.org/2.crl");
    ExtensionValueVariant value =
        ExtensionValueVariant.ofCrlDistributionPoints(format, uris, ca, crlSigner);
    if (c509()) {
      List<C509DistributionPointName> points =
          ((C509CRLDistributionPoints) value.c509()).points();
      Assert.assertEquals(1, points.size());
      Assert.assertEquals(uris, points.get(0).uris());
      return NameVariant.ofC509(points.get(0).crlIssuer());
    } else {
      CRLDistributionPoints points = CRLDistributionPoints.fromAsn1(value.x509().asSequence());
      Assert.assertEquals(1, points.size());
      DistributionPoint point = points.get(0);
      Assert.assertEquals(2, point.getDistributionPoint().getFullName().size());
      GeneralNames issuer = point.getCRLIssuer();
      return issuer == null ? null : NameVariant.ofX509(issuer.get(0).getDirectoryName());
    }
  }

  @Test
  public void certificatePolicies() {
    CertificatePolicyID dv = CertificatePolicyID.domainValidated;
    CertificatePoliciesVariant policies = c509()
        ? CertificatePoliciesVariant.ofC509(C509CertificatePolicies.of(
            C509CertificatePolicies.Policy.of(dv.id().nonNullLongId())))
        : CertificatePoliciesVariant.ofX509(new CertificatePolicies(
            new PolicyInformation(dv.id().nonNullOid())));
    Assert.assertTrue(policies.contains(dv));
    Assert.assertFalse(policies.contains(CertificatePolicyID.organizationValidated));
  }

  @Test
  public void rsaModulus() throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
    gen.initialize(2048);
    RSAPublicKey key = (RSAPublicKey) gen.generateKeyPair().getPublic();
    SubjectPublicKeyInfoVariant spki = SubjectPublicKeyInfoVariant.of(
        format, KeyUtil.createX509SubjectPublicKeyInfo(key));
    Assert.assertEquals(key.getModulus(), spki.rsaModulus());
    Assert.assertEquals(spki, spki.toRfc3279Style());

    gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(new ECGenParameterSpec("secp256r1"));
    spki = SubjectPublicKeyInfoVariant.of(format,
        KeyUtil.createX509SubjectPublicKeyInfo(gen.generateKeyPair().getPublic()));
    Assert.assertNull(spki.rsaModulus());
  }

  @Test
  public void attributeType() {
    AttributeVariant attr = c509()
        ? AttributeVariant.ofC509(new C509Attribute(
            AttributeType.gender.id().nonNullLongId(), new C509TextAttrValue("M")))
        : AttributeVariant.ofX509(Attribute.ofGender("M"));
    Assert.assertEquals(AttributeType.gender, attr.type());
  }

  // ---------------------------------------------------------------- CRL entry

  /** RFC 5280, Section 5.3.1: without reasonCode the reason is unspecified. */
  @Test
  public void x509CrlEntryReason() {
    Instant now = Instant.now();
    Extension invalidityDate = Extension.ofInvalidityDate(false, now);
    Extension hold = Extension.ofReasonCode(false, CRLReason.certificateHold);
    int unspecified = CrlReason.UNSPECIFIED.code();

    assertReason(unspecified, now, null);
    assertReason(unspecified, now, new Extensions(invalidityDate));
    assertReason(CrlReason.CERTIFICATE_HOLD.code(), now, new Extensions(hold));
    assertReason(CrlReason.CERTIFICATE_HOLD.code(), now, new Extensions(hold, invalidityDate));
  }

  private static void assertReason(int expected, Instant now, Extensions extensions) {
    CRLEntry entry = new CRLEntry(BigInteger.ONE, now, extensions);
    Assert.assertEquals(Integer.valueOf(expected),
        CrlEntryVariant.ofX509(entry).revocationReason());
  }

}
