// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.asn1.x509.AccessDescription;
import org.xipki.asn1.x509.BasicConstraints;
import org.xipki.asn1.x509.CRLDistributionPoints;
import org.xipki.asn1.x509.ExtendedKeyUsage;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.SubjectInfoAccessSyntax;
import org.xipki.c509.ext.*;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.c509.registry.ConstExtendedKeyUsage;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.server.test.CertFormatTests;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.util.AuthorityKeyIdentifierMode;
import org.xipki.asn1.x509.id.KeyPurposeOIDs;
import org.xipki.asn1.x509.id.X509OIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The extensions of a certificate from the profile, the request and the CA
 * ({@link IdentifiedCertprofile#getExtensions}), and the subject check of
 * {@link CertprofileUtil#getSubject}.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class IdentifiedCertprofileTest {

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  private static final byte[] CA_SKI = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};

  private static final CaUris CA_URIS = new CaUris(List.of("http://example.org/ca.der"),
      List.of("http://example.org/ocsp"), List.of("http://example.org/ca.crl"),
      List.of("http://example.org/ca-delta.crl"));

  /** Requested BasicConstraints of an end entity. */
  private static final Integer NOT_CA = -1;

  private static final String SUBJECT =
      "{\"type\": \"country\", \"minOccurs\": 0},"
      + "{\"type\": \"organization\", \"minOccurs\": 0},"
      + "{\"type\": \"commonName\", \"toSAN\": \"DNSName\"}";

  /** Subject for profiles without the extension SubjectAlternativeName (no toSAN). */
  private static final String SUBJECT_NO_SAN = SUBJECT.replace(", \"toSAN\": \"DNSName\"", "");

  private static final String SKI = "{\"type\": \"SubjectKeyIdentifier\", \"required\": true}";

  private static final String AKI = "{\"type\": \"AuthorityKeyIdentifier\", \"required\": true}";

  private static final String AIA = "{\"type\": \"AuthorityInfoAccess\", \"required\": true,"
      + " \"authorityInfoAccess\": {\"includeCaIssuers\": true, \"includeOcsp\": true}}";

  private static final String CRLDP = "{\"type\": \"CRLDistributionPoints\"}";

  private static final String FRESHEST_CRL = "{\"type\": \"FreshestCRL\"}";

  private static final String BC = "{\"type\": \"BasicConstraints\", \"required\": true,"
      + " \"critical\": true}";

  private static final String KU = "{\"type\": \"KeyUsage\", \"required\": true,"
      + " \"critical\": true, \"inRequest\": \"optional\", \"keyUsage\": {\"usages\": [{"
      + "\"required\": [\"digitalSignature\"], \"optional\": [\"keyEncipherment\"]}]}}";

  private static final String EKU = "{\"type\": \"ExtendedKeyUsage\", \"required\": true,"
      + " \"inRequest\": \"optional\", \"extendedKeyUsage\": {"
      + "\"required\": [\"serverAuth\"], \"optional\": [\"clientAuth\"]}}";

  private static final String SAN = "{\"type\": \"SubjectAlternativeName\", \"required\": true,"
      + " \"inRequest\": \"optional\", \"subjectAltName\": {\"modes\": [\"DNSName\"]}}";

  private static final String EE_EXTENSIONS = String.join(",", SKI, AKI, AIA, CRLDP,
      FRESHEST_CRL, BC, KU, EKU, SAN);

  // ---------------------------------------------------------------- identifiers and URIs

  @Test
  public void keyIdentifiers() throws Exception {
    SubjectPublicKeyInfoVariant key = key(KeySpec.P256);
    ExtensionValues values = extensions(eeProfile(), "CN=a.example.org", null, key);

    byte[] expected = format == CertFormat.C509
        ? Arrays.copyOf(HashAlgo.SHA256.hash(key.c509().getEncodedKeyValue()), 20)
        : HashAlgo.SHA1.hash(key.x509().subjectPublicKey());
    Assert.assertArrayEquals(expected, ski(values));
    // the extension itself is added by the certificate builder
    Assert.assertEquals(AuthorityKeyIdentifierMode.KEY_ID, values.akiMode());
  }

  @Test
  public void urisOfTheCa() throws Exception {
    ExtensionValues values = extensions(eeProfile(), "CN=a.example.org", null, key(KeySpec.P256));

    Assert.assertEquals(
        List.of("caIssuers http://example.org/ca.der", "ocsp http://example.org/ocsp"),
        accessDescriptions(values));

    Assert.assertEquals(List.of("http://example.org/ca.crl"),
        crlUris(values, ExtensionID.crlDistributionPoints));
    Assert.assertEquals(List.of("http://example.org/ca-delta.crl"),
        crlUris(values, ExtensionID.freshestCRL));
  }

  @Test
  public void aiaWithOcspOnly() throws Exception {
    String aia = AIA.replace("\"includeCaIssuers\": true", "\"includeCaIssuers\": false");
    ExtensionValues values = extensions(profile("EndEntity",
        String.join(",", SKI, aia, KU)), "CN=a.example.org", null, key(KeySpec.P256));
    Assert.assertEquals(List.of("ocsp http://example.org/ocsp"), accessDescriptions(values));
  }

  @Test
  public void requiredAiaWithoutCaUris() throws Exception {
    IdentifiedCertprofile profile = profile("EndEntity", String.join(",", SKI, AIA, KU));
    PublicCaInfo caWithoutUris = new PublicCaInfo(caSubject(), caSubject(), BigInteger.ONE, null,
        CA_SKI, null, null);
    CertprofileException ex = Assert.assertThrows(CertprofileException.class,
        () -> profile.getExtensions(name("CN=a.example.org"),
            name("CN=a.example.org"), null,
            key(KeySpec.P256), caWithoutUris, null,
            Instant.now(), Instant.now().plus(1, ChronoUnit.DAYS)));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("could not add required"));
  }

  @Test
  public void caWithoutSubjectKeyIdentifier() throws Exception {
    PublicCaInfo ca = new PublicCaInfo(caSubject(), caSubject(), BigInteger.ONE, null,
        null, CA_URIS, null);
    NameVariant subject = name("CN=a.example.org");
    Instant notBefore = Instant.now();
    Instant notAfter = notBefore.plus(1, ChronoUnit.DAYS);

    // optional: omitted
    ExtensionValues values = profile("EndEntity",
        String.join(",", SKI, AKI.replace("true", "false"), KU)).getExtensions(
            subject, subject, null, key(KeySpec.P256), ca, null, notBefore, notAfter);
    Assert.assertEquals(AuthorityKeyIdentifierMode.NONE, values.akiMode());

    // required: clear error
    IdentifiedCertprofile required = profile("EndEntity", String.join(",", SKI, AKI, KU));
    CertprofileException ex = Assert.assertThrows(CertprofileException.class,
        () -> required.getExtensions(subject, subject, null, key(KeySpec.P256), ca, null,
            notBefore, notAfter));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("has no SubjectKeyIdentifier"));
  }

  @Test
  public void certificatePoliciesWithoutValues() throws Exception {
    String policies = "{\"type\": \"CertificatePolicies\"}";
    ExtensionValues values = extensions(profile("EndEntity",
        String.join(",", SKI, KU, policies)), "CN=a.example.org", null, key(KeySpec.P256));
    Assert.assertNull(values.getExtensionValue(ExtensionID.certificatePolicies));
  }

  // ---------------------------------------------------------------- basic constraints

  @Test
  public void basicConstraintsEndEntity() throws Exception {
    ExtensionValues values = extensions(eeProfile(), "CN=a.example.org", null, key(KeySpec.P256));
    ExtensionValueBundle bc = values.getExtensionValue(ExtensionID.basicConstraints);
    Assert.assertTrue("critical", bc.isCritical());
    Assert.assertFalse(isCa(values));
  }

  @Test
  public void basicConstraintsRequestNotPermitted() throws Exception {
    // BasicConstraints without inRequest: the requested pathLen is ignored
    String ku = "{\"type\": \"KeyUsage\", \"required\": true, \"critical\": true,"
        + " \"keyUsage\": {\"usages\": [{\"required\": [\"keyCertSign\", \"cRLSign\"]}]}}";
    IdentifiedCertprofile profile = profile("SubCA", String.join(",", SKI,
        BC.replace("}", ", \"basicConstraints\": {\"pathLen\": 2}}"), ku));
    Assert.assertEquals(Integer.valueOf(2), pathLen(profile, 1));
  }

  @Test
  public void basicConstraintsSubCa() throws Exception {
    IdentifiedCertprofile profile = subCaProfile(2);
    Assert.assertEquals(Integer.valueOf(2), pathLen(profile, null));
    // a smaller requested pathLen is used, a larger one not
    Assert.assertEquals(Integer.valueOf(1), pathLen(profile, 1));
    Assert.assertEquals(Integer.valueOf(2), pathLen(profile, 5));

    // a requested pathLen is used if the profile has none
    Assert.assertNull(pathLen(subCaProfile(null), null));
    Assert.assertEquals(Integer.valueOf(3), pathLen(subCaProfile(null), 3));

    // an end entity request for a CA profile
    Assert.assertThrows(CertprofileException.class,
        () -> pathLen(profile, NOT_CA));
  }

  // ---------------------------------------------------------------- key usage

  @Test
  public void keyUsageRequiredAndRequestedOptional() throws Exception {
    IdentifiedCertprofile profile = eeProfile();
    Assert.assertEquals(Set.of(KeyUsage.digitalSignature),
        keyUsages(extensions(profile, "CN=a.example.org", null, key(KeySpec.P256))));

    // an optional usage is set only if requested; a not configured one is ignored
    ExtensionsVariant requested = requestedKeyUsage(KeyUsage.keyEncipherment,
        KeyUsage.keyCertSign);
    Assert.assertEquals(Set.of(KeyUsage.digitalSignature, KeyUsage.keyEncipherment),
        keyUsages(extensions(profile, "CN=a.example.org",
            requested, key(KeySpec.P256))));
  }

  @Test
  public void keyUsageFitsTheKeyType() throws Exception {
    // keyEncipherment is optional, it is removed for a signature-only key
    ExtensionsVariant requested = requestedKeyUsage(KeyUsage.keyEncipherment);
    Assert.assertEquals(Set.of(KeyUsage.digitalSignature),
        keyUsages(extensions(eeProfile(), "CN=a.example.org",
            requested, key(KeySpec.ED25519))));

    // a required usage which does not fit the key type
    IdentifiedCertprofile profile = profile("EndEntity", String.join(",", SKI,
        KU.replace("[\"digitalSignature\"]", "[\"digitalSignature\", \"keyAgreement\"]")));
    CertprofileException ex = Assert.assertThrows(CertprofileException.class,
        () -> extensions(profile, "CN=a.example.org", null, key(KeySpec.MLDSA44)));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("is not allowed for the key-spec"));
  }

  @Test
  public void keyUsageAndCertLevel() throws Exception {
    // keyCertSign in an end entity profile
    IdentifiedCertprofile ee = profile("EndEntity", String.join(",", SKI,
        KU.replace("[\"digitalSignature\"]", "[\"digitalSignature\", \"keyCertSign\"]")));
    Assert.assertThrows(CertprofileException.class,
        () -> extensions(ee, "CN=a.example.org", null, key(KeySpec.P256)));

    // a CA profile without keyCertSign and cRLSign
    IdentifiedCertprofile ca = profile("SubCA", String.join(",", SKI, BC, KU));
    Assert.assertThrows(CertprofileException.class,
        () -> extensions(ca, "CN=sub", null, key(KeySpec.P256)));
  }

  @Test
  public void cabForumCaRequiresCrlSign() throws Exception {
    String ku = "{\"type\": \"KeyUsage\", \"required\": true, \"critical\": true,"
        + " \"keyUsage\": {\"usages\": [{\"required\": [\"keyCertSign\"]}]}}";
    String extensions = String.join(",", SKI, BC, ku);
    String subject = "{\"type\": \"country\"}, {\"type\": \"organization\"},"
        + " {\"type\": \"commonName\"}";

    IdentifiedCertprofile profile = new IdentifiedCertprofile(format,
        new CertprofileEntry(new NameId(1, "test"), "xijson",
            json("SubCA", extensions, ",\"certDomain\": \"CABForumBR\"", subject)),
        xijson("SubCA", extensions, ",\"certDomain\": \"CABForumBR\"", subject));

    CertprofileException ex = Assert.assertThrows(CertprofileException.class,
        () -> extensions(profile, "CN=sub,O=myorg,C=DE", null, key(KeySpec.P256)));
    Assert.assertEquals("CA profile does not contain keyUsage cRLSign", ex.getMessage());
  }

  // ---------------------------------------------------------------- extended key usage

  @Test
  public void extendedKeyUsage() throws Exception {
    IdentifiedCertprofile profile = eeProfile();
    Assert.assertEquals(Set.of("serverAuth"), extendedKeyUsages(
        extensions(profile, "CN=a.example.org", null, key(KeySpec.P256))));

    // optional clientAuth is set if requested, codeSigning is not configured
    Assert.assertEquals(Set.of("serverAuth", "clientAuth"), extendedKeyUsages(
        extensions(profile, "CN=a.example.org", requestedClientAuthAndCodeSigning(),
            key(KeySpec.P256))));
  }

  // ---------------------------------------------------------------- subject alternative name

  @Test
  public void sanFromCommonName() throws Exception {
    List<String> san = dnsNames(extensions(eeProfile(), "CN=a.example.org",
        null, key(KeySpec.P256)));
    Assert.assertTrue(san.contains("a.example.org"));
  }

  @Test
  public void sanFromRequest() throws Exception {
    ExtensionsVariant requested = requestedSan(GeneralName.ofDnsName("b.example.org"),
        C509GeneralName.dns("b.example.org"));
    List<String> san = dnsNames(extensions(eeProfile(), "CN=a.example.org",
        requested, key(KeySpec.P256)));
    Assert.assertTrue(san.contains("a.example.org"));
    Assert.assertTrue(san.contains("b.example.org"));
  }

  @Test
  public void sanModeNotAllowed() throws Exception {
    ExtensionsVariant requested = requestedSan(GeneralName.ofRfc822Name("a@example.org"),
        C509GeneralName.rfc822("a@example.org"));
    Assert.assertThrows(BadCertTemplateException.class, () -> extensions(eeProfile(),
        "CN=a.example.org", requested,
        key(KeySpec.P256)));
  }

  @Test
  public void cabForumEndEntityRequiresSan() throws Exception {
    IdentifiedCertprofile profile = cabForumProfile(String.join(",", SKI, KU, EKU,
        SAN.replace("\"required\": true", "\"required\": false")));
    BadCertTemplateException ex = Assert.assertThrows(BadCertTemplateException.class,
        () -> extensions(profile, "CN=www.xipki.org", null, key(KeySpec.P256)));
    Assert.assertEquals("extension SubjectAlternativeNames is not present", ex.getMessage());

    extensions(profile, "CN=www.xipki.org", requestedSan(
        GeneralName.ofDnsName("www.xipki.org"), C509GeneralName.dns("www.xipki.org")),
        key(KeySpec.P256));
  }

  private IdentifiedCertprofile cabForumProfile(String extensions) throws Exception {
    String domain = ",\"certDomain\": \"CABForumBR\"";
    return new IdentifiedCertprofile(format,
        new CertprofileEntry(new NameId(1, "test"), "xijson",
            json("EndEntity", extensions, domain, SUBJECT_NO_SAN)),
        xijson("EndEntity", extensions, domain, SUBJECT_NO_SAN));
  }

  // ---------------------------------------------------------------- subject information access

  @Test
  public void subjectInfoAccess() throws Exception {
    ExtensionsVariant requested = requested(
        Extension.create(ExtensionID.subjectInfoAccess.id().nonNullOid(), false,
            new SubjectInfoAccessSyntax(new AccessDescription(
                AccessMethodID.caRepository.id().nonNullOid(),
                GeneralName.ofUri("http://example.org/repo")))),
        C509Extension.nonCritical(ConstExtensionId.subjectInfoAccess, C509InfoAccess.of(
            new C509AccessDescription(ConstAccessMethod.caRepository,
                "http://example.org/repo"))));

    ExtensionValues values = extensions(siaProfile("CARepository", "uri"), "CN=a", requested,
        key(KeySpec.P256));
    Assert.assertNotNull(values.getExtensionValue(ExtensionID.subjectInfoAccess));

    // the type of the name is not allowed
    assertSiaRejected(siaProfile("CARepository", "DNSName"), requested, "accessLocation");
    // the access method is not allowed
    assertSiaRejected(siaProfile("timeStamping", "uri"), requested, "accessMethod");
  }

  private void assertSiaRejected(
      IdentifiedCertprofile profile, ExtensionsVariant requested, String message) {
    BadCertTemplateException ex = Assert.assertThrows(BadCertTemplateException.class,
        () -> extensions(profile, "CN=a", requested, key(KeySpec.P256)));
    Assert.assertTrue(ex.getMessage(),
        ex.getMessage().startsWith("subjectInfoAccess." + message));
  }

  private IdentifiedCertprofile siaProfile(String accessMethod, String mode) throws Exception {
    return profile("EndEntity", String.join(",", SKI, KU, "{\"type\": \"SubjectInfoAccess\","
        + " \"inRequest\": \"optional\", \"subjectInfoAccess\": {\"accesses\": [{"
        + "\"accessMethod\": \"" + accessMethod + "\", \"accessLocation\": {\"modes\": [\""
        + mode + "\"]}}]}}"));
  }

  // ---------------------------------------------------------------- requested extensions

  @Test
  public void requestedExtensionsNotInProfileAreIgnored() throws Exception {
    ExtensionsVariant unknown = requested(
        Extension.createNoParse(new Asn1Oid("1.2.3.4.9"), false, new Asn1Utf8String("x")),
        C509Extension.nonCritical(ConstExtensionId.tlsfeature,
            new C509TLSFeatures(C509TLSFeatures.STATUS_REQUEST)));
    ExtensionValues values = extensions(eeProfile(), "CN=a.example.org",
        unknown, key(KeySpec.P256));
    Assert.assertNull(values.getExtensionValue(format == CertFormat.C509
        ? ExtensionID.ofId(ConstExtensionId.tlsfeature)
        : ExtensionID.ofOid(new Asn1Oid("1.2.3.4.9"))));
  }

  @Test
  public void requestedExtensionNotPermittedInRequestIsIgnored() throws Exception {
    // SubjectAlternativeName without inRequest: the requested name is not used
    IdentifiedCertprofile profile = profile("EndEntity", String.join(",", SKI, KU,
        SAN.replace(" \"inRequest\": \"optional\",", "")));
    ExtensionsVariant requested = requestedSan(GeneralName.ofDnsName("b.example.org"),
        C509GeneralName.dns("b.example.org"));
    List<String> san = dnsNames(extensions(profile, "CN=a.example.org",
        requested, key(KeySpec.P256)));
    Assert.assertFalse(san.contains("b.example.org"));
  }

  @Test
  public void constantExtension() throws Exception {
    String type = format == CertFormat.C509 ? "InhibitAnyPolicy" : "1.2.3.4.5.3";
    String conf = format == CertFormat.C509 ? "\"INTEGER\", \"value\": \"1\""
        : "\"UTF8\", \"value\": \"my UTF8 string\"";
    String constant = "{\"type\": \"" + type + "\", \"required\": true, \"critical\": true,"
        + " \"constant\": {\"type\": " + conf + "}}";
    ExtensionValues values = extensions(profile("EndEntity", String.join(",", SKI, KU, constant)),
        "CN=a.example.org", null, key(KeySpec.P256));
    ExtensionValueBundle value = values.getExtensionValue(format == CertFormat.C509
        ? ExtensionID.ofId(ConstExtensionId.inhibitAnyPolicy)
        : ExtensionID.ofOid(new Asn1Oid("1.2.3.4.5.3")));
    Assert.assertNotNull(value);
    Assert.assertTrue(value.isCritical());
    if (format == CertFormat.C509) {
      // CBOR integer 1
      Assert.assertArrayEquals(new byte[]{1}, value.value().c509().getEncoded());
    } else {
      Assert.assertEquals(new Asn1Utf8String("my UTF8 string").toAsn1Primitive(),
          value.value().x509());
    }
  }

  // ---------------------------------------------------------------- subject (CertprofileUtil)

  @Test
  public void invalidCountryCode() throws Exception {
    BadCertTemplateException ex = Assert.assertThrows(BadCertTemplateException.class,
        () -> CertprofileUtil.getSubject(xijson("EndEntity", SKI),
            name("CN=a.example.org,C=XX")));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("invalid country/area code"));
  }

  @Test
  public void cabForumEndEntitySubject() throws Exception {
    XijsonCertprofile profile = xijson("EndEntity", SKI, ",\"certDomain\": \"CABForumBR\"",
        "{\"type\": \"country\", \"minOccurs\": 0},"
            + "{\"type\": \"organization\", \"minOccurs\": 0},"
            + "{\"type\": \"locality\", \"minOccurs\": 0},"
            + "{\"type\": \"commonName\"}");
    CertprofileUtil.getSubject(profile, name("CN=a.example.org"));
    CertprofileUtil.getSubject(profile, name("CN=a.example.org,L=Berlin,O=myorg,C=DE"));

    // organization requires the country
    Assert.assertThrows(BadCertTemplateException.class, () -> CertprofileUtil.getSubject(
        profile, name("CN=a.example.org,L=Berlin,O=myorg")));
    // locality is prohibited without organization (or given name / surname)
    Assert.assertThrows(BadCertTemplateException.class, () -> CertprofileUtil.getSubject(
        profile, name("CN=a.example.org,L=Berlin")));
  }

  @Test
  public void cabForumCaSubjectRequiresOrganizationAndCountry() throws Exception {
    XijsonCertprofile profile = xijson("SubCA", SKI, ",\"certDomain\": \"CABForumBR\"",
        "{\"type\": \"country\", \"minOccurs\": 0},"
            + "{\"type\": \"organization\", \"minOccurs\": 0},"
            + "{\"type\": \"commonName\"}");
    CertprofileUtil.getSubject(profile, name("CN=sub,O=myorg,C=DE"));
    Assert.assertThrows(BadCertTemplateException.class,
        () -> CertprofileUtil.getSubject(profile, name("CN=sub,C=DE")));
    Assert.assertThrows(BadCertTemplateException.class,
        () -> CertprofileUtil.getSubject(profile, name("CN=sub,O=myorg")));
  }

  // ---------------------------------------------------------------- helpers

  private IdentifiedCertprofile eeProfile() throws CertprofileException {
    return profile("EndEntity", EE_EXTENSIONS);
  }

  private IdentifiedCertprofile subCaProfile(Integer pathLen) throws CertprofileException {
    // the requested BasicConstraints are only used if permitted in the request
    String bcInRequest = BC.replace("}", ", \"inRequest\": \"optional\"}");
    String bc = (pathLen == null) ? bcInRequest
        : bcInRequest.replace("}", ", \"basicConstraints\": {\"pathLen\": " + pathLen + "}}");
    String ku = "{\"type\": \"KeyUsage\", \"required\": true, \"critical\": true,"
        + " \"keyUsage\": {\"usages\": [{\"required\": [\"keyCertSign\", \"cRLSign\"]}]}}";
    return profile("SubCA", String.join(",", SKI, bc, ku));
  }

  private IdentifiedCertprofile profile(String certLevel, String extensions)
      throws CertprofileException {
    return new IdentifiedCertprofile(format,
        new CertprofileEntry(new NameId(1, "test"), "xijson",
            json(certLevel, extensions, "", subjectFor(extensions))),
        xijson(certLevel, extensions));
  }

  private XijsonCertprofile xijson(String certLevel, String extensions)
      throws CertprofileException {
    return xijson(certLevel, extensions, "", subjectFor(extensions));
  }

  private static String subjectFor(String extensions) {
    return extensions.contains("SubjectAlternativeName") ? SUBJECT : SUBJECT_NO_SAN;
  }

  private XijsonCertprofile xijson(
      String certLevel, String extensions, String topLevel, String subject)
      throws CertprofileException {
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(format, json(certLevel, extensions, topLevel, subject));
    return profile;
  }

  private static String json(String certLevel, String extensions, String topLevel, String subject) {
    return "{\"certLevel\": \"" + certLevel + "\", \"validity\": \"1y\","
        + " \"notBeforeTime\": \"current\"" + topLevel + ", \"subject\": [" + subject + "],"
        + " \"extensions\": [" + extensions + "]}";
  }

  private PublicCaInfo caInfo() {
    return new PublicCaInfo(caSubject(), caSubject(), BigInteger.ONE, null, CA_SKI, CA_URIS, null);
  }

  private ExtensionValues extensions(
      IdentifiedCertprofile profile, String subject,
      ExtensionsVariant requested, SubjectPublicKeyInfoVariant key)
      throws Exception {
    NameVariant requestedSubject = name(subject);
    NameVariant grantedSubject = CertprofileUtil.getSubject(profile.certprofile(),
        requestedSubject).grantedSubject();
    Instant notBefore = Instant.now();
    return profile.getExtensions(requestedSubject, grantedSubject, requested, key, caInfo(),
        null, notBefore, notBefore.plus(30, ChronoUnit.DAYS));
  }

  private NameVariant name(String text) {
    return CertFormatTests.name(format, text);
  }

  private NameVariant caSubject() {
    return name("CN=ca,O=myorg,C=DE");
  }

  // the requested extensions

  private ExtensionsVariant requested(Extension x509, C509Extension c509) throws Exception {
    return format == CertFormat.C509 ? ExtensionsVariant.ofC509(C509Extensions.of(c509))
        : ExtensionsVariant.ofX509(new Extensions(x509));
  }

  private ExtensionsVariant requestedKeyUsage(KeyUsage... usages) throws Exception {
    List<org.xipki.asn1.x509.KeyUsage> x509 = new ArrayList<>();
    List<C509KeyUsage> c509 = new ArrayList<>();
    for (KeyUsage usage : usages) {
      x509.add(usage.asn1());
      c509.add(usage.c509());
    }
    return requested(Extension.ofKeyUsage(true, new org.xipki.asn1.x509.KeyUsage(x509)),
        C509Extension.critical(ConstExtensionId.keyUsage,
            C509KeyUsage.of(c509.toArray(new C509KeyUsage[0]))));
  }

  private ExtensionsVariant requestedClientAuthAndCodeSigning() throws Exception {
    return requested(
        Extension.ofExtendedKeyUsage(false, new ExtendedKeyUsage(List.of(
            KeyPurposeOIDs.id_kp_clientAuth, KeyPurposeOIDs.id_kp_codeSigning))),
        C509Extension.nonCritical(ConstExtensionId.extKeyUsage, new C509ExtKeyUsageSyntax(
            ConstExtendedKeyUsage.clientAuth, ConstExtendedKeyUsage.codeSigning)));
  }

  private ExtensionsVariant requestedSan(GeneralName x509, C509GeneralName c509)
      throws Exception {
    return requested(Extension.ofSubjectAlternativeName(false, new GeneralNames(x509)),
        C509Extension.nonCritical(ConstExtensionId.subjectAltName, C509AltName.of(c509)));
  }

  // the granted extensions

  private static Extension x509Extn(ExtensionValues values, ExtensionID type) throws Exception {
    ExtensionValueBundle value = values.getExtensionValue(type);
    Assert.assertNotNull("extension " + type, value);
    return Extension.create(type.id().nonNullOid(), value.isCritical(), value.value().x509());
  }

  private static <T extends C509ExtnValue> T c509Extn(
      ExtensionValues values, ExtensionID type, Class<T> clazz) {
    ExtensionValueBundle value = values.getExtensionValue(type);
    Assert.assertNotNull("extension " + type, value);
    return clazz.cast(value.value().c509());
  }

  private byte[] ski(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.subjectKeyIdentifier;
    return format == CertFormat.C509
        ? c509Extn(values, type, C509SubjectKeyIdentifier.class).keyId()
        : x509Extn(values, type).getSubjectKeyIdentifier().getKeyIdentifier();
  }

  private List<String> accessDescriptions(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.authorityInfoAccess;
    List<String> ret = new ArrayList<>();
    if (format == CertFormat.C509) {
      for (C509AccessDescription ad : c509Extn(values, type, C509InfoAccess.class).entries()) {
        ret.add((ad.method() == ConstAccessMethod.ocsp ? "ocsp " : "caIssuers ") + ad.uri());
      }
    } else {
      for (AccessDescription ad : x509Extn(values, type).getAuthorityInfoAccess().getEntries()) {
        ret.add((ad.getAccessMethod().equals(X509OIDs.id_ad_ocsp) ? "ocsp " : "caIssuers ")
            + ad.getAccessLocation().getUri().getString());
      }
    }
    return ret;
  }

  /** The URIs of the only distribution point, which is not for an indirect CRL. */
  private List<String> crlUris(ExtensionValues values, ExtensionID type) throws Exception {
    if (format == CertFormat.C509) {
      List<C509DistributionPointName> points =
          c509Extn(values, type, C509CRLDistributionPoints.class).points();
      Assert.assertEquals(1, points.size());
      Assert.assertNull("no indirect CRL", points.get(0).crlIssuer());
      return points.get(0).uris();
    }

    Extension extn = x509Extn(values, type);
    CRLDistributionPoints points = type.equals(ExtensionID.freshestCRL)
        ? extn.getFreshestCRL() : extn.getCRLDistributionPoints();
    Assert.assertEquals(1, points.size());
    Assert.assertNull("no indirect CRL", points.get(0).getCRLIssuer());
    List<String> ret = new ArrayList<>();
    for (GeneralName name : points.get(0).getDistributionPoint().getFullName().getEntries()) {
      ret.add(name.getUri().getString());
    }
    return ret;
  }

  private boolean isCa(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.basicConstraints;
    return format == CertFormat.C509
        ? c509Extn(values, type, C509BasicConstraints.class).isCA()
        : x509Extn(values, type).getBasicConstraints().isCA();
  }

  /**
   * The granted pathLen.
   *
   * @param requestedPathLen the requested pathLen, {@link #NOT_CA} for an end entity, or
   *        {@code null} for no requested BasicConstraints.
   */
  private Integer pathLen(IdentifiedCertprofile profile, Integer requestedPathLen)
      throws Exception {
    ExtensionsVariant req = null;
    if (requestedPathLen != null) {
      boolean ca = !requestedPathLen.equals(NOT_CA);
      req = requested(
          Extension.ofBasicConstraints(true,
              ca ? new BasicConstraints(requestedPathLen) : new BasicConstraints(false)),
          C509Extension.critical(ConstExtensionId.basicConstraints,
              ca ? C509BasicConstraints.ca(requestedPathLen) : C509BasicConstraints.END_ENTITY));
    }

    ExtensionValues values = extensions(profile, "CN=sub", req, key(KeySpec.P256));
    Assert.assertTrue(isCa(values));
    ExtensionID type = ExtensionID.basicConstraints;
    return format == CertFormat.C509
        ? c509Extn(values, type, C509BasicConstraints.class).pathLen()
        : x509Extn(values, type).getBasicConstraints().pathLenConstraint();
  }

  private Set<KeyUsage> keyUsages(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.keyUsage;
    Set<KeyUsage> ret = new HashSet<>();
    for (KeyUsage usage : KeyUsage.values()) {
      boolean set = format == CertFormat.C509
          ? c509Extn(values, type, C509KeyUsage.class).hasUsage(usage.c509())
          : x509Extn(values, type).getKeyUsage().hasFlag(usage.asn1());
      if (set) {
        ret.add(usage);
      }
    }
    return ret;
  }

  private Set<String> extendedKeyUsages(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.extendedKeyUsage;
    Set<String> ret = new HashSet<>();
    if (format == CertFormat.C509) {
      Map<Long, String> names = Map.of(ConstExtendedKeyUsage.serverAuth, "serverAuth",
          ConstExtendedKeyUsage.clientAuth, "clientAuth");
      for (long usage : c509Extn(values, type, C509ExtKeyUsageSyntax.class).usages()) {
        ret.add(names.get(usage));
      }
    } else {
      Map<Asn1Oid, String> names = Map.of(KeyPurposeOIDs.id_kp_serverAuth, "serverAuth",
          KeyPurposeOIDs.id_kp_clientAuth, "clientAuth");
      for (Asn1Oid usage : x509Extn(values, type).getExtendedKeyUsage().getEntries()) {
        ret.add(names.get(usage));
      }
    }
    return ret;
  }

  private List<String> dnsNames(ExtensionValues values) throws Exception {
    ExtensionID type = ExtensionID.subjectAlternativeName;
    List<String> ret = new ArrayList<>();
    if (format == CertFormat.C509) {
      for (C509GeneralName name : c509Extn(values, type, C509AltName.class).names()) {
        ret.add(name.text());
      }
    } else {
      for (GeneralName name
          : x509Extn(values, type).getSubjectAlternativeName().getEntries()) {
        ret.add(name.getDNSName().getString());
      }
    }
    return ret;
  }

  private SubjectPublicKeyInfoVariant key(KeySpec spec) {
    return CertFormatTests.newKey(format, spec);
  }

}
