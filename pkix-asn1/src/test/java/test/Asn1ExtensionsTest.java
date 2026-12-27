// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.ccc.InstanceCACertificateExtensionSchema;
import org.xipki.asn1.ccc.SBxDKisCertificateExtensionSchema;
import org.xipki.asn1.ccc.SimpleExtensionSchema;
import org.xipki.asn1.cert.MicrosoftCertificateTemplate;
import org.xipki.asn1.cert.TLSFeatures;
import org.xipki.asn1.cms.CMSAlgorithmProtection;
import org.xipki.asn1.cms.IssuerAndSerialNumber;
import org.xipki.asn1.ess.ContentHints;
import org.xipki.asn1.est.ChangeSubjectName;
import org.xipki.asn1.ocsp.CertHash;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithm;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithms;
import org.xipki.asn1.rpki.ASIdentifierChoice;
import org.xipki.asn1.rpki.ASIdentifiers;
import org.xipki.asn1.smime.SMIMECapabilities;
import org.xipki.asn1.smime.SMIMECapability;
import org.xipki.asn1.spdm.SpdmCertOid;
import org.xipki.asn1.spdm.SpdmCertOids;
import org.xipki.asn1.stir.TNAuthorizationList;
import org.xipki.asn1.stir.TNEntry;
import org.xipki.asn1.stir.TelephoneNumberRange;
import org.xipki.asn1.tcg.TcgUeid;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.AccessDescription;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.AuthorityInfoAccessSyntax;
import org.xipki.asn1.x509.AuthorityKeyIdentifier;
import org.xipki.asn1.x509.BasicConstraints;
import org.xipki.asn1.x509.CRLDistributionPoints;
import org.xipki.asn1.x509.CRLReason;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.CertificatePolicies;
import org.xipki.asn1.x509.DistributionPoint;
import org.xipki.asn1.x509.DistributionPointName;
import org.xipki.asn1.x509.ExtendedKeyUsage;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.GeneralSubtree;
import org.xipki.asn1.x509.GeneralSubtrees;
import org.xipki.asn1.x509.IssuingDistributionPoint;
import org.xipki.asn1.x509.KeyUsage;
import org.xipki.asn1.x509.NameConstraints;
import org.xipki.asn1.x509.PolicyConstraints;
import org.xipki.asn1.x509.PolicyInformation;
import org.xipki.asn1.x509.PolicyMapping;
import org.xipki.asn1.x509.PolicyMappings;
import org.xipki.asn1.x509.PrivateKeyPossessionStatement;
import org.xipki.asn1.x509.PrivateKeyUsagePeriod;
import org.xipki.asn1.x509.ReasonFlags;
import org.xipki.asn1.x509.SubjectDirectoryAttributes;
import org.xipki.asn1.x509.SubjectInfoAccessSyntax;
import org.xipki.asn1.x509.SubjectKeyIdentifier;
import org.xipki.asn1.x509.qualified.BiometricData;
import org.xipki.asn1.x509.qualified.BiometricSyntax;
import org.xipki.asn1.x509.qualified.Iso4217CurrencyCode;
import org.xipki.asn1.x509.qualified.MonetaryValue;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.asn1.x509.qualified.TypeOfBiometricData;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.id.CmsOIDs;
import org.xipki.codec.x509.id.ExtensionOIDs;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Arrays;

/**
 * Every extension and attribute type with its own factory method: the encoding is decoded to
 * the same value (detected via {@code toString()}, which prints the parsed value, and the raw
 * value if the type is not parsed), and invalid values are rejected.
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1ExtensionsTest {

  private interface Parser {
    Asn1Encodable parse(byte[] encoded) throws CodecException;
  }

  private static final Instant TIME = Instant.parse("2030-01-01T00:00:00Z");

  private static final X500Name NAME = new X500Name("CN=a");

  private static final AlgorithmIdentifier SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("2.16.840.1.101.3.4.2.1"));

  private static final AlgorithmIdentifier ECDSA_SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("1.2.840.10045.4.3.2"));

  private static final Asn1Oid OID = new Asn1Oid("1.2.3.4");

  private static final byte[] BYTES4 = {1, 2, 3, 4};

  @Test
  public void testExtensionTypes() throws Exception {
    GeneralNames names = new GeneralNames(GeneralName.ofDnsName("a"),
        GeneralName.ofDirectoryName(NAME));
    CRLDistributionPoints dps = new CRLDistributionPoints(new DistributionPoint(
        DistributionPointName.ofName(new GeneralNames(GeneralName.ofUri("http://a/crl"))),
        null, null));
    AccessDescription ocsp = new AccessDescription(new Asn1Oid("1.3.6.1.5.5.7.48.1"),
        GeneralName.ofUri("http://a/ocsp"));

    Extension[] extensions = {
        Extension.ofSubjectDirectoryAttributes(false, new SubjectDirectoryAttributes(
            Attribute.ofCountryOfCitizenship("DE"), Attribute.ofGender("F"))),
        Extension.ofSubjectKeyIdentifier(false, new SubjectKeyIdentifier(BYTES4)),
        Extension.ofKeyUsage(true, KeyUsage.digitalSignature),
        Extension.ofPrivateKeyUsagePeriod(false, new PrivateKeyUsagePeriod(TIME, null)),
        Extension.ofSubjectAlternativeName(false, names),
        Extension.ofIssuerAlternativeName(false, names),
        Extension.ofBasicConstraints(true, new BasicConstraints(1)),
        Extension.ofCRLNumber(false, 5),
        Extension.ofReasonCode(false, CRLReason.keyCompromise),
        Extension.ofInstructionCode(false, new Asn1Oid("1.2.840.10040.2.2")),
        Extension.ofInvalidityDate(false, TIME),
        Extension.ofDeltaCRLIndicator(true, 4),
        Extension.ofIssuingDistributionPoint(true, new IssuingDistributionPoint(
            DistributionPointName.ofName(new GeneralNames(GeneralName.ofUri("http://a/crl"))),
            true, false, ReasonFlags.keyCompromise, false, false)),
        Extension.ofCertificateIssuer(true, names),
        Extension.ofNameConstraints(true, new NameConstraints(
            new GeneralSubtrees(new GeneralSubtree(GeneralName.ofDnsName("a"))),
            new GeneralSubtrees(new GeneralSubtree(GeneralName.ofDnsName("b"), 0, 1)))),
        Extension.ofCRLDistributionPoints(false, dps),
        Extension.ofCertificatePolicies(false,
            new CertificatePolicies(new PolicyInformation(OID))),
        Extension.ofPolicyMappings(true,
            new PolicyMappings(new PolicyMapping(OID, new Asn1Oid("1.2.3.5")))),
        Extension.ofAuthorityKeyIdentifier(false, new AuthorityKeyIdentifier(BYTES4)),
        Extension.ofAuthorityKeyIdentifier(false,
            new AuthorityKeyIdentifier(BYTES4, names, BigInteger.TEN)),
        Extension.ofPolicyConstraints(true, new PolicyConstraints(BigInteger.ZERO, null)),
        Extension.ofExtendedKeyUsage(false, new ExtendedKeyUsage(
            new Asn1Oid("1.3.6.1.5.5.7.3.1"), new Asn1Oid("1.3.6.1.5.5.7.3.2"))),
        Extension.ofFreshestCRL(false, dps),
        Extension.ofInhibitAnyPolicy(true, new Asn1Integer(0)),
        Extension.ofAuthorityInfoAccess(false, new AuthorityInfoAccessSyntax(ocsp)),
        Extension.ofSubjectInfoAccess(false, new SubjectInfoAccessSyntax(new AccessDescription(
            new Asn1Oid("1.3.6.1.5.5.7.48.5"), GeneralName.ofUri("http://a/repo")))),
        Extension.ofSmimeCapabilities(false, new SMIMECapabilities(
            new SMIMECapability(new Asn1Oid("2.16.840.1.101.3.4.1.42"), null))),
        Extension.ofBiometricInfo(false, new BiometricSyntax(new BiometricData(
            TypeOfBiometricData.ofPredefinedBiometricType(0), SHA256,
            new Asn1OctetString(new byte[32])))),
        Extension.ofQCStatements(false, new QCStatements(QCStatement.ofQcCompliance(),
            QCStatement.ofQcSSCD(), QCStatement.ofQcRetentionPeriod(BigInteger.TEN),
            QCStatement.ofQcLimitValue(
                new MonetaryValue(Iso4217CurrencyCode.ofAlphabetic("EUR"), 1000, 0)))),
        Extension.ofNoRevAvail(false),
        Extension.ofExpiredCertsOnCRL(false, TIME),
        Extension.ofOcspNoCheck(false),
        Extension.ofOcspNonce(false, new byte[16]),
        Extension.ofPreferredSignatureAlgorithms(false, new PreferredSignatureAlgorithms(
            new PreferredSignatureAlgorithm(ECDSA_SHA256))),
        Extension.ofPreCertificate(true),
        Extension.ofASIdentifiers(true,
            new ASIdentifiers(ASIdentifierChoice.ofInherit(), null)),
        Extension.ofASIdentifiersV2(true,
            new ASIdentifiers(null, ASIdentifierChoice.ofInherit())),
        Extension.ofTlsFeatures(false, new TLSFeatures(5)),
        Extension.ofAcmeAuthorization(true, new Asn1OctetString(new byte[32])),
        Extension.ofSpdmExtension(false, new SpdmCertOids(
            new SpdmCertOid(new Asn1Oid("1.3.6.1.4.1.412.274.2")))),
        Extension.ofCCC_F_External_CACert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_J_VehicleOEMCACert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_K_VehicleCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_M_VehicleOEMCACert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_P_VehicleOEMEncCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_Q_VehicleOEMSigCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_R_CertificationBodyCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_S_SBxDKisIntermediateCACert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_U_SBxDKisRootCACert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_DeviceEncCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_VehicleIntermediateCert(true, new SimpleExtensionSchema(1)),
        Extension.ofCCC_E_Instance_CACert(true,
            new InstanceCACertificateExtensionSchema(1, BYTES4, new byte[]{9})),
        Extension.ofCCC_T_SBxDKisEndpointCert(true,
            new SBxDKisCertificateExtensionSchema(new byte[]{1}, new byte[]{2}, new byte[]{3})),
        Extension.ofCN_ResidentIdCardNumber(false, "11010519491231002X"),
        Extension.ofCN_PassportNumber(false, "E12345678"),
        Extension.ofCN_SocialInsuranceNumber(false, "123456"),
        Extension.ofCN_UnifiedSocialCreditCode(false, "91350211M000100Y43"),
        Extension.ofTNAuthList(false, new TNAuthorizationList(TNEntry.ofSpc("1234"),
            TNEntry.ofOne("4155551212"),
            TNEntry.ofRange(new TelephoneNumberRange("4155551000", 100)))),
        Extension.ofMicrosoftSecurityIdentifier(false, names),
        Extension.ofMicrosoftSecurityIdentifier(false,
            new MicrosoftCertificateTemplate(OID, 100, 3)),
        Extension.ofTcgDiceUeid(false, new TcgUeid(BYTES4)),
        Extension.ofCertHash(false, new CertHash(SHA256, new byte[32])),
        Extension.ofMasaUrl(false, "https://masa.example"),
    };

    for (Extension extn : extensions) {
      String name = "Extension " + extn.getExtnId().getId();
      Extension decoded = (Extension) assertRoundTrip(name, extn, Asn1ExtensionsTest::extension);
      Assert.assertEquals(name + ": critical", extn.isCritical(), decoded.isCritical());
    }
  }

  @Test
  public void testExtensionCriticalEncoding() throws Exception {
    // critical BOOLEAN DEFAULT FALSE: FALSE is not encoded
    Extension extn = Extension.ofOcspNoCheck(false);
    Assert.assertEquals("non-critical", "300f06092b0601050507300105040205" + "00",
        Hex.encode(extn.getEncoded()));
    Assert.assertEquals("critical", "301206092b06010505073001050101ff040205" + "00",
        Hex.encode(Extension.ofOcspNoCheck(true).getEncoded()));
  }

  @Test
  public void testInvalidExtensionValuesRejected() throws Exception {
    // the extnValue of these types must be parsed: an invalid value is rejected
    String[][] invalid = {
        // keyUsage: INTEGER instead of BIT STRING
        {"2.5.29.15", "020101"},
        // basicConstraints: cA is an OCTET STRING instead of a BOOLEAN
        {"2.5.29.19", "3003040101"},
        // subjectAltName: [10] is no GeneralName
        {"2.5.29.17", "30038a0161"},
        // SEQUENCE SIZE (1..MAX): empty subjectAltName, certificatePolicies, extendedKeyUsage
        {"2.5.29.17", "3000"},
        {"2.5.29.32", "3000"},
        {"2.5.29.37", "3000"},
        // cRLNumber: OCTET STRING instead of INTEGER
        {"2.5.29.20", "040101"},
        // authorityKeyIdentifier: unknown element [3]
        {"2.5.29.35", "3003830161"},
        // extendedKeyUsage: INTEGER instead of OID
        {"2.5.29.37", "3003020101"},
        // certificatePolicies: trailing bytes after the SEQUENCE
        {"2.5.29.32", "300730050603" + "2a0304" + "00"},
        // CN unifiedSocialCreditCode: UTF8String instead of PrintableString
        {ExtensionOIDs.id_cn_unifiedSocialCreditCode.getId(), "0c0161"},
        // masaUrl: INTEGER instead of IA5String
        {ExtensionOIDs.id_pe_masa_url.getId(), "020101"},
    };

    for (String[] entry : invalid) {
      String name = "extension " + entry[0] + " value " + entry[1];
      // Extension ::= SEQUENCE { extnID, extnValue OCTET STRING }
      String hex = Hex.encode(new Asn1Sequence(new Asn1Oid(entry[0]),
          new Asn1OctetString(Hex.decode(entry[1]))).getEncoded());
      assertRejected(name, hex, Asn1ExtensionsTest::extension);
    }
  }

  @Test
  public void testAttributeTypes() throws Exception {
    Certificate cert = Certificate.fromEncoded(Asn1VectorsTest.read("cert-ca-ec.der"));

    Attribute[] attributes = {
        Attribute.ofCountry("DE"),
        Attribute.ofOrganization("o"),
        Attribute.ofOrganizationIdentifier("VATDE-123"),
        Attribute.ofOrganizationalUnit("ou"),
        Attribute.ofTitle("t"),
        Attribute.ofCommonName("cn"),
        Attribute.ofSerialNumber("123"),
        Attribute.ofStreet("street"),
        Attribute.ofLocality("l"),
        Attribute.ofState("st"),
        Attribute.ofSurname("sn"),
        Attribute.ofGivenName("gn"),
        Attribute.ofInitials("i"),
        Attribute.ofGenerationQualifier("Jr"),
        Attribute.ofBusinessCategory("bc"),
        Attribute.ofPostalCode("12345"),
        Attribute.ofDnQualifier("dnq"),
        Attribute.ofPseudonym("p"),
        Attribute.ofDateOfBirth(1990, 12, 31),
        Attribute.ofPlaceOfBirth("pob"),
        Attribute.ofGender("M"),
        Attribute.ofCountryOfCitizenship("DE"),
        Attribute.ofCountryOfResidence("FR"),
        Attribute.ofNameAtBirth("nab"),
        Attribute.ofDmdName("dmd"),
        Attribute.ofTelephoneNumber("+49 1"),
        Attribute.ofName("n"),
        Attribute.ofEmailAddress("a@b.c"),
        Attribute.ofDomainComponent("example"),
        Attribute.ofUserid("uid"),
        Attribute.ofJurIncorporationLocality("jl"),
        Attribute.ofJurIncorporationState("js"),
        Attribute.ofJurIncorporationCountry("DE"),
        Attribute.ofUnstructuredName("un"),
        Attribute.ofUnstructuredAddress("ua"),
        Attribute.ofChangeSubjectName(new ChangeSubjectName(NAME, null)),
        Attribute.ofChallengePassword("pwd"),
        Attribute.ofExtensionRequest(new Extensions(
            Extension.ofKeyUsage(true, KeyUsage.digitalSignature))),
        Attribute.ofStatementOfPossession(new PrivateKeyPossessionStatement(
            new IssuerAndSerialNumber(cert), null)),
        Attribute.ofCmsAlgorithmProtection(
            CMSAlgorithmProtection.ofSignatureAlgorithm(SHA256, ECDSA_SHA256)),
        Attribute.ofCmsContentType(new Asn1Oid("1.2.840.113549.1.7.1")),
        Attribute.ofMessageDigest(new byte[32]),
        Attribute.ofSigningTime(TIME),
        Attribute.ofContentHints(new ContentHints(new Asn1Oid("1.2.840.113549.1.7.1"))),
        Attribute.ofBinarySigningTime(TIME),
        Attribute.ofLocalKeyId(BYTES4),
        Attribute.ofFriendlyName("friendly"),
        Attribute.ofOraclePkcs12TrustedKeyUsage(Arrays.asList(
            new Asn1Oid("1.3.6.1.5.5.7.3.1"), new Asn1Oid("1.3.6.1.5.5.7.3.2"))),
        Attribute.ofScepTransactionId("tid"),
        Attribute.ofScepMessageType(19),
        Attribute.ofScepPkiStatus(0),
        Attribute.ofScepFailInfo(2),
        Attribute.ofScepSenderNonce(new byte[16]),
    };

    for (Attribute attr : attributes) {
      assertRoundTrip("Attribute " + attr.getAttrType().getId(), attr, Attribute::fromEncoded);
    }
  }

  @Test
  public void testInvalidAttributesRejected() throws Exception {
    // Attribute ::= SEQUENCE { type OID, values SET SIZE (1..MAX) OF AttributeValue }
    String countryOid = "0603550406";
    // countryName: INTEGER instead of PrintableString
    assertRejected("countryName INTEGER", "300a" + countryOid + "3103020101",
        Attribute::fromEncoded);
    // messageDigest: INTEGER instead of OCTET STRING
    assertRejected("messageDigest INTEGER", "3010" + "06092a864886f70d010904" + "3103020101",
        Attribute::fromEncoded);
    // binarySigningTime: negative
    assertRejected("binarySigningTime negative", Hex.encode(new Asn1Sequence(
        CmsOIDs.binarySigningTime, new Asn1Set(new Asn1Integer(-1))).getEncoded()),
        Attribute::fromEncoded);
    // values missing
    assertRejected("without values", "3005" + countryOid, Attribute::fromEncoded);
  }

  // ---------------- helpers ----------------

  private static Extension extension(byte[] encoded) throws CodecException {
    return Extension.fromAsn1(Asn1Sequence.fromEncoded(encoded));
  }

  private static Asn1Encodable assertRoundTrip(String name, Asn1Encodable obj, Parser parser)
      throws Exception {
    byte[] encoded = obj.getEncoded();
    Asn1Encodable decoded;
    try {
      decoded = parser.parse(encoded);
    } catch (Exception e) {
      throw new AssertionError(name + ": could not parse " + Hex.encode(encoded) + ": " + e, e);
    }
    Assert.assertEquals(name + ": decoded re-encoded", Hex.encode(encoded),
        Hex.encode(decoded.getEncoded()));
    ToStringAssert.assertPrintable(name, decoded);
    // toString() prints the parsed value: equal only if the decoded value is parsed as well
    Assert.assertEquals(name + ": toString", obj.toString(), decoded.toString());
    return decoded;
  }

  private static void assertRejected(String name, String hex, Parser parser) {
    Asn1Encodable decoded;
    try {
      decoded = parser.parse(Hex.decode(hex));
    } catch (CodecException e) {
      return;
    } catch (RuntimeException e) {
      throw new AssertionError(name + ": " + hex + " rejected with " + e
          + " instead of a CodecException", e);
    }
    Assert.fail(name + ": invalid encoding " + hex + " accepted as " + decoded);
  }

}
