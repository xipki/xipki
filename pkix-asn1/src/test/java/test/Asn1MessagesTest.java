// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.cmp.CAKeyUpdAnnContent;
import org.xipki.asn1.cmp.CMPCertificate;
import org.xipki.asn1.cmp.CRLAnnContent;
import org.xipki.asn1.cmp.CRLSource;
import org.xipki.asn1.cmp.CRLStatus;
import org.xipki.asn1.cmp.CertReqTemplateContent;
import org.xipki.asn1.cmp.Challenge;
import org.xipki.asn1.cmp.DHBMParameter;
import org.xipki.asn1.cmp.KeyRecRepContent;
import org.xipki.asn1.cmp.OOBCertHash;
import org.xipki.asn1.cmp.PKIBody;
import org.xipki.asn1.cmp.PKIFreeText;
import org.xipki.asn1.cmp.PKIHeader;
import org.xipki.asn1.cmp.PKIMessage;
import org.xipki.asn1.cmp.PKIMessages;
import org.xipki.asn1.cmp.PKIStatus;
import org.xipki.asn1.cmp.PKIStatusInfo;
import org.xipki.asn1.cmp.POPODecKeyChallContent;
import org.xipki.asn1.cmp.POPODecKeyRespContent;
import org.xipki.asn1.cmp.PollRepContent;
import org.xipki.asn1.cmp.PollRepContentEntry;
import org.xipki.asn1.cmp.RevAnnContent;
import org.xipki.asn1.cmp.RevRepContent;
import org.xipki.asn1.cmp.RootCaKeyUpdateContent;
import org.xipki.asn1.cms.CMSAlgorithmProtection;
import org.xipki.asn1.cms.CertificateChoice;
import org.xipki.asn1.cms.ContentInfo;
import org.xipki.asn1.cms.EnvelopedData;
import org.xipki.asn1.cms.KEMRecipientInfo;
import org.xipki.asn1.cms.OriginatorInfo;
import org.xipki.asn1.cms.OtherKeyAttribute;
import org.xipki.asn1.cms.OtherRecipientInfo;
import org.xipki.asn1.cms.RecipientIdentifier;
import org.xipki.asn1.cms.RecipientInfo;
import org.xipki.asn1.cms.RecipientKeyIdentifier;
import org.xipki.asn1.cms.RevocationInfoChoice;
import org.xipki.asn1.cms.ecc.EccCmsSharedInfo;
import org.xipki.asn1.crmf.CertId;
import org.xipki.asn1.crmf.CertTemplate;
import org.xipki.asn1.crmf.OptionalValidity;
import org.xipki.asn1.crmf.PKIPublicationInfo;
import org.xipki.asn1.crmf.PKMACValue;
import org.xipki.asn1.crmf.SinglePubInfo;
import org.xipki.asn1.est.AttrOrOID;
import org.xipki.asn1.est.ChangeSubjectName;
import org.xipki.asn1.est.CsrAttrs;
import org.xipki.asn1.est.EstAttribute;
import org.xipki.asn1.ocsp.CertHash;
import org.xipki.asn1.ocsp.CrlID;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithm;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithms;
import org.xipki.asn1.ocsp.ServiceLocator;
import org.xipki.asn1.scep.IssuerAndSubject;
import org.xipki.asn1.smime.SMIMECapability;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.AccessDescription;
import org.xipki.asn1.x509.AuthorityInfoAccessSyntax;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.CertificateList;
import org.xipki.asn1.x509.DistributionPointName;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1GeneralizedTime;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.asn1.Time;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Round trips and rejection of invalid encodings for the structures of the protocol messages a
 * server receives from clients (CMP, CRMF, CMS, OCSP, EST, SCEP), in particular those not
 * contained in the vectors of {@link Asn1VectorsTest}.
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1MessagesTest {

  private interface Parser {
    Asn1Encodable parse(byte[] encoded) throws CodecException;
  }

  private static final Instant TIME = Instant.parse("2030-01-01T00:00:00Z");

  private static final X500Name NAME_A = new X500Name("CN=a");

  private static final X500Name NAME_B = new X500Name("CN=b");

  private static final AlgorithmIdentifier SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("2.16.840.1.101.3.4.2.1"));

  private static final AlgorithmIdentifier HMAC_SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("1.2.840.113549.2.9"));

  private static final AlgorithmIdentifier ECDSA_SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("1.2.840.10045.4.3.2"));

  private static final byte[] BYTES20 = new byte[20];

  // ---------------- CMP ----------------

  @Test
  public void testPkiBodyChoicesNotInVectors() throws Exception {
    CMPCertificate cert = cmpCert();
    PKIMessage ir = PKIMessage.fromEncoded(Asn1VectorsTest.read("cmp-ir.der"));
    PKIMessage ipCaPubs = PKIMessage.fromEncoded(Asn1VectorsTest.read("cmp-ip-capubs.der"));
    PKIMessage pkiconf = PKIMessage.fromEncoded(Asn1VectorsTest.read("cmp-pkiconf.der"));
    CertId certId = new CertId(GeneralName.ofDirectoryName(NAME_A), BigInteger.TEN);

    PKIBody[] bodies = {
        PKIBody.ofPopdecc(new POPODecKeyChallContent(
            new Challenge(SHA256, BYTES20, new byte[]{1, 2, 3}))),
        PKIBody.ofPopdecr(new POPODecKeyRespContent(new Asn1Integer(5), new Asn1Integer(6))),
        PKIBody.ofKrr(ir.getBody().getIr()),
        PKIBody.ofKrp(new KeyRecRepContent(new PKIStatusInfo(PKIStatus.accepted), cert,
            new CMPCertificate.Seq1(cert), null)),
        PKIBody.ofKrp(new KeyRecRepContent(new PKIStatusInfo(PKIStatus.rejection), null, null,
            null)),
        PKIBody.ofCcr(ir.getBody().getIr()),
        PKIBody.ofCcp(ipCaPubs.getBody().getIp()),
        PKIBody.ofCkuann(new CAKeyUpdAnnContent(cert, cert, cert)),
        PKIBody.ofCann(cert),
        PKIBody.ofRann(new RevAnnContent(PKIStatus.accepted, certId,
            new Asn1GeneralizedTime(TIME), new Asn1GeneralizedTime(TIME))),
        PKIBody.ofCrlann(new CRLAnnContent(crl())),
        PKIBody.ofNested(new PKIMessages(pkiconf)),
        PKIBody.ofPollRep(new PollRepContent(
            new PollRepContentEntry(new Asn1Integer(0), new Asn1Integer(60)),
            new PollRepContentEntry(new Asn1Integer(1), new Asn1Integer(30),
                new PKIFreeText("wait")))),
        PKIBody.ofRp(new RevRepContent.Builder()
            .add(new PKIStatusInfo(PKIStatus.accepted), certId).addCrl(crl()).build()),
    };

    for (PKIBody body : bodies) {
      String name = "PKIBody [" + body.getTagNo() + "]";
      PKIMessage decoded = (PKIMessage) assertRoundTrip(name,
          new PKIMessage(header(), body), PKIMessage::fromEncoded);
      Assert.assertEquals(name + ": tag", body.getTagNo(), decoded.getBody().getTagNo());
    }
  }

  @Test
  public void testPkiBodyUnknownTagRejected() throws Exception {
    String hex = Hex.encode(new PKIMessage(header(), PKIBody.ofPkiconf()).getEncoded());
    // pkiconf [19] { NULL } -> [27] { NULL }: the CHOICE has no alternative [27]
    Assert.assertEquals(1, count(hex, "b3020500"));
    assertRejected("PKIBody [27]", hex.replace("b3020500", "bb020500"), PKIMessage::fromEncoded);
  }

  @Test
  public void testCmpGeneralMessageValues() throws Exception {
    CMPCertificate cert = cmpCert();

    assertRoundTrip("RootCaKeyUpdateContent all",
        new RootCaKeyUpdateContent(cert, cert, cert), seq(RootCaKeyUpdateContent::fromAsn1));
    assertRoundTrip("RootCaKeyUpdateContent newWithNew only",
        new RootCaKeyUpdateContent(cert, null, null), seq(RootCaKeyUpdateContent::fromAsn1));
    assertRoundTrip("RootCaKeyUpdateContent oldWithNew only",
        new RootCaKeyUpdateContent(cert, null, cert), seq(RootCaKeyUpdateContent::fromAsn1));

    CertTemplate template = new CertTemplate();
    template.setSubject(NAME_A);
    assertRoundTrip("CertReqTemplateContent",
        new CertReqTemplateContent(template, null), CertReqTemplateContent::fromEncoded);

    assertRoundTrip("CRLStatus dpn", new CRLStatus(CRLSource.ofDpn(
        DistributionPointName.ofName(new GeneralNames(GeneralName.ofUri("http://a"))))),
        seq(CRLStatus::fromAsn1));
    assertRoundTrip("CRLStatus issuer with thisUpdate", new CRLStatus(CRLSource.ofIssuer(
        new GeneralNames(GeneralName.ofDirectoryName(NAME_A))), new Time(TIME)),
        seq(CRLStatus::fromAsn1));

    assertRoundTrip("OOBCertHash", new OOBCertHash(SHA256,
        new CertId(GeneralName.ofDirectoryName(NAME_A), BigInteger.ONE), new byte[32]),
        seq(OOBCertHash::fromAsn1));
    assertRoundTrip("OOBCertHash without certId", new OOBCertHash(null, null, new byte[32]),
        seq(OOBCertHash::fromAsn1));
    assertRoundTrip("DHBMParameter", new DHBMParameter(SHA256, HMAC_SHA256),
        seq(DHBMParameter::fromAsn1));
  }

  @Test
  public void testCmpInvalidEncodingsRejected() throws Exception {
    CMPCertificate cert = cmpCert();
    // KeyRecRepContent: unknown element [3] after status
    Asn1Sequence krp = (Asn1Sequence) new KeyRecRepContent(
        new PKIStatusInfo(PKIStatus.accepted), null, null, null).toAsn1Primitive();
    assertRejected("KeyRecRepContent [3]",
        append(krp, "a3023000"), seq(KeyRecRepContent::fromAsn1));

    // RootCaKeyUpdateContent: [1] before [0]
    Asn1Sequence rck = (Asn1Sequence) new RootCaKeyUpdateContent(cert, cert, cert)
        .toAsn1Primitive();
    List<Asn1Encodable> swapped = elements(rck);
    swapped.add(1, swapped.remove(2));
    assertRejected("RootCaKeyUpdateContent [1] before [0]",
        Hex.encode(new Asn1Sequence(swapped).getEncoded()), seq(RootCaKeyUpdateContent::fromAsn1));

    // RevAnnContent: crlDetails is not Extensions
    Asn1Sequence rann = (Asn1Sequence) new RevAnnContent(PKIStatus.accepted,
        new CertId(GeneralName.ofDirectoryName(NAME_A), BigInteger.TEN),
        new Asn1GeneralizedTime(TIME), new Asn1GeneralizedTime(TIME)).toAsn1Primitive();
    assertRejected("RevAnnContent crlDetails INTEGER", append(rann, "020101"),
        seq(RevAnnContent::fromAsn1));
  }

  // ---------------- CRMF ----------------

  @Test
  public void testOptionalValidity() throws Exception {
    // [1] EXPLICIT UTCTime "300101000000Z"
    assertDer("OptionalValidity notAfter only", "3011a10f170d3330303130313030303030305a",
        new OptionalValidity(null, TIME), seq(OptionalValidity::fromAsn1));
    assertDer("OptionalValidity notBefore only", "3011a00f170d3330303130313030303030305a",
        new OptionalValidity(TIME, null), seq(OptionalValidity::fromAsn1));
    assertRoundTrip("OptionalValidity both",
        new OptionalValidity(TIME, TIME.plusSeconds(1)), seq(OptionalValidity::fromAsn1));

    // at least one of notBefore and notAfter must be present
    assertRejected("OptionalValidity empty", "3000", seq(OptionalValidity::fromAsn1));
    // [0] contains an INTEGER instead of a Time
    assertRejected("OptionalValidity [0] INTEGER", "3005a003020101",
        seq(OptionalValidity::fromAsn1));
    // [1] before [0]
    assertRejected("OptionalValidity [1] before [0]",
        "3022a10f170d3330303130313030303030305aa00f170d3330303130313030303030305a",
        seq(OptionalValidity::fromAsn1));
  }

  @Test
  public void testPublicationInfoAndPkMac() throws Exception {
    // PKIPublicationInfo ::= SEQUENCE { action INTEGER { dontPublish (0), pleasePublish (1) },
    //   pubInfos SEQUENCE SIZE (1..MAX) OF SinglePubInfo OPTIONAL }
    assertDer("PKIPublicationInfo dontPublish", "3003020100",
        new PKIPublicationInfo(0), seq(PKIPublicationInfo::fromAsn1));
    assertRoundTrip("PKIPublicationInfo pubInfos", new PKIPublicationInfo(
        new SinglePubInfo.Seq1(new SinglePubInfo(1, GeneralName.ofUri("ldap://a")),
            new SinglePubInfo(0, null))), seq(PKIPublicationInfo::fromAsn1));
    // pubMethod web (2) without location: SEQUENCE { INTEGER 2 }
    assertDer("SinglePubInfo", "3003020102", new SinglePubInfo(2, null),
        seq(SinglePubInfo::fromAsn1));

    assertRoundTrip("PKMACValue", new PKMACValue(HMAC_SHA256, new Asn1BitString(new byte[32])),
        seq(PKMACValue::fromAsn1));
  }

  // ---------------- CMS ----------------

  @Test
  public void testKemRecipientInfo() throws Exception {
    KEMRecipientInfo kemri = kemRecipientInfo(null);
    assertRoundTrip("KEMRecipientInfo", kemri, seq(KEMRecipientInfo::fromAsn1));
    assertRoundTrip("KEMRecipientInfo with ukm", kemRecipientInfo(new byte[]{1, 2, 3}),
        seq(KEMRecipientInfo::fromAsn1));

    // KEMRecipientInfo is carried in ori [4] OtherRecipientInfo with oriType id-ori-kem
    RecipientInfo ri = RecipientInfo.ofOri(new OtherRecipientInfo(
        new Asn1Oid("1.2.840.113549.1.9.16.13.3"), kemri.toAsn1Primitive()));
    RecipientInfo decoded = RecipientInfo.fromAsn1(Asn1Util.readAsn1Object(ri.getEncoded()));
    Assert.assertTrue("ori", decoded.hasOri());
    Assert.assertEquals("RecipientInfo ori: re-encoded", Hex.encode(ri.getEncoded()),
        Hex.encode(decoded.getEncoded()));
    // the oriValue is kept as an opaque value: parse it as KEMRecipientInfo
    assertRoundTrip("RecipientInfo ori: KEMRecipientInfo", kemri,
        e -> KEMRecipientInfo.fromAsn1(decoded.getOri().getValue().asSequence()));
  }

  @Test
  public void testKemRecipientInfoInvalidEncodingsRejected() throws Exception {
    Asn1Sequence kemri = (Asn1Sequence) kemRecipientInfo(null).toAsn1Primitive();
    // version must be 0
    assertRejected("version 1", replace(kemri, 0, new Asn1Integer(1)),
        seq(KEMRecipientInfo::fromAsn1));
    // kekLength INTEGER (1..65535)
    assertRejected("kekLength 0", replace(kemri, 5, new Asn1Integer(0)),
        seq(KEMRecipientInfo::fromAsn1));
    assertRejected("kekLength 65536", replace(kemri, 5, new Asn1Integer(65536)),
        seq(KEMRecipientInfo::fromAsn1));
    assertRejected("kekLength 2^40", replace(kemri, 5, new Asn1Integer(1L << 40)),
        seq(KEMRecipientInfo::fromAsn1));
    // trailing element
    assertRejected("trailing element", append(kemri, "0500"), seq(KEMRecipientInfo::fromAsn1));
    // encryptedKey missing
    List<Asn1Encodable> elements = elements(kemri);
    elements.remove(elements.size() - 1);
    assertRejected("encryptedKey missing", Hex.encode(new Asn1Sequence(elements).getEncoded()),
        seq(KEMRecipientInfo::fromAsn1));
  }

  @Test
  public void testRecipientInfoUnknownTagRejected() {
    // [5] is no alternative of RecipientInfo
    assertRejected("RecipientInfo [5]", "a5020500",
        e -> RecipientInfo.fromAsn1(Asn1Util.readAsn1Object(e)));
  }

  @Test
  public void testRecipientKeyIdentifier() throws Exception {
    OtherKeyAttribute other = new OtherKeyAttribute(new Asn1Oid("1.2.3.4"), null);
    assertDer("RecipientKeyIdentifier ski only", "3006040401020304",
        new RecipientKeyIdentifier(new byte[]{1, 2, 3, 4}), seq(RecipientKeyIdentifier::fromAsn1));
    assertRoundTrip("RecipientKeyIdentifier ski, date",
        new RecipientKeyIdentifier(new byte[]{1}, TIME, null),
        seq(RecipientKeyIdentifier::fromAsn1));
    assertRoundTrip("RecipientKeyIdentifier ski, other",
        new RecipientKeyIdentifier(new byte[]{1}, null, other),
        seq(RecipientKeyIdentifier::fromAsn1));
    assertRoundTrip("RecipientKeyIdentifier all",
        new RecipientKeyIdentifier(new byte[]{1}, TIME,
            new OtherKeyAttribute(new Asn1Oid("1.2.3.4"), new Asn1Integer(1))),
        seq(RecipientKeyIdentifier::fromAsn1));

    // other before date
    assertRejected("RecipientKeyIdentifier other before date",
        Hex.encode(new Asn1Sequence(new Asn1OctetString(new byte[]{1}),
            other.toAsn1Primitive(), new Asn1GeneralizedTime(TIME)).getEncoded()),
        seq(RecipientKeyIdentifier::fromAsn1));
  }

  @Test
  public void testOriginatorInfo() throws Exception {
    assertDer("OriginatorInfo empty", "3000", new OriginatorInfo(null, null),
        seq(OriginatorInfo::fromAsn1));
    assertRoundTrip("OriginatorInfo certs", new OriginatorInfo(
        new CertificateChoice.Set0(CertificateChoice.ofCertificate(cert())), null),
        seq(OriginatorInfo::fromAsn1));
    assertRoundTrip("OriginatorInfo crls", new OriginatorInfo(null,
        new RevocationInfoChoice.Set0(RevocationInfoChoice.ofCrl(crl()))),
        seq(OriginatorInfo::fromAsn1));
    assertRoundTrip("OriginatorInfo both", new OriginatorInfo(
        new CertificateChoice.Set0(CertificateChoice.ofCertificate(cert())),
        new RevocationInfoChoice.Set0(RevocationInfoChoice.ofCrl(crl()))),
        seq(OriginatorInfo::fromAsn1));
    // [1] before [0]
    assertRejected("OriginatorInfo [1] before [0]", "3004a100a000",
        seq(OriginatorInfo::fromAsn1));
  }

  @Test
  public void testCmsAlgorithmProtection() throws Exception {
    // SEQUENCE { digestAlgorithm, signatureAlgorithm [1] IMPLICIT AlgorithmIdentifier }
    assertDer("CMSAlgorithmProtection signature",
        "3019" + "300b0609608648016503040201" + "a10a06082a8648ce3d040302",
        CMSAlgorithmProtection.ofSignatureAlgorithm(SHA256, ECDSA_SHA256),
        seq(CMSAlgorithmProtection::fromAsn1));
    assertDer("CMSAlgorithmProtection mac",
        "3019" + "300b0609608648016503040201" + "a20a06082a864886f70d0209",
        CMSAlgorithmProtection.ofMacAlgorithm(SHA256, HMAC_SHA256),
        seq(CMSAlgorithmProtection::fromAsn1));
    assertRejected("CMSAlgorithmProtection [3]",
        "3019" + "300b0609608648016503040201" + "a30a06082a864886f70d0209",
        seq(CMSAlgorithmProtection::fromAsn1));
    assertRejected("CMSAlgorithmProtection without algorithm",
        "300d" + "300b0609608648016503040201", seq(CMSAlgorithmProtection::fromAsn1));
  }

  @Test
  public void testEccCmsSharedInfo() throws Exception {
    AlgorithmIdentifier aes128Wrap = new AlgorithmIdentifier(
        new Asn1Oid("2.16.840.1.101.3.4.1.5"));
    // SEQUENCE { keyInfo, suppPubInfo [2] EXPLICIT OCTET STRING (128 bits) }
    assertDer("EccCmsSharedInfo",
        "3015" + "300b0609608648016503040105" + "a206040400000080",
        new EccCmsSharedInfo(aes128Wrap, null, new byte[]{0, 0, 0, (byte) 0x80}),
        seq(EccCmsSharedInfo::fromAsn1));
    assertRoundTrip("EccCmsSharedInfo with entityUInfo",
        new EccCmsSharedInfo(aes128Wrap, new byte[]{1, 2}, new byte[]{0, 0, 0, (byte) 0x80}),
        seq(EccCmsSharedInfo::fromAsn1));
    assertRejected("EccCmsSharedInfo without suppPubInfo", "300d300b0609608648016503040105",
        seq(EccCmsSharedInfo::fromAsn1));
    assertRejected("EccCmsSharedInfo [1] instead of [2]",
        "3015300b0609608648016503040105a106040400000080", seq(EccCmsSharedInfo::fromAsn1));
  }

  // ---------------- OCSP ----------------

  @Test
  public void testOcspStructures() throws Exception {
    assertDer("CrlID empty", "3000", new CrlID((String) null, null, null), CrlID::fromEncoded);
    // [1] EXPLICIT INTEGER 5
    assertDer("CrlID crlNum only", "3005a103020105", new CrlID(null, BigInteger.valueOf(5), null),
        CrlID::fromEncoded);
    assertRoundTrip("CrlID all", new CrlID("http://a/crl", BigInteger.TEN, TIME),
        CrlID::fromEncoded);
    assertRejected("CrlID [2] before [1]",
        "3018a211180f32303330303130313030303030305aa103020105",
        CrlID::fromEncoded);

    assertRoundTrip("CertHash", new CertHash(SHA256, new byte[32]), CertHash::fromEncoded);
    assertRejected("CertHash without hash", "300d300b0609608648016503040201",
        CertHash::fromEncoded);

    assertRoundTrip("ServiceLocator issuer only", new ServiceLocator(NAME_A, null),
        seq(ServiceLocator::fromAsn1));
    assertRoundTrip("ServiceLocator", new ServiceLocator(NAME_A, new AuthorityInfoAccessSyntax(
        new AccessDescription(new Asn1Oid("1.3.6.1.5.5.7.48.1"), GeneralName.ofUri("http://o")))),
        seq(ServiceLocator::fromAsn1));

    assertRoundTrip("PreferredSignatureAlgorithms", new PreferredSignatureAlgorithms(
        new PreferredSignatureAlgorithm(ECDSA_SHA256),
        new PreferredSignatureAlgorithm(ECDSA_SHA256, new SMIMECapability(
            new Asn1Oid("1.2.840.10045.2.1"), new Asn1Oid("1.2.840.10045.3.1.7")))),
        PreferredSignatureAlgorithms::fromEncoded);
    assertRejected("PreferredSignatureAlgorithm trailing element",
        append((Asn1Sequence) new PreferredSignatureAlgorithm(ECDSA_SHA256, new SMIMECapability(
            new Asn1Oid("1.2.840.10045.2.1"), null)).toAsn1Primitive(), "0500"),
        PreferredSignatureAlgorithm::fromEncoded);
  }

  // ---------------- EST / SCEP ----------------

  @Test
  public void testEstStructures() throws Exception {
    // CsrAttrs ::= SEQUENCE SIZE (0..MAX) OF AttrOrOID
    assertDer("CsrAttrs empty", "3000", new CsrAttrs(), CsrAttrs::fromEncoded);
    assertRoundTrip("CsrAttrs", new CsrAttrs(
        AttrOrOID.ofOid(new Asn1Oid("1.2.840.113549.1.9.7")),
        AttrOrOID.ofAttribute(new EstAttribute(new Asn1Oid("1.2.840.10045.2.1"),
            new Asn1Set(new Asn1Oid("1.3.132.0.34"))))), CsrAttrs::fromEncoded);
    assertRejected("AttrOrOID INTEGER", "020101", AttrOrOID::fromEncoded);
    assertRejected("EstAttribute without values", "300506032a0304",
        EstAttribute::fromEncoded);

    GeneralNames alt = new GeneralNames(GeneralName.ofDnsName("a"));
    assertRoundTrip("ChangeSubjectName subject", new ChangeSubjectName(NAME_A, null),
        ChangeSubjectName::fromEncoded);
    // SEQUENCE { subjectAlt [1] IMPLICIT GeneralNames { dNSName "a" } }
    assertDer("ChangeSubjectName subjectAlt", "3005a103820161",
        new ChangeSubjectName(null, alt), ChangeSubjectName::fromEncoded);
    assertRoundTrip("ChangeSubjectName both", new ChangeSubjectName(NAME_A, alt),
        ChangeSubjectName::fromEncoded);
    assertRejected("ChangeSubjectName empty", "3000", ChangeSubjectName::fromEncoded);
    assertRejected("ChangeSubjectName [0]", "3005a003820161", ChangeSubjectName::fromEncoded);
  }

  @Test
  public void testScepIssuerAndSubject() throws Exception {
    IssuerAndSubject ias = new IssuerAndSubject(NAME_A, NAME_B);
    assertRoundTrip("IssuerAndSubject", ias, IssuerAndSubject::fromEncoded);

    Asn1Sequence seq = (Asn1Sequence) ias.toAsn1Primitive();
    assertRejected("IssuerAndSubject trailing element", append(seq, "0500"),
        IssuerAndSubject::fromEncoded);
    List<Asn1Encodable> one = elements(seq);
    one.remove(1);
    assertRejected("IssuerAndSubject without subject",
        Hex.encode(new Asn1Sequence(one).getEncoded()), IssuerAndSubject::fromEncoded);
  }

  // ---------------- helpers ----------------

  private static PKIHeader header() {
    PKIHeader header = new PKIHeader(PKIHeader.CMP_2000,
        GeneralName.ofDirectoryName(NAME_A), GeneralName.ofDirectoryName(NAME_B));
    header.setTransactionID(new byte[16]);
    return header;
  }

  private static Certificate cert() throws Exception {
    return Certificate.fromEncoded(Asn1VectorsTest.read("cert-ca-ec.der"));
  }

  private static CMPCertificate cmpCert() throws Exception {
    return CMPCertificate.ofX509v3PKCert(cert());
  }

  private static CertificateList crl() throws Exception {
    return CertificateList.fromEncoded(Asn1VectorsTest.read("crl-empty.der"));
  }

  private static KEMRecipientInfo kemRecipientInfo(byte[] ukm) {
    return new KEMRecipientInfo(
        RecipientIdentifier.ofSubjectKeyIdentifier(BYTES20),
        new AlgorithmIdentifier(new Asn1Oid("2.16.840.1.101.3.4.4.2")), // ML-KEM-768
        new Asn1OctetString(new byte[1088]),
        new AlgorithmIdentifier(new Asn1Oid("1.2.840.113549.1.9.16.3.28")), // HKDF-SHA256
        new Asn1Integer(32),
        ukm == null ? null : new Asn1OctetString(ukm),
        new AlgorithmIdentifier(new Asn1Oid("2.16.840.1.101.3.4.1.45")), // AES-256 wrap
        new Asn1OctetString(new byte[40]));
  }

  private interface SeqParser {
    Asn1Encodable parse(Asn1Sequence seq) throws CodecException;
  }

  private static Parser seq(SeqParser parser) {
    return e -> parser.parse(Asn1Sequence.fromEncoded(e));
  }

  private static List<Asn1Encodable> elements(Asn1Sequence seq) throws CodecException {
    List<Asn1Encodable> list = new ArrayList<>(seq.size());
    for (int i = 0; i < seq.size(); i++) {
      list.add(seq.getObjectAt(i));
    }
    return list;
  }

  /** Returns the hex encoding of the sequence with the element at the index replaced. */
  private static String replace(Asn1Sequence seq, int index, Asn1Encodable element)
      throws CodecException {
    List<Asn1Encodable> list = elements(seq);
    list.set(index, element);
    return Hex.encode(new Asn1Sequence(list).getEncoded());
  }

  /** Returns the hex encoding of the sequence with the DER encoded element appended. */
  private static String append(Asn1Sequence seq, String elementHex) throws CodecException {
    List<Asn1Encodable> list = elements(seq);
    list.add(Asn1Util.readAsn1Object(Hex.decode(elementHex)));
    return Hex.encode(new Asn1Sequence(list).getEncoded());
  }

  private static int count(String str, String sub) {
    int n = 0;
    for (int i = str.indexOf(sub); i >= 0; i = str.indexOf(sub, i + 1)) {
      n++;
    }
    return n;
  }

  private static void assertDer(String name, String expectedHex, Asn1Encodable obj,
                                Parser parser) throws Exception {
    Assert.assertEquals(name + ": DER", expectedHex, Hex.encode(obj.getEncoded()));
    assertRoundTrip(name, obj, parser);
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
    Assert.assertEquals(name + ": toString", obj.toString(), decoded.toString());
    return decoded;
  }

  /**
   * Asserts that decoding the invalid encoding fails with a {@link CodecException}, and not
   * with a {@link RuntimeException} or not at all.
   */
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
