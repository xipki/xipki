// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.stir.JWTClaimConstraints;
import org.xipki.asn1.stir.JWTClaimNames;
import org.xipki.asn1.stir.JWTClaimPermittedValues;
import org.xipki.asn1.stir.JWTClaimPermittedValuesList;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.AuthorityKeyIdentifier;
import org.xipki.asn1.x509.CRLEntry;
import org.xipki.asn1.x509.CRLReason;
import org.xipki.asn1.x509.CertificateList;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.KeyUsage;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.codec.x509.id.ExtensionOIDs;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

/**
 * The builders of signed structures (CRL, CSR) and the STIR JWTClaimConstraints: the built
 * structures are signed correctly, have the expected encoding, and are decoded to the same
 * value.
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1BuildersTest {

  private interface Parser {
    Asn1Encodable parse(byte[] encoded) throws CodecException;
  }

  private static final Instant TIME = Instant.parse("2030-01-01T00:00:00Z");

  private static final X500Name NAME = new X500Name("CN=a");

  private static final AlgorithmIdentifier ECDSA_SHA256 =
      new AlgorithmIdentifier(new Asn1Oid("1.2.840.10045.4.3.2"));

  /** id-holdinstruction-callissuer */
  private static final Asn1Oid HOLD_CALL_ISSUER = new Asn1Oid("1.2.840.10040.2.2");

  private static KeyPair keyPair;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    keyPair = kpGen.generateKeyPair();
  }

  // ---------------- CRL ----------------

  @Test
  public void testCrlWithoutEntriesAndExtensions() throws Exception {
    CertificateList crl = new CertificateList.V2CRLBuilder(NAME, TIME).build(new EcSigner());

    // TBSCertList ::= SEQUENCE { version v2, signature, issuer, thisUpdate UTCTime }
    // revokedCertificates, nextUpdate and crlExtensions are absent
    Assert.assertEquals("TBSCertList", "302c" + "020101" + "300a06082a8648ce3d040302"
        + "300c310a300806035504030c0161" + "170d3330303130313030303030305a",
        Hex.encode(crl.getTBSCertList().getEncoded()));

    CertificateList decoded = assertSignedCrl(crl);
    Assert.assertTrue("no entries", decoded.getRevokedCertificates().isEmpty());
    Assert.assertNull("nextUpdate", decoded.getNextUpdate());
    Assert.assertNull("extensions", decoded.getExtensions());
  }

  @Test
  public void testCrlWithEntriesAndExtensions() throws Exception {
    Instant invalidityDate = TIME.minusSeconds(3600);
    Instant nextUpdate = TIME.plusSeconds(86400);

    CertificateList.V2CRLBuilder builder = new CertificateList.V2CRLBuilder(NAME, TIME)
        .setNextUpdate(nextUpdate)
        // unspecified: no reasonCode extension (RFC 5280, section 5.3.1)
        .addCRLEntry(BigInteger.ONE, TIME, CRLReason.unspecified)
        .addCRLEntry(BigInteger.TWO, TIME, CRLReason.keyCompromise, invalidityDate)
        .addCRLEntry(BigInteger.valueOf(3), TIME, new Extensions(
            Extension.ofReasonCode(false, CRLReason.certificateHold),
            Extension.ofInstructionCode(false, HOLD_CALL_ISSUER)))
        .addExtension(Extension.ofCRLNumber(false, 5))
        .addExtension(Extension.ofAuthorityKeyIdentifier(false,
            new AuthorityKeyIdentifier(new byte[]{1, 2, 3, 4})));

    Assert.assertTrue("hasExtension", builder.hasExtension(ExtensionOIDs.cRLNumber));
    // an extension may be added only once
    Assert.assertThrows(Exception.class,
        () -> builder.addExtension(Extension.ofCRLNumber(false, 6)));
    builder.replaceExtension(Extension.ofCRLNumber(false, 7));

    CertificateList decoded = assertSignedCrl(builder.build(new EcSigner()));
    Assert.assertEquals("version v2", 1, decoded.getVersion().intValueExact());
    Assert.assertEquals("nextUpdate", nextUpdate, decoded.getNextUpdate().time());
    Assert.assertEquals("cRLNumber", BigInteger.valueOf(7), decoded.getExtensions()
        .getExtension(ExtensionOIDs.cRLNumber).getCRLNumber().getValue());

    List<CRLEntry> entries = decoded.getRevokedCertificates();
    Assert.assertEquals("number of entries", 3, entries.size());

    CRLEntry e1 = entries.get(0);
    Assert.assertEquals("serial 1", BigInteger.ONE, e1.getUserCertificate().getValue());
    Assert.assertNull("unspecified: no extensions", e1.getExtensions());

    Extensions ext2 = entries.get(1).getExtensions();
    Assert.assertEquals("reasonCode", CRLReason.keyCompromise.getValue(),
        ext2.getExtension(ExtensionOIDs.reasonCode).getReasonCode().getValue());
    Assert.assertEquals("invalidityDate", invalidityDate,
        ext2.getExtension(ExtensionOIDs.invalidityDate).invalidityDate());

    Extensions ext3 = entries.get(2).getExtensions();
    Assert.assertEquals("reasonCode", CRLReason.certificateHold.getValue(),
        ext3.getExtension(ExtensionOIDs.reasonCode).getReasonCode().getValue());
    Assert.assertEquals("instructionCode", HOLD_CALL_ISSUER,
        ext3.getExtension(ExtensionOIDs.instructionCode).getInstructionCode());
  }

  @Test
  public void testCrlAllReasons() throws Exception {
    CRLReason[] reasons = {CRLReason.keyCompromise, CRLReason.cACompromise,
        CRLReason.affiliationChanged, CRLReason.superseded, CRLReason.cessationOfOperation,
        CRLReason.certificateHold, CRLReason.removeFromCRL, CRLReason.privilegeWithdrawn,
        CRLReason.aACompromise};

    CertificateList.V2CRLBuilder builder = new CertificateList.V2CRLBuilder(NAME, TIME);
    for (int i = 0; i < reasons.length; i++) {
      builder.addCRLEntry(BigInteger.valueOf(i + 1), TIME, reasons[i]);
    }

    List<CRLEntry> entries = assertSignedCrl(builder.build(new EcSigner()))
        .getRevokedCertificates();
    for (int i = 0; i < reasons.length; i++) {
      Assert.assertEquals("reason of entry " + i, reasons[i].getValue(), entries.get(i)
          .getExtensions().getExtension(ExtensionOIDs.reasonCode).getReasonCode().getValue());
    }
  }

  // ---------------- CSR ----------------

  @Test
  public void testCsrBuilder() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(keyPair.getPublic());

    CertificationRequest.CsrBuilder builder = new CertificationRequest.CsrBuilder(NAME, spki)
        .setAttribute(Attribute.ofChallengePassword("pwd"))
        .setAttribute(Attribute.ofExtensionRequest(new Extensions(
            Extension.ofKeyUsage(true, KeyUsage.digitalSignature),
            Extension.ofSubjectAlternativeName(false,
                new GeneralNames(GeneralName.ofDnsName("a.example"))))));
    // an attribute may be set only once
    Assert.assertThrows(Exception.class,
        () -> builder.setAttribute(Attribute.ofChallengePassword("pwd2")));

    CertificationRequest csr = builder.build(new EcSigner());
    byte[] encoded = csr.getEncoded();
    CertificationRequest decoded = CertificationRequest.fromEncoded(encoded);
    Assert.assertArrayEquals("re-encoded", encoded, decoded.getEncoded());
    ToStringAssert.assertPrintable("CSR", decoded);

    Assert.assertTrue("signature", verify(
        decoded.getCertificationRequestInfo().getEncoded(), decoded.getSignature().getOctets()));
    Assert.assertEquals("version v1", 0, decoded.getVersion().intValueExact());
    Assert.assertEquals("subject", NAME.toString(), decoded.getSubject().toString());
    Assert.assertArrayEquals("public key", spki.getEncoded(),
        decoded.getSubjectPKInfo().getEncoded());
    Assert.assertEquals("signature algorithm", Hex.encode(ECDSA_SHA256.getEncoded()),
        Hex.encode(decoded.getSignatureAlgorithm().getEncoded()));
    Assert.assertEquals("challengePassword", "pwd",
        decoded.getChallengePassword().string());
    Assert.assertNotNull("keyUsage",
        decoded.getExtensionRequest().getExtension(ExtensionOIDs.keyUsage));
    Assert.assertNotNull("subjectAltName",
        decoded.getExtensionRequest().getExtension(ExtensionOIDs.subjectAlternativeName));
  }

  @Test
  public void testCsrWithoutAttributes() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(keyPair.getPublic());
    CertificationRequest csr = new CertificationRequest.CsrBuilder(NAME, spki)
        .build(new EcSigner());

    // attributes [0] IMPLICIT SET is present even if empty: A0 00 after the public key
    String info = Hex.encode(csr.getCertificationRequestInfo().getEncoded());
    Assert.assertTrue(info, info.endsWith(Hex.encode(spki.getEncoded()) + "a000"));

    CertificationRequest decoded = CertificationRequest.fromEncoded(csr.getEncoded());
    Assert.assertArrayEquals("re-encoded", csr.getEncoded(), decoded.getEncoded());
    Assert.assertTrue("signature", verify(
        decoded.getCertificationRequestInfo().getEncoded(), decoded.getSignature().getOctets()));
    Assert.assertNull("extensionRequest", decoded.getExtensionRequest());
    Assert.assertNull("challengePassword", decoded.getChallengePassword());
  }

  // ---------------- STIR ----------------

  @Test
  public void testJwtClaimConstraints() throws Exception {
    JWTClaimNames names = new JWTClaimNames("rph", "sph");
    JWTClaimPermittedValuesList permitted = new JWTClaimPermittedValuesList(
        new JWTClaimPermittedValues("rph", Arrays.asList("priority", "emergency")));

    // RFC 8226 (EXPLICIT TAGS): SEQUENCE { mustInclude [0] SEQUENCE { IA5String "rph" } }
    assertDer("JWTClaimConstraints mustInclude", "3009a00730051603727068",
        new JWTClaimConstraints(new JWTClaimNames("rph"), null), JWTClaimConstraints::fromAsn1);
    assertRoundTrip("JWTClaimConstraints permittedValues",
        new JWTClaimConstraints(null, permitted), JWTClaimConstraints::fromAsn1);
    assertRoundTrip("JWTClaimConstraints both",
        new JWTClaimConstraints(names, permitted), JWTClaimConstraints::fromAsn1);
  }

  @Test
  public void testJwtClaimConstraintsInvalidEncodingsRejected() {
    // at least one of mustInclude and permittedValues
    assertRejected("empty", "3000", JWTClaimConstraints::fromAsn1);
    // JWTClaimNames ::= SEQUENCE SIZE (1..MAX): empty
    assertRejected("mustInclude empty", "3004a0023000", JWTClaimConstraints::fromAsn1);
    // [1] before [0]
    assertRejected("[1] before [0]",
        "3019" + "a10e300c300a1603727068" + "30030c0161" + "a00730051603727068",
        JWTClaimConstraints::fromAsn1);
    // permitted ::= SEQUENCE SIZE (1..MAX) OF UTF8String: empty
    assertRejected("permitted empty", "300d" + "a10b" + "3009" + "3007" + "1603727068" + "3000",
        JWTClaimConstraints::fromAsn1);
    // JWTClaimName is an IA5String, not a UTF8String
    assertRejected("claim UTF8String", "3009a00730050c03727068",
        JWTClaimConstraints::fromAsn1);
  }

  // ---------------- helpers ----------------

  private interface SeqParser {
    Asn1Encodable parse(Asn1Sequence seq) throws CodecException;
  }

  /** Checks the re-encoding and the signature, and returns the decoded CRL. */
  private static CertificateList assertSignedCrl(CertificateList crl) throws Exception {
    byte[] encoded = crl.getEncoded();
    CertificateList decoded = CertificateList.fromEncoded(encoded);
    Assert.assertArrayEquals("re-encoded", encoded, decoded.getEncoded());
    ToStringAssert.assertPrintable("CRL", decoded);

    Assert.assertEquals("signature algorithm", Hex.encode(ECDSA_SHA256.getEncoded()),
        Hex.encode(decoded.getSignatureAlgorithm().getEncoded()));
    // the signature field in TBSCertList equals the signatureAlgorithm
    Assert.assertEquals("TBSCertList.signature", Hex.encode(ECDSA_SHA256.getEncoded()),
        Hex.encode(decoded.getTBSCertList().getSignature().getEncoded()));
    Assert.assertTrue("signature",
        verify(decoded.getTBSCertList().getEncoded(), decoded.getSignature().getOctets()));
    return decoded;
  }

  private static boolean verify(byte[] data, byte[] signature) throws Exception {
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(keyPair.getPublic());
    verifier.update(data);
    return verifier.verify(signature);
  }

  private static void assertDer(String name, String expectedHex, Asn1Encodable obj,
                                SeqParser parser) throws Exception {
    Assert.assertEquals(name + ": DER", expectedHex, Hex.encode(obj.getEncoded()));
    assertRoundTrip(name, obj, parser);
  }

  private static void assertRoundTrip(String name, Asn1Encodable obj, SeqParser parser)
      throws Exception {
    byte[] encoded = obj.getEncoded();
    Asn1Encodable decoded = parser.parse(Asn1Sequence.fromEncoded(encoded));
    Assert.assertEquals(name + ": decoded re-encoded", Hex.encode(encoded),
        Hex.encode(decoded.getEncoded()));
    ToStringAssert.assertPrintable(name, decoded);
    Assert.assertEquals(name + ": toString", obj.toString(), decoded.toString());
  }

  private static void assertRejected(String name, String hex, SeqParser parser) {
    Parser p = e -> parser.parse(Asn1Sequence.fromEncoded(e));
    Asn1Encodable decoded;
    try {
      decoded = p.parse(Hex.decode(hex));
    } catch (CodecException e) {
      return;
    } catch (RuntimeException e) {
      throw new AssertionError(name + ": " + hex + " rejected with " + e
          + " instead of a CodecException", e);
    }
    Assert.fail(name + ": invalid encoding " + hex + " accepted as " + decoded);
  }

  /** ECDSA with SHA-256 signer with the JCA. */
  private static class EcSigner implements ContentSigner {

    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

    @Override
    public AlgorithmIdentifier x509Algorithm() {
      return ECDSA_SHA256;
    }

    @Override
    public int c509Algorithm() {
      throw new IllegalStateException("not C509 capable");
    }

    @Override
    public OutputStream getOutputStream() {
      buffer.reset();
      return buffer;
    }

    @Override
    public byte[] getX509Signature() throws SignatureException {
      return atomicX509Sign(buffer.toByteArray());
    }

    @Override
    public byte[] atomicX509Sign(byte[] dataToSign) throws SignatureException {
      try {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(dataToSign);
        return signer.sign();
      } catch (SignatureException e) {
        throw e;
      } catch (Exception e) {
        throw new SignatureException(e);
      }
    }
  }

}
