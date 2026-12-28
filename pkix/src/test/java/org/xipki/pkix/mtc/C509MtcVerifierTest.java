// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.mtc.MtcVerifier.MtcVerificationException;

import java.util.Collections;

/**
 * Tests of the verification of C509 Merkle Tree Certificates (draft-liao-cose-c509-additions).
 * The test vector has been computed with an independent Python script: CA 32473.100, log 1 with
 * the entries null_entry and the one of the certificate, subtree [0, 2).
 *
 * @author Lijun Liao (xipki)
 */
public class C509MtcVerifierTest {

  private static final String CA_ID = "32473.100";

  private static final String ENTRY =
      "0282174481fd59641a6955b9001a695ef3806d612e6578616d706c652e6f7267015820a2aa3c4d81"
      + "830db8594ffe82306f043111c2b9dd4eb1d1d58853eddef33577e38201420102";

  private static final String ENTRY_HASH =
      "39cdfc2bd1b7cb1ce7fdedba6c05fb5f389744a65490e15aadb3a713a4ce2df0";

  private static final String ROOT =
      "f1baef0b6a41dbe55180f55ca64d58649db9a0ea135e7cd8098c88e6d6f4f857";

  private static final String CERT =
      "8b024701000000000001181f82174481fd59641a6955b9001a695ef3806d612e6578616d706c652e"
      + "6f7267015841046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964f"
      + "e342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5820142010258330000"
      + "00000000000000000000000200208855508aade16ec573d21e6a485dfd0a7624085c1a14b5ecdd64"
      + "85de0c6839a4000000";

  private static C509Cert cert(String hex) throws CodecException {
    byte[] encoded = Hex.decode(hex);
    return new C509Cert(C509Certificate.parse(encoded), encoded);
  }

  private static MtcVerifier verifier(String caId) {
    return new MtcVerifier(TrustAnchorId.ofText(caId), null, null)
        .addTrustedSubtree(1, 0, 2, Hex.decode(ROOT));
  }

  private static void assertInvalid(String expectedMessage, C509Cert cert) {
    MtcVerificationException ex = Assert.assertThrows(expectedMessage,
        MtcVerificationException.class, () -> verifier(CA_ID).verify(cert));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(expectedMessage));
  }

  @Test
  public void vector() throws Exception {
    C509TBSCertificateLogEntry entry =
        C509TBSCertificateLogEntry.ofCertificate(Hex.decode(CERT));
    Assert.assertEquals(ENTRY, Hex.encode(entry.getEncoded()));

    C509Cert cert = cert(CERT);
    Assert.assertTrue(MtcVerifier.isMtcCertificate(cert.getCert()));
    Assert.assertEquals("trustAnchorID=" + CA_ID, cert.issuerText());

    MtcVerifier.Info info = verifier(CA_ID).verify(cert);
    Assert.assertEquals(1, info.logNumber());
    Assert.assertEquals(1, info.index());
    Assert.assertEquals(ENTRY_HASH, Hex.encode(info.entryHash()));
  }

  @Test
  public void logEntry() throws Exception {
    MtcLogEntry entry = MtcLogEntry.ofC509TbsCertEntry(null, Hex.decode(ENTRY));
    Assert.assertEquals("00000002" + ENTRY, Hex.encode(entry.encoded()));
    MtcLogEntry decoded = MtcLogEntry.decode(entry.encoded());
    Assert.assertEquals(MtcLogEntry.TYPE_C509_TBS_CERT_ENTRY, decoded.type());
    Assert.assertEquals(ENTRY, Hex.encode(decoded.tbsCertEntryData()));
    Assert.assertThrows(CodecException.class,
        () -> MtcLogEntry.decode(Hex.decode("00000003" + ENTRY)));
  }

  @Test
  public void changedCertificatesAreRejected() throws Exception {
    // subject
    assertInvalid("does not match the trusted subtree",
        cert(CERT.replace(Hex.encode("a.example".getBytes()), Hex.encode("b.example".getBytes()))));
    // key: the last byte of the point
    assertInvalid("does not match the trusted subtree",
        cert(CERT.replace("51f58201", "51f68201")));
    // validity
    assertInvalid("does not match the trusted subtree",
        cert(CERT.replace("1a695ef380", "1a695ef381")));
    // the same content in a non-deterministic encoding: the received bytes are hashed
    assertInvalid("does not match the trusted subtree",
        cert(CERT.replace("1a695ef380", "1b00000000695ef380")));
    // inclusion proof
    assertInvalid("does not match the trusted subtree",
        cert(CERT.replace("8855508a", "8855508b")));
    // index 3 is not in the subtree
    assertInvalid("invalid inclusion proof",
        cert(CERT.replace("4701000000000001", "4701000000000003")));
    // log number 0
    assertInvalid("out of [minSerial, maxSerial]",
        cert(CERT.replace("4701000000000001", "4101")));
    // issuer: another CA, a common name, two attributes
    assertInvalid("issuer is not the CA ID",
        cert(CERT.replace("82174481fd5964", "82174481fd5965")));
    assertInvalid("issuer is not the CA ID", cert(CERT.replace("82174481fd5964", "6161")));
    assertInvalid("issuer is not the CA ID",
        cert(CERT.replace("82174481fd5964", "84174481fd5964016161")));
    // issuer: no relative OID
    Assert.assertThrows(CodecException.class,
        () -> cert(CERT.replace("82174481fd5964", "82174481fd59e4")));
    // signature algorithm
    assertInvalid("signature algorithm is not id-alg-mtcProof",
        cert(CERT.replace("01181f8217", "01008217")));

    // trailing data in the MTCProof
    C509Certificate c = cert(CERT).getCert();
    byte[] proof = MtcVerifier.proofBytes(c);
    assertInvalid("invalid MTCProof",
        withProof(c, java.util.Arrays.copyOf(proof, proof.length + 1)));

    // other CA
    Assert.assertThrows(MtcVerificationException.class,
        () -> verifier("32473.101").verify(cert(CERT)));
  }

  @Test
  public void withoutTrustedSubtree() throws Exception {
    C509Cert cert = cert(CERT);
    Assert.assertThrows(MtcVerificationException.class,
        () -> new MtcVerifier(TrustAnchorId.ofText(CA_ID), null, null).verify(cert));

    // a proof for a subtree without this entry
    MtcProof proof = new MtcProof(null, 0, 1, Collections.emptyList(), null);
    assertInvalid("invalid inclusion proof", withProof(cert.getCert(), proof.encode()));
  }

  private static C509Cert withProof(C509Certificate cert, byte[] proof) throws CodecException {
    return new C509Cert(new C509Certificate(cert.body(),
        new org.xipki.codec.c509.BytesSignatureValue(proof)));
  }

  @Test
  public void name() throws Exception {
    TrustAnchorId id = TrustAnchorId.ofText("32473.1");
    Assert.assertEquals(id, TrustAnchorId.fromC509Name(id.toC509Name()));
    Assert.assertEquals("82174481fd5901",
        Hex.encode(id.toC509Name().getEncoded()));
  }

}
