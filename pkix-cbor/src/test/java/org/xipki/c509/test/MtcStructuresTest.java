// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.dump.C509Dumper;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509MtcCertificationAuthority;
import org.xipki.c509.ext.C509MtcTlogPrefixURLs;
import org.xipki.c509.mtc.C509ChainWithProperties;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.codec.Hex;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Tests of the structures of C509 Merkle Tree Certificates (draft-liao-cose-c509-additions).
 * The certificate has been computed with an independent Python script: CA 32473.100, log 1,
 * index 1.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcStructuresTest {

  private static final String ENTRY =
      "0282174481fd59641a6955b9001a695ef3806d612e6578616d706c652e6f7267015820a2aa3c4d81"
      + "830db8594ffe82306f043111c2b9dd4eb1d1d58853eddef33577e38201420102";

  private static final String CERT =
      "8b024701000000000001181f82174481fd59641a6955b9001a695ef3806d612e6578616d706c652e"
      + "6f7267015841046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964f"
      + "e342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5820142010258330000"
      + "00000000000000000000000200208855508aade16ec573d21e6a485dfd0a7624085c1a14b5ecdd64"
      + "85de0c6839a4000000";

  /** 2^48 - 2^64-1, ECDSA with SHA-256. */
  private static final String MTC_CA = "83001b00010000000000001bffffffffffffffff";

  @Test
  public void caIdentifier() throws Exception {
    // the value is ~pen: the RELATIVE-OID without the DER tag and length
    C509Name name = new C509Name("trustAnchorID=32473.1");
    Assert.assertEquals("82174481fd5901", Hex.encode(name.getEncoded()));
    Assert.assertEquals(name, new C509Name("1.3.6.1.5.5.7.25.3=32473.1"));

    C509Name parsed = C509Name.parse(Hex.decode("82174481fd5901"));
    Assert.assertEquals(name, parsed);
    Assert.assertEquals("trustAnchorID=32473.1", parsed.getNameText());
    Assert.assertEquals(ConstRDNAttributeType.trustAnchorID,
        parsed.getAttributeAt(0).attributeType());

    // the text of digits only is no hex string
    Assert.assertEquals("8217420a14",
        Hex.encode(new C509Name("trustAnchorID=10.20").getEncoded()));
    Assert.assertEquals("82174110",
        Hex.encode(new C509Name("trustAnchorID=16").getEncoded()));

    // shortest and longest relative OID, CBOR length of the value in one and in two bytes
    for (int len : new int[] {1, 23, 24, 32}) {
      String text = "trustAnchorID=" + "1.".repeat(len - 1) + "1";
      name = new C509Name(text);
      Assert.assertEquals(text, name.getNameText());
      Assert.assertEquals(name, C509Name.parse(name.getEncoded()));
      byte[] value = name.getAttributeAt(0).attributeValue().bytes();
      Assert.assertEquals("01".repeat(len), Hex.encode(value));
    }
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new C509Name("trustAnchorID=" + "1.".repeat(32) + "1"));
  }

  @Test
  public void invalidCaIdentifiersAreRejected() {
    for (String hex : new String[] {
        "82176733323437332e31",  // text
        "821740",                // empty
        "82175821" + "01".repeat(33), // too long
        "82174481fd5981",        // truncated arc
        "8217428001",            // arc not minimally encoded
        "8217d83046010203040506"}) {  // EUI-64
      Assert.assertThrows(hex, CodecException.class, () -> C509Name.parse(Hex.decode(hex)));
    }

    for (String text : new String[] {"", "a.b", "32473..1", "32473.-1", "32473.1.", "+1",
        "#", "#81fd5901", "#0d0481fd5901", "1.".repeat(32) + "1"}) {
      Assert.assertThrows(text, IllegalArgumentException.class,
          () -> new C509RdnAttribute(ConstRDNAttributeType.trustAnchorID, text));
    }
  }

  @Test
  public void mtcCertificationAuthority() throws Exception {
    C509MtcCertificationAuthority value = new C509MtcCertificationAuthority(
        ConstSignatureAlgorithm.ecdsa_with_SHA256, C509MtcCertificationAuthority.MTC_MIN_SERIAL,
        C509MtcCertificationAuthority.MTC_MAX_SERIAL);
    Assert.assertEquals(MTC_CA, Hex.encode(value.getEncoded()));

    C509MtcCertificationAuthority parsed =
        C509Cbor.parse(Hex.decode(MTC_CA), C509MtcCertificationAuthority::read);
    Assert.assertEquals(value, parsed);
    Assert.assertEquals(new BigInteger("281474976710656"), parsed.minSerial());
    Assert.assertEquals(new BigInteger("18446744073709551615"), parsed.maxSerial());

    // critical: negative extension ID
    C509Extension extn =
        C509Extension.critical(ConstExtensionId.mtcCertificationAuthority_SHA256, value);
    Assert.assertEquals("3827" + MTC_CA, Hex.encode(extn.getEncoded()));

    for (String hex : new String[] {
        "82001b0001000000000000",                       // no maxSerial
        "83001b0000ffffffffffff1bffffffffffffffff",     // minSerial 2^48-1
        "83001b00010000000000001b0000ffffffffffff",     // maxSerial 2^48-1
        "83001b0001000000000000c249010000000000000000", // bignum
        "8300201bffffffffffffffff"}) {                  // negative
      Assert.assertThrows(hex, CodecException.class,
          () -> C509Cbor.parse(Hex.decode(hex), C509MtcCertificationAuthority::read));
    }
  }

  @Test
  public void mtcTlogPrefixUrls() throws Exception {
    C509MtcTlogPrefixURLs value = new C509MtcTlogPrefixURLs(List.of("http://a.b", "https://c"));
    String hex = "82" + "6a687474703a2f2f612e62" + "6968747470733a2f2f63";
    Assert.assertEquals(hex, Hex.encode(value.getEncoded()));
    Assert.assertEquals(value, C509Cbor.parse(Hex.decode(hex), C509MtcTlogPrefixURLs::read));

    // not critical: positive extension ID 41
    Assert.assertEquals("1829" + hex, Hex.encode(
        C509Extension.nonCritical(ConstExtensionId.mtcTlogPrefixURLs, value).getEncoded()));

    // empty, not an array, byte string, non-ASCII
    for (String bad : new String[] {"80", "6161", "814161", "8162c3a4"}) {
      Assert.assertThrows(bad, CodecException.class,
          () -> C509Cbor.parse(Hex.decode(bad), C509MtcTlogPrefixURLs::read));
    }
  }

  @Test
  public void logEntry() throws Exception {
    C509TBSCertificateLogEntry entry =
        C509TBSCertificateLogEntry.ofCertificate(Hex.decode(CERT));
    Assert.assertEquals(ENTRY, Hex.encode(entry.getEncoded()));
    Assert.assertEquals("trustAnchorID=32473.100", entry.issuer().getNameText());
    Assert.assertEquals(1767830400L, entry.notAfter().getEpochSecond());

    C509Certificate cert = C509Certificate.parse(Hex.decode(CERT));
    Assert.assertEquals(entry,
        C509TBSCertificateLogEntry.ofTbsCertificate(cert.body().getEncoded()));

    // back to the TBSCertificate
    C509TBSCertificateLogEntry parsed = C509TBSCertificateLogEntry.parse(Hex.decode(ENTRY));
    C509TBSCertificate tbs = parsed.toTbsCertificate(cert.serialNumber(),
        ConstSignatureAlgorithm.mtcProof, cert.subjectPublicKey());
    Assert.assertArrayEquals(cert.body().getEncoded(), tbs.getEncoded());

    // not the key of the entry
    C509SubjectPublicKeyInfo otherKey = C509Certificate.parse(
        Hex.decode(CERT.replace("51f58201", "51f68201"))).subjectPublicKey();
    Assert.assertThrows(CodecException.class, () -> parsed.toTbsCertificate(
        cert.serialNumber(), ConstSignatureAlgorithm.mtcProof, otherKey));
  }

  @Test
  public void invalidLogEntriesAreRejected() {
    // null issuer, in the entry and in the certificate
    assertInvalidEntry(ENTRY.replace("82174481fd5964", "f6"));
    Assert.assertThrows(CodecException.class, () -> C509TBSCertificateLogEntry.ofCertificate(
        Hex.decode(CERT.replace("82174481fd5964", "f6"))));
    // type 3
    assertInvalidEntry("03" + ENTRY.substring(2));
    // trailing bytes, truncated
    assertInvalidEntry(ENTRY + "00");
    assertInvalidEntry(ENTRY.substring(0, ENTRY.length() - 2));
    // hash of 31 bytes
    assertInvalidEntry(ENTRY.replace("5820a2", "581f"));
  }

  private static void assertInvalidEntry(String hex) {
    Assert.assertThrows(hex, CodecException.class,
        () -> C509TBSCertificateLogEntry.parse(Hex.decode(hex)));
  }

  @Test
  public void serialNumberOfTheDraft() throws Exception {
    // entry 1337 of the log 1
    BigInteger serial = BigInteger.ONE.shiftLeft(48).or(BigInteger.valueOf(1337));
    C509Certificate cert = C509Certificate.parse(
        Hex.decode(CERT.replace("4701000000000001", "4701000000000539")));
    Assert.assertEquals(serial, cert.serialNumber());
  }

  @Test
  public void chainWithProperties() throws Exception {
    // the CertificatePropertyList of the example in the draft
    String props = "001d0000000481fd596400010011000f0e81fd5981fd596464020200800080";
    int len = CERT.length() / 2;
    String hex = "82" + "581f" + props + "58" + String.format("%02x", len) + CERT;

    C509ChainWithProperties chain = C509ChainWithProperties.parse(Hex.decode(hex));
    Assert.assertEquals(props, Hex.encode(chain.properties()));
    Assert.assertEquals(1, chain.chain().size());
    Assert.assertEquals(CERT, Hex.encode(chain.chain().encodedCertificates().get(0)));
    Assert.assertEquals(hex, Hex.encode(chain.getEncoded()));

    // two certificates
    String cert = "58" + String.format("%02x", len) + CERT;
    chain = C509ChainWithProperties.parse(Hex.decode("82" + "420000" + "82" + cert + cert));
    Assert.assertEquals(2, chain.chain().size());

    for (String bad : new String[] {"8142" + "0000", "82f6" + cert, "82a0" + cert,
        "82420000" + "80"}) {
      Assert.assertThrows(bad, Exception.class,
          () -> C509ChainWithProperties.parse(Hex.decode(bad)));
    }
  }

  /** The bytes of the certificates in COSE_C509 are kept, also if not deterministic. */
  @Test
  public void chainKeepsTheReceivedBytes() throws Exception {
    String cert = CERT.replace("1a695ef380", "1b00000000695ef380");
    String hex = "82420000" + "58" + String.format("%02x", cert.length() / 2) + cert;
    C509ChainWithProperties chain = C509ChainWithProperties.parse(Hex.decode(hex));
    Assert.assertEquals(cert, Hex.encode(chain.chain().encodedCertificates().get(0)));
    Assert.assertEquals(hex, Hex.encode(chain.getEncoded()));
  }

  @Test
  public void dump() throws Exception {
    // a certificate with the extension mtcCertificationAuthority
    String hex = CERT.replace("8201420102", "823827" + MTC_CA);
    C509Certificate cert = C509Certificate.parse(Hex.decode(hex));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    C509Dumper.of(C509Dumper.Doc.CERTIFICATE, cert).print(out);
    String text = out.toString(StandardCharsets.UTF_8);
    Assert.assertTrue(text, text.contains("trustAnchorID"));
    Assert.assertTrue(text, text.contains("mtcProof"));
    Assert.assertTrue(text, text.contains("id=mtcCertificationAuthority-SHA256"));
    Assert.assertTrue(text, text.contains("maxSerial="));
  }

}
