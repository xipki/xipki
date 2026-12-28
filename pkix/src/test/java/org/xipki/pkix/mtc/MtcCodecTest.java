// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.asn1.Asn1RelativeOid;

import java.util.Arrays;
import java.util.List;

/**
 * Tests of the MTC and trust anchor ID encodings.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcCodecTest {

  @Test
  public void testTrustAnchorId() throws Exception {
    TrustAnchorId id = TrustAnchorId.ofText("32473.1");
    Assert.assertEquals("81fd5901", Hex.encode(id.binary()));
    Assert.assertEquals(id, TrustAnchorId.ofBinary(Hex.decode("81fd5901")));
    Assert.assertEquals("oid/1.3.6.1.4.1.32473.1", id.originName());

    // draft-ietf-tls-trust-anchor-ids-08, section 4.1: 1.3.6.1.5.5.7.25.3=#0d0481fd5901
    X500Name name = id.toX500Name();
    byte[] encodedName = name.getEncoded();
    Assert.assertTrue(Hex.encode(encodedName).endsWith("06082b060105050719030d0481fd5901"));
    Assert.assertEquals(id, TrustAnchorId.fromX500Name(X500Name.fromEncoded(encodedName)));
    Assert.assertEquals(name, new X500Name("1.3.6.1.5.5.7.25.3=#0d0481fd5901"));
    Assert.assertEquals(name, new X500Name("trustAnchorID=32473.1"));

    Assert.assertEquals("32473.1.0.5", id.logId(5).text());
    Assert.assertEquals("32473.1.1.5.300", id.landmarkId(5, 300).text());

    // sort order: shorter first
    TrustAnchorId a = TrustAnchorId.ofText("2");
    TrustAnchorId b = TrustAnchorId.ofText("1.1");
    Assert.assertTrue(a.compareTo(b) < 0);

    // text form
    Assert.assertEquals("32473.1", id.text());
    Assert.assertEquals("32473.1", id.toString());
    Assert.assertEquals(new Asn1RelativeOid("32473.1"), id.oid());
    Assert.assertEquals(id, TrustAnchorId.ofText("trustAnchorId=32473.1"));
    Assert.assertEquals(id, TrustAnchorId.ofText("TRUSTANCHORID=32473.1"));

    // 32 bytes is the maximum
    Assert.assertEquals(32, TrustAnchorId.ofBinary(new byte[32]).binaryLength());

    // no relative OID: empty, arc not minimally encoded, truncated arc
    for (String hex : new String[] {"", "8001", "018001", "0181", "ff"}) {
      Assert.assertThrows(hex, CodecException.class,
          () -> TrustAnchorId.ofBinary(Hex.decode(hex)));
    }

    for (String text : new String[] {"trustAnchorId=", "#81fd5901", "trustAnchorId=#81fd5901",
        "32473.", "32473..1", "-1", "+1", "trustAnchorId= 32473"}) {
      Assert.assertThrows(text, IllegalArgumentException.class, () -> TrustAnchorId.ofText(text));
    }

    try {
      TrustAnchorId.ofBinary(new byte[33]);
      Assert.fail("33 bytes accepted");
    } catch (Exception e) {
      // expected
    }

    // the name form requires a valid relative OID
    try {
      TrustAnchorId.fromX500Name(new X500Name("1.3.6.1.5.5.7.25.3=#0d028001"));
      Assert.fail("invalid RELATIVE-OID in the name accepted");
    } catch (Exception e) {
      // expected
    }
  }

  /** The longest relative OID (32 bytes) in an X.509 name also fits in a C509 name. */
  @Test
  public void longestRelativeOidInBothNames() throws Exception {
    String maxLong = "ff".repeat(8) + "7f"; // arc 2^63 - 1
    for (String oid : new String[] {
        "01".repeat(32),                             // 32 arcs
        "81fd59" + maxLong.repeat(3) + "8101",       // PEN 32473 and the largest long arcs
        "81fd59" + "ff".repeat(28) + "7f",           // an arc of 203 bits
        "ff".repeat(31) + "7f"}) {                   // one arc of 224 bits
      Assert.assertEquals(oid, 64, oid.length());
      byte[] x500 = Hex.decode("3030312e302c06082b06010505071903" + "0d20" + oid);
      TrustAnchorId id = TrustAnchorId.fromX500Name(X500Name.fromEncoded(x500));
      Assert.assertEquals(oid, Hex.encode(id.binary()));

      C509Name c509 = id.toC509Name();
      Assert.assertEquals("8217" + "5820" + oid, Hex.encode(c509.getEncoded()));
      TrustAnchorId id2 = TrustAnchorId.fromC509Name(C509Name.parse(c509.getEncoded()));
      Assert.assertEquals(id, id2);
      Assert.assertEquals(Hex.encode(x500), Hex.encode(id2.toX500Name().getEncoded()));

      // text forms
      Assert.assertEquals(id, TrustAnchorId.ofText(id.text()));
      Assert.assertEquals("trustAnchorID=" + id.text(), c509.getNameText());
      Assert.assertEquals(c509, new C509Name(c509.getNameText()));

      // no space for the log ID
      Assert.assertThrows(IllegalArgumentException.class, () -> id.logId(1));
    }

    // 33 bytes
    Assert.assertThrows(IllegalArgumentException.class,
        () -> TrustAnchorId.ofText("1.".repeat(32) + "1"));

    // 2^64 + 1 is not mistaken for 1
    TrustAnchorId large = TrustAnchorId.ofText("32473.18446744073709551617");
    Assert.assertEquals("32473.18446744073709551617.0.5", large.logId(5).text());
    Assert.assertFalse(TrustAnchorIdPattern.ofText("32473.{0-5}").matches(large));
    Assert.assertTrue(TrustAnchorIdPattern.ofText("32473.{1-}").matches(large));
    Assert.assertThrows(IllegalArgumentException.class, large::arcs);
  }

  @Test
  public void testCertificatePropertyList() throws Exception {
    // draft-ietf-tls-trust-anchor-ids-08, section 7.3
    String expected = "ACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==";
    CertificatePropertyList list = CertificatePropertyList.of(
        TrustAnchorId.ofText("32473.1"),
        Arrays.asList(TrustAnchorIdPattern.ofText("2187.2.{100-200}"),
            TrustAnchorIdPattern.ofText("32473.3.{42-}.{100-200}")));
    Assert.assertEquals(expected, Base64.encodeToString(list.encode()));

    CertificatePropertyList decoded = CertificatePropertyList.decode(Base64.decode(expected));
    Assert.assertEquals(TrustAnchorId.ofText("32473.1"), decoded.trustAnchorId());
    List<TrustAnchorIdPattern> groups = decoded.trustAnchorGroups();
    Assert.assertEquals("2187.2.{100-200}", groups.get(0).text());
    Assert.assertEquals("32473.3.{42-}.{100-200}", groups.get(1).text());
    Assert.assertTrue(groups.get(1).matches(TrustAnchorId.ofText("32473.3.1000.150")));
    Assert.assertFalse(groups.get(1).matches(TrustAnchorId.ofText("32473.3.41.150")));

    Assert.assertEquals("AAA=", Base64.encodeToString(new CertificatePropertyList().encode()));
  }

  @Test
  public void testTrustAnchorIdPattern() throws Exception {
    // 32473 = 81 FD 59; 16384 = 81 80 00 (0x80 inside an integer is no infinity marker)
    TrustAnchorIdPattern p = TrustAnchorIdPattern.ofText("32473.{16384-}.{0-127}.{128-}");
    String hex = "81fd5981fd59" + "818000" + "80" + "007f" + "8100" + "80";
    Assert.assertEquals(hex, Hex.encode(p.encode()).toLowerCase());
    TrustAnchorIdPattern decoded = TrustAnchorIdPattern.decode(Hex.decode(hex));
    Assert.assertEquals(p, decoded);
    Assert.assertEquals("32473.{16384-}.{0-127}.{128-}", decoded.text());

    for (String text : new String[] {"1", "{0-}", "{1-}.{2-}", "2147483647.{0-2147483647}"}) {
      TrustAnchorIdPattern t = TrustAnchorIdPattern.ofText(text);
      Assert.assertEquals(text, TrustAnchorIdPattern.decode(t.encode()).text());
    }

    // values beyond int: 2^31 = 88 80 80 80 00; 2^63 - 1 = ff ff ff ff ff ff ff ff 7f
    Assert.assertEquals("2147483648", TrustAnchorIdPattern.decode(
        Hex.decode("88808080008880808000")).text());
    String maxLong = "ffffffffffffffff7f";
    TrustAnchorIdPattern big = TrustAnchorIdPattern.ofText("{0-9223372036854775807}");
    Assert.assertEquals("00" + maxLong, Hex.encode(big.encode()).toLowerCase());
    Assert.assertEquals(big, TrustAnchorIdPattern.decode(Hex.decode("00" + maxLong)));

    // values beyond long: 2^63 = 81 80 80 80 80 80 80 80 80 00
    Assert.assertThrows(IllegalArgumentException.class,
        () -> TrustAnchorIdPattern.ofText("9223372036854775808"));
    String twoPow63 = "81808080808080808000";
    Assert.assertThrows(org.xipki.codec.exception.CodecException.class,
        () -> TrustAnchorIdPattern.decode(Hex.decode(twoPow63 + twoPow63)));

    // invalid encodings: truncated, infinity as min, odd number of values, empty
    for (String bad : new String[] {"81", "0181", "80", "8001", "01", ""}) {
      Assert.assertThrows(bad, org.xipki.codec.exception.CodecException.class,
          () -> TrustAnchorIdPattern.decode(Hex.decode(bad)));
    }
  }

  @Test
  public void testMtcProof() throws Exception {
    byte[] h1 = new byte[32];
    byte[] h2 = new byte[32];
    Arrays.fill(h2, (byte) 2);
    TrustAnchorId id1 = TrustAnchorId.ofText("32473.1");
    TrustAnchorId id2 = TrustAnchorId.ofText("5");

    MtcProof proof = new MtcProof(null, 4, 8, Arrays.asList(h1, h2),
        Arrays.asList(new Cosignature(id1, new byte[] {1, 2, 3}),
            new Cosignature(id2, new byte[] {4})));
    // sorted: shorter first
    Assert.assertEquals(id2, proof.signatures().get(0).cosignerId());

    byte[] encoded = proof.encode();
    MtcProof decoded = MtcProof.decode(encoded);
    Assert.assertEquals(4, decoded.start());
    Assert.assertEquals(8, decoded.end());
    Assert.assertEquals(2, decoded.inclusionProof().size());
    Assert.assertArrayEquals(h2, decoded.inclusionProof().get(1));
    Assert.assertArrayEquals(encoded, decoded.encode());
    Assert.assertArrayEquals(new byte[] {1, 2, 3}, decoded.getSignature(id1).signature());

    // trailing data is rejected
    byte[] extended = Arrays.copyOf(encoded, encoded.length + 1);
    try {
      MtcProof.decode(extended);
      Assert.fail("trailing data accepted");
    } catch (Exception e) {
      // expected
    }
  }

  @Test
  public void testNullEntry() throws Exception {
    MtcLogEntry entry = MtcLogEntry.ofNullEntry();
    Assert.assertEquals("00000000", Hex.encode(entry.encoded()));
    Assert.assertTrue(MtcLogEntry.decode(entry.encoded()).isNullEntry());
  }

}
