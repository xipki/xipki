// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.name.C509IssuerAndSerialNumber;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.name.SpecialText;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.exception.CodecException;

import java.math.BigInteger;

/**
 * Tests {@link SpecialText}, {@link C509Name} and {@link C509IssuerAndSerialNumber}
 * (draft-ietf-cose-cbor-encoded-cert, Section 3.1.4).
 *
 * @author Lijun Liao (xipki)
 */
public class C509NameTest {

  // ---------------- SpecialText ----------------

  @Test
  public void specialTextEncodings() throws Exception {
    // even number of lowercase hex chars: byte string
    assertSpecialText("0123abcd", "440123abcd");
    // uppercase hex: text string
    assertSpecialText("ABCD", "6441424344");
    // odd number of hex chars: text string
    assertSpecialText("abc", "63616263");
    assertSpecialText("", "60");
    // EUI-64: tag 48 with 8 bytes
    assertSpecialText("01-23-45-67-89-AB-CD-EF", "d830480123456789abcdef");
    // MAC-48 encoded as EUI-64 (FF-FE in the middle): tag 48 with 6 bytes
    assertSpecialText("01-23-45-FF-FE-67-89-AB", "d830460123456789ab");
    // lowercase EUI-64: text string
    assertSpecialText("01-23-45-67-89-ab-cd-ef",
        "77" + Hex.encode("01-23-45-67-89-ab-cd-ef".getBytes()));
  }

  @Test
  public void specialTextInvalidEncodingsRejected() {
    // an integer is no SpecialText
    assertRejected("integer", "01");
    // tag 48 must contain a byte string of 6 or 8 bytes
    assertRejected("tag 48 with text", "d8306161");
    assertRejected("tag 48 with 7 bytes", "d83047" + "01020304050607");
  }

  // ---------------- Name ----------------

  /** The attribute types may be given as dotted OIDs, as in X.500 names. */
  @Test
  public void dottedOids() {
    Assert.assertEquals(new C509Name("CN=a,organizationIdentifier=VATDE-123456789,O=myorg,C=DE"),
        new C509Name("2.5.4.3=a,2.5.4.97=VATDE-123456789,2.5.4.10=myorg,2.5.4.6=DE"));
    Assert.assertEquals(Long.valueOf(ConstRDNAttributeType.organizationIdentifier),
        ConstRDNAttributeType.code("2.5.4.97"));
    Assert.assertEquals(ConstRDNAttributeType.unstructuredName,
        ConstRDNAttributeType.getCode("unstructuredName"));

    // no C509 attribute type for this OID
    Assert.assertNull(ConstRDNAttributeType.code("1.2.3.4"));
    Assert.assertThrows(IllegalArgumentException.class, () -> new C509Name("1.2.3.4=a"));
  }

  @Test
  public void singleCommonNameIsSpecialText() throws Exception {
    C509Name name = new C509Name("CN=Test");
    // a single commonName is encoded as just the SpecialText
    Assert.assertEquals("6454657374", Hex.encode(name.getEncoded()));
    Assert.assertEquals(name, C509Name.parse(name.getEncoded()));

    // a single commonName with lowercase hex: byte string
    Assert.assertEquals("42abcd", Hex.encode(new C509Name("CN=abcd").getEncoded()));
  }

  @Test
  public void multipleAttributes() throws Exception {
    C509Name name = new C509Name("C=DE, O=Org, OU=a, OU=b, CN=c");
    // [4, "DE", 8, "Org", 9, "a", 9, "b", 1, "c"]
    Assert.assertEquals("8a" + "04624445" + "08634f7267" + "096161" + "096162" + "016163",
        Hex.encode(name.getEncoded()));
    Assert.assertEquals(name, C509Name.parse(name.getEncoded()));
    Assert.assertEquals("C=DE, O=Org, OU=a, OU=b, CN=c", name.getNameText());

    Assert.assertEquals(5, name.size());
    Assert.assertTrue(name.hasAttribute(ConstRDNAttributeType.organizationalUnit));
    Assert.assertFalse(name.hasAttribute(ConstRDNAttributeType.locality));
    Assert.assertEquals(2, name.getAttribute(ConstRDNAttributeType.organizationalUnit).length);
    Assert.assertNull(name.getAttribute(ConstRDNAttributeType.locality));
    Assert.assertEquals("a",
        name.getFirstAttribute(ConstRDNAttributeType.organizationalUnit).attributeValueAsText());
    Assert.assertArrayEquals(new long[]{ConstRDNAttributeType.country,
        ConstRDNAttributeType.organization, ConstRDNAttributeType.organizationalUnit,
        ConstRDNAttributeType.commonName}, name.attributeTypes());
  }

  @Test
  public void quotedValueWithComma() throws Exception {
    C509Name name = new C509Name("O=\"a, b\", CN=c");
    Assert.assertEquals("a, b",
        name.getFirstAttribute(ConstRDNAttributeType.organization).attributeValueAsText());
    // the value with the comma is quoted again: the text can be parsed back
    Assert.assertEquals("O=\"a, b\", CN=c", name.getNameText());
    Assert.assertEquals(name, new C509Name(name.getNameText()));
  }

  @Test
  public void textRoundTripForEachAttributeType() {
    long[] types = {ConstRDNAttributeType.emailAddress, ConstRDNAttributeType.commonName,
        ConstRDNAttributeType.surname, ConstRDNAttributeType.serialNumber,
        ConstRDNAttributeType.country, ConstRDNAttributeType.locality,
        ConstRDNAttributeType.state, ConstRDNAttributeType.street,
        ConstRDNAttributeType.organization, ConstRDNAttributeType.organizationalUnit,
        ConstRDNAttributeType.title, ConstRDNAttributeType.businessCategory,
        ConstRDNAttributeType.postalCode, ConstRDNAttributeType.givenName};
    for (long type : types) {
      C509Name name = new C509Name(new C509RdnAttribute(type, "v"));
      // getNameText() and new C509Name(String) are inverse
      Assert.assertEquals("attribute type " + type + " (" + name.getNameText() + ")",
          name, new C509Name(name.getNameText()));
    }
  }

  @Test
  public void emptyName() throws Exception {
    C509Name name = new C509Name("");
    Assert.assertEquals(0, name.size());
    Assert.assertEquals("80", Hex.encode(name.getEncoded()));
    Assert.assertEquals(name, C509Name.parse(Hex.decode("80")));
    Assert.assertEquals("", name.toString());
  }

  @Test
  public void invalidTextRejected() {
    Assert.assertThrows(IllegalArgumentException.class, () -> new C509Name("CN"));
    Assert.assertThrows(IllegalArgumentException.class, () -> new C509Name("XX=a"));
    Assert.assertThrows(IllegalArgumentException.class, () -> new C509Name("O=\"a, b"));
  }

  @Test
  public void invalidEncodingsRejected() {
    // odd number of array elements
    Assert.assertThrows(CodecException.class, () -> C509Name.parse(Hex.decode("8101")));
    // attributeType is not an integer
    Assert.assertThrows(CodecException.class, () -> C509Name.parse(Hex.decode("82616161")));
    // attributeValue is not a SpecialText
    Assert.assertThrows(CodecException.class, () -> C509Name.parse(Hex.decode("820101")));
  }

  @Test
  public void tlsX500Name() throws Exception {
    C509Name name = new C509Name("C=DE, CN=c");
    byte[] tls = name.toTlsX500Name();
    // SEQUENCE { SET { SEQUENCE { OID 1.3.6.1.5.5.7.25.2, OCTET STRING <C509 name> } } }
    Asn1Sequence attr = Asn1Sequence.fromEncoded(tls).getSetAt(0).getSequenceAt(0);
    Assert.assertEquals(new Asn1Oid("1.3.6.1.5.5.7.25.2"), attr.getOidAt(0));
    Assert.assertArrayEquals(name.getEncoded(), attr.getOctetStringAt(1).getOctets());

    Assert.assertEquals(name, C509Name.fromTlsX500Name(tls));

    // another OID
    byte[] otherOid = new Asn1Sequence(new Asn1Set(new Asn1Sequence(new Asn1Oid("2.5.4.3"),
        new Asn1OctetString(name.getEncoded())))).getEncoded();
    Assert.assertThrows(CodecException.class, () -> C509Name.fromTlsX500Name(otherOid));
  }

  @Test
  public void canonicalizedText() {
    // sorted by attribute type, the values of a type in their order
    C509Name name = new C509Name("OU=b, CN=a, OU=c");
    Assert.assertEquals(ConstRDNAttributeType.commonName + "=a,"
        + ConstRDNAttributeType.organizationalUnit + "=b,"
        + ConstRDNAttributeType.organizationalUnit + "=c", name.getCanonicalizedText());
    // independent of the order of the types
    Assert.assertEquals(name.getCanonicalizedText(),
        new C509Name("CN=a, OU=b, OU=c").getCanonicalizedText());
  }

  // ---------------- IssuerAndSerialNumber ----------------

  @Test
  public void issuerAndSerialNumber() throws Exception {
    C509IssuerAndSerialNumber ias = new C509IssuerAndSerialNumber(
        new C509Name("CN=Test"), BigInteger.valueOf(0x0102));
    // [ "Test", h'0102' ]
    Assert.assertEquals("82" + "6454657374" + "420102", Hex.encode(ias.getEncoded()));
    C509IssuerAndSerialNumber decoded = C509IssuerAndSerialNumber.parse(ias.getEncoded());
    Assert.assertEquals(ias, decoded);
    Assert.assertEquals(ias.hashCode(), decoded.hashCode());
    Assert.assertEquals(BigInteger.valueOf(0x0102), decoded.serialNumber());
    Assert.assertNotNull(decoded.toString());

    Assert.assertNotEquals(ias, new C509IssuerAndSerialNumber(
        new C509Name("CN=Test"), BigInteger.ONE));

    // array of 3 elements
    Assert.assertThrows(CodecException.class,
        () -> C509IssuerAndSerialNumber.parse(Hex.decode("83" + "6454657374" + "420102" + "01")));
  }

  // ---------------- helpers ----------------

  private static void assertSpecialText(String text, String expectedHex) throws Exception {
    SpecialText st = SpecialText.ofText(text);
    Assert.assertEquals(text + ": encoding", expectedHex, Hex.encode(st.getEncoded()));
    SpecialText decoded = C509Cbor.parse(Hex.decode(expectedHex), SpecialText::read);
    Assert.assertEquals(text + ": decoded", st, decoded);
    Assert.assertEquals(text + ": hashCode", st.hashCode(), decoded.hashCode());
    Assert.assertEquals(text + ": text", text, decoded.asText());
  }

  private static void assertRejected(String name, String hex) {
    SpecialText decoded;
    try {
      decoded = C509Cbor.parse(Hex.decode(hex), SpecialText::read);
    } catch (CodecException e) {
      return;
    } catch (RuntimeException e) {
      throw new AssertionError(name + ": " + hex + " rejected with " + e
          + " instead of a CodecException", e);
    }
    Assert.fail(name + ": invalid encoding " + hex + " accepted as " + decoded.asText());
  }

}
