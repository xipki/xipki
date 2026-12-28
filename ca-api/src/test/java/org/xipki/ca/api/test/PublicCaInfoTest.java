// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.exception.PkixException;

import java.math.BigInteger;
import java.util.List;

/**
 * Test of the SubjectAltName configured in the extraControl of {@link PublicCaInfo}.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class PublicCaInfoTest {

  @Parameterized.Parameter
  public CertFormat format;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Test
  public void testParse() throws Exception {
    AltNameVariant names = PublicCaInfo.parseSubjectAltName(format,
        control("[uri]https://iaca.example.org/a,b | [rfc822]pki@example.org|"));
    assertEquals(altName("[uri]https://iaca.example.org/a,b", "[rfc822]pki@example.org"),
        names);
    Assert.assertEquals(2, names.size());
  }

  @Test
  public void testAbsent() throws Exception {
    Assert.assertNull(PublicCaInfo.parseSubjectAltName(format, null));
    Assert.assertNull(PublicCaInfo.parseSubjectAltName(format, new ConfPairs("other", "x")));
  }

  @Test
  public void testInvalid() {
    for (String value : new String[]{"", " | ", "[unknown]x"}) {
      Assert.assertThrows("'" + value + "'", PkixException.class,
          () -> PublicCaInfo.parseSubjectAltName(format, control(value)));
    }

    IllegalArgumentException ex = Assert.assertThrows(IllegalArgumentException.class,
        () -> caInfo(null, control("[unknown]x")));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("invalid extraControl SAN"));
  }

  @Test
  public void testPrecedence() throws Exception {
    AltNameVariant certSan = altName("[dns]ca.example.org");

    // without configuration: SubjectAltName of the CA certificate
    assertEquals(certSan, caInfo(certSan, null).subjectAltName());
    Assert.assertNull(caInfo(null, null).subjectAltName());

    // configured value overrides the SubjectAltName of the CA certificate
    AltNameVariant expected = altName("[uri]https://x");
    assertEquals(expected, caInfo(certSan, control("[uri]https://x")).subjectAltName());
    assertEquals(expected, caInfo(null, control("[uri]https://x")).subjectAltName());
  }

  private PublicCaInfo caInfo(AltNameVariant san, ConfPairs extraControl) {
    NameVariant name = NameVariant.of(format, "CN=CA");
    return new PublicCaInfo(name, name, BigInteger.ONE, san, null, null, extraControl);
  }

  private AltNameVariant altName(String... taggedValues) throws PkixException {
    return AltNameVariant.of(format, List.of(taggedValues));
  }

  private static void assertEquals(AltNameVariant expected, AltNameVariant actual) {
    Assert.assertNotNull(actual);
    Assert.assertEquals(expected.hasC509(), actual.hasC509());
    Assert.assertArrayEquals(encode(expected), encode(actual));
  }

  private static byte[] encode(AltNameVariant names) {
    return names.hasC509() ? names.c509().getEncoded() : names.x509().getEncoded();
  }

  private static ConfPairs control(String subjectAltName) {
    // encode and decode to verify that the value survives the ConfPairs escaping
    ConfPairs pairs = new ConfPairs(PublicCaInfo.EXTRA_CONTROL_SAN, subjectAltName);
    return new ConfPairs(pairs.getEncoded());
  }

}
