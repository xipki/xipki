// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.security.exception.BadInputException;
import org.xipki.util.conf.ConfPairs;

import java.math.BigInteger;

/**
 * Test of the SubjectAltName configured in the extraControl of {@link PublicCaInfo}.
 *
 * @author Lijun Liao (xipki)
 */
public class PublicCaInfoTest {

  private static final X500Name NAME = new X500Name("CN=CA");

  private static final GeneralNames SAN =
      new GeneralNames(new GeneralName(GeneralName.dNSName, "ca.example.org"));

  @Test
  public void testParse() throws Exception {
    GeneralNames names = PublicCaInfo.parseSubjectAltName(
        control("[uri]https://iaca.example.org/a,b | [rfc822]pki@example.org|"));
    GeneralName[] arr = names.getNames();
    Assert.assertEquals(2, arr.length);
    Assert.assertEquals(new GeneralName(GeneralName.uniformResourceIdentifier,
        "https://iaca.example.org/a,b"), arr[0]);
    Assert.assertEquals(new GeneralName(GeneralName.rfc822Name, "pki@example.org"), arr[1]);
  }

  @Test
  public void testAbsent() throws Exception {
    Assert.assertNull(PublicCaInfo.parseSubjectAltName(null));
    Assert.assertNull(PublicCaInfo.parseSubjectAltName(new ConfPairs("other", "x")));
  }

  @Test
  public void testInvalid() {
    for (String value : new String[]{"", " | ", "[unknown]x"}) {
      try {
        PublicCaInfo.parseSubjectAltName(control(value));
        Assert.fail("BadInputException expected for '" + value + "'");
      } catch (BadInputException ex) {
        // expected
      }
    }
  }

  @Test
  public void testPrecedence() {
    // without configuration: SubjectAltName of the CA certificate
    Assert.assertEquals(SAN, caInfo(SAN, null).subjectAltName());
    Assert.assertNull(caInfo(null, null).subjectAltName());

    // configured value overrides the SubjectAltName of the CA certificate
    GeneralNames expected =
        new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, "https://x"));
    Assert.assertEquals(expected, caInfo(SAN, control("[uri]https://x")).subjectAltName());
    Assert.assertEquals(expected, caInfo(null, control("[uri]https://x")).subjectAltName());
  }

  private static PublicCaInfo caInfo(GeneralNames san, ConfPairs extraControl) {
    return new PublicCaInfo(NAME, NAME, BigInteger.ONE, san, null, null, extraControl);
  }

  private static ConfPairs control(String subjectAltName) {
    // encode and decode to verify that the value survives the ConfPairs escaping
    ConfPairs pairs = new ConfPairs(PublicCaInfo.EXTRA_CONTROL_SAN, subjectAltName);
    return new ConfPairs(pairs.getEncoded());
  }

}
