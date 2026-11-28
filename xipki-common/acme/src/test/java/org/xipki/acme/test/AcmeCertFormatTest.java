// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.acme.AcmeCertFormat;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.pkix.cert.CertFormat;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The format-specific behaviour of the ACME gateway: X.509 for xipki, C509 for xipki-c509.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeCertFormatTest {

  private static final AcmeCertFormat X509 = AcmeCertFormat.of(CertFormat.X509);

  private static final AcmeCertFormat C509 = AcmeCertFormat.of(CertFormat.C509);

  @Test
  public void acceptedServerCertificates() {
    // tls-alpn-01: xipki accepts only X.509, xipki-c509 C509 and X.509
    Assert.assertFalse(X509.acceptsC509ServerCertificate());
    Assert.assertTrue(C509.acceptsC509ServerCertificate());
  }

  @Test
  public void checkCertFormat() {
    // absent: X.509
    Assert.assertNull(X509.checkCertFormat(Map.of(), "db"));
    Assert.assertNull(X509.checkCertFormat(Map.of("CERTFORMAT", "X509"), "db"));
    Assert.assertNull(C509.checkCertFormat(Map.of("CERTFORMAT", "C509"), "db"));

    assertContains(X509.checkCertFormat(Map.of("CERTFORMAT", "C509"), "db"),
        "db has the certificate format C509");
    assertContains(C509.checkCertFormat(Map.of(), "db"), "db has the certificate format X509");
    assertContains(C509.checkCertFormat(Map.of("CERTFORMAT", "X509"), "db"),
        "db has the certificate format X509");

    for (String invalid : new String[]{"c509", "x509", "", "X.509"}) {
      assertContains(X509.checkCertFormat(Map.of("CERTFORMAT", invalid), "db"),
          "invalid CERTFORMAT '" + invalid + "'");
      assertContains(C509.checkCertFormat(Map.of("CERTFORMAT", invalid), "db"),
          "invalid CERTFORMAT '" + invalid + "'");
    }
  }

  @Test
  public void keyTypes() throws Exception {
    // X.509: OIDs, unchanged
    Assert.assertEquals(Set.of("1.2.840.10045.2.1"),
        X509.parseKeyTypes(List.of("1.2.840.10045.2.1"), "tls"));
    Assert.assertEquals(Set.of(), X509.parseKeyTypes(null, "tls"));

    // C509: names and codes, as codes
    Set<String> c509Types = C509.parseKeyTypes(List.of("ec_secp256r1"), "tls");
    Assert.assertEquals(1, c509Types.size());
    Assert.assertEquals(c509Types, C509.parseKeyTypes(List.of("ec-secp256r1"), "tls"));
    Assert.assertEquals(c509Types,
        C509.parseKeyTypes(List.of(c509Types.iterator().next()), "tls"));

    Assert.assertThrows(InvalidConfException.class,
        () -> C509.parseKeyTypes(List.of("1.2.840.10045.2.1"), "tls"));
    Assert.assertThrows(InvalidConfException.class, () -> C509.parseKeyTypes(List.of(), "tls"));
  }

  private static void assertContains(String text, String expected) {
    Assert.assertNotNull("expected '" + expected + "'", text);
    Assert.assertTrue("expected '" + expected + "' in " + text, text.contains(expected));
  }

}
