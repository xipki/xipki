// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.misc.PemEncoder;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateEncodingException;

/**
 * Test of the PEM / base64 / DER detection in {@link CertUtil#toRawEncoded(byte[])} and the
 * certificate parsers with short and malformed input.
 *
 * @author Lijun Liao (xipki)
 */
public class PemParsingTest {

  private static byte[] der;

  @BeforeClass
  public static void init() throws Exception {
    try (InputStream in = PemParsingTest.class.getResourceAsStream("/keycerts/tls-c1.crt")) {
      der = in.readAllBytes();
    }
  }

  /** PEM with the label "C509 CERTIFICATE" is parsed like "CERTIFICATE". */
  @Test
  public void c509PemIsParsed() throws Exception {
    byte[] c509 = KeyUtil.generateC509KeyPair3(KeySpec.P256,
            new KeystoreGenerationParameters("pwd".toCharArray()))
        .keystoreObject().getC509Certificate("main").getEncoded();
    byte[] pem = PemEncoder.encode(c509, PemEncoder.PemLabel.C509_CERTIFICATE);

    Assert.assertArrayEquals(c509, CertUtil.parseCert(pem).c509().getEncoded());
    Assert.assertArrayEquals(c509, C509Util.parseCert(pem).getEncoded());
    Assert.assertArrayEquals(c509, CertUtil.parseCerts(new ByteArrayInputStream(pem)).get(0)
        .c509().getEncoded());
  }

  /** The PEM label of an encoded certificate is the one of its format. */
  @Test
  public void toPemCertUsesTheLabelOfTheFormat() throws Exception {
    String pem = CertUtil.toPemCert(CertUtil.parseCert(der));
    Assert.assertTrue(pem, pem.startsWith("-----BEGIN CERTIFICATE-----"));
    Assert.assertArrayEquals(der, X509Util.parseCert(ascii(pem)).getEncoded());

    C509Cert c509 = new C509Cert(KeyUtil.generateC509KeyPair3(KeySpec.P256,
            new KeystoreGenerationParameters("pwd".toCharArray()))
        .keystoreObject().getC509Certificate("main"));
    pem = C509Util.toPemCert(c509);
    Assert.assertTrue(pem, pem.startsWith("-----BEGIN C509 CERTIFICATE-----"));
    Assert.assertEquals(c509, C509Util.parseCert(ascii(pem)));
  }

  @Test
  public void derIsUnchanged() {
    Assert.assertArrayEquals(der, CertUtil.toRawEncoded(der));
  }

  @Test
  public void pemIsDecoded() {
    Assert.assertArrayEquals(der, CertUtil.toRawEncoded(pem("\n")));
    Assert.assertArrayEquals(der, CertUtil.toRawEncoded(pem("\r\n")));
  }

  @Test
  public void base64IsDecoded() {
    Assert.assertArrayEquals(der, CertUtil.toRawEncoded(ascii(Base64.encodeToString(der))));
  }

  @Test
  public void shortInputIsUnchanged() {
    for (String s : new String[]{"", "A", "-----BEG", "AAAA", "-----BEGIN"}) {
      byte[] bytes = ascii(s);
      Assert.assertArrayEquals(s, bytes, CertUtil.toRawEncoded(bytes));
    }
  }

  @Test
  public void malformedPemIsUnchanged() {
    String body = Base64.encodeToString(der);
    String[] inputs = {
        // no separator after BEGIN
        "-----BEGIN CERTIFICATE without separator",
        // header ends with the end of the input
        "-----BEGIN CERTIFICATE-----",
        // no END line
        "-----BEGIN CERTIFICATE-----\n" + body + "\n",
        // END line before the base64 start
        "-----BEGIN -----END CERTIFICATE-----\n" + body,
        // invalid base64 content
        "-----BEGIN CERTIFICATE-----\n!!!!" + body + "\n-----END CERTIFICATE-----\n",
        // only the first 10 chars are valid base64
        "AAAAAAAAAA!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"};
    for (String s : inputs) {
      byte[] bytes = ascii(s);
      Assert.assertArrayEquals(s, bytes, CertUtil.toRawEncoded(bytes));
    }
  }

  @Test
  public void parseCertRejectsInvalidInput() throws Exception {
    Assert.assertEquals(X509Util.parseCert(der), X509Util.parseCert(pem("\n")));

    String[] inputs = {"", "A", "-----BEG", "AAAA", "-----BEGIN",
        "-----BEGIN CERTIFICATE-----", "AAAAAAAAAA!!!!!!!!!!!!!!!!!!!!!!!!!"};
    for (String s : inputs) {
      byte[] bytes = ascii(s);
      Assert.assertThrows("X509: '" + s + "'", CertificateEncodingException.class,
          () -> X509Util.parseCert(bytes));
      Assert.assertThrows("C509: '" + s + "'", CertificateEncodingException.class,
          () -> C509Util.parseCert(bytes));
    }
  }

  private static byte[] pem(String lineEnd) {
    String body = Base64.encodeToString(der, true).replace("\r\n", "\n").replace("\n", lineEnd);
    return ascii("-----BEGIN CERTIFICATE-----" + lineEnd + body + lineEnd
        + "-----END CERTIFICATE-----" + lineEnd);
  }

  private static byte[] ascii(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }

}
