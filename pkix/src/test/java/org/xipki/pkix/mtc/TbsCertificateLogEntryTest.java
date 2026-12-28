// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.io.InputStream;
import java.util.Collections;

/**
 * Rebuilding the TBSCertificate from a TBSCertificateLogEntry and the public key.
 *
 * @author Lijun Liao (xipki)
 */
public class TbsCertificateLogEntryTest {

  @Test
  public void rebuildWithTheRightKey() throws Exception {
    for (String name : new String[] {"cert-ca-ec.der", "cert-ee-rsa.der", "cert-ee-ed25519.der"}) {
      X509TBSCertificate tbs = tbs(name);
      TBSCertificateLogEntry entry = viaLogEntry(TBSCertificateLogEntry.of(tbs));

      X509TBSCertificate rebuilt = entry.toTbsCertificate(tbs.getSerialNumber(),
          tbs.getSignature(), tbs.getSubjectPublicKeyInfo());
      Assert.assertArrayEquals(name, tbs.getEncoded(Asn1Encoding.DER),
          rebuilt.getEncoded(Asn1Encoding.DER));
    }
  }

  @Test
  public void keyOfAnotherAlgorithmIsRejected() throws Exception {
    X509TBSCertificate tbs = tbs("cert-ca-ec.der");
    SubjectPublicKeyInfo rsa = tbs("cert-ee-rsa.der").getSubjectPublicKeyInfo();
    Assert.assertThrows(CodecException.class, () -> TBSCertificateLogEntry.of(tbs)
        .toTbsCertificate(tbs.getSerialNumber(), tbs.getSignature(), rsa));
  }

  @Test
  public void algorithmMustMatchEvenIfTheHashMatches() throws Exception {
    X509TBSCertificate tbs = tbs("cert-ca-ec.der");
    SubjectPublicKeyInfo spki = tbs.getSubjectPublicKeyInfo();
    SubjectPublicKeyInfo rsa = tbs("cert-ee-rsa.der").getSubjectPublicKeyInfo();

    // entry with the hash of the EC key, but the algorithm of the RSA key
    TBSCertificateLogEntry entry = new TBSCertificateLogEntry(tbs.getIssuer(),
        tbs.getValidity(), tbs.getSubject(), rsa.getAlgorithm(),
        new Asn1OctetString(TBSCertificateLogEntry.sha256(spki.getEncoded(Asn1Encoding.DER))),
        tbs.getExtensions());

    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> entry.toTbsCertificate(tbs.getSerialNumber(), tbs.getSignature(), spki));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("subjectPublicKeyAlgorithm"));
  }

  private static X509TBSCertificate tbs(String name) throws Exception {
    try (InputStream is = TbsCertificateLogEntryTest.class.getResourceAsStream("/certs/" + name)) {
      Assert.assertNotNull("resource not found: " + name, is);
      return X509Certificate.fromEncoded(is.readAllBytes()).getTBSCertificate();
    }
  }

  /**
   * Encodes the entry as MTCLogEntry and parses it again, as the reconciliation does.
   */
  private static TBSCertificateLogEntry viaLogEntry(TBSCertificateLogEntry entry)
      throws Exception {
    MtcLogEntry logEntry = MtcLogEntry.decode(
        MtcLogEntry.ofTbsCertEntry(Collections.emptyList(), entry).encoded());
    return TBSCertificateLogEntry.fromContentOctets(logEntry.tbsCertEntryData());
  }

}
