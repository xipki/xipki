// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

/**
 * Rebuilding the TBSCertificate from a TBSCertificateLogEntry and the public key.
 *
 * @author Lijun Liao (xipki)
 */
public class TbsCertificateLogEntryTest {

  @Test
  public void otherKeyOfTheSameAlgorithmIsRejected() throws Exception {
    X509TBSCertificate tbs = tbs("cert-ca-ec.der");
    TBSCertificateLogEntry entry = TBSCertificateLogEntry.of(tbs);
    SubjectPublicKeyInfo other = tbs("cert-ee-ec-sha384.der").getSubjectPublicKeyInfo();
    Assert.assertEquals(tbs.getSubjectPublicKeyInfo().getAlgorithm(), other.getAlgorithm());

    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> entry.toTbsCertificate(tbs.getSerialNumber(), tbs.getSignature(), other));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("subjectPublicKeyInfoHash"));
  }

  private static X509TBSCertificate tbs(String name) throws Exception {
    return X509Certificate.fromEncoded(Asn1VectorsTest.read(name)).getTBSCertificate();
  }

}
