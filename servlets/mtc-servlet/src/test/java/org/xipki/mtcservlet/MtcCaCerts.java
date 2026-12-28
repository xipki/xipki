// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet;

import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.sign.UnsignedSigner;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Certificates of Merkle Tree CAs for the tests.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcCaCerts {

  private MtcCaCerts() {
  }

  /**
   * Writes the certificate of the CA with an ML-DSA-44 key to the file.
   */
  public static void write(Path file, TrustAnchorId caId, PublicKey publicKey) throws Exception {
    Instant now = Instant.now();
    byte[] cert = new X509Certificate.V3CertBuilder(BigInteger.ONE, now,
        now.plus(1, ChronoUnit.DAYS), caId.toX500Name(),
        SubjectPublicKeyInfo.fromEncoded(publicKey.getEncoded()))
        .addExtension(Extension.ofMtcCertificationAuthority(new MTCCertificationAuthority(
            SignAlgo.MLDSA44.algorithmIdentifier(), MTCCertificationAuthority.MTC_MIN_SERIAL,
            MTCCertificationAuthority.MTC_MAX_SERIAL)))
        .build(UnsignedSigner.INSTANCE.contentSigner()).getEncoded();
    Files.createDirectories(file.getParent());
    Files.write(file, cert);
  }

}
