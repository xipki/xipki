// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.ext.C509KeyUsage;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.codec.c509.SignatureValue;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.codec.crypto.ContentVerifierFactory;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.util.KeyUtil;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Helpers for the C509 variants of the tests.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509TestUtil {

  private C509TestUtil() {
  }

  /**
   * C509 signatures of the signer, atomic and streaming, are accepted by the verifier. A signer
   * whose algorithm has no C509 identifier must refuse to create a C509 signature.
   */
  public static void assertSignAndVerify(
      SignAlgo algo, ContentSigner signer, ContentVerifierFactory cvp, byte[] data)
      throws Exception {
    Integer algId = algo.c509AlgorithmIdentifier();
    if (algId == null) {
      Assert.assertThrows(algo + ": not C509 capable", Exception.class,
          () -> signer.atomicC509Sign(data));
      return;
    }

    Assert.assertEquals(algo + ": C509 algorithm", algId.intValue(), signer.c509Algorithm());
    SignatureValue signature = signer.atomicC509Sign(data);
    Assert.assertTrue(algo + ": atomic C509 signature",
        cvp.getForC509(algId).atomicC509Verify(data, signature));

    byte[] otherData = data.clone();
    otherData[0] ^= 1;
    Assert.assertFalse(algo + ": C509 signature over other data",
        cvp.getForC509(algId).atomicC509Verify(otherData, signature));

    // twice to check that the state is reset
    for (int i = 0; i < 2; i++) {
      signer.getOutputStream().write(data);
      Assert.assertTrue(algo + ": streaming C509 signature " + i,
          cvp.getForC509(algId).atomicC509Verify(data, signer.getC509Signature()));
    }
  }

  /** A self-signed C509 certificate with key usage cRLSign and the subject key identifier. */
  public static C509Certificate selfSigned(String subject, KeyPair keyPair) throws Exception {
    return newCert(subject, keyPair.getPublic(), keyPair);
  }

  /** A C509 certificate (issuer = subject) of the public key, signed with the given key. */
  public static C509Certificate newCert(String subject, PublicKey publicKey, KeyPair signerKey)
      throws Exception {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return C509CertificateBuilder.of(new C509Name(subject),
            KeyUtil.createC509SubjectPublicKeyInfo(publicKey))
        .serialNumber(BigInteger.valueOf(System.nanoTime()))
        .validity(now.minusSeconds(60), now.plus(1, ChronoUnit.DAYS))
        .autoSubjectKeyId(true)
        .extension(ConstExtensionId.keyUsage, true, C509KeyUsage.of(C509KeyUsage.CRL_SIGN))
        .build(KeyUtil.getSigner(signerKey.getPrivate(), signerKey.getPublic()).contentSigner());
  }

}
