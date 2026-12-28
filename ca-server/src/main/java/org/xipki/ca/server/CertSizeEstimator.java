// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.SignatureValue;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.KeySpec;

/**
 * Upper bounds of signature sizes, for the check of the maximal certificate size before a
 * certificate is signed.
 *
 * @author Lijun Liao (xipki)
 */
public final class CertSizeEstimator {

  private CertSizeEstimator() {
  }

  /**
   * Returns an upper bound of the size of the signatures of a key.
   * @param keySpec the key specification.
   * @return the upper bound, 0 if unknown.
   */
  public static int maxSignatureSize(KeySpec keySpec) {
    if (keySpec == null) {
      return 0;
    }

    if (keySpec.isCompositeMLDSA()) {
      // ML-DSA signature || traditional signature
      int pqc = maxSignatureSize(keySpec.compositePqcVariant());
      int trad = maxSignatureSize(keySpec.compositeTradVariant());
      return pqc == 0 || trad == 0 ? 0 : pqc + trad;
    }

    switch (keySpec) {
      case MLDSA44:
        return 2420;
      case MLDSA65:
        return 3309;
      case MLDSA87:
        return 4627;
      case ED25519:
        return 64;
      case ED448:
        return 114;
      default:
        break;
    }

    if (keySpec.isRSA()) {
      Integer bits = keySpec.RSAKeyBitSize();
      return bits == null ? 0 : (bits + 7) / 8;
    }

    if (keySpec.isWeierstrassEC()) {
      // ECDSA / SM2: SEQUENCE { INTEGER r, INTEGER s }, each at most fieldSize + 1 bytes
      Integer f = keySpec.ecCurveFieldByteSize();
      if (f == null) {
        return 0;
      }
      int content = 2 * (f + 3);
      return content + (content < 128 ? 2 : 3);
    }

    return 0;
  }

  /**
   * Returns an upper bound of the size of the signatures of a key in C509 certificates: as
   * {@link #maxSignatureSize(KeySpec)}, but ECDSA and SM2 signatures are the fixed-length
   * concatenation r || s.
   * @param keySpec the key specification.
   * @return the upper bound, 0 if unknown.
   */
  public static int maxC509SignatureSize(KeySpec keySpec) {
    if (keySpec != null && keySpec.isWeierstrassEC()) {
      Integer f = keySpec.ecCurveFieldByteSize();
      return f == null ? 0 : 2 * f;
    }
    return maxSignatureSize(keySpec);
  }

  /**
   * Returns a signer which signs nothing: it has the algorithm identifiers of the given signer
   * and returns a zero-filled signature of the given size. A certificate built with it is at
   * least as large as the certificate built with the given signer, if the size is an upper bound
   * of the signatures of the given signer.
   * @param signer the real signer.
   * @param signatureSize the size of the X.509 signature.
   * @param c509SignatureSize the size of the C509 signature.
   * @return the signer.
   */
  public static AtomicContentSigner sizingSigner(AtomicContentSigner signer, int signatureSize,
                                                 int c509SignatureSize) {
    Args.notNull(signer, "signer");
    Args.positive(signatureSize, "signatureSize");
    Args.positive(c509SignatureSize, "c509SignatureSize");
    return new AtomicContentSigner() {
      @Override
      public AlgorithmIdentifier x509Algorithm() {
        return signer.x509Algorithm();
      }

      @Override
      public byte[] atomicX509Sign(byte[] dataToSign) {
        return new byte[signatureSize];
      }

      @Override
      public int c509Algorithm() {
        return signer.c509Algorithm();
      }

      @Override
      public SignatureValue atomicC509Sign(byte[] dataToSign) {
        return new BytesSignatureValue(new byte[c509SignatureSize]);
      }
    };
  }

}
