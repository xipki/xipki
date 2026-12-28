// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.sign;

import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.ocsp.C509CertChainVariant;
import org.xipki.codec.c509.SignatureValue;

import java.security.SignatureException;

/**
 * Produces C509 signature values.
 *
 * @author Lijun Liao (xipki)
 */
public interface C509ExtendedSigner {

  byte[] certHash(int c509HashAlg);

  /** The C509 signature algorithm identifier. */
  int c509Algorithm();

  SignatureValue c509Sign(byte[] tbs) throws SignatureException;

  /**
   * The C509 certificate chain of the signer, signer certificate first; null if unknown, or if
   * the signer has X.509 certificates, see {@link #certChain()}.
   */
  default CoseC509 certificates() {
    return null;
  }

  default CoseC509 requireCertificates() {
    CoseC509 certs = certificates();
    if (certs == null) {
      throw new IllegalStateException("the signer has no certificates");
    }
    return certs;
  }

  default C509Certificate requireCertificate() {
    return requireCertificates().first();
  }

  /**
   * The X.509 or C509 certificate chain of the signer, signer certificate first; null if
   * unknown. An X.509 chain does not contain the self-signed root, except as the signer
   * certificate itself.
   */
  default C509CertChainVariant certChain() {
    CoseC509 certs = certificates();
    return certs == null ? null : C509CertChainVariant.ofC509(certs);
  }

  default C509CertChainVariant requireCertChain() {
    C509CertChainVariant certs = certChain();
    if (certs == null) {
      throw new IllegalStateException("the signer has no certificates");
    }
    return certs;
  }

  default boolean isHealthy() {
    return true;
  }

}
