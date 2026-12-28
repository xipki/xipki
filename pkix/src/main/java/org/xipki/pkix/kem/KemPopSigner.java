// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.kem;

import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.XiSecurityException;

import java.security.SignatureException;
import java.util.Arrays;

/**
 * The "signer" of a certification request with the KEM proof of possession
 * (draft-ietf-ace-coap-est-oscore, draft-liao-ace-est-c509): computes the MAC with the shared
 * secret K over MAC_Data, whose Extra_P is the data to sign, i.e. the DER-encoded
 * CertificationRequestInfo or the CBOR-encoded TBSCertificationRequest.
 *
 * @author Lijun Liao (xipki)
 */
public class KemPopSigner implements AtomicContentSigner {

  private final SignAlgo macAlgorithm;

  private final byte[] keyId;

  private final byte[] serverId;

  private final byte[] nonce;

  private final byte[] encapsulation;

  private final byte[] secret;

  /**
   * Constructor.
   * @param macAlgorithm the HMAC algorithm.
   * @param keyId the keyId of the KEM challenge.
   * @param serverId the serverId of the KEM challenge.
   * @param nonce the PoP nonce of the certification request.
   * @param encapsulation the encapsulation c of the KEM challenge.
   * @param secret the shared secret K; it is copied, {@link #destroy()} zeroes the copy.
   */
  public KemPopSigner(SignAlgo macAlgorithm, byte[] keyId, byte[] serverId, byte[] nonce,
                      byte[] encapsulation, byte[] secret) {
    this.macAlgorithm = Args.notNull(macAlgorithm, "macAlgorithm");
    if (!macAlgorithm.isHmac()) {
      throw new IllegalArgumentException("not an HMAC algorithm: " + macAlgorithm);
    }
    this.keyId = Args.notNull(keyId, "keyId");
    this.serverId = Args.notNull(serverId, "serverId");
    this.nonce = Args.notNull(nonce, "nonce");
    this.encapsulation = Args.notNull(encapsulation, "encapsulation");
    this.secret = Args.notNull(secret, "secret").clone();
  }

  @Override
  public AlgorithmIdentifier x509Algorithm() {
    return macAlgorithm.algorithmIdentifier();
  }

  @Override
  public byte[] atomicX509Sign(byte[] dataToSign) throws SignatureException {
    try {
      return KemPop.mac(macAlgorithm, secret,
          KemPop.macData(keyId, serverId, nonce, encapsulation, dataToSign));
    } catch (XiSecurityException ex) {
      throw new SignatureException(ex.getMessage(), ex);
    }
  }

  @Override
  public int c509Algorithm() {
    Integer alg = macAlgorithm.c509AlgorithmIdentifier();
    if (alg == null) {
      throw new IllegalStateException("no C509 algorithm for " + macAlgorithm);
    }
    return alg;
  }

  /** Zeroes the shared secret K. */
  public void destroy() {
    Arrays.fill(secret, (byte) 0);
  }

}
