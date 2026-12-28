// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.c509.ext.C509MtcCertificationAuthority;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;

/**
 * The parameters of a Merkle Tree CA in its certificate, X.509 or C509: the CA ID, the key and
 * the signature algorithm of the CA cosigner, and the range of the serial numbers.
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcCaCert {

  private final TrustAnchorId caId;

  private final PublicKey publicKey;

  private final AlgorithmIdentifier sigAlg;

  private final BigInteger minSerial;

  private final BigInteger maxSerial;

  private final boolean critical;

  private MtcCaCert(TrustAnchorId caId, PublicKey publicKey, AlgorithmIdentifier sigAlg,
                    BigInteger minSerial, BigInteger maxSerial, boolean critical) {
    this.caId = caId;
    this.publicKey = publicKey;
    this.sigAlg = sigAlg;
    this.minSerial = minSerial;
    this.maxSerial = maxSerial;
    this.critical = critical;
  }

  /**
   * Reads the parameters from the certificate of the CA.
   * @param caCert the certificate of the CA.
   * @return the parameters.
   * @throws CodecException if it is not the certificate of a Merkle Tree CA.
   */
  public static MtcCaCert of(CertVariant caCert) throws CodecException {
    TrustAnchorId caId = caIdOf(caCert.subject());
    if (caId == null) {
      throw new CodecException("subject is not a trust anchor ID");
    }

    ExtensionVariant extn = caCert.getExtension(ExtensionID.mtcCertificationAuthority_SHA256);
    if (extn == null) {
      throw new CodecException("no extension MTCCertificationAuthority");
    }

    if (extn.hasX509()) {
      MTCCertificationAuthority value = extn.x509().getMtcCertificationAuthority();
      return new MtcCaCert(caId, caCert.publicKey(), value.getSigAlg(), value.minSerial(),
          value.maxSerial(), extn.x509().isCritical());
    }

    C509MtcCertificationAuthority value = (C509MtcCertificationAuthority) extn.c509().value();
    AlgorithmIdentifier sigAlg;
    try {
      sigAlg = SignAlgo.ofC509AlgorithmIdentifier(value.sigAlg()).algorithmIdentifier();
    } catch (NoSuchAlgorithmException ex) {
      throw new CodecException("unknown sigAlg in MTCCertificationAuthority", ex);
    }
    return new MtcCaCert(caId, caCert.publicKey(), sigAlg, value.minSerial(),
        value.maxSerial(), extn.c509().isCritical());
  }

  /**
   * Extracts the trust anchor ID from a name.
   * @param name the name.
   * @return the trust anchor ID, {@code null} if the name is not a trust anchor ID.
   * @throws CodecException if the attribute value is invalid.
   */
  public static TrustAnchorId caIdOf(NameVariant name) throws CodecException {
    return name.hasC509() ? TrustAnchorId.fromC509Name(name.c509())
        : TrustAnchorId.fromX500Name(name.x509());
  }

  public TrustAnchorId caId() {
    return caId;
  }

  public PublicKey publicKey() {
    return publicKey;
  }

  /** Returns the signature algorithm of the CA cosigner. */
  public AlgorithmIdentifier sigAlg() {
    return sigAlg;
  }

  public BigInteger minSerial() {
    return minSerial;
  }

  public BigInteger maxSerial() {
    return maxSerial;
  }

  /** Returns whether the extension MTCCertificationAuthority is critical. */
  public boolean isCritical() {
    return critical;
  }

  /**
   * Returns the CA as cosigner of the checkpoints of its logs.
   */
  public TlogWitness.CosignerKey cosignerKey() throws CodecException {
    return new TlogWitness.CosignerKey(caId, publicKey, sigAlg);
  }

  /**
   * Returns a new verifier which trusts the CA cosigner.
   */
  public MtcVerifier newVerifier() {
    return new MtcVerifier(caId, minSerial, maxSerial)
        .addCosigner(caId, new MtcVerifier.Cosigner(publicKey, sigAlg));
  }

}
