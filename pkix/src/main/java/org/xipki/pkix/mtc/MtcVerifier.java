// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.c509.SignatureValue;
import org.xipki.codec.crypto.ContentVerifier;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.MtcOIDs;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.util.KeyUtil;

import java.math.BigInteger;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * Verifies MTC certificates (draft-ietf-plants-merkle-tree-certs, section 7.2).
 * <p>
 * Checks done elsewhere (validity period, name constraints, revocation by CRL/OCSP, etc.)
 * are not part of this class.
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcVerifier {

  public static final BigInteger MTC_MIN_SERIAL = BigInteger.ONE.shiftLeft(48);

  public static final BigInteger MTC_MAX_SERIAL =
      BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

  private static final long INDEX_MASK = (1L << 48) - 1;

  /**
   * Thrown if an MTC certificate is not valid.
   */
  public static class MtcVerificationException extends Exception {

    public MtcVerificationException(String message) {
      super(message);
    }

  }

  /**
   * Public key and signature algorithm of a cosigner.
   */
  public static final class Cosigner {

    private final PublicKey publicKey;

    private final AlgorithmIdentifier sigAlg;

    public Cosigner(PublicKey publicKey, AlgorithmIdentifier sigAlg) {
      this.publicKey = Args.notNull(publicKey, "publicKey");
      this.sigAlg = Args.notNull(sigAlg, "sigAlg");
    }

  }

  /**
   * Information extracted from a verified certificate.
   */
  public static final class Info {

    private final int logNumber;

    private final long index;

    private final MtcProof proof;

    private final byte[] entryHash;

    private Info(int logNumber, long index, MtcProof proof, byte[] entryHash) {
      this.logNumber = logNumber;
      this.index = index;
      this.proof = proof;
      this.entryHash = entryHash;
    }

    public int logNumber() {
      return logNumber;
    }

    public long index() {
      return index;
    }

    public MtcProof proof() {
      return proof;
    }

    public byte[] entryHash() {
      return entryHash.clone();
    }

  }

  private final TrustAnchorId caId;

  private final BigInteger minSerial;

  private final BigInteger maxSerial;

  private final Map<String, byte[]> trustedSubtrees = new HashMap<>();

  private final Map<TrustAnchorId, Cosigner> cosigners = new HashMap<>();

  private int requiredCosignatures = 1;

  public MtcVerifier(TrustAnchorId caId, BigInteger minSerial, BigInteger maxSerial) {
    this.caId = Args.notNull(caId, "caId");
    this.minSerial = minSerial == null ? MTC_MIN_SERIAL : minSerial;
    this.maxSerial = maxSerial == null ? MTC_MAX_SERIAL : maxSerial;
  }

  public MtcVerifier addTrustedSubtree(int logNumber, long start, long end, byte[] hash) {
    trustedSubtrees.put(subtreeKey(logNumber, start, end), hash.clone());
    return this;
  }

  public MtcVerifier addCosigner(TrustAnchorId cosignerId, Cosigner cosigner) {
    cosigners.put(Args.notNull(cosignerId, "cosignerId"), Args.notNull(cosigner, "cosigner"));
    return this;
  }

  public MtcVerifier setRequiredCosignatures(int requiredCosignatures) {
    this.requiredCosignatures = requiredCosignatures;
    return this;
  }

  private static String subtreeKey(int logNumber, long start, long end) {
    return logNumber + ":" + start + ":" + end;
  }

  public static boolean isMtcCertificate(X509Certificate cert) {
    return MtcOIDs.id_alg_mtcProof.equals(cert.getSignatureAlgorithm().getAlgorithm());
  }

  /**
   * Builds the MTCLogEntry of a certificate.
   * @param tbs the TBSCertificate.
   * @param proof the proof (for the extensions).
   * @return the log entry.
   */
  public static MtcLogEntry logEntry(X509TBSCertificate tbs, MtcProof proof) {
    return MtcLogEntry.ofTbsCertEntry(proof.extensions(), TBSCertificateLogEntry.of(tbs));
  }

  /**
   * Builds the MTCLogEntry of a native C509 certificate from its bytes as received.
   * @param encodedCert the encoded certificate.
   * @param proof the proof (for the extensions).
   * @return the log entry.
   * @throws CodecException if no entry can be built from the certificate.
   */
  public static MtcLogEntry c509LogEntry(byte[] encodedCert, MtcProof proof)
      throws CodecException {
    return MtcLogEntry.ofC509TbsCertEntry(proof.extensions(),
        C509TBSCertificateLogEntry.ofCertificate(encodedCert).getEncoded());
  }

  public static boolean isMtcCertificate(C509Certificate cert) {
    return cert.type() == C509TBSCertificate.TYPE_NATIVE
        && cert.body().signatureAlgorithm() == ConstSignatureAlgorithm.mtcProof;
  }

  public static boolean isMtcCertificate(CertVariant cert) {
    return cert.hasC509() ? isMtcCertificate(cert.c509().getCert())
        : isMtcCertificate(cert.x509().getCert());
  }

  /**
   * Returns the encoded MTCProof of a C509 Merkle Tree Certificate.
   * @param cert the certificate.
   * @return the encoded MTCProof.
   * @throws CodecException if the signature value is not a byte string.
   */
  public static byte[] proofBytes(C509Certificate cert) throws CodecException {
    SignatureValue value = cert.signature();
    if (!(value instanceof BytesSignatureValue)) {
      throw new CodecException("issuerSignatureValue is not a byte string");
    }
    return ((BytesSignatureValue) value).value();
  }

  public Info verify(CertVariant cert) throws MtcVerificationException {
    return cert.hasC509() ? verify(cert.c509()) : verify(cert.x509().getCert());
  }

  /**
   * Verifies a native C509 Merkle Tree Certificate (draft-liao-cose-c509-additions).
   * @param cert the certificate.
   * @return information of the certificate.
   * @throws MtcVerificationException if the certificate is not valid.
   */
  public Info verify(C509Cert cert) throws MtcVerificationException {
    C509Certificate c509 = cert.getCert();

    // 1. certificate type and signature algorithm
    if (!isMtcCertificate(c509)) {
      throw new MtcVerificationException(
          "certificate type is not 2 or signature algorithm is not id-alg-mtcProof");
    }

    // issuer is the CA ID
    try {
      checkIssuer(TrustAnchorId.fromC509Name(c509.issuer()));
    } catch (CodecException e) {
      throw new MtcVerificationException("invalid issuer: " + e.getMessage());
    }

    // 2. decode the MTCProof
    MtcProof proof;
    try {
      proof = MtcProof.decode(proofBytes(c509));
    } catch (CodecException | IllegalArgumentException e) {
      throw new MtcVerificationException("invalid MTCProof: " + e.getMessage());
    }

    // 7. + 8. log entry, from the bytes as received
    return verify(c509.serialNumber(), proof, () -> c509LogEntry(cert.getEncoded(), proof));
  }

  @FunctionalInterface
  private interface EntryBuilder {
    MtcLogEntry build() throws CodecException;
  }

  private void checkIssuer(TrustAnchorId issuerId) throws MtcVerificationException {
    if (!caId.equals(issuerId)) {
      throw new MtcVerificationException("issuer is not the CA ID " + caId);
    }
  }

  public Info verify(X509Certificate cert) throws MtcVerificationException {
    X509TBSCertificate tbs = cert.getTBSCertificate();

    // 1. signature algorithm
    AlgorithmIdentifier sigAlg = cert.getSignatureAlgorithm();
    if (!MtcOIDs.id_alg_mtcProof.equals(sigAlg.getAlgorithm()) || sigAlg.getParameters() != null
        || !sigAlg.equals(tbs.getSignature())) {
      throw new MtcVerificationException("signature algorithm is not id-alg-mtcProof");
    }

    // issuer is the CA ID
    try {
      checkIssuer(TrustAnchorId.fromX500Name(tbs.getIssuer()));
    } catch (CodecException e) {
      throw new MtcVerificationException("invalid issuer: " + e.getMessage());
    }

    // 2. decode the MTCProof
    Asn1BitString sigValue = cert.getSignature();
    if (sigValue.getUnusedBits() != 0) {
      throw new MtcVerificationException("signatureValue is not a multiple of 8 bits");
    }

    MtcProof proof;
    try {
      proof = MtcProof.decode(sigValue.getOctets());
    } catch (CodecException | IllegalArgumentException e) {
      throw new MtcVerificationException("invalid MTCProof: " + e.getMessage());
    }

    return verify(tbs.serialNumber(), proof, () -> logEntry(tbs, proof));
  }

  /**
   * The steps 3 to 12, which do not depend on the certificate format.
   */
  private Info verify(BigInteger serial, MtcProof proof, EntryBuilder entryBuilder)
      throws MtcVerificationException {
    // 3. + 4. serial number
    if (serial.signum() < 0 || serial.compareTo(MTC_MAX_SERIAL) > 0) {
      throw new MtcVerificationException("serial number out of range");
    }

    if (serial.compareTo(minSerial) < 0 || serial.compareTo(maxSerial) > 0) {
      throw new MtcVerificationException(
          "serial number is revoked (out of [minSerial, maxSerial])");
    }

    // 5. index and log number
    long serialL = serial.longValue();
    long index = serialL & INDEX_MASK;
    int logNumber = (int) (serialL >>> 48);
    if (logNumber == 0) {
      throw new MtcVerificationException("log number is 0");
    }

    // 6. log ID
    TrustAnchorId logId = caId.logId(logNumber);

    // 7. - 9. entry hash
    byte[] entryHash;
    try {
      entryHash = MerkleTree.leafHash(entryBuilder.build().encoded());
    } catch (CodecException | IllegalArgumentException e) {
      throw new MtcVerificationException("could not build MTCLogEntry: " + e.getMessage());
    }

    // 10. expected subtree hash
    byte[] expected = MerkleTree.evaluateInclusionProof(
        proof.start(), proof.end(), index, entryHash, proof.inclusionProof());
    if (expected == null) {
      throw new MtcVerificationException("invalid inclusion proof");
    }

    Info info = new Info(logNumber, index, proof, entryHash);

    // 11. trusted subtree
    byte[] trusted = trustedSubtrees.get(subtreeKey(logNumber, proof.start(), proof.end()));
    if (trusted != null) {
      if (Arrays.equals(trusted, expected)) {
        return info;
      }
      throw new MtcVerificationException("subtree hash does not match the trusted subtree");
    }

    // 12. cosignatures
    int valid = 0;
    for (Cosignature sig : proof.signatures()) {
      Cosigner cosigner = cosigners.get(sig.cosignerId());
      if (cosigner == null) {
        continue;
      }

      byte[] msg = CosignedSubtree.encode(sig.cosignerId(), 0, logId,
          proof.start(), proof.end(), expected);
      try {
        ContentVerifier verifier = KeyUtil.getContentVerifierFactory(cosigner.publicKey)
            .get(cosigner.sigAlg);
        if (verifier.atomicX509Verify(msg, sig.signature())) {
          valid++;
        }
      } catch (Exception e) {
        // invalid signature
      }
    }

    if (valid < requiredCosignatures) {
      throw new MtcVerificationException("not enough valid cosignatures: "
          + valid + " < " + requiredCosignatures);
    }

    return info;
  }

}
