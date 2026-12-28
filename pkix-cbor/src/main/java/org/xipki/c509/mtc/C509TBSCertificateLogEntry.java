// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.mtc;

import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509Name;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Arrays;

/**
 * Log entry of a native C509 Merkle Tree Certificate (draft-liao-cose-c509-additions), the
 * counterpart of the X.509 TBSCertificateLogEntry. It is a CBOR Sequence:
 *
 * <pre>
 * C509TBSCertificateLogEntry = (
 *   c509CertificateType:       2,
 *   issuer:                    Name,
 *   validityNotBefore:         ~time,
 *   validityNotAfter:          ~time / null,
 *   subject:                   Name,
 *   subjectPublicKeyAlgorithm: AlgorithmIdentifier,
 *   subjectPublicKeyHash:      bytes,
 *   extensions:                Extensions,
 * )
 * </pre>
 *
 * The issuer must not be null. {@code subjectPublicKeyHash} is the SHA-256 hash of the encoded
 * C509SubjectPublicKeyInfo. The bytes of the fields are kept as received, they are never
 * re-encoded.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509TBSCertificateLogEntry {

  private static final int HASH_SIZE = 32;

  private final byte[] encoded;

  private final C509Name issuer;

  private final Instant notBefore;

  /** {@code null} if there is no expiry. */
  private final Instant notAfter;

  private final C509Name subject;

  private final int subjectPublicKeyAlgorithm;

  private final byte[] subjectPublicKeyHash;

  private final C509Extensions extensions;

  private C509TBSCertificateLogEntry(byte[] encoded) throws CodecException {
    this.encoded = encoded;
    try (ByteArrayCborDecoder in = new ByteArrayCborDecoder(encoded)) {
      int type = in.readInt();
      if (type != C509TBSCertificate.TYPE_NATIVE) {
        throw new CodecException("unsupported c509CertificateType " + type);
      }

      if (in.peekType().isNull()) {
        throw new CodecException("the issuer of a log entry must not be null");
      }
      this.issuer = C509Name.read(in);
      this.notBefore = Instant.ofEpochSecond(in.readLong());
      Long end = C509Cbor.orNull(in, CborDecoder::readLong);
      this.notAfter = end == null ? null : Instant.ofEpochSecond(end);
      this.subject = C509Name.read(in);
      this.subjectPublicKeyAlgorithm = in.readInt();
      this.subjectPublicKeyHash = in.readByteString();
      if (subjectPublicKeyHash == null || subjectPublicKeyHash.length != HASH_SIZE) {
        throw new CodecException("invalid subjectPublicKeyHash");
      }
      this.extensions = C509Extensions.read(in);
      if (in.streamOffset() != encoded.length) {
        throw new CodecException("trailing bytes after the C509TBSCertificateLogEntry");
      }
    } catch (IllegalArgumentException | java.time.DateTimeException ex) {
      throw new CodecException("invalid C509TBSCertificateLogEntry: " + ex.getMessage(), ex);
    }
  }

  /**
   * Builds the log entry of a certificate from its bytes as received.
   *
   * @param encodedCert the encoded C509Certificate.
   * @return the log entry.
   * @throws CodecException if the certificate is invalid, not of type 2, or has no issuer.
   */
  public static C509TBSCertificateLogEntry ofCertificate(byte[] encodedCert)
      throws CodecException {
    try (ByteArrayCborDecoder in = new ByteArrayCborDecoder(encodedCert)) {
      in.readArrayLength(11);
      return of(in);
    }
  }

  /**
   * Builds the log entry of a TBSCertificate (the certificate fields without the array header
   * and without the signature value) from its bytes as received.
   *
   * @param encodedTbs the encoded TBSCertificate.
   * @return the log entry.
   * @throws CodecException if the TBSCertificate is invalid, not of type 2, or has no issuer.
   */
  public static C509TBSCertificateLogEntry ofTbsCertificate(byte[] encodedTbs)
      throws CodecException {
    try (ByteArrayCborDecoder in = new ByteArrayCborDecoder(encodedTbs)) {
      C509TBSCertificateLogEntry ret = of(in);
      if (in.streamOffset() != encodedTbs.length) {
        throw new CodecException("trailing bytes after the TBSCertificate");
      }
      return ret;
    }
  }

  private static C509TBSCertificateLogEntry of(ByteArrayCborDecoder in) throws CodecException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(512);
    copyItem(in, out);      // c509CertificateType
    in.readEncodedItem();   // certificateSerialNumber
    in.readEncodedItem();   // issuerSignatureAlgorithm
    copyItem(in, out);      // issuer
    copyItem(in, out);      // validityNotBefore
    copyItem(in, out);      // validityNotAfter
    copyItem(in, out);      // subject

    byte[] algorithm = in.readEncodedItem().getEncoded();
    byte[] key = in.readEncodedItem().getEncoded();
    MessageDigest md;
    try {
      md = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
    // C509SubjectPublicKeyInfo = [algorithm, key]
    md.update((byte) 0x82);
    md.update(algorithm);
    md.update(key);

    out.writeBytes(algorithm);
    out.write(0x58);
    out.write(HASH_SIZE);
    out.writeBytes(md.digest());

    copyItem(in, out);      // extensions
    return new C509TBSCertificateLogEntry(out.toByteArray());
  }

  private static void copyItem(ByteArrayCborDecoder in, ByteArrayOutputStream out)
      throws CodecException {
    out.writeBytes(in.readEncodedItem().getEncoded());
  }

  /**
   * Parses the CBOR Sequence.
   */
  public static C509TBSCertificateLogEntry parse(byte[] encoded) throws CodecException {
    return new C509TBSCertificateLogEntry(Args.notNull(encoded, "encoded").clone());
  }

  /**
   * Builds the TBSCertificate with the public key, which is not part of the log entry.
   *
   * @param serialNumber       the serial number.
   * @param signatureAlgorithm the signature algorithm.
   * @param publicKey          the subject public key.
   * @return the TBSCertificate.
   * @throws CodecException if the public key does not match the entry.
   */
  public C509TBSCertificate toTbsCertificate(
      BigInteger serialNumber, int signatureAlgorithm, C509SubjectPublicKeyInfo publicKey)
      throws CodecException {
    C509TBSCertificate tbs = new C509TBSCertificate(C509TBSCertificate.TYPE_NATIVE, serialNumber,
        signatureAlgorithm, issuer, subject, notBefore, notAfter, publicKey, extensions);
    // covers the public key hash and a non-canonical encoding of the entry
    if (!Arrays.equals(encoded, ofTbsCertificate(tbs.getEncoded()).encoded)) {
      throw new CodecException("the public key does not match the log entry");
    }
    return tbs;
  }

  public C509Name issuer() {
    return issuer;
  }

  public C509Name subject() {
    return subject;
  }

  public Instant notBefore() {
    return notBefore;
  }

  /** Returns the end of validity, {@code null} if there is no expiry. */
  public Instant notAfter() {
    return notAfter;
  }

  public int subjectPublicKeyAlgorithm() {
    return subjectPublicKeyAlgorithm;
  }

  public byte[] subjectPublicKeyHash() {
    return subjectPublicKeyHash.clone();
  }

  public C509Extensions extensions() {
    return extensions;
  }

  /** Returns the encoded CBOR Sequence. */
  public byte[] getEncoded() {
    return encoded.clone();
  }

  @Override
  public boolean equals(Object obj) {
    return obj instanceof C509TBSCertificateLogEntry
        && Arrays.equals(encoded, ((C509TBSCertificateLogEntry) obj).encoded);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(encoded);
  }

}
