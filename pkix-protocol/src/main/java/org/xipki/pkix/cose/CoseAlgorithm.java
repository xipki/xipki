// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cose;

import org.xipki.codec.x509.DssSigValue;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.SignAlgo;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.util.Arrays;

/**
 * The COSE signature and MAC algorithms (RFC 9053, RFC 8812, RFC 9864) supported in the CBOR
 * ACME protocol.
 *
 * @author Lijun Liao (xipki)
 */
public enum CoseAlgorithm {

  /** ECDSA with SHA-256. */
  ES256(-7, SignAlgo.ECDSA_SHA256),
  /** ECDSA with SHA-384. */
  ES384(-35, SignAlgo.ECDSA_SHA384),
  /** ECDSA with SHA-512. */
  ES512(-36, SignAlgo.ECDSA_SHA512),
  /** EdDSA, the curve is given by the key. */
  EdDSA(-8, null),
  /** EdDSA with Ed25519. */
  Ed25519(-19, SignAlgo.ED25519),
  /** EdDSA with Ed448. */
  Ed448(-53, SignAlgo.ED448),
  /** RSASSA-PSS with SHA-256. */
  PS256(-37, SignAlgo.RSAPSS_SHA256),
  /** RSASSA-PSS with SHA-384. */
  PS384(-38, SignAlgo.RSAPSS_SHA384),
  /** RSASSA-PSS with SHA-512. */
  PS512(-39, SignAlgo.RSAPSS_SHA512),
  /** RSASSA-PKCS1-v1_5 with SHA-256. */
  RS256(-257, SignAlgo.RSA_SHA256),
  /** RSASSA-PKCS1-v1_5 with SHA-384. */
  RS384(-258, SignAlgo.RSA_SHA384),
  /** RSASSA-PKCS1-v1_5 with SHA-512. */
  RS512(-259, SignAlgo.RSA_SHA512),
  /** HMAC 256/256. */
  HMAC256(5, SignAlgo.HMAC_SHA256),
  /** HMAC 384/384. */
  HMAC384(6, SignAlgo.HMAC_SHA384),
  /** HMAC 512/512. */
  HMAC512(7, SignAlgo.HMAC_SHA512);

  private final int id;

  private final SignAlgo signAlgo;

  CoseAlgorithm(int id, SignAlgo signAlgo) {
    this.id = id;
    this.signAlgo = signAlgo;
  }

  public int id() {
    return id;
  }

  public boolean isMac() {
    return this == HMAC256 || this == HMAC384 || this == HMAC512;
  }

  public boolean isEcdsa() {
    return this == ES256 || this == ES384 || this == ES512;
  }

  /**
   * Returns the algorithm.
   *
   * @param id the COSE algorithm identifier.
   * @return the algorithm.
   * @throws NoSuchAlgorithmException if the algorithm is not supported.
   */
  public static CoseAlgorithm ofId(long id) throws NoSuchAlgorithmException {
    for (CoseAlgorithm m : values()) {
      if (m.id == id) {
        return m;
      }
    }
    throw new NoSuchAlgorithmException("unsupported COSE algorithm " + id);
  }

  /**
   * Returns the default signature algorithm for the key: ES256, ES384 or ES512 for the EC
   * curves P-256, P-384 and P-521, EdDSA for Ed25519 and Ed448, and PS256 for RSA.
   *
   * @param key the public key.
   * @return the algorithm.
   * @throws NoSuchAlgorithmException if the key is not supported.
   */
  public static CoseAlgorithm ofKey(CoseKey key) throws NoSuchAlgorithmException {
    switch (key.kty()) {
      case CoseKey.KTY_EC2:
        switch (key.crv()) {
          case CoseKey.CRV_P256:
            return ES256;
          case CoseKey.CRV_P384:
            return ES384;
          case CoseKey.CRV_P521:
            return ES512;
          default:
            break;
        }
        break;
      case CoseKey.KTY_OKP:
        return EdDSA;
      case CoseKey.KTY_RSA:
        return PS256;
      default:
        break;
    }
    throw new NoSuchAlgorithmException("unsupported key " + key);
  }

  /**
   * Returns the signature algorithm to be used with the given key.
   *
   * @param key the key.
   * @return the signature algorithm.
   * @throws NoSuchAlgorithmException if the algorithm cannot be used with the key.
   */
  public SignAlgo signAlgo(CoseKey key) throws NoSuchAlgorithmException {
    if (isMac()) {
      throw new NoSuchAlgorithmException(name() + " is not a signature algorithm");
    }

    int kty = key.kty();
    boolean match;
    SignAlgo ret = signAlgo;
    switch (this) {
      case ES256:
      case ES384:
      case ES512:
        match = kty == CoseKey.KTY_EC2;
        break;
      case EdDSA:
        match = kty == CoseKey.KTY_OKP;
        if (match) {
          ret = key.crv() == CoseKey.CRV_Ed25519 ? SignAlgo.ED25519
              : key.crv() == CoseKey.CRV_Ed448 ? SignAlgo.ED448 : null;
          match = ret != null;
        }
        break;
      case Ed25519:
        match = kty == CoseKey.KTY_OKP && key.crv() == CoseKey.CRV_Ed25519;
        break;
      case Ed448:
        match = kty == CoseKey.KTY_OKP && key.crv() == CoseKey.CRV_Ed448;
        break;
      default:
        match = kty == CoseKey.KTY_RSA;
    }

    if (!match) {
      throw new NoSuchAlgorithmException("algorithm " + name() + " cannot be used with " + key);
    }
    return ret;
  }

  /**
   * Returns the MAC algorithm.
   *
   * @return the MAC algorithm.
   * @throws NoSuchAlgorithmException if this is not a MAC algorithm.
   */
  public SignAlgo macAlgo() throws NoSuchAlgorithmException {
    if (!isMac()) {
      throw new NoSuchAlgorithmException(name() + " is not a MAC algorithm");
    }
    return signAlgo;
  }

  /**
   * Converts an ECDSA signature from the COSE form (r || s, RFC 9053, Section 2.1) to DER.
   *
   * @param sig the COSE signature.
   * @param fieldByteSize the byte size of r and s.
   * @return the DER-encoded signature.
   * @throws SignatureException if the signature has an invalid length.
   */
  static byte[] ecdsaCoseSigToDer(byte[] sig, int fieldByteSize) throws SignatureException {
    if (sig.length != 2 * fieldByteSize) {
      throw new SignatureException("ECDSA signature has invalid length");
    }

    BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, fieldByteSize));
    BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, fieldByteSize, sig.length));
    return new DssSigValue(r, s).getEncoded();
  }

  /**
   * Converts a DER-encoded ECDSA signature to the COSE form (r || s).
   *
   * @param derSig the DER-encoded signature.
   * @param fieldByteSize the byte size of r and s.
   * @return the COSE signature.
   * @throws SignatureException if the signature is invalid.
   */
  static byte[] ecdsaDerSigToCose(byte[] derSig, int fieldByteSize) throws SignatureException {
    DssSigValue sig;
    try {
      sig = DssSigValue.fromEncoded(derSig);
    } catch (CodecException e) {
      throw new SignatureException("invalid DER-encoded ECDSA signature", e);
    }

    byte[] ret = new byte[2 * fieldByteSize];
    copyUnsigned(sig.r(), ret, 0, fieldByteSize);
    copyUnsigned(sig.s(), ret, fieldByteSize, fieldByteSize);
    return ret;
  }

  private static void copyUnsigned(BigInteger value, byte[] dest, int off, int len)
      throws SignatureException {
    byte[] bytes = value.toByteArray();
    int start = 0;
    while (start < bytes.length - 1 && bytes[start] == 0) {
      start++;
    }
    int n = bytes.length - start;
    if (n > len) {
      throw new SignatureException("ECDSA signature value too large");
    }
    System.arraycopy(bytes, start, dest, off + len - n, n);
  }

}
