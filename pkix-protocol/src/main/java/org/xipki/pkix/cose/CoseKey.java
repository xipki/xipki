// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cose;

import org.xipki.codec.c509.C509BytesSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509ECSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509RSASubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.ConstPublicKeyAlgorithm;
import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeyInfoUtil;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A public COSE_Key (RFC 9052, Section 7; RFC 9053, Section 7) of the key types EC2 (curves
 * P-256, P-384, P-521), OKP (curves Ed25519, Ed448) and RSA (RFC 8230).
 *
 * @author Lijun Liao (xipki)
 */
public final class CoseKey {

  /**
   * Thrown if a well-formed COSE_Key is not supported: unknown key type or curve, or an EC
   * point in the compressed representation.
   */
  public static final class UnsupportedKeyException extends CodecException {

    private static final long serialVersionUID = 1L;

    public UnsupportedKeyException(String message) {
      super(message);
    }

  }

  /** Key parameter kty. */
  public static final int LABEL_KTY = 1;

  /** Key parameter kid. */
  public static final int LABEL_KID = 2;

  /** Key parameter alg. */
  public static final int LABEL_ALG = 3;

  /** EC2 and OKP: crv; RSA: n. */
  public static final int LABEL_CRV_OR_N = -1;

  /** EC2 and OKP: x; RSA: e. */
  public static final int LABEL_X_OR_E = -2;

  /** EC2: y. */
  public static final int LABEL_Y = -3;

  /** RSA: d, must not be present in a public key. */
  private static final int LABEL_RSA_D = -3;

  /** EC2 and OKP: d, must not be present in a public key. */
  private static final int LABEL_EC_D = -4;

  public static final int KTY_OKP = 1;

  public static final int KTY_EC2 = 2;

  public static final int KTY_RSA = 3;

  public static final int CRV_P256 = 1;

  public static final int CRV_P384 = 2;

  public static final int CRV_P521 = 3;

  public static final int CRV_Ed25519 = 6;

  public static final int CRV_Ed448 = 7;

  private final CborMap map;

  private final int kty;

  /** The curve, 0 for RSA. */
  private final int crv;

  private final C509SubjectPublicKeyInfo subjectPublicKey;

  private PublicKey publicKey;

  private byte[] thumbprint;

  private CoseKey(CborMap map, int kty, int crv, C509SubjectPublicKeyInfo subjectPublicKey) {
    this.map = map;
    this.kty = kty;
    this.crv = crv;
    this.subjectPublicKey = subjectPublicKey;
  }

  public int kty() {
    return kty;
  }

  public int crv() {
    return crv;
  }

  /**
   * Returns the COSE_Key as CBOR map, with all the parameters it was parsed from.
   *
   * @return the map.
   */
  public CborMap toCbor() {
    return map;
  }

  public byte[] getEncoded() {
    try {
      return CoseUtil.encode(map);
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode COSE_Key", e);
    }
  }

  /**
   * Returns the key as C509 subject public key, EC points uncompressed.
   *
   * @return the subject public key.
   */
  public C509SubjectPublicKeyInfo subjectPublicKey() {
    return subjectPublicKey;
  }

  public synchronized PublicKey publicKey() throws InvalidKeySpecException {
    if (publicKey == null) {
      publicKey = KeyInfoUtil.getPublicKey(subjectPublicKey);
    }
    return publicKey;
  }

  /**
   * Returns the field byte size of an EC2 key.
   *
   * @return the field byte size, 0 for other key types.
   */
  public int ecFieldByteSize() {
    if (kty != KTY_EC2) {
      return 0;
    }
    return crv == CRV_P256 ? 32 : crv == CRV_P384 ? 48 : 66;
  }

  /**
   * Returns the COSE Key Thumbprint with SHA-256 (RFC 9679): the SHA-256 hash of the
   * deterministic encoding of the required parameters.
   *
   * @return the thumbprint.
   */
  public synchronized byte[] thumbprint() {
    if (thumbprint == null) {
      Map<Long, Object> required = new LinkedHashMap<>();
      required.put((long) LABEL_KTY, (long) kty);
      if (kty == KTY_RSA) {
        required.put((long) LABEL_CRV_OR_N, map.get(LABEL_CRV_OR_N));
        required.put((long) LABEL_X_OR_E, map.get(LABEL_X_OR_E));
      } else {
        required.put((long) LABEL_CRV_OR_N, (long) crv);
        required.put((long) LABEL_X_OR_E, map.get(LABEL_X_OR_E));
        if (kty == KTY_EC2) {
          required.put((long) LABEL_Y, map.get(LABEL_Y));
        }
      }

      try {
        thumbprint = HashAlgo.SHA256.hash(CoseUtil.encode(required));
      } catch (CodecException e) {
        throw new IllegalStateException("could not encode COSE_Key", e);
      }
    }
    return thumbprint.clone();
  }

  /**
   * Whether both keys have the same thumbprint.
   *
   * @param other the other key, may be null.
   * @return whether the keys are equal.
   */
  public boolean sameKey(CoseKey other) {
    return other != null && Arrays.equals(thumbprint(), other.thumbprint());
  }

  /**
   * Parses a public COSE_Key.
   *
   * @param value the COSE_Key, a CBOR map.
   * @return the key.
   * @throws CodecException if the key is invalid, not supported or contains private parameters.
   */
  public static CoseKey parse(Object value) throws CodecException {
    CborMap map = CoseUtil.toMap(value, "COSE_Key");
    int kty = CoseUtil.getNnInt(map, LABEL_KTY, "kty");

    try {
      switch (kty) {
        case KTY_EC2: {
          if (map.containsKey(LABEL_EC_D)) {
            throw new CodecException("COSE_Key contains the private key");
          }
          int crv = CoseUtil.getNnInt(map, LABEL_CRV_OR_N, "crv");
          int keyAlg;
          int fieldSize;
          if (crv == CRV_P256) {
            keyAlg = ConstPublicKeyAlgorithm.ec_secp256r1;
            fieldSize = 32;
          } else if (crv == CRV_P384) {
            keyAlg = ConstPublicKeyAlgorithm.ec_secp384r1;
            fieldSize = 48;
          } else if (crv == CRV_P521) {
            keyAlg = ConstPublicKeyAlgorithm.ec_secp521r1;
            fieldSize = 66;
          } else {
            throw new UnsupportedKeyException("unsupported EC2 curve " + crv);
          }

          Object y = map.get(LABEL_Y);
          if (y instanceof Boolean) {
            // RFC 9679, Section 4.2: only the uncompressed point representation is used.
            throw new UnsupportedKeyException("compressed EC point is not supported");
          } else if (!(y instanceof byte[])) {
            throw new CodecException("y is not a byte string");
          }

          byte[] x = CoseUtil.getNnBytes(map, LABEL_X_OR_E, "x");
          byte[] yBytes = (byte[]) y;
          if (x.length != fieldSize || yBytes.length != fieldSize) {
            throw new CodecException("invalid length of x or y");
          }

          byte[] point = new byte[1 + 2 * fieldSize];
          point[0] = 4;
          System.arraycopy(x, 0, point, 1, fieldSize);
          System.arraycopy(yBytes, 0, point, 1 + fieldSize, fieldSize);
          return new CoseKey(map, kty, crv, new C509ECSubjectPublicKeyInfo(keyAlg, point));
        }
        case KTY_OKP: {
          if (map.containsKey(LABEL_EC_D)) {
            throw new CodecException("COSE_Key contains the private key");
          }
          int crv = CoseUtil.getNnInt(map, LABEL_CRV_OR_N, "crv");
          byte[] x = CoseUtil.getNnBytes(map, LABEL_X_OR_E, "x");
          int keyAlg;
          if (crv == CRV_Ed25519) {
            keyAlg = ConstPublicKeyAlgorithm.ed25519;
            if (x.length != 32) {
              throw new CodecException("invalid length of x");
            }
          } else if (crv == CRV_Ed448) {
            keyAlg = ConstPublicKeyAlgorithm.ed448;
            if (x.length != 57) {
              throw new CodecException("invalid length of x");
            }
          } else {
            throw new UnsupportedKeyException("unsupported OKP curve " + crv);
          }
          return new CoseKey(map, kty, crv, new C509BytesSubjectPublicKeyInfo(keyAlg, x));
        }
        case KTY_RSA: {
          if (map.containsKey(LABEL_RSA_D)) {
            throw new CodecException("COSE_Key contains the private key");
          }
          byte[] n = CoseUtil.getNnBytes(map, LABEL_CRV_OR_N, "n");
          byte[] e = CoseUtil.getNnBytes(map, LABEL_X_OR_E, "e");
          if (n.length == 0 || n[0] == 0 || e.length == 0 || e[0] == 0) {
            // RFC 8230, Section 4: without leading zero octets.
            throw new CodecException("invalid n or e");
          }
          return new CoseKey(map, kty, 0, new C509RSASubjectPublicKeyInfo(
              new BigInteger(1, n), new BigInteger(1, e)));
        }
        default:
          throw new UnsupportedKeyException("unsupported kty " + kty);
      }
    } catch (IllegalArgumentException ex) {
      throw new CodecException("invalid COSE_Key: " + ex.getMessage(), ex);
    }
  }

  /**
   * Creates the COSE_Key of a C509 subject public key.
   *
   * @param spki the subject public key.
   * @return the key.
   * @throws InvalidKeySpecException if the key type is not supported.
   */
  public static CoseKey ofPublicKey(C509SubjectPublicKeyInfo spki) throws InvalidKeySpecException {
    Map<Long, Object> map = new LinkedHashMap<>();
    int alg = spki.algorithm();
    if (spki instanceof C509ECSubjectPublicKeyInfo) {
      int crv;
      int fieldSize;
      if (alg == ConstPublicKeyAlgorithm.ec_secp256r1) {
        crv = CRV_P256;
        fieldSize = 32;
      } else if (alg == ConstPublicKeyAlgorithm.ec_secp384r1) {
        crv = CRV_P384;
        fieldSize = 48;
      } else if (alg == ConstPublicKeyAlgorithm.ec_secp521r1) {
        crv = CRV_P521;
        fieldSize = 66;
      } else {
        throw new InvalidKeySpecException("unsupported EC key algorithm " + alg);
      }

      byte[] x;
      byte[] y;
      C509ECSubjectPublicKeyInfo ecSpki = (C509ECSubjectPublicKeyInfo) spki;
      if (ecSpki.pointEncoding() == C509ECSubjectPublicKeyInfo.UNCOMPRESSED) {
        byte[] point = ecSpki.publicKeyData();
        x = Arrays.copyOfRange(point, 1, 1 + fieldSize);
        y = Arrays.copyOfRange(point, 1 + fieldSize, 1 + 2 * fieldSize);
      } else {
        ECPublicKey ecKey = (ECPublicKey) KeyInfoUtil.getPublicKey(spki);
        x = toFixedSize(ecKey.getW().getAffineX(), fieldSize);
        y = toFixedSize(ecKey.getW().getAffineY(), fieldSize);
      }

      map.put((long) LABEL_KTY, (long) KTY_EC2);
      map.put((long) LABEL_CRV_OR_N, (long) crv);
      map.put((long) LABEL_X_OR_E, x);
      map.put((long) LABEL_Y, y);
    } else if (spki instanceof C509RSASubjectPublicKeyInfo) {
      C509RSASubjectPublicKeyInfo rsa = (C509RSASubjectPublicKeyInfo) spki;
      map.put((long) LABEL_KTY, (long) KTY_RSA);
      map.put((long) LABEL_CRV_OR_N, unsignedBytes(rsa.modulus()));
      map.put((long) LABEL_X_OR_E, unsignedBytes(rsa.publicExponent()));
    } else if (spki instanceof C509BytesSubjectPublicKeyInfo
        && (alg == ConstPublicKeyAlgorithm.ed25519 || alg == ConstPublicKeyAlgorithm.ed448)) {
      map.put((long) LABEL_KTY, (long) KTY_OKP);
      map.put((long) LABEL_CRV_OR_N,
          (long) (alg == ConstPublicKeyAlgorithm.ed25519 ? CRV_Ed25519 : CRV_Ed448));
      map.put((long) LABEL_X_OR_E, ((C509BytesSubjectPublicKeyInfo) spki).publicKeyData());
    } else {
      throw new InvalidKeySpecException("unsupported key algorithm " + alg);
    }

    try {
      return parse(CborMap.deepSorted(map));
    } catch (CodecException e) {
      throw new InvalidKeySpecException("could not create COSE_Key: " + e.getMessage(), e);
    }
  }

  /**
   * Creates the COSE_Key of a public key.
   *
   * @param publicKey the public key.
   * @return the key.
   * @throws InvalidKeySpecException if the key type is not supported.
   */
  public static CoseKey ofPublicKey(PublicKey publicKey) throws InvalidKeySpecException {
    SubjectPublicKeyInfo x509;
    try {
      x509 = SubjectPublicKeyInfo.fromPublicKey(publicKey);
    } catch (CodecException e) {
      throw new InvalidKeySpecException("could not encode public key: " + e.getMessage(), e);
    }
    return ofPublicKey(C509SubjectPublicKeyInfo.fromSubjectPublicKeyInfo(x509));
  }

  private static byte[] unsignedBytes(BigInteger value) {
    byte[] bytes = value.toByteArray();
    if (bytes.length > 1 && bytes[0] == 0) {
      return Arrays.copyOfRange(bytes, 1, bytes.length);
    }
    return bytes;
  }

  private static byte[] toFixedSize(BigInteger value, int size) throws InvalidKeySpecException {
    byte[] bytes = unsignedBytes(value);
    if (bytes.length > size) {
      throw new InvalidKeySpecException("EC coordinate too large");
    }
    byte[] ret = new byte[size];
    System.arraycopy(bytes, 0, ret, size - bytes.length, bytes.length);
    return ret;
  }

  @Override
  public String toString() {
    String type = kty == KTY_EC2 ? "EC2" : kty == KTY_OKP ? "OKP" : "RSA";
    return "COSE_Key(" + type + (crv == 0 ? "" : ", crv " + crv) + ")";
  }

}
