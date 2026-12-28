// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.kem;

import org.xipki.crypto.api.CryptoApi;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.api.ECPoint;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.api.SecretWithEncapImpl;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.WeierstraussCurveEnum;
import org.xipki.crypto.core.XiSecurityException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * DH-based KEM (DHKEM) of RFC 9180, Section 4.1, for static DH public keys, as used by the KEM
 * proof of possession of draft-liao-ace-est-c509. Besides the DHKEMs of RFC 9180, the
 * draft defines the DHKEMs for SM2 and the Brainpool curves; they work like DHKEM(P-256).
 *
 * @author Lijun Liao (xipki)
 */
public enum DhKem {

  P256(0x0010, KeySpec.P256, "HmacSHA256", 32),
  P384(0x0011, KeySpec.P384, "HmacSHA384", 48),
  P521(0x0012, KeySpec.P521, "HmacSHA512", 64),
  X25519(0x0020, KeySpec.X25519, "HmacSHA256", 32),
  X448(0x0021, KeySpec.X448, "HmacSHA512", 64),
  SM2(DhKem.KEM_ID_SM2, KeySpec.SM2, "HmacSM3", 32),
  BP256(DhKem.KEM_ID_BP256, KeySpec.BRAINPOOLP256R1, "HmacSHA256", 32),
  BP384(DhKem.KEM_ID_BP384, KeySpec.BRAINPOOLP384R1, "HmacSHA384", 48),
  BP512(DhKem.KEM_ID_BP512, KeySpec.BRAINPOOLP512R1, "HmacSHA512", 64);

  /**
   * TODO: not registered; placeholder for TBD10 (draft-liao-ace-est-c509), replace once
   * assigned. HPKE KEM identifier of DHKEM(SM2, HKDF-SM3).
   */
  public static final int KEM_ID_SM2 = 0xFFFC;

  /**
   * TODO: not registered; placeholder for TBD11 (draft-liao-ace-est-c509), replace once
   * assigned. HPKE KEM identifier of DHKEM(brainpoolP256r1, HKDF-SHA256).
   */
  public static final int KEM_ID_BP256 = 0xFFFD;

  /**
   * TODO: not registered; placeholder for TBD12 (draft-liao-ace-est-c509), replace once
   * assigned. HPKE KEM identifier of DHKEM(brainpoolP384r1, HKDF-SHA384).
   */
  public static final int KEM_ID_BP384 = 0xFFFE;

  /**
   * TODO: not registered; placeholder for TBD13 (draft-liao-ace-est-c509), replace once
   * assigned. HPKE KEM identifier of DHKEM(brainpoolP512r1, HKDF-SHA512).
   */
  public static final int KEM_ID_BP512 = 0xFFFF;

  private static final byte[] HPKE_V1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);

  private static final byte[] LABEL_EAE_PRK = "eae_prk".getBytes(StandardCharsets.US_ASCII);

  private static final byte[] LABEL_SHARED_SECRET =
      "shared_secret".getBytes(StandardCharsets.US_ASCII);

  private final int kemId;

  private final KeySpec keySpec;

  private final String macAlgo;

  private final int nSecret;

  private final byte[] suiteId;

  DhKem(int kemId, KeySpec keySpec, String macAlgo, int nSecret) {
    this.kemId = kemId;
    this.keySpec = keySpec;
    this.macAlgo = macAlgo;
    this.nSecret = nSecret;
    this.suiteId = new byte[] {'K', 'E', 'M', (byte) (kemId >> 8), (byte) kemId};
  }

  public int kemId() {
    return kemId;
  }

  public KeySpec keySpec() {
    return keySpec;
  }

  /** Length of the shared secret. */
  public int nSecret() {
    return nSecret;
  }

  /**
   * Returns the DHKEM of the key type.
   * @param keySpec the key type.
   * @return the DHKEM, or null if there is none for the key type.
   */
  public static DhKem ofKeySpec(KeySpec keySpec) {
    for (DhKem kem : values()) {
      if (kem.keySpec == keySpec) {
        return kem;
      }
    }
    return null;
  }

  private CryptoApi crypto() {
    return CryptoApiFactory.get();
  }

  private WeierstraussCurveEnum curve() {
    switch (this) {
      case P256:
        return WeierstraussCurveEnum.P256;
      case P384:
        return WeierstraussCurveEnum.P384;
      case P521:
        return WeierstraussCurveEnum.P521;
      case SM2:
        return WeierstraussCurveEnum.SM2;
      case BP256:
        return WeierstraussCurveEnum.BP256;
      case BP384:
        return WeierstraussCurveEnum.BP384;
      case BP512:
        return WeierstraussCurveEnum.BP512;
      default:
        return null;
    }
  }

  /**
   * Encap(pkR) of RFC 9180, Section 4.1.
   * @param pkR the public key of the recipient: the EC point (compressed or uncompressed), or
   *        the raw X25519 / X448 key.
   * @return the shared secret and the encapsulation enc.
   * @throws XiSecurityException if the public key is invalid.
   */
  public SecretWithEncap encap(byte[] pkR) throws XiSecurityException {
    WeierstraussCurveEnum curve = curve();
    byte[] dh;
    byte[] enc;
    byte[] pkRm;
    if (curve != null) {
      ECPoint pointR = decodePoint(curve, pkR);
      pkRm = pointR.getEncoded(false);
      BigInteger skE = curve.randomScalar(crypto().getSecureRandom());
      enc = curve.multiplyBase(skE).normalize().getEncoded(false);
      dh = xCoordinate(curve, pointR.multiply(skE));
    } else if (this == X25519) {
      checkLength(pkR);
      pkRm = pkR.clone();
      byte[] skE = crypto().generateX25519PrivateKey();
      enc = crypto().generateX25519PublicKey(skE);
      dh = crypto().calculateX25519Agreement(skE, pkR);
    } else {
      checkLength(pkR);
      pkRm = pkR.clone();
      byte[] skE = crypto().generateX448PrivateKey();
      enc = crypto().generateX448PublicKey(skE);
      dh = crypto().calculateX448Agreement(skE, pkR);
    }

    checkDh(dh);
    return new SecretWithEncapImpl(extractAndExpand(dh, concat(enc, pkRm)), enc);
  }

  /**
   * Decap(enc, skR) of RFC 9180, Section 4.1.
   * @param enc the encapsulation.
   * @param skR the private key of the recipient: the scalar as fixed-length big-endian integer,
   *        or the raw X25519 / X448 key.
   * @param pkR the public key of the recipient, as in {@link #encap(byte[])}.
   * @return the shared secret.
   * @throws XiSecurityException if a key or the encapsulation is invalid.
   */
  public byte[] decap(byte[] enc, byte[] skR, byte[] pkR) throws XiSecurityException {
    WeierstraussCurveEnum curve = curve();
    byte[] dh;
    byte[] pkRm;
    if (curve != null) {
      pkRm = decodePoint(curve, pkR).getEncoded(false);
      dh = xCoordinate(curve, decodePoint(curve, enc).multiply(new BigInteger(1, skR)));
    } else {
      checkLength(pkR);
      checkLength(enc);
      checkLength(skR);
      pkRm = pkR.clone();
      dh = this == X25519 ? crypto().calculateX25519Agreement(skR, enc)
          : crypto().calculateX448Agreement(skR, enc);
    }

    checkDh(dh);
    return extractAndExpand(dh, concat(enc, pkRm));
  }

  /**
   * Decodes and validates a point: on the curve (checked by the decoding) and not the point at
   * infinity (RFC 9180, Section 7.1.4).
   */
  private static ECPoint decodePoint(WeierstraussCurveEnum curve, byte[] encoded)
      throws XiSecurityException {
    ECPoint point = curve.decodePoint(encoded).normalize();
    if (point.getEncoded(false).length != 1 + 2 * curve.getFieldByteSize()) {
      throw new XiSecurityException("invalid EC point");
    }
    return point;
  }

  /** X25519 and X448 keys have a fixed length (RFC 9180, Section 7.1.4). */
  private void checkLength(byte[] key) throws XiSecurityException {
    if (key.length != (this == X25519 ? 32 : 56)) {
      throw new XiSecurityException("invalid length of the " + name() + " key");
    }
  }

  private static byte[] xCoordinate(WeierstraussCurveEnum curve, ECPoint point) {
    byte[] encoded = point.normalize().getEncoded(false);
    return Arrays.copyOfRange(encoded, 1, 1 + curve.getFieldByteSize());
  }

  private static void checkDh(byte[] dh) throws XiSecurityException {
    // RFC 9180, Section 7.1.4: an all-zero X25519 / X448 result must be rejected
    int acc = 0;
    for (byte b : dh) {
      acc |= b;
    }
    if (acc == 0) {
      throw new XiSecurityException("invalid DH result");
    }
  }

  private byte[] extractAndExpand(byte[] dh, byte[] kemContext) throws XiSecurityException {
    try {
      // eae_prk = LabeledExtract("", "eae_prk", dh)
      byte[] eaePrk = hmac(new byte[0], concat(HPKE_V1, suiteId, LABEL_EAE_PRK, dh));
      // shared_secret = LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)
      byte[] info = concat(new byte[] {(byte) (nSecret >> 8), (byte) nSecret}, HPKE_V1, suiteId,
          LABEL_SHARED_SECRET, kemContext);
      return expand(eaePrk, info, nSecret);
    } catch (GeneralSecurityException e) {
      throw new XiSecurityException(e);
    }
  }

  private byte[] hmac(byte[] key, byte[] data) throws GeneralSecurityException {
    Mac mac = crypto().newMac(macAlgo);
    // HMAC with an empty key is the HMAC with a key of zero bytes, i.e. HashLen zeros
    mac.init(new SecretKeySpec(key.length == 0 ? new byte[mac.getMacLength()] : key, macAlgo));
    return mac.doFinal(data);
  }

  // HKDF-Expand of RFC 5869
  private byte[] expand(byte[] prk, byte[] info, int length) throws GeneralSecurityException {
    Mac mac = crypto().newMac(macAlgo);
    mac.init(new SecretKeySpec(prk, macAlgo));
    byte[] out = new byte[length];
    byte[] t = new byte[0];
    int off = 0;
    for (int i = 1; off < length; i++) {
      mac.update(t);
      mac.update(info);
      mac.update((byte) i);
      t = mac.doFinal();
      int n = Math.min(t.length, length - off);
      System.arraycopy(t, 0, out, off, n);
      off += n;
    }
    return out;
  }

  private static byte[] concat(byte[]... parts) {
    int len = 0;
    for (byte[] p : parts) {
      len += p.length;
    }
    byte[] out = new byte[len];
    int off = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, off, p.length);
      off += p.length;
    }
    return out;
  }

}
