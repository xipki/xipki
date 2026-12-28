// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.kem;

import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.ECPrivateKey;
import org.xipki.codec.x509.MlkemPrivateKey;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.core.KemUtil;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.crypto.core.composite.CompositeKemSuite;
import org.xipki.crypto.core.composite.CompositeKemUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;

/**
 * The KEM proof-of-possession of draft-liao-ace-est-c509: the encapsulation by the EST
 * server and the MAC computed by the EST client over its certification request.
 *
 * @author Lijun Liao (xipki)
 */
public final class KemPop {

  /** Whether and how a public key can be used for the KEM proof-of-possession. */
  public enum KeyKind {
    /** ML-KEM, composite ML-KEM or a static DH key with a supported DHKEM. */
    SUPPORTED,
    /** Neither a KEM nor a static DH key, e.g. a signature key. */
    NOT_KEM,
    /** A KEM or static DH key of an algorithm that is not supported. */
    UNSUPPORTED
  }

  /** Length of the key ID, the server ID and the PoP nonce. */
  public static final int ID_LENGTH = 32;

  private static final byte[] KC_STEP_LABEL = "KC_1_D".getBytes(StandardCharsets.US_ASCII);

  private KemPop() {
  }

  /**
   * Classifies the key.
   * @param keySpec the key type, or null if unknown.
   * @param ecKey whether the key is an EC key, used if keySpec is null.
   * @return the classification.
   */
  public static KeyKind keyKind(KeySpec keySpec, boolean ecKey) {
    if (keySpec == null) {
      return ecKey ? KeyKind.UNSUPPORTED : KeyKind.NOT_KEM;
    }

    if (keySpec.isMlkem()) {
      return KeyKind.SUPPORTED;
    } else if (keySpec.isCompositeMLKEM()) {
      return CompositeKemSuite.ofKeySpec(keySpec) != null ? KeyKind.SUPPORTED : KeyKind.UNSUPPORTED;
    } else if (keySpec.isWeierstrassEC() || keySpec.isMontgomeryEC()) {
      return DhKem.ofKeySpec(keySpec) != null ? KeyKind.SUPPORTED : KeyKind.UNSUPPORTED;
    } else {
      return KeyKind.NOT_KEM;
    }
  }

  /**
   * Encapsulates a shared secret key K to the public key.
   * @param keySpec the key type, must be {@link KeyKind#SUPPORTED}.
   * @param spki the public key.
   * @return K and the ciphertext c.
   * @throws XiSecurityException if the public key is invalid.
   */
  public static SecretWithEncap encapsulate(KeySpec keySpec, SubjectPublicKeyInfoVariant spki)
      throws XiSecurityException {
    byte[] pk = rawPublicKey(spki);
    if (keySpec.isMlkem()) {
      int ekLen = keySpec == KeySpec.MLKEM512 ? 800 : keySpec == KeySpec.MLKEM768 ? 1184 : 1568;
      if (pk.length != ekLen) {
        throw new XiSecurityException("invalid length of the ML-KEM public key");
      }
      checkMlkemEncapsulationKey(pk, ekLen);
      return KemUtil.encapsulateKey(keySpec, pk);
    }

    CompositeKemSuite suite = CompositeKemSuite.ofKeySpec(keySpec);
    if (suite != null) {
      // the ML-KEM component precedes the traditional one
      int ekLen = suite.pqcVariant().pkSize();
      if (pk.length <= ekLen) {
        throw new XiSecurityException("invalid length of the composite ML-KEM public key");
      }
      checkMlkemEncapsulationKey(pk, ekLen);
      return CompositeKemUtil.encap(suite, pk);
    }

    DhKem dhKem = DhKem.ofKeySpec(keySpec);
    if (dhKem == null) {
      throw new XiSecurityException("unsupported KEM key " + keySpec);
    }
    return dhKem.encap(pk);
  }

  /**
   * The modulus check of the encapsulation key check of FIPS 203, Section 7.2: every 12-bit
   * coefficient of the encoded vector t (the first ekLen - 32 bytes) is less than q = 3329.
   * The type check (the length) is done by the caller.
   * @param ek the encapsulation key, or a composite public key starting with it.
   * @param ekLen the length of the encapsulation key.
   * @throws XiSecurityException if a coefficient is not less than q.
   */
  static void checkMlkemEncapsulationKey(byte[] ek, int ekLen) throws XiSecurityException {
    final int q = 3329;
    for (int i = 0; i < ekLen - 32; i += 3) {
      int x = ek[i] & 0xFF;
      int y = ek[i + 1] & 0xFF;
      int z = ek[i + 2] & 0xFF;
      if ((x | ((y & 0xF) << 8)) >= q || ((y >> 4) | (z << 4)) >= q) {
        throw new XiSecurityException("ML-KEM public key fails the modulus check");
      }
    }
  }

  /**
   * Decapsulation by the EST client: recovers the shared secret K from the encapsulation c of
   * a KEM challenge.
   * @param keySpec the key spec of the KEM key.
   * @param sk the private key.
   * @param spki the public key.
   * @param enc the encapsulation c.
   * @return the shared secret K.
   * @throws XiSecurityException if the key is not supported or the decapsulation fails.
   */
  public static byte[] decapsulate(KeySpec keySpec, PrivateKeyInfo sk,
                                   SubjectPublicKeyInfoVariant spki, byte[] enc)
      throws XiSecurityException {
    byte[] pk = rawPublicKey(spki);
    try {
      if (keySpec.isMlkem()) {
        MlkemPrivateKey mlkemSk = MlkemPrivateKey.fromEncoded(sk.privateKey());
        byte[] skValue = mlkemSk.expandedKey() != null ? mlkemSk.expandedKey() : mlkemSk.seed();
        return KemUtil.decapsulateKey(keySpec, skValue, enc);
      }

      CompositeKemSuite suite = CompositeKemSuite.ofKeySpec(keySpec);
      if (suite != null) {
        return CompositeKemUtil.decap(suite, sk.privateKey(), pk, enc);
      }

      DhKem kem = DhKem.ofKeySpec(keySpec);
      if (kem == null) {
        throw new XiSecurityException("unsupported KEM key " + keySpec);
      }

      byte[] skValue;
      if (keySpec.isMontgomeryEC()) {
        // CurvePrivateKey ::= OCTET STRING
        skValue = Asn1OctetString.fromEncoded(sk.privateKey()).getOctets();
      } else {
        skValue = ECPrivateKey.fromEncoded(sk.privateKey()).bnPrivateKey().toByteArray();
      }
      return kem.decap(enc, skValue, pk);
    } catch (XiSecurityException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new XiSecurityException("decapsulation failed: " + ex.getMessage(), ex);
    }
  }

  /**
   * Returns the raw public key, i.e. the subjectPublicKey of the X.509 SubjectPublicKeyInfo.
   * @param spki the public key.
   * @return the raw public key.
   */
  public static byte[] rawPublicKey(SubjectPublicKeyInfoVariant spki) {
    return spki.hasX509() ? spki.x509().subjectPublicKey()
        : spki.c509().toX509SubjectPublicKey().subjectPublicKey();
  }

  /**
   * MAC_Data = KC_Step_Label || ID_P || ID_R || Eph_P || Eph_R || Extra_P || Extra_R,
   * with KC_Step_Label "KC_1_D" and an empty Extra_R.
   * @param keyId the key ID (ID_P).
   * @param serverId the server ID (ID_R).
   * @param nonce the PoP nonce (Eph_P).
   * @param encapsulation the ciphertext c (Eph_R).
   * @param requestInfo the encoded certification request information (Extra_P).
   * @return MAC_Data.
   */
  public static byte[] macData(byte[] keyId, byte[] serverId, byte[] nonce,
                               byte[] encapsulation, byte[] requestInfo) {
    checkLength(keyId, "keyId");
    checkLength(serverId, "serverId");
    checkLength(nonce, "nonce");
    ByteArrayOutputStream out = new ByteArrayOutputStream(KC_STEP_LABEL.length + 3 * ID_LENGTH
        + encapsulation.length + requestInfo.length);
    out.writeBytes(KC_STEP_LABEL);
    out.writeBytes(keyId);
    out.writeBytes(serverId);
    out.writeBytes(nonce);
    out.writeBytes(encapsulation);
    out.writeBytes(requestInfo);
    return out.toByteArray();
  }

  /**
   * Returns the MAC algorithm of the KEM proof of possession for the C509 signature algorithm:
   * an HMAC algorithm of {@link SignAlgo}, e.g. hmacWithSHA256, hmacWithSHA384 or hmacWithSHA512.
   * @param c509SigAlg the C509 signature algorithm of the certification request.
   * @return the HMAC algorithm, or null if the algorithm is not an HMAC algorithm.
   */
  public static SignAlgo macAlgorithm(int c509SigAlg) {
    try {
      SignAlgo algo = SignAlgo.ofC509AlgorithmIdentifier(c509SigAlg);
      return algo.isHmac() ? algo : null;
    } catch (NoSuchAlgorithmException ex) {
      return null;
    }
  }

  /**
   * Computes the MAC tag with the key K.
   * @param c509SigAlg the MAC algorithm: hmacWithSHA256, hmacWithSHA384 or hmacWithSHA512.
   * @param key the key K.
   * @param macData the MAC_Data.
   * @return the MAC tag.
   * @throws XiSecurityException if the algorithm is not supported or the MAC cannot be computed.
   */
  public static byte[] mac(int c509SigAlg, byte[] key, byte[] macData)
      throws XiSecurityException {
    SignAlgo algo = macAlgorithm(c509SigAlg);
    if (algo == null) {
      throw new XiSecurityException("unsupported MAC algorithm " + c509SigAlg);
    }
    return mac(algo, key, macData);
  }

  /**
   * Returns the MAC algorithm of the KEM proof of possession for the X.509 signature algorithm
   * of a PKCS#10 certification request, e.g. id-hmacWithSHA256. HMAC-SHA1 is not accepted.
   * @param sigAlgId the signature algorithm of the certification request.
   * @return the HMAC algorithm, or null if the algorithm is not an HMAC algorithm.
   */
  public static SignAlgo macAlgorithm(AlgorithmIdentifier sigAlgId) {
    try {
      SignAlgo algo = SignAlgo.ofAlgorithmIdentifier(sigAlgId);
      // HMAC-SHA1 is not used for the key confirmation
      return (algo != null && algo.isHmac() && algo != SignAlgo.HMAC_SHA1) ? algo : null;
    } catch (NoSuchAlgorithmException ex) {
      return null;
    }
  }

  /**
   * Computes the MAC of the KEM proof of possession.
   * @param algo the HMAC algorithm.
   * @param key the shared secret K.
   * @param macData the MAC_Data.
   * @return the MAC tag.
   * @throws XiSecurityException if the MAC cannot be computed.
   */
  public static byte[] mac(SignAlgo algo, byte[] key, byte[] macData)
      throws XiSecurityException {
    if (!algo.isHmac()) {
      throw new XiSecurityException("not an HMAC algorithm: " + algo);
    }

    try {
      Mac mac = CryptoApiFactory.get().newMac(algo.jceName());
      mac.init(new SecretKeySpec(key, algo.jceName()));
      return mac.doFinal(macData);
    } catch (GeneralSecurityException e) {
      throw new XiSecurityException(e);
    }
  }

  private static void checkLength(byte[] value, String name) {
    if (value == null || value.length != ID_LENGTH) {
      throw new IllegalArgumentException(name + " must be " + ID_LENGTH + " bytes");
    }
  }

}
