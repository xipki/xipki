// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cose;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.cbor.CborTaggedObject;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.api.CryptoApiFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A tagged COSE_Mac0 structure (RFC 9052, Section 6.2) with an empty unprotected header and an
 * attached payload, as used for CWTs.
 *
 * @author Lijun Liao (xipki)
 */
public final class CoseMac0 {

  /** CBOR tag of COSE_Mac0. */
  public static final long TAG = 17;

  private final byte[] protectedBytes;

  private final CborMap protectedHeader;

  private final byte[] payload;

  private final byte[] tag;

  private CoseMac0(byte[] protectedBytes, CborMap protectedHeader, byte[] payload, byte[] tag) {
    this.protectedBytes = protectedBytes;
    this.protectedHeader = protectedHeader;
    this.payload = payload;
    this.tag = tag;
  }

  public CborMap protectedHeader() {
    return protectedHeader;
  }

  public byte[] payload() {
    return payload.clone();
  }

  public CoseAlgorithm algorithm() throws NoSuchAlgorithmException {
    Object alg = protectedHeader.get(CoseSign1.HDR_ALG);
    if (!(alg instanceof Long)) {
      throw new NoSuchAlgorithmException("alg is not present or not an integer");
    }
    return CoseAlgorithm.ofId((Long) alg);
  }

  public CborTaggedObject toCbor() {
    return new CborTaggedObject(TAG, List.of(protectedBytes, CborMap.EMPTY, payload, tag));
  }

  public byte[] getEncoded() {
    try {
      return CoseUtil.encode(toCbor());
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode COSE_Mac0", e);
    }
  }

  /**
   * Verifies the tag.
   *
   * @param key the MAC key.
   * @return whether the tag is valid.
   * @throws GeneralSecurityException if the algorithm is not supported.
   */
  public boolean verify(byte[] key) throws GeneralSecurityException {
    byte[] expected = computeTag(algorithm(), key, protectedBytes, payload);
    return MessageDigest.isEqual(expected, tag);
  }

  public static CoseMac0 parse(Object value) throws CodecException {
    if (!(value instanceof CborTaggedObject) || ((CborTaggedObject) value).tag() != TAG) {
      throw new CodecException("not a tagged COSE_Mac0");
    }

    Object v = ((CborTaggedObject) value).value();
    if (!(v instanceof List) || ((List<?>) v).size() != 4) {
      throw new CodecException("COSE_Mac0 is not an array of 4 elements");
    }

    List<?> list = (List<?>) v;
    if (!(list.get(0) instanceof byte[]) || !(list.get(2) instanceof byte[])
        || !(list.get(3) instanceof byte[])) {
      throw new CodecException("invalid COSE_Mac0");
    }

    if (!(list.get(1) instanceof Map) || !((Map<?, ?>) list.get(1)).isEmpty()) {
      throw new CodecException("unprotected header of COSE_Mac0 is not an empty map");
    }

    byte[] protectedBytes = (byte[]) list.get(0);
    return new CoseMac0(protectedBytes, CoseUtil.decodeMap(protectedBytes),
        (byte[]) list.get(2), (byte[]) list.get(3));
  }

  /**
   * Creates a COSE_Mac0 structure.
   *
   * @param protectedHeader the protected header, the parameter alg is set by this method.
   * @param payload the payload.
   * @param alg the MAC algorithm.
   * @param key the MAC key.
   * @return the structure.
   * @throws CodecException if the header cannot be encoded.
   * @throws GeneralSecurityException if the tag cannot be computed.
   */
  public static CoseMac0 create(Map<Long, Object> protectedHeader, byte[] payload,
                                CoseAlgorithm alg, byte[] key)
      throws CodecException, GeneralSecurityException {
    protectedHeader.put(CoseSign1.HDR_ALG, (long) alg.id());
    byte[] protectedBytes = CoseUtil.encode(protectedHeader);
    return new CoseMac0(protectedBytes, CoseUtil.decodeMap(protectedBytes), payload,
        computeTag(alg, key, protectedBytes, payload));
  }

  private static byte[] computeTag(CoseAlgorithm alg, byte[] key, byte[] protectedBytes,
                                   byte[] payload) throws GeneralSecurityException {
    String jceName = alg.macAlgo().jceName();
    Mac mac = CryptoApiFactory.get().newMac(jceName);
    mac.init(new SecretKeySpec(key, jceName));
    byte[] toBeMaced;
    try {
      toBeMaced = CoseUtil.encode(Arrays.asList("MAC0", protectedBytes, new byte[0], payload));
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode MAC_structure", e);
    }
    byte[] t = mac.doFinal(toBeMaced);
    // HMAC 256/256, 384/384, 512/512: no truncation.
    return t;
  }

}
