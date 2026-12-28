// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cose;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.cbor.CborTaggedObject;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.SignAlgo;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A tagged COSE_Sign1 structure (RFC 9052, Section 4.2) with an empty unprotected header and an
 * attached payload, as used for CWTs.
 *
 * @author Lijun Liao (xipki)
 */
public final class CoseSign1 {

  /** CBOR tag of COSE_Sign1. */
  public static final long TAG = 18;

  /** Header parameter alg. */
  public static final long HDR_ALG = 1;

  private final byte[] protectedBytes;

  private final CborMap protectedHeader;

  private final byte[] payload;

  private final byte[] signature;

  private CoseSign1(byte[] protectedBytes, CborMap protectedHeader, byte[] payload,
                    byte[] signature) {
    this.protectedBytes = protectedBytes;
    this.protectedHeader = protectedHeader;
    this.payload = payload;
    this.signature = signature;
  }

  public byte[] protectedBytes() {
    return protectedBytes.clone();
  }

  public CborMap protectedHeader() {
    return protectedHeader;
  }

  public byte[] payload() {
    return payload.clone();
  }

  public byte[] signature() {
    return signature.clone();
  }

  /**
   * Returns the algorithm of the protected header.
   *
   * @return the algorithm.
   * @throws NoSuchAlgorithmException if the algorithm is absent or not supported.
   */
  public CoseAlgorithm algorithm() throws NoSuchAlgorithmException {
    Object alg = protectedHeader.get(HDR_ALG);
    if (!(alg instanceof Long)) {
      throw new NoSuchAlgorithmException("alg is not present or not an integer");
    }
    return CoseAlgorithm.ofId((Long) alg);
  }

  public CborTaggedObject toCbor() {
    return new CborTaggedObject(TAG,
        List.of(protectedBytes, CborMap.EMPTY, payload, signature));
  }

  public byte[] getEncoded() {
    try {
      return CoseUtil.encode(toCbor());
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode COSE_Sign1", e);
    }
  }

  /**
   * Verifies the signature with the algorithm given in the protected header.
   *
   * @param key the public key.
   * @return whether the signature is valid.
   * @throws NoSuchAlgorithmException if the algorithm is not supported or cannot be used with
   *         the key.
   * @throws InvalidKeyException if the key is invalid.
   */
  public boolean verify(CoseKey key) throws NoSuchAlgorithmException, InvalidKeyException {
    CoseAlgorithm alg = algorithm();
    SignAlgo signAlgo = alg.signAlgo(key);

    byte[] sigValue = signature;
    try {
      if (alg.isEcdsa()) {
        sigValue = CoseAlgorithm.ecdsaCoseSigToDer(sigValue, key.ecFieldByteSize());
      }

      Signature sig = signAlgo.newSignature();
      sig.initVerify(key.publicKey());
      sig.update(toBeSigned(protectedBytes, payload));
      return sig.verify(sigValue);
    } catch (SignatureException e) {
      return false;
    } catch (InvalidKeySpecException e) {
      throw new InvalidKeyException("invalid key: " + e.getMessage(), e);
    } catch (NoSuchProviderException e) {
      throw new NoSuchAlgorithmException(e.getMessage(), e);
    }
  }

  /**
   * Parses a tagged COSE_Sign1 structure.
   *
   * @param value the generic CBOR data.
   * @return the parsed structure.
   * @throws CodecException if the structure is invalid, untagged, has a non-empty unprotected
   *         header or a detached payload.
   */
  public static CoseSign1 parse(Object value) throws CodecException {
    if (!(value instanceof CborTaggedObject) || ((CborTaggedObject) value).tag() != TAG) {
      throw new CodecException("not a tagged COSE_Sign1");
    }

    Object v = ((CborTaggedObject) value).value();
    if (!(v instanceof List) || ((List<?>) v).size() != 4) {
      throw new CodecException("COSE_Sign1 is not an array of 4 elements");
    }

    List<?> list = (List<?>) v;
    Object prot = list.get(0);
    Object unprot = list.get(1);
    Object pl = list.get(2);
    Object sig = list.get(3);
    if (!(prot instanceof byte[]) || !(pl instanceof byte[]) || !(sig instanceof byte[])) {
      throw new CodecException("invalid COSE_Sign1");
    }

    if (!(unprot instanceof Map) || !((Map<?, ?>) unprot).isEmpty()) {
      throw new CodecException("unprotected header of COSE_Sign1 is not an empty map");
    }

    byte[] protectedBytes = (byte[]) prot;
    if (protectedBytes.length == 0) {
      throw new CodecException("protected header of COSE_Sign1 is empty");
    }
    CborMap protectedHeader = CoseUtil.decodeMap(protectedBytes);
    return new CoseSign1(protectedBytes, protectedHeader, (byte[]) pl, (byte[]) sig);
  }

  /**
   * Creates a signed COSE_Sign1 structure.
   *
   * @param protectedHeader the protected header, the parameter alg is set by this method.
   * @param payload the payload.
   * @param alg the signature algorithm.
   * @param publicKey the public key of the signing key.
   * @param privateKey the signing key.
   * @return the signed structure.
   * @throws CodecException if the header cannot be encoded.
   * @throws SignatureException if the signature cannot be computed.
   */
  public static CoseSign1 sign(Map<Long, Object> protectedHeader, byte[] payload,
                               CoseAlgorithm alg, CoseKey publicKey, PrivateKey privateKey)
      throws CodecException, SignatureException {
    Args.notNull(alg, "alg");
    protectedHeader.put(HDR_ALG, (long) alg.id());
    byte[] protectedBytes = CoseUtil.encode(protectedHeader);

    try {
      SignAlgo signAlgo = alg.signAlgo(publicKey);
      Signature sig = signAlgo.newSignature();
      sig.initSign(privateKey);
      sig.update(toBeSigned(protectedBytes, payload));
      byte[] sigValue = sig.sign();
      if (alg.isEcdsa()) {
        sigValue = CoseAlgorithm.ecdsaDerSigToCose(sigValue, publicKey.ecFieldByteSize());
      }
      return new CoseSign1(protectedBytes, CoseUtil.decodeMap(protectedBytes),
          payload, sigValue);
    } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidKeyException e) {
      throw new SignatureException("could not sign: " + e.getMessage(), e);
    }
  }

  /**
   * Returns the Sig_structure {@code ["Signature1", protected, h'', payload]}.
   */
  static byte[] toBeSigned(byte[] protectedBytes, byte[] payload) {
    try {
      return CoseUtil.encode(Arrays.asList("Signature1", protectedBytes, new byte[0], payload));
    } catch (CodecException e) {
      throw new IllegalStateException("could not encode Sig_structure", e);
    }
  }

}
