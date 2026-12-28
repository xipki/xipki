// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseSign1;
import org.xipki.pkix.cose.CoseUtil;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SignatureException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The ACME request CWT (draft-liao-acme-c509, Section "ACME Request CWT"): a CWT protected
 * by a tagged COSE_Sign1 structure, which replaces the JWS of JSON ACME.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509AcmeRequestCwt {

  private final CoseSign1 sign1;

  private final byte[] kid;

  private final CoseKey key;

  private final String aud;

  private final byte[] nonce;

  private final boolean payloadPresent;

  private final Object payload;

  private C509AcmeRequestCwt(CoseSign1 sign1, byte[] kid, CoseKey key, String aud, byte[] nonce,
                         boolean payloadPresent, Object payload) {
    this.sign1 = sign1;
    this.kid = kid;
    this.key = key;
    this.aud = aud;
    this.nonce = nonce;
    this.payloadPresent = payloadPresent;
    this.payload = payload;
  }

  /**
   * Returns the kid header parameter.
   *
   * @return the kid, the UTF-8 encoding of the account URL, null if absent.
   */
  public byte[] kid() {
    return kid == null ? null : kid.clone();
  }

  /**
   * Returns the kid header parameter as text.
   *
   * @return the account URL, null if absent.
   */
  public String kidText() {
    return kid == null ? null : new String(kid, StandardCharsets.UTF_8);
  }

  /**
   * Returns the public key of the kccs header parameter.
   *
   * @return the key, null if absent.
   */
  public CoseKey key() {
    return key;
  }

  public String aud() {
    return aud;
  }

  public byte[] nonce() {
    return nonce == null ? null : nonce.clone();
  }

  /**
   * Whether the claim acme_payload is present. It is absent in POST-as-GET requests.
   *
   * @return whether the payload is present.
   */
  public boolean payloadPresent() {
    return payloadPresent;
  }

  /**
   * Returns the claim acme_payload.
   *
   * @return the payload as generic CBOR data, null if absent.
   */
  public Object payload() {
    return payload;
  }

  /**
   * Returns the claim acme_payload as map.
   *
   * @return the payload.
   * @throws CodecException if the payload is absent or not a map.
   */
  public CborMap payloadMap() throws CodecException {
    if (!payloadPresent) {
      throw new CodecException("acme_payload is not present");
    }
    return CoseUtil.toMap(payload, "acme_payload");
  }

  public CoseAlgorithm algorithm() throws NoSuchAlgorithmException {
    return sign1.algorithm();
  }

  public boolean verify(CoseKey key) throws NoSuchAlgorithmException, InvalidKeyException {
    return sign1.verify(key);
  }

  public byte[] getEncoded() {
    return sign1.getEncoded();
  }

  public static C509AcmeRequestCwt parse(byte[] encoded) throws CodecException {
    return parse(CoseUtil.decode(encoded));
  }

  /**
   * Parses an ACME request CWT.
   *
   * @param value the generic CBOR data.
   * @return the parsed CWT.
   * @throws CodecException if the CWT is invalid: not a tagged COSE_Sign1, non-empty
   *         unprotected header, both or none of kid and kccs, or no aud claim.
   */
  public static C509AcmeRequestCwt parse(Object value) throws CodecException {
    CoseSign1 sign1 = CoseSign1.parse(value);
    CborMap hdr = sign1.protectedHeader();

    byte[] kid = CoseUtil.getBytes(hdr, C509Acme.HDR_KID, "kid");
    CborMap kccs = CoseUtil.getMap(hdr, C509Acme.HDR_KCCS, "kccs");
    if (kid != null && kccs != null) {
      throw new CodecException("both kid and kccs are present");
    }

    CoseKey key = null;
    if (kccs != null) {
      CborMap cnf = CoseUtil.getNnMap(kccs, C509Acme.CLAIM_CNF, "kccs.cnf");
      Object coseKey = cnf.get(C509Acme.CNF_COSE_KEY);
      if (coseKey == null) {
        throw new CodecException("kccs.cnf.COSE_Key is not present");
      }
      key = CoseKey.parse(coseKey);
    }

    CborMap claims = CoseUtil.decodeMap(sign1.payload());
    String aud = CoseUtil.getNnText(claims, C509Acme.CLAIM_AUD, "aud");
    byte[] nonce = CoseUtil.getBytes(claims, C509Acme.CLAIM_ACME_NONCE, "acme_nonce");
    boolean payloadPresent = claims.containsKey(C509Acme.CLAIM_ACME_PAYLOAD);
    Object payload = claims.get(C509Acme.CLAIM_ACME_PAYLOAD);
    return new C509AcmeRequestCwt(sign1, kid, key, aud, nonce, payloadPresent, payload);
  }

  /**
   * Creates a signed ACME request CWT.
   *
   * @param url the request URL (claim aud).
   * @param nonce the nonce, null to omit (inner CWT of the key change).
   * @param payload the payload: null for POST-as-GET, a {@link C509AcmeObject}, a
   *        {@link Map} or other generic CBOR data.
   * @param accountUrl the account URL (header kid), null to use the header kccs.
   * @param alg the signature algorithm.
   * @param publicKey the public key; put in the header kccs if accountUrl is null.
   * @param privateKey the signing key.
   * @return the signed CWT.
   * @throws CodecException if the CWT cannot be encoded.
   * @throws SignatureException if the signature cannot be computed.
   */
  public static C509AcmeRequestCwt sign(String url, byte[] nonce, Object payload, String accountUrl,
                                    CoseAlgorithm alg, CoseKey publicKey, PrivateKey privateKey)
      throws CodecException, SignatureException {
    Args.notNull(url, "url");
    Map<Long, Object> hdr = new LinkedHashMap<>();
    if (accountUrl != null) {
      hdr.put(C509Acme.HDR_KID, accountUrl.getBytes(StandardCharsets.UTF_8));
    } else {
      hdr.put(C509Acme.HDR_KCCS, kccs(publicKey));
    }

    Map<Long, Object> claims = new LinkedHashMap<>();
    claims.put(C509Acme.CLAIM_AUD, url);
    if (nonce != null) {
      claims.put(C509Acme.CLAIM_ACME_NONCE, nonce);
    }
    if (payload != null) {
      claims.put(C509Acme.CLAIM_ACME_PAYLOAD,
          payload instanceof C509AcmeObject ? ((C509AcmeObject) payload).toMap() : payload);
    }

    CoseSign1 sign1 = CoseSign1.sign(hdr, CoseUtil.encode(claims), alg, publicKey, privateKey);
    return parse(sign1.toCbor());
  }

  /**
   * Returns the CWT Claims Set {8: {1: COSE_Key}} of the kccs header parameter.
   */
  static Map<Long, Object> kccs(CoseKey key) {
    Map<Long, Object> cnf = new LinkedHashMap<>();
    cnf.put(C509Acme.CNF_COSE_KEY, key.toCbor());
    Map<Long, Object> ccs = new LinkedHashMap<>();
    ccs.put(C509Acme.CLAIM_CNF, cnf);
    return ccs;
  }

}
