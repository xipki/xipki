// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseMac0;
import org.xipki.pkix.cose.CoseUtil;

import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The CWT of the external account binding, protected by a COSE_Mac0 structure.
 *
 * @author Lijun Liao (xipki)
 */
public final class C509EabCwt {

  private final CoseMac0 mac0;

  private final byte[] kid;

  private final String aud;

  private final CoseKey key;

  private C509EabCwt(CoseMac0 mac0, byte[] kid, String aud, CoseKey key) {
    this.mac0 = mac0;
    this.kid = kid;
    this.aud = aud;
    this.key = key;
  }

  public byte[] kid() {
    return kid.clone();
  }

  public String aud() {
    return aud;
  }

  public CoseKey key() {
    return key;
  }

  public Object toCbor() {
    return mac0.toCbor();
  }

  public boolean verify(byte[] macKey) throws GeneralSecurityException {
    return mac0.verify(macKey);
  }

  public static C509EabCwt parse(Object value) throws CodecException {
    CoseMac0 mac0 = CoseMac0.parse(value);
    byte[] kid = CoseUtil.getNnBytes(mac0.protectedHeader(), C509Acme.HDR_KID, "kid");
    CborMap claims = CoseUtil.decodeMap(mac0.payload());
    String aud = CoseUtil.getNnText(claims, C509Acme.CLAIM_AUD, "aud");
    CborMap cnf = CoseUtil.getNnMap(claims, C509Acme.CLAIM_CNF, "cnf");
    Object coseKey = cnf.get(C509Acme.CNF_COSE_KEY);
    if (coseKey == null) {
      throw new CodecException("cnf.COSE_Key is not present");
    }
    return new C509EabCwt(mac0, kid, aud, CoseKey.parse(coseKey));
  }

  /**
   * Creates the EAB CWT.
   *
   * @param kid the key identifier given by the CA.
   * @param macKey the MAC key given by the CA.
   * @param alg the MAC algorithm.
   * @param newAccountUrl the newAccount URL.
   * @param accountKey the account key.
   * @return the EAB CWT.
   * @throws CodecException if the CWT cannot be encoded.
   * @throws GeneralSecurityException if the MAC cannot be computed.
   */
  public static C509EabCwt create(byte[] kid, byte[] macKey, CoseAlgorithm alg,
                                  String newAccountUrl, CoseKey accountKey)
      throws CodecException, GeneralSecurityException {
    Map<Long, Object> hdr = new LinkedHashMap<>();
    hdr.put(C509Acme.HDR_KID, kid);
    Map<Long, Object> claims = new LinkedHashMap<>();
    claims.put(C509Acme.CLAIM_AUD, newAccountUrl);
    claims.put(C509Acme.CLAIM_CNF, C509AcmeRequestCwt.kccs(accountKey).get(C509Acme.CLAIM_CNF));
    CoseMac0 mac0 = CoseMac0.create(hdr, CoseUtil.encode(claims), alg, macKey);
    return parse(mac0.toCbor());
  }

}
