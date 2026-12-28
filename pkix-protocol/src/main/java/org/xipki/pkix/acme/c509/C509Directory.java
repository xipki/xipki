// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.List;
import java.util.Map;

/**
 * The directory (RFC 8555, Section 7.1.1).
 *
 * @author Lijun Liao (xipki)
 */
public class C509Directory extends C509AcmeObject {

  /**
   * The meta field of the directory.
   */
  public static class Meta extends C509AcmeObject {

    private final String termsOfService;

    private final String website;

    private final List<String> caaIdentities;

    private final Boolean externalAccountRequired;

    public Meta(String termsOfService, String website, List<String> caaIdentities,
                Boolean externalAccountRequired) {
      this.termsOfService = termsOfService;
      this.website = website;
      this.caaIdentities = caaIdentities;
      this.externalAccountRequired = externalAccountRequired;
    }

    public String termsOfService() {
      return termsOfService;
    }

    public String website() {
      return website;
    }

    public List<String> caaIdentities() {
      return caaIdentities;
    }

    public Boolean externalAccountRequired() {
      return externalAccountRequired;
    }

    @Override
    public Map<Long, Object> toMap() {
      Map<Long, Object> map = newMap();
      put(map, 1, termsOfService);
      put(map, 2, website);
      put(map, 3, caaIdentities);
      put(map, 4, externalAccountRequired);
      return map;
    }

    public static Meta parse(CborMap map) throws CodecException {
      return new Meta(CoseUtil.getText(map, 1, "termsOfService"),
          CoseUtil.getText(map, 2, "website"), getTexts(map, 3, "caaIdentities"),
          CoseUtil.getBool(map, 4, "externalAccountRequired"));
    }

  }

  private final String newNonce;

  private final String newAccount;

  private final String newOrder;

  private final String newAuthz;

  private final String revokeCert;

  private final String keyChange;

  private final Meta meta;

  public C509Directory(String newNonce, String newAccount, String newOrder, String newAuthz,
                   String revokeCert, String keyChange, Meta meta) {
    this.newNonce = newNonce;
    this.newAccount = newAccount;
    this.newOrder = newOrder;
    this.newAuthz = newAuthz;
    this.revokeCert = revokeCert;
    this.keyChange = keyChange;
    this.meta = meta;
  }

  public String newNonce() {
    return newNonce;
  }

  public String newAccount() {
    return newAccount;
  }

  public String newOrder() {
    return newOrder;
  }

  public String newAuthz() {
    return newAuthz;
  }

  public String revokeCert() {
    return revokeCert;
  }

  public String keyChange() {
    return keyChange;
  }

  public Meta meta() {
    return meta;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, newNonce);
    put(map, 2, newAccount);
    put(map, 3, newOrder);
    put(map, 4, newAuthz);
    put(map, 5, revokeCert);
    put(map, 6, keyChange);
    put(map, 7, meta);
    return map;
  }

  public static C509Directory parse(CborMap map) throws CodecException {
    CborMap meta = CoseUtil.getMap(map, 7, "meta");
    return new C509Directory(CoseUtil.getNnText(map, 1, "newNonce"),
        CoseUtil.getNnText(map, 2, "newAccount"), CoseUtil.getNnText(map, 3, "newOrder"),
        CoseUtil.getText(map, 4, "newAuthz"), CoseUtil.getNnText(map, 5, "revokeCert"),
        CoseUtil.getNnText(map, 6, "keyChange"), meta == null ? null : Meta.parse(meta));
  }

}
