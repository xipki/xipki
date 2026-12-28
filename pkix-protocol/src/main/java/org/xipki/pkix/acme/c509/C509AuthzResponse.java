// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The authorization object (RFC 8555, Section 7.1.4).
 *
 * @author Lijun Liao (xipki)
 */
public class C509AuthzResponse extends C509AcmeObject {

  private C509Identifier identifier;

  private Integer status;

  private Long expires;

  private List<C509ChallengeResponse> challenges;

  private Boolean wildcard;

  public C509Identifier identifier() {
    return identifier;
  }

  public C509AuthzResponse setIdentifier(C509Identifier identifier) {
    this.identifier = identifier;
    return this;
  }

  public Integer status() {
    return status;
  }

  public C509AuthzResponse setStatus(Integer status) {
    this.status = status;
    return this;
  }

  public Long expires() {
    return expires;
  }

  public C509AuthzResponse setExpires(Long expires) {
    this.expires = expires;
    return this;
  }

  public List<C509ChallengeResponse> challenges() {
    return challenges;
  }

  public C509AuthzResponse setChallenges(List<C509ChallengeResponse> challenges) {
    this.challenges = challenges;
    return this;
  }

  public Boolean wildcard() {
    return wildcard;
  }

  public C509AuthzResponse setWildcard(Boolean wildcard) {
    this.wildcard = wildcard;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, status);
    put(map, 2, identifier);
    put(map, 3, expires);
    put(map, 4, challenges);
    put(map, 5, wildcard);
    return map;
  }

  public static C509AuthzResponse parse(CborMap map) throws CodecException {
    C509AuthzResponse a = new C509AuthzResponse()
        .setStatus(CoseUtil.getInt(map, 1, "status"))
        .setIdentifier(C509Identifier.parse(CoseUtil.getNnMap(map, 2, "identifier")))
        .setExpires(CoseUtil.getLong(map, 3, "expires"))
        .setWildcard(CoseUtil.getBool(map, 5, "wildcard"));

    List<CborMap> challs = getMaps(map, 4, "challenges");
    if (challs != null) {
      List<C509ChallengeResponse> list = new ArrayList<>(challs.size());
      for (CborMap m : challs) {
        list.add(C509ChallengeResponse.parse(m));
      }
      a.setChallenges(list);
    }
    return a;
  }

}
