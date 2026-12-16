// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.ca.gateway.acme.msg.AuthzResponse;
import org.xipki.ca.gateway.acme.msg.ChallengeResponse;
import org.xipki.ca.gateway.acme.type.AuthzStatus;
import org.xipki.ca.gateway.acme.type.Identifier;
import org.xipki.util.codec.Args;
import org.xipki.util.codec.CodecException;
import org.xipki.util.codec.json.JsonBuilder;
import org.xipki.util.codec.json.JsonEncodable;
import org.xipki.util.codec.json.JsonList;
import org.xipki.util.codec.json.JsonMap;
import org.xipki.util.codec.json.JsonParser;
import org.xipki.util.extra.misc.CompareUtil;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * ACME Authz.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeAuthz implements JsonEncodable {

  private final int subId;

  /**
   * The identifier of the authorization. For a wildcard domain name, it is the domain name
   * without the prefix "*." (RFC 8555, Section 7.1.4), see {@link #wildcard}.
   */
  private final AcmeIdentifier identifier;

  private final boolean wildcard;

  private AuthzStatus status;

  private Instant expires;

  private List<AcmeChallenge> challenges;

  private AcmeOrder order;

  public AcmeAuthz(int subId, AcmeIdentifier identifier) {
    this(subId, identifier, false);
  }

  /**
   * Constructor.
   * @param subId the sub-ID within the order.
   * @param identifier the identifier. A dns identifier with the prefix "*." is stored
   *        without the prefix, and the authorization is marked as wildcard.
   * @param wildcard whether the authorization is for a wildcard domain name.
   */
  public AcmeAuthz(int subId, AcmeIdentifier identifier, boolean wildcard) {
    this.subId = subId;
    Args.notNull(identifier, "identifier");
    if ("dns".equals(identifier.type()) && identifier.value().startsWith("*.")) {
      identifier = new AcmeIdentifier(identifier.type(), identifier.value().substring(2));
      wildcard = true;
    }
    this.identifier = identifier;
    this.wildcard = wildcard;
  }

  @Override
  public JsonMap toCodec() {
    JsonMap ret = new JsonMap().put("subId", subId)
        .put("identifier", identifier).put("wildcard", wildcard ? Boolean.TRUE : null)
        .putEnum("status", status)
        .put("expires", expires == null ? null : expires.getEpochSecond());

    if (challenges != null) {
      JsonList challMaps = new JsonList();
      for (AcmeChallenge m : challenges) {
        challMaps.add(m.toCodec());
      }
      ret.put("challenges", challMaps);
    }
    return ret;
  }

  public static AcmeAuthz parse(JsonMap json) throws CodecException {
    int subId = json.getNnInt("subId");

    AcmeIdentifier identifier = AcmeIdentifier.parse(json.getNnMap("identifier"));
    AuthzStatus status = json.getEnum("status", AuthzStatus.class);

    Long l = json.getLong("expires");
    Instant expires = (l == null) ? null : Instant.ofEpochSecond(l);

    JsonList challMaps = json.getList("challenges");

    // authorizations stored by former versions keep the prefix "*." in the identifier,
    // the constructor converts them.
    Boolean wildcard = json.getBool("wildcard");
    AcmeAuthz authz = new AcmeAuthz(subId, identifier, wildcard != null && wildcard);
    List<AcmeChallenge> challenges = null;
    if (challMaps != null) {
      challenges = new ArrayList<>(challMaps.size());
      for (JsonMap m : challMaps.toMapList()) {
        AcmeChallenge chall = AcmeChallenge.parse(m);
        chall.setAuthz(authz);
        challenges.add(chall);
      }
    }

    authz.status = status;
    authz.expires = expires;
    authz.challenges = challenges;
    return authz;
  }

  public AcmeOrder order() {
    return order;
  }

  public void setOrder(AcmeOrder order) {
    this.order = order;
  }

  public int subId() {
    return subId;
  }

  public AuthzStatus status() {
    return status;
  }

  public void setStatus(AuthzStatus status) {
    markOrder();
    this.status = status;
  }

  public Instant expires() {
    return expires;
  }

  public void setExpires(Instant expires) {
    markOrder();
    this.expires = expires;
  }

  /**
   * The identifier of the authorization, without the prefix "*." for wildcard domain names.
   * @return the identifier of the authorization.
   */
  public AcmeIdentifier identifier() {
    return identifier;
  }

  public boolean wildcard() {
    return wildcard;
  }

  /**
   * The identifier as requested in the order, with the prefix "*." for wildcard domain names.
   * @return the identifier as requested in the order.
   */
  public Identifier orderIdentifier() {
    return new Identifier(identifier.type(), wildcard ? "*." + identifier.value()
        : identifier.value());
  }

  public List<AcmeChallenge> challenges() {
    return challenges;
  }

  public void setChallenges(List<AcmeChallenge> challenges) {
    markOrder();
    this.challenges = challenges;
    if (challenges != null) {
      for (AcmeChallenge chall : challenges) {
        chall.setAuthz(this);
      }
    }
  }

  void markOrder() {
    if (order != null) {
      order.markMe();
    }
  }

  public AuthzResponse toResponse(String baseUrl, long orderId) {
    List<ChallengeResponse> challResps = new ArrayList<>(challenges.size());
    for (AcmeChallenge chall : challenges) {
      challResps.add(chall.toChallengeResponse(baseUrl, orderId, subId));
    }
    return new AuthzResponse(status, expires.toString(), identifier.toIdentifier(), challResps,
        wildcard ? Boolean.TRUE : null);
  }

  public String getUrl(String baseUrl) {
    AuthzId authzId = new AuthzId(order.id(), subId);
    return baseUrl + "authz/" + authzId.toIdText();
  }

  @Override
  public boolean equals(Object other) {
    if (!(other instanceof AcmeAuthz)) {
      return false;
    }

    AcmeAuthz b = (AcmeAuthz) other;
    return status == b.status && subId == b.subId && wildcard == b.wildcard
        && CompareUtil.equals(expires,    b.expires)
        && CompareUtil.equals(identifier, b.identifier)
        && CompareUtil.equals(challenges, b.challenges);
  }

  public AcmeAuthz copy() {
    AcmeAuthz copy = new AcmeAuthz(subId, identifier, wildcard);
    copy.status  = status;
    copy.expires = expires;
    if (challenges != null) {
      copy.challenges = new ArrayList<>(challenges.size());
      for (AcmeChallenge chall : challenges) {
        copy.challenges.add(chall.copy());
      }
    }

    return copy;
  }

  public static String encodeAuthzs(List<AcmeAuthz> authzs) {
    JsonList maps = new JsonList();
    for (AcmeAuthz m : authzs) {
      maps.add(m.toCodec());
    }
    return JsonBuilder.toJson(maps);
  }

  public static List<AcmeAuthz> decodeAuthzs(String encoded) throws CodecException {
    JsonList list = JsonParser.parseList(encoded, false);
    List<AcmeAuthz> ret = new ArrayList<>(list.size());
    for (JsonMap map : list.toMapList()) {
      ret.add(AcmeAuthz.parse(map));
    }
    return ret;
  }

}
