// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.msg;

import org.xipki.ca.gateway.acme.type.AuthzStatus;
import org.xipki.ca.gateway.acme.type.Identifier;
import org.xipki.util.codec.CodecException;
import org.xipki.util.codec.json.JsonEncodable;
import org.xipki.util.codec.json.JsonList;
import org.xipki.util.codec.json.JsonMap;

import java.util.ArrayList;
import java.util.List;

/**
 * Authz Response payload.
 *
 * @author Lijun Liao (xipki)
 */
public class AuthzResponse implements JsonEncodable {

  private final AuthzStatus status;

  private final String expires;

  private final Identifier identifier;

  private final List<ChallengeResponse> challenges;

  /**
   * RFC 8555, Section 7.1.4: true if the authorization is for a wildcard domain name,
   * {@code null} (field absent) otherwise.
   */
  private final Boolean wildcard;

  public AuthzResponse(AuthzStatus status, String expires, Identifier identifier,
                      List<ChallengeResponse> challenges) {
    this(status, expires, identifier, challenges, null);
  }

  public AuthzResponse(AuthzStatus status, String expires, Identifier identifier,
                      List<ChallengeResponse> challenges, Boolean wildcard) {
    this.status = status;
    this.expires = expires;
    this.identifier = identifier;
    this.challenges = challenges;
    this.wildcard = wildcard;
  }

  public AuthzStatus status() {
    return status;
  }

  public String expires() {
    return expires;
  }

  public Identifier identifier() {
    return identifier;
  }

  public List<ChallengeResponse> challenges() {
    return challenges;
  }

  public Boolean wildcard() {
    return wildcard;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("status", status).put("expires", expires)
        .put("identifier", identifier).putEncodables("challenges", challenges)
        .put("wildcard", wildcard);
  }

  public static AuthzResponse parse(JsonMap json) throws CodecException {
    AuthzStatus status = json.getEnum("status", AuthzStatus.class);

    JsonMap map = json.getMap("identifier");
    Identifier identifier = (map == null) ? null : Identifier.parse(map);

    JsonList list = json.getList("challenges");
    List<ChallengeResponse> challenges = null;
    if (list != null) {
      challenges = new ArrayList<>(list.size());
      for (JsonMap v : list.toMapList()) {
        challenges.add(ChallengeResponse.parse(v));
      }
    }

    return new AuthzResponse(status, json.getString("expires"), identifier, challenges,
        json.getBool("wildcard"));
  }

}
