// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.pkix.acme.AuthzStatus;

import java.util.ArrayList;
import java.util.List;

/**
 * Authz Response payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AuthzResponse implements JsonEncodable {

  private final AuthzStatus status;

  private final String expires;

  private final X509Identifier identifier;

  private final List<X509ChallengeResponse> challenges;

  /** RFC 8555, Section 7.1.4: true for the authorization of a wildcard name, else absent. */
  private final Boolean wildcard;

  public X509AuthzResponse(AuthzStatus status, String expires, X509Identifier identifier,
                      List<X509ChallengeResponse> challenges) {
    this(status, expires, identifier, challenges, null);
  }

  public X509AuthzResponse(AuthzStatus status, String expires, X509Identifier identifier,
                      List<X509ChallengeResponse> challenges, Boolean wildcard) {
    this.status = status;
    this.expires = expires;
    this.identifier = identifier;
    this.challenges = challenges;
    this.wildcard = wildcard;
  }

  public Boolean wildcard() {
    return wildcard;
  }

  public AuthzStatus status() {
    return status;
  }

  public String expires() {
    return expires;
  }

  public X509Identifier identifier() {
    return identifier;
  }

  public List<X509ChallengeResponse> challenges() {
    return challenges;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("status", status).put("expires", expires)
        .put("identifier", identifier).putEncodables("challenges", challenges)
        .put("wildcard", wildcard);
  }

  public static X509AuthzResponse parse(JsonMap json) throws CodecException {
    AuthzStatus status = json.getEnum("status", AuthzStatus.class);

    JsonMap map = json.getMap("identifier");
    X509Identifier identifier = (map == null) ? null : X509Identifier.parse(map);

    JsonList list = json.getList("challenges");
    List<X509ChallengeResponse> challenges = null;
    if (list != null) {
      challenges = new ArrayList<>(list.size());
      for (JsonMap v : list.toMapList()) {
        challenges.add(X509ChallengeResponse.parse(v));
      }
    }

    return new X509AuthzResponse(status, json.getString("expires"), identifier, challenges,
        json.getBool("wildcard"));
  }

}
