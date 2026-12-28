// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.pkix.acme.ChallengeStatus;

/**
 * Challenge Response payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509ChallengeResponse implements JsonEncodable {

  private final ChallengeStatus status;

  private final String type;

  private final String url;

  private final String token;

  private final String validated;

  public X509ChallengeResponse(ChallengeStatus status, String type, String url,
                           String token, String validated) {
    this.status = status;
    this.type = type;
    this.url = url;
    this.token = token;
    this.validated = validated;
  }

  public String type() {
    return type;
  }

  public String url() {
    return url;
  }

  public String token() {
    return token;
  }

  public ChallengeStatus status() {
    return status;
  }

  public String validated() {
    return validated;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("status", status).put("type", type)
        .put("url", url).put("token", token).put("validated", validated);
  }

  public static X509ChallengeResponse parse(JsonMap json) throws CodecException {
    ChallengeStatus status = json.getEnum("status", ChallengeStatus.class);
    return new X509ChallengeResponse(status, json.getString("type"),
        json.getString("url"), json.getString("token"), json.getString("validated"));
  }

}
