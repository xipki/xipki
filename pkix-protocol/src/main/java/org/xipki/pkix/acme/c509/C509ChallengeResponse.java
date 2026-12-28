// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.Map;

/**
 * The challenge object (RFC 8555, Section 8). The token is a byte string.
 *
 * @author Lijun Liao (xipki)
 */
public class C509ChallengeResponse extends C509AcmeObject {

  private String type;

  private String url;

  private Integer status;

  private Long validated;

  private C509Problem error;

  private byte[] token;

  public String type() {
    return type;
  }

  public C509ChallengeResponse setType(String type) {
    this.type = type;
    return this;
  }

  public String url() {
    return url;
  }

  public C509ChallengeResponse setUrl(String url) {
    this.url = url;
    return this;
  }

  public Integer status() {
    return status;
  }

  public C509ChallengeResponse setStatus(Integer status) {
    this.status = status;
    return this;
  }

  public Long validated() {
    return validated;
  }

  public C509ChallengeResponse setValidated(Long validated) {
    this.validated = validated;
    return this;
  }

  public C509Problem error() {
    return error;
  }

  public C509ChallengeResponse setError(C509Problem error) {
    this.error = error;
    return this;
  }

  public byte[] token() {
    return token;
  }

  public C509ChallengeResponse setToken(byte[] token) {
    this.token = token;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, status);
    put(map, 2, type);
    put(map, 3, url);
    put(map, 4, validated);
    put(map, 5, error);
    put(map, 6, token);
    return map;
  }

  public static C509ChallengeResponse parse(CborMap map) throws CodecException {
    CborMap error = CoseUtil.getMap(map, 5, "error");
    return new C509ChallengeResponse().setStatus(CoseUtil.getInt(map, 1, "status"))
        .setType(CoseUtil.getNnText(map, 2, "type"))
        .setUrl(CoseUtil.getNnText(map, 3, "url"))
        .setValidated(CoseUtil.getLong(map, 4, "validated"))
        .setError(error == null ? null : C509Problem.parse(error))
        .setToken(CoseUtil.getBytes(map, 6, "token"));
  }

}
