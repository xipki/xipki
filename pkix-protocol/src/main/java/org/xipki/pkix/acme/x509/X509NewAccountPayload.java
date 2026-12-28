// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;

import java.util.List;

/**
 * New Account Payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509NewAccountPayload implements JsonEncodable {

  private final Boolean termsOfServiceAgreed;

  private final Boolean onlyReturnExisting;

  private final List<String> contact;

  private final X509JoseMessage externalAccountBinding;

  public X509NewAccountPayload(
      Boolean termsOfServiceAgreed, Boolean onlyReturnExisting,
      List<String> contact, X509JoseMessage externalAccountBinding) {
    this.termsOfServiceAgreed = termsOfServiceAgreed;
    this.onlyReturnExisting = onlyReturnExisting;
    this.contact = contact;
    this.externalAccountBinding = externalAccountBinding;
  }

  public Boolean termsOfServiceAgreed() {
    return termsOfServiceAgreed;
  }

  public Boolean onlyReturnExisting() {
    return onlyReturnExisting;
  }

  public List<String> contact() {
    return contact;
  }

  public X509JoseMessage externalAccountBinding() {
    return externalAccountBinding;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().put("termsOfServiceAgreed", termsOfServiceAgreed)
        .put("onlyReturnExisting", onlyReturnExisting).putStrings("contact", contact)
        .put("externalAccountBinding", externalAccountBinding);
  }

  public static X509NewAccountPayload parse(JsonMap json) throws CodecException {
    JsonMap map = json.getMap("externalAccountBinding");
    X509JoseMessage externalAccountBinding = (map == null) ? null : X509JoseMessage.parse(map);
    return new X509NewAccountPayload(json.getBool("termsOfServiceAgreed"),
        json.getBool("onlyReturnExisting"), json.getStringList("contact"), externalAccountBinding);
  }

}
