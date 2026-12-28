// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.pkix.acme.AccountStatus;

import java.util.List;

/**
 * Account Response payload.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AccountResponse implements JsonEncodable {

  private final AccountStatus status;

  private final List<String> contact;

  private final X509JoseMessage externalAccountBinding;

  private final Boolean termsOfServiceAgreed;

  private final String orders;

  public X509AccountResponse(
      AccountStatus status, List<String> contact, X509JoseMessage externalAccountBinding,
      Boolean termsOfServiceAgreed, String orders) {
    this.status = status;
    this.contact = contact;
    this.externalAccountBinding = externalAccountBinding;
    this.termsOfServiceAgreed = termsOfServiceAgreed;
    this.orders = orders;
  }

  public AccountStatus status() {
    return status;
  }

  public List<String> contact() {
    return contact;
  }

  public X509JoseMessage externalAccountBinding() {
    return externalAccountBinding;
  }

  public Boolean termsOfServiceAgreed() {
    return termsOfServiceAgreed;
  }

  public String orders() {
    return orders;
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap().putEnum("status", status).putStrings("contact", contact)
        .put("externalAccountBinding", externalAccountBinding)
        .put("termsOfServiceAgreed", termsOfServiceAgreed).put("orders", orders);
  }

  public static X509AccountResponse parse(JsonMap json) throws CodecException {
    AccountStatus status = json.getEnum("status", AccountStatus.class);
    JsonMap map = json.getMap("externalAccountBinding");
    X509JoseMessage externalAccountBinding = (map == null) ? null : X509JoseMessage.parse(map);
    return new X509AccountResponse(status, json.getStringList("contact"),
        externalAccountBinding, json.getBool("termsOfServiceAgreed"), json.getString("orders"));
  }

}
