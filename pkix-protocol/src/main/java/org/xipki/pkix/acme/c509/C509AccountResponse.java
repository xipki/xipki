// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.List;
import java.util.Map;

/**
 * The account object (RFC 8555, Section 7.1.2), also used as payload of the account update and
 * deactivation requests. The newAccount request uses {@link C509NewAccountPayload}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AccountResponse extends C509AcmeObject {

  private Integer status;

  private List<String> contact;

  private Boolean termsOfServiceAgreed;

  /** The EAB CWT as generic CBOR data. */
  private Object externalAccountBinding;

  private String orders;

  public Integer status() {
    return status;
  }

  public C509AccountResponse setStatus(Integer status) {
    this.status = status;
    return this;
  }

  public List<String> contact() {
    return contact;
  }

  public C509AccountResponse setContact(List<String> contact) {
    this.contact = contact;
    return this;
  }

  public Boolean termsOfServiceAgreed() {
    return termsOfServiceAgreed;
  }

  public C509AccountResponse setTermsOfServiceAgreed(Boolean termsOfServiceAgreed) {
    this.termsOfServiceAgreed = termsOfServiceAgreed;
    return this;
  }

  public Object externalAccountBinding() {
    return externalAccountBinding;
  }

  public C509AccountResponse setExternalAccountBinding(Object externalAccountBinding) {
    this.externalAccountBinding = externalAccountBinding;
    return this;
  }

  public String orders() {
    return orders;
  }

  public C509AccountResponse setOrders(String orders) {
    this.orders = orders;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 1, status);
    put(map, 2, contact);
    put(map, 3, termsOfServiceAgreed);
    put(map, 4, externalAccountBinding);
    put(map, 5, orders);
    return map;
  }

  public static C509AccountResponse parse(CborMap map) throws CodecException {
    return new C509AccountResponse().setStatus(CoseUtil.getInt(map, 1, "status"))
        .setContact(getTexts(map, 2, "contact"))
        .setTermsOfServiceAgreed(CoseUtil.getBool(map, 3, "termsOfServiceAgreed"))
        .setExternalAccountBinding(map.get(4L))
        .setOrders(CoseUtil.getText(map, 5, "orders"));
  }

}
