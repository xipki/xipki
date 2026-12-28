// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.c509;

import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cose.CoseUtil;

import java.util.List;
import java.util.Map;

/**
 * Payload of the newAccount request (RFC 8555, Section 7.3), with the keys of the account
 * object: {? 2: contact, ? 3: termsOfServiceAgreed, ? 4: externalAccountBinding,
 * ? 6: onlyReturnExisting}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509NewAccountPayload extends C509AcmeObject {

  private List<String> contact;

  private Boolean termsOfServiceAgreed;

  /** The EAB CWT as generic CBOR data. */
  private Object externalAccountBinding;

  private Boolean onlyReturnExisting;

  public List<String> contact() {
    return contact;
  }

  public C509NewAccountPayload setContact(List<String> contact) {
    this.contact = contact;
    return this;
  }

  public Boolean termsOfServiceAgreed() {
    return termsOfServiceAgreed;
  }

  public C509NewAccountPayload setTermsOfServiceAgreed(Boolean termsOfServiceAgreed) {
    this.termsOfServiceAgreed = termsOfServiceAgreed;
    return this;
  }

  public Object externalAccountBinding() {
    return externalAccountBinding;
  }

  public C509NewAccountPayload setExternalAccountBinding(Object externalAccountBinding) {
    this.externalAccountBinding = externalAccountBinding;
    return this;
  }

  public Boolean onlyReturnExisting() {
    return onlyReturnExisting;
  }

  public C509NewAccountPayload setOnlyReturnExisting(Boolean onlyReturnExisting) {
    this.onlyReturnExisting = onlyReturnExisting;
    return this;
  }

  @Override
  public Map<Long, Object> toMap() {
    Map<Long, Object> map = newMap();
    put(map, 2, contact);
    put(map, 3, termsOfServiceAgreed);
    put(map, 4, externalAccountBinding);
    put(map, 6, onlyReturnExisting);
    return map;
  }

  public static C509NewAccountPayload parse(CborMap map) throws CodecException {
    return new C509NewAccountPayload().setContact(getTexts(map, 2, "contact"))
        .setTermsOfServiceAgreed(CoseUtil.getBool(map, 3, "termsOfServiceAgreed"))
        .setExternalAccountBinding(map.get(4L))
        .setOnlyReturnExisting(CoseUtil.getBool(map, 6, "onlyReturnExisting"));
  }

}
