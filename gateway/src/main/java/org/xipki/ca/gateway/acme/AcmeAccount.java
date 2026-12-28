// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.x509.X509AccountResponse;
import org.xipki.pkix.acme.x509.X509JoseMessage;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseUtil;

import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * ACME Account.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeAccount {

  /**
   * Data.
   */
  public static class Data implements JsonEncodable {

    private Map<String, String> jwk;

    private List<String> contact;

    private X509JoseMessage externalAccountBinding;

    private Boolean termsOfServiceAgreed;

    /** The encoded COSE_Key of a CBOR ACME account, null for JSON ACME accounts. */
    private byte[] coseKey;

    /** The encoded EAB CWT of a CBOR ACME account. */
    private byte[] cborExternalAccountBinding;

    public Data() {
    }

    public Data(Map<String, String> jwk, List<String> contact,
                X509JoseMessage externalAccountBinding, Boolean termsOfServiceAgreed) {
      this.jwk = jwk;
      this.contact = contact;
      this.externalAccountBinding = externalAccountBinding;
      this.termsOfServiceAgreed = termsOfServiceAgreed;
    }

    public Map<String, String> jwk() {
      return jwk;
    }

    public void setJwk(Map<String, String> jwk) {
      this.jwk = jwk;
    }

    public List<String> contact() {
      return contact;
    }

    public void setContact(List<String> contact) {
      this.contact = contact;
    }

    public X509JoseMessage externalAccountBinding() {
      return externalAccountBinding;
    }

    public void setExternalAccountBinding(X509JoseMessage externalAccountBinding) {
      this.externalAccountBinding = externalAccountBinding;
    }

    public Boolean termsOfServiceAgreed() {
      return termsOfServiceAgreed;
    }

    public void setTermsOfServiceAgreed(Boolean termsOfServiceAgreed) {
      this.termsOfServiceAgreed = termsOfServiceAgreed;
    }

    public byte[] coseKey() {
      return coseKey;
    }

    public void setCoseKey(byte[] coseKey) {
      this.coseKey = coseKey;
    }

    public byte[] cborExternalAccountBinding() {
      return cborExternalAccountBinding;
    }

    public void setCborExternalAccountBinding(byte[] cborExternalAccountBinding) {
      this.cborExternalAccountBinding = cborExternalAccountBinding;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap map = new JsonMap().putStringMap("jwk", jwk).putStrings("contact", contact)
          .put("externalAccountBinding", externalAccountBinding)
          .put("termsOfServiceAgreed", termsOfServiceAgreed);
      if (coseKey != null) {
        map.put("coseKey", coseKey);
      }
      if (cborExternalAccountBinding != null) {
        map.put("cborExternalAccountBinding", cborExternalAccountBinding);
      }
      return map;
    }

    public static Data parse(JsonMap json) throws CodecException {
      JsonMap map = json.getMap("externalAccountBinding");
      X509JoseMessage externalAccountBinding = (map == null) ? null : X509JoseMessage.parse(map);
      Data data = new Data(json.getStringMap("jwk"), json.getStringList("contact"),
          externalAccountBinding, json.getBool("termsOfServiceAgreed"));
      data.coseKey = json.getBytes("coseKey");
      data.cborExternalAccountBinding = json.getBytes("cborExternalAccountBinding");
      return data;
    }

  }

  private boolean inDb;

  private boolean marked;

  private AcmeAccount mark;

  private final long id;

  private final String idStr;

  private String jwkSha256;

  private AccountStatus status;

  private PublicKey publicKey;

  private CoseKey coseKey;

  private final AcmeDataSource dataSource;

  private Data data;

  // the key identifier of the verified external account binding, set only for a new account.
  private String eabKid;

  public AcmeAccount(long id, AcmeDataSource dataSource) {
    this.id = id;
    this.idStr = AcmeUtils.toBase64(id);
    this.dataSource = Args.notNull(dataSource, "dataSource");
    this.data = new Data();
  }

  /**
   * Returns the key identifier of the verified external account binding (RFC 8555, Section
   * 7.3.4). It is set only for a new account, and stored in the column EAB_KID.
   *
   * @return the key identifier, or {@code null}.
   */
  public String eabKid() {
    return eabKid;
  }

  public void setEabKid(String eabKid) {
    this.eabKid = eabKid;
  }

  public void setInDb(boolean inDb) {
    this.inDb = inDb;
  }

  public boolean hasJwk(Map<String, String> jwk) {
    if (jwk == null || data.jwk == null) {
      return false;
    }

    try {
      // compare the keys, not the JWK representations (which may contain optional members).
      return AcmeUtils.jwkSha256(jwk).equals(getJwkSha256());
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  public long id() {
    return id;
  }

  public String idText() {
    return idStr + " (" + id + ")";
  }

  /**
   * Returns the key thumbprint: the RFC 7638 JWK thumbprint of a JSON ACME account, or the
   * RFC 9679 COSE Key Thumbprint of a CBOR ACME account, both base64url-encoded.
   *
   * @return the thumbprint.
   */
  public synchronized String getJwkSha256() {
    if (jwkSha256 == null) {
      if (data.jwk != null) {
        jwkSha256 = AcmeUtils.jwkSha256(data.jwk);
      } else if (data.coseKey != null) {
        jwkSha256 = Base64.getUrlNoPaddingEncoder().encodeToString(getCoseKey().thumbprint());
      }
    }
    return jwkSha256;
  }

  /**
   * Returns the COSE_Key of a CBOR ACME account.
   *
   * @return the key, null for JSON ACME accounts.
   * @throws IllegalStateException if the stored key cannot be parsed.
   */
  public synchronized CoseKey getCoseKey() {
    if (coseKey == null && data.coseKey != null) {
      try {
        coseKey = CoseKey.parse(CoseUtil.decode(data.coseKey));
      } catch (CodecException ex) {
        throw new IllegalStateException("invalid COSE_Key of account " + idText(), ex);
      }
    }
    return coseKey;
  }

  public synchronized void setCoseKey(CoseKey coseKey) {
    markMe();
    this.data.coseKey = coseKey.getEncoded();
    this.coseKey = coseKey;
    // derived from the key, and must be re-computed.
    this.jwkSha256 = null;
    this.publicKey = null;
  }

  public byte[] cborExternalAccountBinding() {
    return data.cborExternalAccountBinding;
  }

  public void setCborExternalAccountBinding(byte[] cborExternalAccountBinding) {
    markMe();
    this.data.cborExternalAccountBinding = cborExternalAccountBinding;
  }

  public synchronized void setJwkSha256(String jwkSha256) {
    markMe();
    this.jwkSha256 = jwkSha256;
  }

  public synchronized PublicKey getPublicKey() throws InvalidKeySpecException {
    if (publicKey == null) {
      if (data.jwk != null) {
        publicKey = AcmeUtils.jwkPublicKey(data.jwk);
      } else if (data.coseKey != null) {
        publicKey = getCoseKey().publicKey();
      }
    }
    return publicKey;
  }

  public synchronized void setJwk(Map<String, String> jwk) {
    markMe();
    this.data.jwk = jwk;
    // both are derived from the jwk, and must be re-computed.
    this.jwkSha256 = null;
    this.publicKey = null;
  }

  public AccountStatus status() {
    return status;
  }

  public void setStatus(AccountStatus status) {
    markMe();
    this.status = status;
  }

  public Data data() {
    return data;
  }

  public void setData(Data data) {
    this.data = data;
  }

  public List<String> contact() {
    return data.contact;
  }

  public void setContact(List<String> contact) {
    markMe();
    this.data.contact = contact;
  }

  public X509JoseMessage externalAccountBinding() {
    return data.externalAccountBinding;
  }

  public void setExternalAccountBinding(X509JoseMessage externalAccountBinding) {
    markMe();
    this.data.externalAccountBinding = externalAccountBinding;
  }

  public Boolean termsOfServiceAgreed() {
    return data.termsOfServiceAgreed;
  }

  public void setTermsOfServiceAgreed(Boolean termsOfServiceAgreed) {
    markMe();
    this.data.termsOfServiceAgreed = termsOfServiceAgreed;
  }

  public X509AccountResponse toResponse(String baseUrl) {
    return new X509AccountResponse(status, data.contact, data.externalAccountBinding,
        data.termsOfServiceAgreed, baseUrl + "orders/" + idStr);
  }

  public String getLocation(String baseUrl) {
    return baseUrl + "acct/" + idStr;
  }

  public void mark() {
    this.marked = true;
  }

  // do not throw any exception
  public synchronized void flush() throws AcmeSystemException {
    if (inDb) {
      if (mark != null) {
        dataSource.updateAccount(mark, this);
      }
    } else {
      // not saved in database.
      dataSource.addNewAccount(this);
      inDb = true;
    }

    mark = null;
  }

  private synchronized void markMe() {
    if (!inDb || mark != null) {
      return;
    }

    AcmeAccount copy = new AcmeAccount(id, dataSource);
    copy.data = new Data();
    if (data.jwk != null) {
      copy.setJwk(new HashMap<>(data.jwk));
    }
    copy.data.coseKey = data.coseKey;
    copy.data.cborExternalAccountBinding = data.cborExternalAccountBinding;
    copy.eabKid = eabKid;
    copy.setJwkSha256(jwkSha256);
    copy.setStatus(status);
    copy.setTermsOfServiceAgreed(data.termsOfServiceAgreed);
    if (data.externalAccountBinding != null) {
      copy.setExternalAccountBinding(data.externalAccountBinding.copy());
    }
    if (data.contact != null) {
      copy.setContact(new ArrayList<>(data.contact));
    }
    copy.inDb   = inDb;
    copy.marked = marked;

    this.mark = copy;
  }

}
