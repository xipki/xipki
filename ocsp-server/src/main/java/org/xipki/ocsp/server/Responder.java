// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.server.OcspServerConf.ResponseOption;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class Responder {

  private final String name;

  private final ResponderOption responderOption;

  private final RequestOption requestOption;

  private final ResponseOption responseOption;

  private final ResponseSigner signer;

  private final List<OcspStore> stores;

  Responder(String name, ResponderOption responderOption, RequestOption requestOption,
            ResponseOption responseOption, ResponseSigner signer, List<OcspStore> stores) {
    this.name = Args.notBlank(name, "name");
    this.responderOption = Args.notNull(responderOption, "responderOption");
    this.requestOption = Args.notNull(requestOption, "requestOption");
    this.responseOption = Args.notNull(responseOption, "responseOption");
    this.signer = Args.notNull(signer, "signer");
    this.stores = Args.notEmpty(stores, "stores");
  }

  public String name() {
    return name;
  }

  /** The tag of cached X.509 responses, see {@link #cacheTag(String)}. */
  byte[] x509CacheTag(HashAlgo certIdHashAlgo) {
    return cacheTag("X509/" + certIdHashAlgo);
  }

  /**
   * The tag of cached C509 responses, see {@link #cacheTag(String)}.
   * @param issuerHashLength the length of the issuer hash in the request, which may be truncated.
   */
  byte[] c509CacheTag(HashAlgo hashAlgo, int issuerHashLength, C509OCSPResponse.Kind kind) {
    return cacheTag("C509/" + hashAlgo + "/" + issuerHashLength + "/" + kind);
  }

  /**
   * Distinguishes the cached responses of different responders, and those of one responder which
   * do not fit the same request: the first 8 bytes of SHA-256(name || "/" || variant). The name
   * of a responder does not contain a slash.
   */
  private byte[] cacheTag(String variant) {
    byte[] text = (name + "/" + variant).getBytes(StandardCharsets.UTF_8);
    return Arrays.copyOf(HashAlgo.SHA256.hash(text), 8);
  }

  ResponderOption responderOption() {
    return responderOption;
  }

  public RequestOption requestOption() {
    return requestOption;
  }

  public ResponseOption responseOption() {
    return responseOption;
  }

  ResponseSigner signer() {
    return signer;
  }

  public List<OcspStore> stores() {
    return stores;
  }

  public int maxRequestSize() {
    return requestOption.maxRequestSize();
  }

  public boolean supportsHttpGet() {
    return requestOption.supportsHttpGet();
  }

  public Long cacheMaxAge() {
    return responseOption.cacheMaxAge();
  }

}
