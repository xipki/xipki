// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

/**
 * Type of the OCSP request and response.
 *
 * @author Lijun Liao (xipki)
 */
public enum OcspType {

  X509("application/ocsp-request", "application/ocsp-response"),

  C509("application/c509-ocspreq+cbor", "application/c509-ocspresp+cbor");

  private final String requestContentType;

  private final String responseContentType;

  OcspType(String requestContentType, String responseContentType) {
    this.requestContentType = requestContentType;
    this.responseContentType = responseContentType;
  }

  public String requestContentType() {
    return requestContentType;
  }

  public String responseContentType() {
    return responseContentType;
  }

  /**
   * Returns the type of the request with the given content type.
   * @return the type, {@code null} if the content type is not the one of an OCSP request.
   */
  public static OcspType ofRequestContentType(String contentType) {
    for (OcspType m : values()) {
      if (m.requestContentType.equalsIgnoreCase(contentType)) {
        return m;
      }
    }
    return null;
  }

  /**
   * Returns the type of the encoded request: X.509 if the first byte is the tag of an ASN.1
   * SEQUENCE, otherwise C509.
   * @param request the encoded request. Must not be empty.
   */
  public static OcspType ofRequest(byte[] request) {
    return request[0] == 0x30 ? X509 : C509;
  }

}
