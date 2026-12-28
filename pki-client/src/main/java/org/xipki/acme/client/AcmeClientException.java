// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

/**
 * Error returned by an ACME server, or detected by the ACME client.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeClientException extends Exception {

  /** Prefix of the ACME error types (RFC 8555, Section 6.7). */
  public static final String ERROR_PREFIX = "urn:ietf:params:acme:error:";

  private final int httpStatus;

  private final String type;

  private final String detail;

  public AcmeClientException(String message) {
    super(message);
    this.httpStatus = 0;
    this.type = null;
    this.detail = null;
  }

  public AcmeClientException(String message, Throwable cause) {
    super(message, cause);
    this.httpStatus = 0;
    this.type = null;
    this.detail = null;
  }

  /**
   * Constructor for an error returned by the server.
   *
   * @param httpStatus the HTTP status code.
   * @param type the problem type, may be null.
   * @param detail the problem detail, may be null.
   */
  public AcmeClientException(int httpStatus, String type, String detail) {
    super("HTTP status " + httpStatus + (type == null ? ""
        : ", " + type + (detail == null ? "" : ": " + detail)));
    this.httpStatus = httpStatus;
    this.type = type;
    this.detail = detail;
  }

  /**
   * Returns the HTTP status code.
   *
   * @return the HTTP status code, 0 if the error is not returned by the server.
   */
  public int httpStatus() {
    return httpStatus;
  }

  /**
   * Returns the problem type.
   *
   * @return the problem type, null if no problem was returned.
   */
  public String type() {
    return type;
  }

  /**
   * Returns the problem detail.
   *
   * @return the problem detail, may be null.
   */
  public String detail() {
    return detail;
  }

  /**
   * Returns the error type without the prefix {@code urn:ietf:params:acme:error:}.
   *
   * @return the error type, null if no problem was returned.
   */
  public String errorType() {
    if (type == null) {
      return null;
    }
    return type.startsWith(ERROR_PREFIX) ? type.substring(ERROR_PREFIX.length()) : type;
  }

}
