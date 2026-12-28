// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

/**
 * The alternate certificate, e.g. the landmark-relative Merkle Tree Certificate
 * (draft-ietf-plants-merkle-tree-certs, section 9.1), common to JSON and CBOR ACME.
 *
 * @author Lijun Liao (xipki)
 */
final class AcmeAlternates {

  /**
   * Sends a new signed request, i.e. with a new nonce.
   */
  @FunctionalInterface
  interface Request {
    AcmeTransport.Response send() throws AcmeClientException;
  }

  private AcmeAlternates() {
  }

  /**
   * Repeats the request after Retry-After seconds while the server answers with HTTP 202.
   *
   * @param request the request.
   * @param timeoutMs the maximal time to wait, in milliseconds. If 0, no retry.
   * @return the response, or {@code null} if not available within the timeout.
   * @throws AcmeClientException if the request could not be sent.
   */
  static AcmeTransport.Response poll(Request request, long timeoutMs)
      throws AcmeClientException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (true) {
      AcmeTransport.Response resp = request.send();
      if (resp.status() != 202) {
        return resp;
      }

      long waitMs = retryAfterMs(resp.header("Retry-After"));
      if (System.currentTimeMillis() + waitMs > deadline) {
        return null;
      }

      try {
        Thread.sleep(waitMs);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new AcmeClientException("interrupted", ex);
      }
    }
  }

  private static long retryAfterMs(String retryAfter) {
    if (retryAfter != null) {
      try {
        return Math.max(1, Long.parseLong(retryAfter.trim())) * 1000L;
      } catch (NumberFormatException ex) {
        // HTTP-date is not supported
      }
    }
    return 1000L;
  }

  static String alternateUrl(AcmeTransport.Response resp) {
    return linkUrl(resp.header("Link"), "acme-optional-alternate");
  }

  /**
   * Returns the URL of the first link with the given relation.
   * @param link the value of the Link header fields, combined with ", ".
   * @param rel the relation.
   * @return the URL, or {@code null}.
   */
  static String linkUrl(String link, String rel) {
    if (link == null) {
      return null;
    }

    int offset = 0;
    while (true) {
      int start = link.indexOf('<', offset);
      if (start == -1) {
        return null;
      }
      int end = link.indexOf('>', start);
      if (end == -1) {
        return null;
      }
      int next = link.indexOf('<', end);
      String params = (next == -1) ? link.substring(end + 1) : link.substring(end + 1, next);
      for (String param : params.split(";")) {
        String p = param.trim();
        if (p.endsWith(",")) {
          p = p.substring(0, p.length() - 1).trim();
        }
        if (p.equals("rel=\"" + rel + "\"") || p.equals("rel=" + rel)) {
          return link.substring(start + 1, end);
        }
      }
      offset = end + 1;
    }
  }

}
