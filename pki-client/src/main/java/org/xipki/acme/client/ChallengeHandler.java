// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

/**
 * Provisions the responses to the http-01 and dns-01 challenges (RFC 8555, Section 8).
 *
 * @author Lijun Liao (xipki)
 */
public interface ChallengeHandler {

  /**
   * Provisions the response to a challenge, e.g. the file
   * {@code .well-known/acme-challenge/<token>} with the content {@code keyAuthorization} for
   * http-01, or the TXT record {@code _acme-challenge.<identifier>} with the value
   * {@code dns01Value} for dns-01.
   *
   * @param type the challenge type.
   * @param identifier the DNS name.
   * @param token the base64url-encoded token.
   * @param keyAuthorization the key authorization.
   * @param dns01Value the base64url-encoded SHA-256 digest of the key authorization.
   * @throws Exception if the response could not be provisioned.
   */
  void prepare(String type, String identifier, String token, String keyAuthorization,
               String dns01Value) throws Exception;

  /**
   * Removes the response to a challenge.
   *
   * @param type the challenge type.
   * @param identifier the DNS name.
   * @param token the base64url-encoded token.
   */
  void cleanup(String type, String identifier, String token);

}
