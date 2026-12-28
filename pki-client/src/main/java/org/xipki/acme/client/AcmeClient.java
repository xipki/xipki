// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.List;

/**
 * The operations of an ACME client which are common to JSON ACME (RFC 8555, X.509, see
 * {@link X509AcmeClient}) and CBOR ACME (draft-liao-acme-c509, C509, see {@link C509AcmeClient}).
 *
 * @author Lijun Liao (xipki)
 */
public interface AcmeClient {

  /**
   * Returns the URL of the account.
   *
   * @return the URL of the account, null if not known yet.
   */
  String accountUrl();

  /**
   * Sets the interval of the polling of orders and authorizations.
   *
   * @param pollIntervalMs the interval in milliseconds.
   */
  void setPollIntervalMs(long pollIntervalMs);

  /**
   * Sets the key of the external account binding (RFC 8555, Section 7.3.4), given by the CA. If
   * set, {@link #newAccount(List, boolean)} sends the binding with the MAC algorithm HMAC with
   * SHA-256 when it creates an account.
   *
   * @param kid the key identifier, null to send no binding.
   * @param macKey the MAC key.
   */
  void setExternalAccountKey(String kid, byte[] macKey);

  /**
   * Creates the account (terms of service agreed), or finds the existing account of the key.
   *
   * @param contact the contact URLs, may be null.
   * @param onlyReturnExisting whether to only find an existing account.
   * @return the URL of the account.
   * @throws AcmeClientException if the server returned an error.
   */
  String newAccount(List<String> contact, boolean onlyReturnExisting) throws AcmeClientException;

  /**
   * Enrolls a certificate: creates the order, answers the challenges, finalizes the order and
   * downloads the certificate chain. The account must be known.
   *
   * @param dnsNames the DNS names.
   * @param csr the encoded CSR: PKCS#10 for X.509, natively signed C509 CSR for C509.
   * @param challengeType the challenge type, http-01 or dns-01.
   * @param handler provisions the responses to the challenges.
   * @param timeoutMs the timeout in milliseconds of each polling.
   * @return the encoded certificates, the end-entity certificate first.
   * @throws AcmeClientException if the enrollment failed.
   */
  List<byte[]> enrollCert(List<String> dnsNames, byte[] csr, String challengeType,
                          ChallengeHandler handler, long timeoutMs) throws AcmeClientException;

  /**
   * Like {@link #enrollCert}, but downloads the certificate chain with properties, e.g. for
   * Merkle Tree Certificates.
   *
   * @param dnsNames the DNS names.
   * @param csr the encoded CSR.
   * @param challengeType the challenge type, http-01 or dns-01.
   * @param handler provisions the responses to the challenges.
   * @param timeoutMs the timeout in milliseconds of each polling.
   * @return the certificate chain, the properties and the URL of the alternate certificate.
   * @throws AcmeClientException if the enrollment failed.
   */
  CertChainWithProperties enrollCertWithProperties(
      List<String> dnsNames, byte[] csr, String challengeType, ChallengeHandler handler,
      long timeoutMs) throws AcmeClientException;

  /**
   * Downloads the alternate (e.g. landmark-relative Merkle Tree) certificate. While the server
   * answers with HTTP 202, the request is repeated after Retry-After seconds
   * (draft-ietf-plants-merkle-tree-certs, section 9.1).
   *
   * @param alternateUrl the URL of the alternate certificate.
   * @param timeoutMs the maximal time to wait, in milliseconds. If 0, no retry.
   * @return the certificate chain, or {@code null} if not available within the timeout.
   * @throws AcmeClientException if the server returned an error.
   */
  CertChainWithProperties downloadAlternate(String alternateUrl, long timeoutMs)
      throws AcmeClientException;

  /**
   * Revokes a certificate, signed with the account key.
   *
   * @param cert the encoded certificate.
   * @param reason the CRL reason code, may be null.
   * @throws AcmeClientException if the server returned an error.
   */
  void revokeCert(byte[] cert, Integer reason) throws AcmeClientException;

  /**
   * Revokes a certificate, signed with the key of the certificate.
   *
   * @param cert the encoded certificate.
   * @param reason the CRL reason code, may be null.
   * @param certPrivateKey the private key of the certificate.
   * @param certPublicKey the public key of the certificate.
   * @throws AcmeClientException if the server returned an error.
   */
  void revokeCert(byte[] cert, Integer reason, PrivateKey certPrivateKey, PublicKey certPublicKey)
      throws AcmeClientException;

  /**
   * Deactivates the account.
   *
   * @throws AcmeClientException if the server returned an error.
   */
  void deactivate() throws AcmeClientException;

  /**
   * Changes the account key.
   *
   * @param newPrivateKey the new private key.
   * @param newPublicKey the new public key.
   * @throws AcmeClientException if the server returned an error.
   */
  void changeKey(PrivateKey newPrivateKey, PublicKey newPublicKey) throws AcmeClientException;

}
