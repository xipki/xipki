// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.mtc.C509ChainWithProperties;
import org.xipki.codec.cbor.CborMap;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.acme.c509.C509AccountResponse;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.acme.c509.C509AcmeRequestCwt;
import org.xipki.pkix.acme.c509.C509AuthzResponse;
import org.xipki.pkix.acme.c509.C509ChallengeResponse;
import org.xipki.pkix.acme.c509.C509Directory;
import org.xipki.pkix.acme.c509.C509EabCwt;
import org.xipki.pkix.acme.c509.C509FinalizeOrderPayload;
import org.xipki.pkix.acme.c509.C509Identifier;
import org.xipki.pkix.acme.c509.C509KeyChangeInnerPayload;
import org.xipki.pkix.acme.c509.C509NewAccountPayload;
import org.xipki.pkix.acme.c509.C509NewOrderPayload;
import org.xipki.pkix.acme.c509.C509OrderResponse;
import org.xipki.pkix.acme.c509.C509Problem;
import org.xipki.pkix.acme.c509.C509RevokeCertPayload;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseUtil;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

/**
 * Client of CBOR ACME (draft-liao-acme-c509): ACME (RFC 8555) with CBOR, CWT and COSE, for
 * natively signed C509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeClient implements AcmeClient {

  /**
   * An order and its URL.
   */
  public static final class OrderAndUrl {

    private final String url;

    private final C509OrderResponse order;

    public OrderAndUrl(String url, C509OrderResponse order) {
      this.url = url;
      this.order = order;
    }

    public String url() {
      return url;
    }

    public C509OrderResponse order() {
      return order;
    }

  }

  private static final String ACCEPT_WITH_PROPERTIES =
      C509Acme.CT_CERT_CHAIN_WITH_PROPERTIES + ", " + C509Acme.CT_CERT_CHAIN;

  private static final Logger LOG = LoggerFactory.getLogger(C509AcmeClient.class);

  private final String directoryUrl;

  private final AcmeTransport transport;

  private PrivateKey privateKey;

  private CoseKey publicKey;

  private CoseAlgorithm algorithm;

  private C509Directory directory;

  private String accountUrl;

  private String nonce;

  private long pollIntervalMs = 1000;

  private String eabKid;

  private byte[] eabMacKey;

  /**
   * Constructor.
   *
   * @param directoryUrl the URL of the directory.
   * @param transport the transport.
   * @param privateKey the account private key.
   * @param publicKey the account public key.
   * @param algorithm the signature algorithm, null to use the default one of the key.
   * @throws AcmeClientException if the key is not supported.
   */
  public C509AcmeClient(String directoryUrl, AcmeTransport transport, PrivateKey privateKey,
                        CoseKey publicKey, CoseAlgorithm algorithm) throws AcmeClientException {
    this.directoryUrl = Args.notBlank(directoryUrl, "directoryUrl");
    this.transport = Args.notNull(transport, "transport");
    setKey(privateKey, publicKey, algorithm);
  }

  private void setKey(PrivateKey privateKey, CoseKey publicKey, CoseAlgorithm algorithm)
      throws AcmeClientException {
    this.privateKey = Args.notNull(privateKey, "privateKey");
    this.publicKey = Args.notNull(publicKey, "publicKey");
    try {
      this.algorithm = (algorithm == null) ? CoseAlgorithm.ofKey(publicKey) : algorithm;
      this.algorithm.signAlgo(publicKey);
    } catch (Exception ex) {
      throw new AcmeClientException("unsupported account key: " + ex.getMessage(), ex);
    }
  }

  @Override
  public void setPollIntervalMs(long pollIntervalMs) {
    this.pollIntervalMs = pollIntervalMs;
  }

  public CoseKey publicKey() {
    return publicKey;
  }

  @Override
  public String accountUrl() {
    return accountUrl;
  }

  public void setAccountUrl(String accountUrl) {
    this.accountUrl = accountUrl;
  }

  /**
   * Returns the base64url-encoded COSE Key Thumbprint of the account key.
   *
   * @return the thumbprint.
   */
  public String thumbprint() {
    return b64(publicKey.thumbprint());
  }

  /**
   * Returns the key authorization (draft-liao-acme-c509, Section "Key Authorization").
   *
   * @param token the token of the challenge.
   * @return the key authorization.
   */
  public String keyAuthorization(byte[] token) {
    return b64(token) + "." + thumbprint();
  }

  /**
   * Returns the value of the TXT record of the dns-01 challenge (RFC 8555, Section 8.4).
   *
   * @param token the token of the challenge.
   * @return the value.
   */
  public String dns01Value(byte[] token) {
    return b64(HashAlgo.SHA256.hash(keyAuthorization(token).getBytes(StandardCharsets.UTF_8)));
  }

  public synchronized C509Directory directory() throws AcmeClientException {
    if (directory == null) {
      AcmeTransport.Response resp = send("GET", directoryUrl, null, C509Acme.CT_ACME_CBOR, null);
      checkStatus(resp);
      try {
        directory = C509Directory.parse(CoseUtil.decodeMap(resp.body()));
      } catch (CodecException ex) {
        throw new AcmeClientException("invalid directory: " + ex.getMessage(), ex);
      }
    }
    return directory;
  }

  /**
   * Fetches a fresh nonce from newNonce.
   *
   * @return the base64url-encoded nonce.
   * @throws AcmeClientException if no nonce is returned.
   */
  public String newNonce() throws AcmeClientException {
    AcmeTransport.Response resp = send("HEAD", directory().newNonce(), null, null, null);
    String ret = resp.header("Replay-Nonce");
    if (ret == null) {
      throw new AcmeClientException("no Replay-Nonce from newNonce");
    }
    return ret;
  }

  /**
   * Creates the account, or finds the existing account of the key.
   *
   * @param contact the contact URLs, may be null.
   * @param termsOfServiceAgreed whether the terms of service are agreed, may be null.
   * @param externalAccountBinding the EAB CWT, may be null.
   * @param onlyReturnExisting whether to only find an existing account.
   * @return the account. Its URL is available through {@link #accountUrl()}.
   * @throws AcmeClientException if the server returned an error.
   */
  public C509AccountResponse newAccount(List<String> contact, Boolean termsOfServiceAgreed,
                            Object externalAccountBinding, boolean onlyReturnExisting)
      throws AcmeClientException {
    C509NewAccountPayload payload = new C509NewAccountPayload().setContact(contact)
        .setTermsOfServiceAgreed(termsOfServiceAgreed)
        .setExternalAccountBinding(externalAccountBinding)
        .setOnlyReturnExisting(onlyReturnExisting ? Boolean.TRUE : null);
    AcmeTransport.Response resp = post(directory().newAccount(), payload, false);
    checkStatus(resp);
    String location = resp.header("Location");
    if (location == null) {
      throw new AcmeClientException("no Location of the account");
    }
    this.accountUrl = location;
    return parseAccount(resp);
  }

  public C509AccountResponse getAccount() throws AcmeClientException {
    AcmeTransport.Response resp = post(requireAccountUrl(), null, true);
    checkStatus(resp);
    return parseAccount(resp);
  }

  public C509AccountResponse updateAccount(List<String> contact) throws AcmeClientException {
    AcmeTransport.Response resp = post(requireAccountUrl(),
        new C509AccountResponse().setContact(contact), true);
    checkStatus(resp);
    return parseAccount(resp);
  }

  public C509AccountResponse deactivateAccount() throws AcmeClientException {
    AcmeTransport.Response resp = post(requireAccountUrl(),
        new C509AccountResponse().setStatus(C509Acme.STATUS_DEACTIVATED), true);
    checkStatus(resp);
    return parseAccount(resp);
  }

  /**
   * Changes the account key (RFC 8555, Section 7.3.5).
   *
   * @param newPrivateKey the new private key.
   * @param newPublicKey the new public key.
   * @param newAlgorithm the signature algorithm of the new key, null to use the default one.
   * @throws AcmeClientException if the server returned an error.
   */
  public void changeKey(PrivateKey newPrivateKey, CoseKey newPublicKey,
                        CoseAlgorithm newAlgorithm) throws AcmeClientException {
    String url = directory().keyChange();
    CoseAlgorithm alg;
    try {
      alg = (newAlgorithm == null) ? CoseAlgorithm.ofKey(newPublicKey) : newAlgorithm;
    } catch (Exception ex) {
      throw new AcmeClientException("unsupported key: " + ex.getMessage(), ex);
    }

    byte[] inner;
    try {
      inner = C509AcmeRequestCwt.sign(url, null,
          new C509KeyChangeInnerPayload(requireAccountUrl(), publicKey), null, alg,
          newPublicKey, newPrivateKey).getEncoded();
    } catch (CodecException | SignatureException ex) {
      throw new AcmeClientException("could not sign the inner CWT: " + ex.getMessage(), ex);
    }

    AcmeTransport.Response resp = post(url, inner, true);
    checkStatus(resp);
    setKey(newPrivateKey, newPublicKey, alg);
  }

  public OrderAndUrl newOrder(List<C509Identifier> identifiers, Long notBefore, Long notAfter)
      throws AcmeClientException {
    C509NewOrderPayload payload = new C509NewOrderPayload().setIdentifiers(identifiers)
        .setNotBefore(notBefore).setNotAfter(notAfter);
    AcmeTransport.Response resp = post(directory().newOrder(), payload, true);
    checkStatus(resp);
    return new OrderAndUrl(resp.header("Location"), parseOrder(resp));
  }

  public C509OrderResponse getOrder(String url) throws AcmeClientException {
    AcmeTransport.Response resp = post(url, null, true);
    checkStatus(resp);
    return parseOrder(resp);
  }

  public C509AuthzResponse getAuthorization(String url) throws AcmeClientException {
    AcmeTransport.Response resp = post(url, null, true);
    checkStatus(resp);
    try {
      return C509AuthzResponse.parse(CoseUtil.decodeMap(resp.body()));
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid authorization: " + ex.getMessage(), ex);
    }
  }

  /**
   * Tells the server that the challenge is ready to be validated.
   *
   * @param url the URL of the challenge.
   * @return the challenge.
   * @throws AcmeClientException if the server returned an error.
   */
  public C509ChallengeResponse respondChallenge(String url) throws AcmeClientException {
    return challenge(url, Collections.emptyMap());
  }

  public C509ChallengeResponse getChallenge(String url) throws AcmeClientException {
    return challenge(url, null);
  }

  private C509ChallengeResponse challenge(String url, Object payload) throws AcmeClientException {
    AcmeTransport.Response resp = post(url, payload, true);
    checkStatus(resp);
    try {
      return C509ChallengeResponse.parse(CoseUtil.decodeMap(resp.body()));
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid challenge: " + ex.getMessage(), ex);
    }
  }

  public C509OrderResponse finalizeOrder(String finalizeUrl, byte[] csr)
      throws AcmeClientException {
    AcmeTransport.Response resp = post(finalizeUrl, new C509FinalizeOrderPayload(csr), true);
    checkStatus(resp);
    return parseOrder(resp);
  }

  /**
   * Downloads the certificate chain.
   *
   * @param certUrl the URL of the certificate.
   * @return the encoded COSE_C509 structure, end-entity certificate first.
   * @throws AcmeClientException if the server returned an error.
   */
  public byte[] downloadChain(String certUrl) throws AcmeClientException {
    AcmeTransport.Response resp = post(certUrl, null, true);
    checkStatus(resp);
    return resp.body();
  }

  /**
   * Downloads the certificate chain with the media type
   * {@code application/cose-c509-chain-with-properties+cbor}.
   *
   * @param certUrl the URL of the certificate.
   * @return the certificate chain, the properties and the alternate URL.
   * @throws AcmeClientException if the server returned an error.
   */
  public CertChainWithProperties downloadChainWithProperties(String certUrl)
      throws AcmeClientException {
    AcmeTransport.Response resp = post(certUrl, null, true, ACCEPT_WITH_PROPERTIES);
    checkStatus(resp);
    return toCertChainWithProperties(resp);
  }

  @Override
  public CertChainWithProperties downloadAlternate(String alternateUrl, long timeoutMs)
      throws AcmeClientException {
    AcmeTransport.Response resp = AcmeAlternates.poll(
        () -> post(alternateUrl, null, true, ACCEPT_WITH_PROPERTIES), timeoutMs);
    if (resp == null) {
      return null;
    }
    checkStatus(resp);
    return toCertChainWithProperties(resp);
  }

  private static CertChainWithProperties toCertChainWithProperties(AcmeTransport.Response resp)
      throws AcmeClientException {
    String contentType = resp.contentType();
    String mediaType = contentType == null ? "" : contentType.split(";")[0].trim();
    try {
      byte[] properties = null;
      CoseC509 chain;
      if (C509Acme.CT_CERT_CHAIN_WITH_PROPERTIES.equalsIgnoreCase(mediaType)) {
        C509ChainWithProperties body = C509ChainWithProperties.parse(resp.body());
        properties = body.properties();
        chain = body.chain();
      } else {
        chain = CoseC509.parse(resp.body());
      }
      return new CertChainWithProperties(properties, chain.encodedCertificates(),
          AcmeAlternates.alternateUrl(resp));
    } catch (CodecException | RuntimeException ex) {
      throw new AcmeClientException("invalid certificate chain: " + ex.getMessage(), ex);
    }
  }

  /**
   * Revokes a certificate, signed with the account key.
   *
   * @param cert the encoded C509 certificate.
   * @param reason the reason code, may be null.
   * @throws AcmeClientException if the server returned an error.
   */
  public void revoke(byte[] cert, Integer reason) throws AcmeClientException {
    AcmeTransport.Response resp = post(directory().revokeCert(),
        new C509RevokeCertPayload(cert, reason), true);
    checkStatus(resp);
  }

  /**
   * Revokes a certificate, signed with the key of the certificate.
   *
   * @param cert the encoded C509 certificate.
   * @param reason the reason code, may be null.
   * @param certPrivateKey the private key of the certificate.
   * @param certPublicKey the public key of the certificate.
   * @throws AcmeClientException if the server returned an error.
   */
  public void revokeWithCertKey(byte[] cert, Integer reason, PrivateKey certPrivateKey,
                                CoseKey certPublicKey) throws AcmeClientException {
    String url = directory().revokeCert();
    CoseAlgorithm alg;
    try {
      alg = CoseAlgorithm.ofKey(certPublicKey);
    } catch (Exception ex) {
      throw new AcmeClientException("unsupported key: " + ex.getMessage(), ex);
    }

    C509RevokeCertPayload payload = new C509RevokeCertPayload(cert, reason);
    AcmeTransport.Response resp = sendSigned(url, payload, null, alg, certPublicKey,
          certPrivateKey, null);
    if (isBadNonce(resp)) {
      resp = sendSigned(url, payload, null, alg, certPublicKey,
          certPrivateKey, null);
    }
    checkStatus(resp);
  }

  @Override
  public void setExternalAccountKey(String kid, byte[] macKey) {
    this.eabKid = kid;
    this.eabMacKey = (kid == null) ? null : Args.notNull(macKey, "macKey").clone();
  }

  @Override
  public String newAccount(List<String> contact, boolean onlyReturnExisting)
      throws AcmeClientException {
    Object eab = null;
    if (!onlyReturnExisting && eabKid != null) {
      // draft-liao-acme-c509, Section "External Account Binding": the kid as UTF-8 bytes.
      try {
        eab = C509EabCwt.create(eabKid.getBytes(StandardCharsets.UTF_8), eabMacKey,
            CoseAlgorithm.HMAC256, directory().newAccount(), publicKey).toCbor();
      } catch (CodecException | GeneralSecurityException ex) {
        throw new AcmeClientException(
            "could not build the external account binding: " + ex.getMessage(), ex);
      }
    }
    newAccount(contact, onlyReturnExisting ? null : Boolean.TRUE, eab, onlyReturnExisting);
    return accountUrl;
  }

  @Override
  public List<byte[]> enrollCert(List<String> dnsNames, byte[] csr, String challengeType,
                                 ChallengeHandler handler, long timeoutMs)
      throws AcmeClientException {
    byte[] chain = enroll(dnsNames, csr, challengeType, handler, timeoutMs);
    try {
      return CoseC509.parse(chain).encodedCertificates();
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid certificate chain: " + ex.getMessage(), ex);
    }
  }

  @Override
  public CertChainWithProperties enrollCertWithProperties(
      List<String> dnsNames, byte[] csr, String challengeType, ChallengeHandler handler,
      long timeoutMs) throws AcmeClientException {
    return downloadChainWithProperties(
        enrollOrder(dnsNames, csr, challengeType, handler, timeoutMs).certificate());
  }

  @Override
  public void revokeCert(byte[] cert, Integer reason) throws AcmeClientException {
    revoke(cert, reason);
  }

  @Override
  public void revokeCert(byte[] cert, Integer reason, PrivateKey certPrivateKey,
                         PublicKey certPublicKey) throws AcmeClientException {
    revokeWithCertKey(cert, reason, certPrivateKey, toCoseKey(certPublicKey));
  }

  @Override
  public void deactivate() throws AcmeClientException {
    deactivateAccount();
  }

  @Override
  public void changeKey(PrivateKey newPrivateKey, PublicKey newPublicKey)
      throws AcmeClientException {
    changeKey(newPrivateKey, toCoseKey(newPublicKey), null);
  }

  /**
   * Polls the order until its status is not pending and not processing.
   *
   * @param orderUrl the URL of the order.
   * @param timeoutMs the timeout in milliseconds.
   * @return the order.
   * @throws AcmeClientException if the server returned an error, or on timeout.
   */
  public C509OrderResponse pollOrder(String orderUrl, long timeoutMs) throws AcmeClientException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (true) {
      C509OrderResponse order = getOrder(orderUrl);
      int status = order.status() == null ? -1 : order.status();
      if (status != C509Acme.STATUS_PENDING && status != C509Acme.STATUS_PROCESSING) {
        return order;
      }

      if (System.currentTimeMillis() > deadline) {
        throw new AcmeClientException("timeout, order is still "
            + C509Acme.statusName(status));
      }
      sleep();
    }
  }

  /**
   * Polls the authorization until its status is not pending.
   *
   * @param authzUrl the URL of the authorization.
   * @param timeoutMs the timeout in milliseconds.
   * @return the authorization.
   * @throws AcmeClientException if the server returned an error, or on timeout.
   */
  public C509AuthzResponse pollAuthorization(String authzUrl, long timeoutMs)
      throws AcmeClientException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (true) {
      C509AuthzResponse authz = getAuthorization(authzUrl);
      if (authz.status() == null || authz.status() != C509Acme.STATUS_PENDING) {
        return authz;
      }

      if (System.currentTimeMillis() > deadline) {
        throw new AcmeClientException("timeout, authorization is still pending");
      }
      sleep();
    }
  }

  /**
   * Enrolls a certificate: creates the order, answers the challenges, finalizes the order and
   * downloads the certificate chain. The account must exist.
   *
   * @param dnsNames the DNS names.
   * @param csr the encoded natively signed C509 CSR.
   * @param challengeType the challenge type, http-01 or dns-01.
   * @param handler provisions the responses to the challenges.
   * @param timeoutMs the timeout in milliseconds of each polling.
   * @return the encoded COSE_C509 structure, end-entity certificate first.
   * @throws AcmeClientException if the enrollment failed.
   */
  public byte[] enroll(List<String> dnsNames, byte[] csr, String challengeType,
                       ChallengeHandler handler, long timeoutMs) throws AcmeClientException {
    return downloadChain(
        enrollOrder(dnsNames, csr, challengeType, handler, timeoutMs).certificate());
  }

  /**
   * Creates an order, answers the challenges, finalizes the order and waits until the
   * certificate is issued.
   *
   * @param dnsNames the DNS names.
   * @param csr the encoded natively signed C509 CSR.
   * @param challengeType the challenge type, http-01 or dns-01.
   * @param handler provisions the responses to the challenges.
   * @param timeoutMs the timeout in milliseconds of each polling.
   * @return the valid order, its certificate URL is set.
   * @throws AcmeClientException if the certificate could not be issued.
   */
  public C509OrderResponse enrollOrder(List<String> dnsNames, byte[] csr, String challengeType,
                                       ChallengeHandler handler, long timeoutMs)
      throws AcmeClientException {
    List<C509Identifier> identifiers = new ArrayList<>(dnsNames.size());
    for (String name : dnsNames) {
      identifiers.add(new C509Identifier("dns", name));
    }

    OrderAndUrl orderAndUrl = newOrder(identifiers, null, null);
    String orderUrl = orderAndUrl.url();
    C509OrderResponse order = orderAndUrl.order();

    for (String authzUrl : order.authorizations()) {
      C509AuthzResponse authz = getAuthorization(authzUrl);
      if (authz.status() != null && authz.status() == C509Acme.STATUS_VALID) {
        continue;
      }

      C509ChallengeResponse chall = null;
      if (authz.challenges() != null) {
        for (C509ChallengeResponse c : authz.challenges()) {
          if (challengeType.equals(c.type())) {
            chall = c;
            break;
          }
        }
      }

      if (chall == null) {
        throw new AcmeClientException("server offers no challenge " + challengeType
            + " for " + authz.identifier().value());
      }

      String identifier = authz.identifier().value();
      String token = b64(chall.token());
      try {
        handler.prepare(challengeType, identifier, token, keyAuthorization(chall.token()),
            dns01Value(chall.token()));
      } catch (Exception ex) {
        throw new AcmeClientException("could not prepare the challenge: " + ex.getMessage(), ex);
      }

      try {
        respondChallenge(chall.url());
        authz = pollAuthorization(authzUrl, timeoutMs);
      } finally {
        handler.cleanup(challengeType, identifier, token);
      }

      if (authz.status() == null || authz.status() != C509Acme.STATUS_VALID) {
        throw new AcmeClientException("authorization of " + identifier + " is "
            + (authz.status() == null ? "unknown" : C509Acme.statusName(authz.status())));
      }
    }

    order = pollOrder(orderUrl, timeoutMs);
    if (order.status() == null || order.status() != C509Acme.STATUS_READY) {
      throw new AcmeClientException("order is not ready");
    }

    finalizeOrder(order.finalizeUrl(), csr);
    order = pollOrder(orderUrl, timeoutMs);
    if (order.status() == null || order.status() != C509Acme.STATUS_VALID
        || order.certificate() == null) {
      throw new AcmeClientException("certificate has not been issued, order status is "
          + (order.status() == null ? "unknown" : C509Acme.statusName(order.status())));
    }

    return order;
  }

  /**
   * Sends a signed POST request, retries once with a new nonce if the server returned
   * badNonce.
   *
   * @param url the request URL.
   * @param payload the payload, null for POST-as-GET.
   * @param useKid whether to use the account URL (kid), otherwise the account key (kccs).
   * @return the response, also if it is an error.
   * @throws AcmeClientException if the request could not be sent.
   */
  public AcmeTransport.Response post(String url, Object payload, boolean useKid)
      throws AcmeClientException {
    return post(url, payload, useKid, null);
  }

  private AcmeTransport.Response post(String url, Object payload, boolean useKid,
                                      String accept) throws AcmeClientException {
    String kid = useKid ? requireAccountUrl() : null;
    AcmeTransport.Response resp =
        sendSigned(url, payload, kid, algorithm, publicKey, privateKey, accept);
    if (isBadNonce(resp)) {
      resp = sendSigned(url, payload, kid, algorithm, publicKey, privateKey, accept);
    }
    return resp;
  }

  /**
   * Creates a signed request CWT, without sending it.
   *
   * @param aud the claim aud.
   * @param nonce the nonce, null to fetch a new one.
   * @param payload the payload, null for POST-as-GET.
   * @param useKid whether to use the account URL (kid), otherwise the account key (kccs).
   * @return the encoded request CWT.
   * @throws AcmeClientException if the CWT could not be created.
   */
  public byte[] signRequest(String aud, byte[] nonce, Object payload, boolean useKid)
      throws AcmeClientException {
    byte[] nonceBytes = (nonce == null) ? Base64.getUrlDecoder().decode(nextNonce()) : nonce;
    try {
      return C509AcmeRequestCwt.sign(aud, nonceBytes, payload, useKid ? requireAccountUrl() : null,
          algorithm, publicKey, privateKey).getEncoded();
    } catch (CodecException | SignatureException ex) {
      throw new AcmeClientException("could not sign the request: " + ex.getMessage(), ex);
    }
  }

  /**
   * Sends a raw POST request with the content type {@code application/cwt}.
   *
   * @param url the URL.
   * @param body the body.
   * @return the response.
   * @throws AcmeClientException if the request could not be sent.
   */
  public AcmeTransport.Response postRaw(String url, byte[] body) throws AcmeClientException {
    return send("POST", url, C509Acme.CT_CWT, null, body);
  }

  private AcmeTransport.Response sendSigned(
      String url, Object payload, String kid, CoseAlgorithm alg, CoseKey pubKey,
      PrivateKey privKey, String accept) throws AcmeClientException {
    byte[] nonceBytes = Base64.getUrlDecoder().decode(nextNonce());
    byte[] body;
    try {
      body = C509AcmeRequestCwt.sign(url, nonceBytes, payload, kid, alg, pubKey, privKey)
          .getEncoded();
    } catch (CodecException | SignatureException ex) {
      throw new AcmeClientException("could not sign the request: " + ex.getMessage(), ex);
    }
    return send("POST", url, C509Acme.CT_CWT, accept, body);
  }

  private synchronized String nextNonce() throws AcmeClientException {
    String ret = nonce;
    nonce = null;
    return ret != null ? ret : newNonce();
  }

  private AcmeTransport.Response send(String method, String url, String contentType,
                                      String accept, byte[] body) throws AcmeClientException {
    AcmeTransport.Response resp;
    try {
      resp = transport.send(method, url, contentType, accept, body);
    } catch (IOException ex) {
      throw new AcmeClientException("could not send request to " + url + ": " + ex.getMessage(),
          ex);
    }

    String newNonce = resp.header("Replay-Nonce");
    if (newNonce != null) {
      synchronized (this) {
        nonce = newNonce;
      }
    }

    LOG.debug("{} {}: HTTP status {}", method, url, resp.status());
    return resp;
  }

  private static boolean isBadNonce(AcmeTransport.Response resp) {
    if (resp.status() != 400) {
      return false;
    }
    C509Problem problem = parseProblem(resp);
    return problem != null && (C509Acme.ERROR_PREFIX + "badNonce").equals(problem.type());
  }

  private static void checkStatus(AcmeTransport.Response resp) throws AcmeClientException {
    if (resp.status() >= 200 && resp.status() < 300) {
      return;
    }
    C509Problem problem = parseProblem(resp);
    throw (problem == null) ? new AcmeClientException(resp.status(), null, null)
        : new AcmeClientException(resp.status(), problem.type(), problem.detail());
  }

  private static C509Problem parseProblem(AcmeTransport.Response resp) {
    byte[] body = resp.body();
    if (body == null || body.length == 0) {
      return null;
    }
    try {
      CborMap map = CoseUtil.decodeMap(body);
      return C509Problem.parse(map);
    } catch (CodecException ex) {
      return null;
    }
  }

  private static C509AccountResponse parseAccount(AcmeTransport.Response resp)
      throws AcmeClientException {
    try {
      return C509AccountResponse.parse(CoseUtil.decodeMap(resp.body()));
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid account: " + ex.getMessage(), ex);
    }
  }

  private static C509OrderResponse parseOrder(AcmeTransport.Response resp)
      throws AcmeClientException {
    try {
      return C509OrderResponse.parse(CoseUtil.decodeMap(resp.body()));
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid order: " + ex.getMessage(), ex);
    }
  }

  private String requireAccountUrl() throws AcmeClientException {
    if (accountUrl == null) {
      throw new AcmeClientException("account URL is not known, call newAccount first");
    }
    return accountUrl;
  }

  private void sleep() {
    try {
      Thread.sleep(pollIntervalMs);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
    }
  }

  private static String b64(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * Creates the COSE_Key of a public key.
   *
   * @param publicKey the public key.
   * @return the COSE_Key.
   * @throws AcmeClientException if the key type is not supported.
   */
  public static CoseKey toCoseKey(PublicKey publicKey) throws AcmeClientException {
    try {
      return CoseKey.ofPublicKey(publicKey);
    } catch (InvalidKeySpecException ex) {
      throw new AcmeClientException("unsupported key: " + ex.getMessage(), ex);
    }
  }

}
