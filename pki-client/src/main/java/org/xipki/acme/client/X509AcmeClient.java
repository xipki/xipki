// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.x509.X509AccountResponse;
import org.xipki.pkix.acme.x509.X509AuthzResponse;
import org.xipki.pkix.acme.x509.X509ChallengeResponse;
import org.xipki.pkix.acme.x509.X509FinalizeOrderPayload;
import org.xipki.pkix.acme.x509.X509Identifier;
import org.xipki.pkix.acme.x509.X509JoseMessage;
import org.xipki.pkix.acme.x509.X509KeyChangeInnerPayload;
import org.xipki.pkix.acme.x509.X509NewAccountPayload;
import org.xipki.pkix.acme.x509.X509NewOrderPayload;
import org.xipki.pkix.acme.x509.X509OrderResponse;
import org.xipki.pkix.acme.x509.X509Problem;
import org.xipki.pkix.acme.x509.X509RevokeCertPayload;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Client of JSON ACME (RFC 8555) for X.509 certificates. The requests are flattened JWS JSON
 * objects, signed with ES256, ES384, ES512 (EC P-256, P-384, P-521 keys) or RS256 (RSA keys).
 * The messages are the ones of {@code org.xipki.pkix.acme.x509}, as in the server.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeClient implements AcmeClient {

  /** Content type of the requests. */
  public static final String CT_JOSE_JSON = "application/jose+json";

  /** Content type of the error responses. */
  public static final String CT_PROBLEM_JSON = "application/problem+json";

  /** Content type of the certificate chain. */
  public static final String CT_PEM_CERTIFICATE_CHAIN = "application/pem-certificate-chain";

  /** Content type of the certificate chain with properties (draft-ietf-tls-trust-anchor-ids). */
  public static final String CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES =
      "application/pem-certificate-chain-with-properties";

  /** The account key with its JWK and JWS algorithm. */
  private static final class AccountKey {

    private final PrivateKey privateKey;

    private final Map<String, String> jwk;

    private final String alg;

    private final String sigAlgName;

    private final int ecFieldSize;

    private AccountKey(PrivateKey privateKey, PublicKey publicKey) throws AcmeClientException {
      this.privateKey = Args.notNull(privateKey, "privateKey");
      Args.notNull(publicKey, "publicKey");
      jwk = new LinkedHashMap<>();
      if (publicKey instanceof ECPublicKey) {
        ECPublicKey ecKey = (ECPublicKey) publicKey;
        int bitLen = ecKey.getParams().getCurve().getField().getFieldSize();
        switch (bitLen) {
          case 256:
            alg = "ES256";
            sigAlgName = "SHA256withECDSA";
            break;
          case 384:
            alg = "ES384";
            sigAlgName = "SHA384withECDSA";
            break;
          case 521:
            alg = "ES512";
            sigAlgName = "SHA512withECDSA";
            break;
          default:
            throw new AcmeClientException("unsupported EC key of " + bitLen + " bits");
        }
        ecFieldSize = (bitLen + 7) / 8;
        jwk.put("crv", "P-" + bitLen);
        jwk.put("kty", "EC");
        jwk.put("x", b64(unsigned(ecKey.getW().getAffineX(), ecFieldSize)));
        jwk.put("y", b64(unsigned(ecKey.getW().getAffineY(), ecFieldSize)));
      } else if (publicKey instanceof RSAPublicKey) {
        RSAPublicKey rsaKey = (RSAPublicKey) publicKey;
        alg = "RS256";
        sigAlgName = "SHA256withRSA";
        ecFieldSize = 0;
        jwk.put("e", b64(unsigned(rsaKey.getPublicExponent(), 0)));
        jwk.put("kty", "RSA");
        jwk.put("n", b64(unsigned(rsaKey.getModulus(), 0)));
      } else {
        throw new AcmeClientException("unsupported key algorithm " + publicKey.getAlgorithm()
            + ", only EC (P-256, P-384, P-521) and RSA keys are supported");
      }
    }

    /** The JWK thumbprint (RFC 7638): the members are already in lexicographic order. */
    private String thumbprint() {
      StringBuilder sb = new StringBuilder("{");
      for (Map.Entry<String, String> e : jwk.entrySet()) {
        if (sb.length() > 1) {
          sb.append(',');
        }
        sb.append('"').append(e.getKey()).append("\":\"").append(e.getValue()).append('"');
      }
      sb.append('}');
      return b64(HashAlgo.SHA256.hash(sb.toString().getBytes(StandardCharsets.UTF_8)));
    }

    private byte[] sign(byte[] data) throws AcmeClientException {
      try {
        Signature sig = Signature.getInstance(sigAlgName);
        sig.initSign(privateKey);
        sig.update(data);
        byte[] signature = sig.sign();
        return ecFieldSize == 0 ? signature : derToRs(signature, ecFieldSize);
      } catch (GeneralSecurityException ex) {
        throw new AcmeClientException("could not sign the request: " + ex.getMessage(), ex);
      }
    }

  }

  /**
   * An order and its URL.
   */
  public static final class OrderAndUrl {

    private final String url;

    private final X509OrderResponse order;

    public OrderAndUrl(String url, X509OrderResponse order) {
      this.url = url;
      this.order = order;
    }

    public String url() {
      return url;
    }

    public X509OrderResponse order() {
      return order;
    }

  }

  private static final Logger LOG = LoggerFactory.getLogger(X509AcmeClient.class);

  private final String directoryUrl;

  private final AcmeTransport transport;

  private AccountKey key;

  private JsonMap directory;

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
   * @throws AcmeClientException if the key is not supported.
   */
  public X509AcmeClient(String directoryUrl, AcmeTransport transport, PrivateKey privateKey,
                        PublicKey publicKey) throws AcmeClientException {
    this.directoryUrl = Args.notBlank(directoryUrl, "directoryUrl");
    this.transport = Args.notNull(transport, "transport");
    this.key = new AccountKey(privateKey, publicKey);
  }

  @Override
  public void setPollIntervalMs(long pollIntervalMs) {
    this.pollIntervalMs = pollIntervalMs;
  }

  @Override
  public String accountUrl() {
    return accountUrl;
  }

  public void setAccountUrl(String accountUrl) {
    this.accountUrl = accountUrl;
  }

  /**
   * Returns the JWK thumbprint (RFC 7638) of the account key.
   *
   * @return the base64url-encoded thumbprint.
   */
  public String thumbprint() {
    return key.thumbprint();
  }

  /**
   * Returns the key authorization (RFC 8555, Section 8.1).
   *
   * @param token the token of the challenge.
   * @return the key authorization.
   */
  public String keyAuthorization(String token) {
    return token + "." + thumbprint();
  }

  /**
   * Returns the value of the TXT record of the dns-01 challenge (RFC 8555, Section 8.4).
   *
   * @param token the token of the challenge.
   * @return the value.
   */
  public String dns01Value(String token) {
    return b64(HashAlgo.SHA256.hash(keyAuthorization(token).getBytes(StandardCharsets.UTF_8)));
  }

  public synchronized JsonMap directory() throws AcmeClientException {
    if (directory == null) {
      AcmeTransport.Response resp = send("GET", directoryUrl, null, null);
      checkStatus(resp);
      directory = parseJson(resp, "directory");
    }
    return directory;
  }

  private String directoryUrl(String name) throws AcmeClientException {
    try {
      String url = directory().getString(name);
      if (url == null) {
        throw new AcmeClientException("directory has no " + name);
      }
      return url;
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid directory: " + ex.getMessage(), ex);
    }
  }

  /**
   * Fetches a fresh nonce from newNonce.
   *
   * @return the nonce.
   * @throws AcmeClientException if no nonce is returned.
   */
  public String newNonce() throws AcmeClientException {
    AcmeTransport.Response resp = send("HEAD", directoryUrl("newNonce"), null, null);
    String ret = resp.header("Replay-Nonce");
    if (ret == null) {
      throw new AcmeClientException("no Replay-Nonce from newNonce");
    }
    return ret;
  }

  @Override
  public void setExternalAccountKey(String kid, byte[] macKey) {
    this.eabKid = kid;
    this.eabMacKey = (kid == null) ? null : Args.notNull(macKey, "macKey").clone();
  }

  @Override
  public String newAccount(List<String> contact, boolean onlyReturnExisting)
      throws AcmeClientException {
    String url = directoryUrl("newAccount");
    X509JoseMessage eab = (onlyReturnExisting || eabKid == null) ? null
        : externalAccountBinding(eabKid, eabMacKey, url, key.jwk);
    X509NewAccountPayload payload = new X509NewAccountPayload(
        onlyReturnExisting ? null : Boolean.TRUE,
        onlyReturnExisting ? Boolean.TRUE : null,
        (contact == null || contact.isEmpty()) ? null : contact, eab);

    AcmeTransport.Response resp = post(url, payload, false);
    checkStatus(resp);
    String location = resp.header("Location");
    if (location == null) {
      throw new AcmeClientException("no Location of the account");
    }
    this.accountUrl = location;
    return location;
  }

  public X509AccountResponse getAccount() throws AcmeClientException {
    AcmeTransport.Response resp = post(requireAccountUrl(), null, true);
    checkStatus(resp);
    return parse(resp, "account", X509AccountResponse::parse);
  }

  @Override
  public void deactivate() throws AcmeClientException {
    AcmeTransport.Response resp = post(requireAccountUrl(),
        new X509AccountResponse(AccountStatus.deactivated, null, null, null, null), true);
    checkStatus(resp);
  }

  @Override
  public void changeKey(PrivateKey newPrivateKey, PublicKey newPublicKey)
      throws AcmeClientException {
    String url = directoryUrl("keyChange");
    AccountKey newKey = new AccountKey(newPrivateKey, newPublicKey);

    // RFC 8555, Section 7.3.5: the inner JWS is signed by the new key, without nonce.
    X509KeyChangeInnerPayload innerPayload =
        new X509KeyChangeInnerPayload(requireAccountUrl(), key.jwk);
    X509JoseMessage inner = jws(url, null, innerPayload, null, newKey);

    AcmeTransport.Response resp = post(url, inner, true);
    checkStatus(resp);
    this.key = newKey;
  }

  public OrderAndUrl newOrder(List<String> dnsNames) throws AcmeClientException {
    List<X509Identifier> identifiers = new ArrayList<>(dnsNames.size());
    for (String name : dnsNames) {
      identifiers.add(new X509Identifier("dns", name));
    }

    AcmeTransport.Response resp = post(directoryUrl("newOrder"),
        new X509NewOrderPayload(identifiers, null, null), true);
    checkStatus(resp);
    return new OrderAndUrl(resp.header("Location"), parse(resp, "order", X509OrderResponse::parse));
  }

  public X509OrderResponse getOrder(String url) throws AcmeClientException {
    return postAsGet(url, "order", X509OrderResponse::parse);
  }

  public X509AuthzResponse getAuthorization(String url) throws AcmeClientException {
    return postAsGet(url, "authorization", X509AuthzResponse::parse);
  }

  /**
   * Tells the server that the challenge is ready to be validated.
   *
   * @param url the URL of the challenge.
   * @return the challenge.
   * @throws AcmeClientException if the server returned an error.
   */
  public X509ChallengeResponse respondChallenge(String url) throws AcmeClientException {
    // the payload is the empty object {} (RFC 8555, Section 7.5.1)
    AcmeTransport.Response resp = post(url, JsonMap::new, true);
    checkStatus(resp);
    return parse(resp, "challenge", X509ChallengeResponse::parse);
  }

  public X509OrderResponse finalizeOrder(String finalizeUrl, byte[] csr)
      throws AcmeClientException {
    AcmeTransport.Response resp = post(finalizeUrl, new X509FinalizeOrderPayload(b64(csr)), true);
    checkStatus(resp);
    return parse(resp, "order", X509OrderResponse::parse);
  }

  /**
   * Downloads the certificate chain.
   *
   * @param certUrl the URL of the certificate.
   * @return the DER-encoded certificates, end-entity certificate first.
   * @throws AcmeClientException if the server returned an error.
   */
  public List<byte[]> downloadChain(String certUrl) throws AcmeClientException {
    AcmeTransport.Response resp = post(certUrl, null, true);
    checkStatus(resp);
    byte[] body = resp.body();
    if (body == null) {
      throw new AcmeClientException("empty certificate chain");
    }
    return parsePemCertificates(new String(body, StandardCharsets.US_ASCII));
  }

  /**
   * Downloads the certificate chain with the media type
   * {@code application/pem-certificate-chain-with-properties}.
   *
   * @param certUrl the URL of the certificate.
   * @return the certificate chain, the properties and the alternate URL.
   * @throws AcmeClientException if the server returned an error.
   */
  public CertChainWithProperties downloadChainWithProperties(String certUrl)
      throws AcmeClientException {
    AcmeTransport.Response resp = post(certUrl, null, true,
        CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES + ", " + CT_PEM_CERTIFICATE_CHAIN);
    checkStatus(resp);
    return toCertChainWithProperties(resp);
  }

  @Override
  public CertChainWithProperties downloadAlternate(String alternateUrl, long timeoutMs)
      throws AcmeClientException {
    AcmeTransport.Response resp = AcmeAlternates.poll(() -> post(alternateUrl, null, true,
        CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES + ", " + CT_PEM_CERTIFICATE_CHAIN), timeoutMs);
    if (resp == null) {
      return null;
    }
    checkStatus(resp);
    return toCertChainWithProperties(resp);
  }

  private static CertChainWithProperties toCertChainWithProperties(AcmeTransport.Response resp)
      throws AcmeClientException {
    byte[] body = resp.body();
    if (body == null) {
      throw new AcmeClientException("empty certificate chain");
    }

    String pem = new String(body, StandardCharsets.US_ASCII);
    byte[] properties = null;
    final String begin = "-----BEGIN CERTIFICATE PROPERTIES-----";
    final String end = "-----END CERTIFICATE PROPERTIES-----";
    int idx = pem.indexOf(begin);
    if (idx != -1) {
      int endIdx = pem.indexOf(end, idx);
      if (endIdx == -1) {
        throw new AcmeClientException("invalid PEM certificate chain with properties");
      }
      try {
        properties = Base64.getMimeDecoder().decode(pem.substring(idx + begin.length(), endIdx));
      } catch (IllegalArgumentException ex) {
        throw new AcmeClientException("invalid PEM certificate chain with properties", ex);
      }
    }

    return new CertChainWithProperties(properties, parsePemCertificates(pem),
        AcmeAlternates.alternateUrl(resp));
  }

  @Override
  public void revokeCert(byte[] cert, Integer reason) throws AcmeClientException {
    AcmeTransport.Response resp = post(directoryUrl("revokeCert"),
        new X509RevokeCertPayload(reason, b64(cert)), true);
    checkStatus(resp);
  }

  @Override
  public void revokeCert(byte[] cert, Integer reason, PrivateKey certPrivateKey,
                         PublicKey certPublicKey) throws AcmeClientException {
    String url = directoryUrl("revokeCert");
    AccountKey certKey = new AccountKey(certPrivateKey, certPublicKey);
    X509RevokeCertPayload payload = new X509RevokeCertPayload(reason, b64(cert));
    AcmeTransport.Response resp = sendJws(url, payload, null, certKey);
    if (isBadNonce(resp)) {
      resp = sendJws(url, payload, null, certKey);
    }
    checkStatus(resp);
  }

  /**
   * Polls the order until its status is neither pending nor processing.
   *
   * @param orderUrl the URL of the order.
   * @param timeoutMs the timeout in milliseconds.
   * @return the order.
   * @throws AcmeClientException if the server returned an error, or on timeout.
   */
  public X509OrderResponse pollOrder(String orderUrl, long timeoutMs) throws AcmeClientException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (true) {
      X509OrderResponse order = getOrder(orderUrl);
      OrderStatus status = order.status();
      if (status != OrderStatus.pending && status != OrderStatus.processing) {
        return order;
      }

      if (System.currentTimeMillis() > deadline) {
        throw new AcmeClientException("timeout, order is still " + status);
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
  public X509AuthzResponse pollAuthorization(String authzUrl, long timeoutMs)
      throws AcmeClientException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (true) {
      X509AuthzResponse authz = getAuthorization(authzUrl);
      if (authz.status() != AuthzStatus.pending) {
        return authz;
      }

      if (System.currentTimeMillis() > deadline) {
        throw new AcmeClientException("timeout, authorization is still pending");
      }
      sleep();
    }
  }

  @Override
  public List<byte[]> enrollCert(List<String> dnsNames, byte[] csr, String challengeType,
                                 ChallengeHandler handler, long timeoutMs)
      throws AcmeClientException {
    return downloadChain(enrollOrder(dnsNames, csr, challengeType, handler, timeoutMs)
        .certificate());
  }

  @Override
  public CertChainWithProperties enrollCertWithProperties(
      List<String> dnsNames, byte[] csr, String challengeType, ChallengeHandler handler,
      long timeoutMs) throws AcmeClientException {
    return downloadChainWithProperties(
        enrollOrder(dnsNames, csr, challengeType, handler, timeoutMs).certificate());
  }

  /**
   * Creates an order, answers the challenges, finalizes the order and waits until the
   * certificate is issued.
   *
   * @param dnsNames the DNS names.
   * @param csr the DER-encoded CSR.
   * @param challengeType the challenge type, e.g. dns-01.
   * @param handler the challenge handler.
   * @param timeoutMs the timeout in milliseconds of each polling.
   * @return the valid order, its certificate URL is set.
   * @throws AcmeClientException if the certificate could not be issued.
   */
  public X509OrderResponse enrollOrder(List<String> dnsNames, byte[] csr, String challengeType,
                                       ChallengeHandler handler, long timeoutMs)
      throws AcmeClientException {
    OrderAndUrl orderAndUrl = newOrder(dnsNames);
    String orderUrl = orderAndUrl.url();
    List<String> authzUrls = orderAndUrl.order().authorizations();
    if (authzUrls == null) {
      throw new AcmeClientException("order has no authorizations");
    }

    for (String authzUrl : authzUrls) {
      X509AuthzResponse authz = getAuthorization(authzUrl);
      if (authz.status() == AuthzStatus.valid) {
        continue;
      }

      String identifier = authz.identifier() == null ? null : authz.identifier().value();
      X509ChallengeResponse chall = null;
      if (authz.challenges() != null) {
        for (X509ChallengeResponse c : authz.challenges()) {
          if (challengeType.equals(c.type())) {
            chall = c;
            break;
          }
        }
      }

      if (chall == null || chall.token() == null || chall.url() == null) {
        throw new AcmeClientException("server offers no challenge " + challengeType
            + " for " + identifier);
      }

      String token = chall.token();
      try {
        handler.prepare(challengeType, identifier, token, keyAuthorization(token),
            dns01Value(token));
      } catch (Exception ex) {
        throw new AcmeClientException("could not prepare the challenge: " + ex.getMessage(),
            ex);
      }

      try {
        respondChallenge(chall.url());
        authz = pollAuthorization(authzUrl, timeoutMs);
      } finally {
        handler.cleanup(challengeType, identifier, token);
      }

      if (authz.status() != AuthzStatus.valid) {
        throw new AcmeClientException("authorization of " + identifier + " is "
            + authz.status());
      }
    }

    X509OrderResponse order = pollOrder(orderUrl, timeoutMs);
    if (order.status() != OrderStatus.ready) {
      throw new AcmeClientException("order is not ready, but " + order.status());
    }

    finalizeOrder(order.getFinalize(), csr);
    order = pollOrder(orderUrl, timeoutMs);
    if (order.status() != OrderStatus.valid || order.certificate() == null) {
      throw new AcmeClientException("certificate has not been issued, order status is "
          + order.status());
    }

    return order;
  }

  /**
   * Sends a signed POST request, retries once with a new nonce if the server returned
   * badNonce.
   *
   * @param url the request URL.
   * @param payload the payload, null for POST-as-GET.
   * @param useKid whether to use the account URL (kid), otherwise the account key (jwk).
   * @return the response, also if it is an error.
   * @throws AcmeClientException if the request could not be sent.
   */
  public AcmeTransport.Response post(String url, JsonEncodable payload, boolean useKid)
      throws AcmeClientException {
    return post(url, payload, useKid, null);
  }

  private AcmeTransport.Response post(String url, JsonEncodable payload, boolean useKid,
                                      String accept) throws AcmeClientException {
    String kid = useKid ? requireAccountUrl() : null;
    AcmeTransport.Response resp = sendJws(url, payload, kid, key, accept);
    if (isBadNonce(resp)) {
      resp = sendJws(url, payload, kid, key, accept);
    }
    return resp;
  }

  /**
   * Sends a raw POST request with the content type {@code application/jose+json}.
   *
   * @param url the URL.
   * @param body the body.
   * @return the response.
   * @throws AcmeClientException if the request could not be sent.
   */
  public AcmeTransport.Response postRaw(String url, byte[] body) throws AcmeClientException {
    return send("POST", url, CT_JOSE_JSON, body);
  }

  private <T> T postAsGet(String url, String desc, Parser<T> parser)
      throws AcmeClientException {
    AcmeTransport.Response resp = post(url, null, true);
    checkStatus(resp);
    return parse(resp, desc, parser);
  }

  private AcmeTransport.Response sendJws(String url, JsonEncodable payload, String kid,
                                         AccountKey signKey) throws AcmeClientException {
    return sendJws(url, payload, kid, signKey, null);
  }

  private AcmeTransport.Response sendJws(String url, JsonEncodable payload, String kid,
                                         AccountKey signKey, String accept)
      throws AcmeClientException {
    X509JoseMessage body = jws(url, nextNonce(), payload, kid, signKey);
    return send("POST", url, CT_JOSE_JSON, accept,
        JsonBuilder.toJson(body.toCodec()).getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Creates a flattened JWS JSON object.
   *
   * @param url the header url.
   * @param nonce the header nonce, null for no nonce.
   * @param payload the payload, null for POST-as-GET (empty payload).
   * @param kid the header kid, null to use the header jwk.
   * @param signKey the signing key.
   * @return the JWS.
   */
  private static X509JoseMessage jws(String url, String nonce, JsonEncodable payload, String kid,
                                 AccountKey signKey) throws AcmeClientException {
    JsonMap protectedHeader = new JsonMap().put("alg", signKey.alg);
    if (nonce != null) {
      protectedHeader.put("nonce", nonce);
    }
    protectedHeader.put("url", url);
    if (kid == null) {
      protectedHeader.putStringMap("jwk", signKey.jwk);
    } else {
      protectedHeader.put("kid", kid);
    }

    String protectedB64 = b64(JsonBuilder.toJson(protectedHeader)
        .getBytes(StandardCharsets.UTF_8));
    String payloadB64 = (payload == null) ? ""
        : b64(JsonBuilder.toJson(payload.toCodec()).getBytes(StandardCharsets.UTF_8));
    byte[] signature = signKey.sign((protectedB64 + "." + payloadB64)
        .getBytes(StandardCharsets.US_ASCII));
    return new X509JoseMessage(protectedB64, payloadB64, b64(signature));
  }

  private synchronized String nextNonce() throws AcmeClientException {
    String ret = nonce;
    nonce = null;
    return ret != null ? ret : newNonce();
  }

  private AcmeTransport.Response send(String method, String url, String contentType,
                                      byte[] body) throws AcmeClientException {
    return send(method, url, contentType, null, body);
  }

  private AcmeTransport.Response send(String method, String url, String contentType,
                                      String accept, byte[] body) throws AcmeClientException {
    AcmeTransport.Response resp;
    try {
      resp = transport.send(method, url, contentType, accept, body);
    } catch (IOException ex) {
      throw new AcmeClientException("could not send request to " + url + ": "
          + ex.getMessage(), ex);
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
    X509Problem problem = parseProblem(resp);
    return problem != null
        && (AcmeClientException.ERROR_PREFIX + "badNonce").equals(problem.type());
  }

  private static void checkStatus(AcmeTransport.Response resp) throws AcmeClientException {
    if (resp.status() >= 200 && resp.status() < 300) {
      return;
    }

    X509Problem problem = parseProblem(resp);
    throw (problem == null) ? new AcmeClientException(resp.status(), null, null)
        : new AcmeClientException(resp.status(), problem.type(), problem.detail());
  }

  private static X509Problem parseProblem(AcmeTransport.Response resp) {
    byte[] body = resp.body();
    if (body == null || body.length == 0) {
      return null;
    }
    try {
      return X509Problem.parse(JsonParser.parseMap(body, false));
    } catch (CodecException | RuntimeException ex) {
      return null;
    }
  }

  /** Parses a JSON object into a message. */
  private interface Parser<T> {

    T parse(JsonMap json) throws CodecException;

  }

  private static <T> T parse(AcmeTransport.Response resp, String desc, Parser<T> parser)
      throws AcmeClientException {
    try {
      return parser.parse(parseJson(resp, desc));
    } catch (CodecException | RuntimeException ex) {
      throw new AcmeClientException("invalid " + desc + ": " + ex.getMessage(), ex);
    }
  }

  private static JsonMap parseJson(AcmeTransport.Response resp, String desc)
      throws AcmeClientException {
    byte[] body = resp.body();
    if (body == null || body.length == 0) {
      throw new AcmeClientException("empty " + desc);
    }
    try {
      return JsonParser.parseMap(body, false);
    } catch (CodecException ex) {
      throw new AcmeClientException("invalid " + desc + ": " + ex.getMessage(), ex);
    }
  }

  /**
   * Parses the certificates of a PEM certificate chain.
   *
   * @param pem the PEM text.
   * @return the DER-encoded certificates.
   * @throws AcmeClientException if the text contains no certificate.
   */
  static List<byte[]> parsePemCertificates(String pem) throws AcmeClientException {
    final String begin = "-----BEGIN CERTIFICATE-----";
    final String end = "-----END CERTIFICATE-----";
    List<byte[]> ret = new ArrayList<>(3);
    int offset = 0;
    while (true) {
      int idx = pem.indexOf(begin, offset);
      if (idx == -1) {
        break;
      }
      int endIdx = pem.indexOf(end, idx);
      if (endIdx == -1) {
        throw new AcmeClientException("invalid PEM certificate chain");
      }
      String b64 = pem.substring(idx + begin.length(), endIdx);
      try {
        ret.add(Base64.getMimeDecoder().decode(b64));
      } catch (IllegalArgumentException ex) {
        throw new AcmeClientException("invalid PEM certificate chain", ex);
      }
      offset = endIdx + end.length();
    }

    if (ret.isEmpty()) {
      throw new AcmeClientException("no certificate in the certificate chain");
    }
    return ret;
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

  /**
   * Builds the external account binding (RFC 8555, Section 7.3.4): a JWS with HS256 over the
   * account JWK.
   *
   * @param kid the key identifier given by the CA.
   * @param macKey the MAC key given by the CA.
   * @param url the newAccount URL.
   * @param jwk the account JWK.
   * @return the binding.
   * @throws AcmeClientException if the MAC cannot be computed.
   */
  public static X509JoseMessage externalAccountBinding(String kid, byte[] macKey, String url,
      Map<String, String> jwk) throws AcmeClientException {
    JsonMap header = new JsonMap().put("alg", "HS256").put("kid", kid).put("url", url);
    String protectedB64 = b64(JsonBuilder.toJson(header).getBytes(StandardCharsets.UTF_8));
    JsonMap jwkJson = new JsonMap();
    for (Map.Entry<String, String> e : jwk.entrySet()) {
      jwkJson.put(e.getKey(), e.getValue());
    }
    String payloadB64 = b64(JsonBuilder.toJson(jwkJson).getBytes(StandardCharsets.UTF_8));
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
      String tag = b64(mac.doFinal((protectedB64 + "." + payloadB64)
          .getBytes(StandardCharsets.US_ASCII)));
      return new X509JoseMessage(protectedB64, payloadB64, tag);
    } catch (GeneralSecurityException ex) {
      throw new AcmeClientException("could not compute the MAC of the external account binding",
          ex);
    }
  }

  private static String b64(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** The unsigned big-endian value, left-padded to len bytes (len 0: minimal length). */
  private static byte[] unsigned(BigInteger value, int len) {
    byte[] bytes = value.toByteArray();
    int start = (bytes.length > 1 && bytes[0] == 0) ? 1 : 0;
    int n = bytes.length - start;
    int outLen = Math.max(len, n);
    byte[] ret = new byte[outLen];
    System.arraycopy(bytes, start, ret, outLen - n, n);
    return ret;
  }

  /**
   * Converts a DER-encoded ECDSA signature to the JWS form r || s (RFC 7518, Section 3.4).
   */
  private static byte[] derToRs(byte[] der, int fieldSize) throws AcmeClientException {
    try {
      int[] off = {0};
      expect(der, off, 0x30);
      readLength(der, off);
      BigInteger r = readInteger(der, off);
      BigInteger s = readInteger(der, off);
      byte[] ret = new byte[2 * fieldSize];
      byte[] rb = unsigned(r, fieldSize);
      byte[] sb = unsigned(s, fieldSize);
      if (rb.length != fieldSize || sb.length != fieldSize) {
        throw new AcmeClientException("invalid ECDSA signature");
      }
      System.arraycopy(rb, 0, ret, 0, fieldSize);
      System.arraycopy(sb, 0, ret, fieldSize, fieldSize);
      return ret;
    } catch (ArrayIndexOutOfBoundsException ex) {
      throw new AcmeClientException("invalid ECDSA signature", ex);
    }
  }

  private static void expect(byte[] der, int[] off, int tag) throws AcmeClientException {
    if ((der[off[0]++] & 0xFF) != tag) {
      throw new AcmeClientException("invalid ECDSA signature");
    }
  }

  private static int readLength(byte[] der, int[] off) {
    int b = der[off[0]++] & 0xFF;
    if (b < 0x80) {
      return b;
    }
    int numBytes = b & 0x7F;
    int len = 0;
    for (int i = 0; i < numBytes; i++) {
      len = (len << 8) | (der[off[0]++] & 0xFF);
    }
    return len;
  }

  private static BigInteger readInteger(byte[] der, int[] off) throws AcmeClientException {
    expect(der, off, 0x02);
    int len = readLength(der, off);
    byte[] value = new byte[len];
    System.arraycopy(der, off[0], value, 0, len);
    off[0] += len;
    return new BigInteger(1, value);
  }

}
