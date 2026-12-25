// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.util.Pack;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.gateway.acme.msg.*;
import org.xipki.ca.gateway.acme.type.AccountStatus;
import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.ca.gateway.acme.type.AuthzStatus;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.ca.gateway.acme.type.ChallengeStatus;
import org.xipki.ca.gateway.acme.type.Identifier;
import org.xipki.ca.gateway.acme.type.OrderStatus;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.ErrorEntry;
import org.xipki.ca.sdk.RevokeCertsRequest;
import org.xipki.ca.sdk.RevokeCertsResponse;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.ca.sdk.SdkErrorResponseException;
import org.xipki.ca.sdk.X500NameType;
import org.xipki.security.HashAlgo;
import org.xipki.security.OIDs;
import org.xipki.security.SecurityFactory;
import org.xipki.security.SignAlgo;
import org.xipki.security.exception.ErrorCode;
import org.xipki.security.pkix.CrlReason;
import org.xipki.security.util.Asn1Util;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Args;
import org.xipki.util.codec.Base64;
import org.xipki.util.codec.CodecException;
import org.xipki.util.codec.Hex;
import org.xipki.util.codec.json.JsonBuilder;
import org.xipki.util.codec.json.JsonEncodable;
import org.xipki.util.codec.json.JsonMap;
import org.xipki.util.codec.json.JsonParser;
import org.xipki.util.conf.InvalidConfException;
import org.xipki.util.datasource.DataAccessException;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.exception.ObjectCreationException;
import org.xipki.util.extra.http.HttpConstants;
import org.xipki.util.extra.http.HttpRespContent;
import org.xipki.util.extra.http.HttpResponse;
import org.xipki.util.extra.http.XiHttpRequest;
import org.xipki.util.extra.misc.CollectionUtil;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.extra.misc.ReflectiveUtil;
import org.xipki.util.io.FileOrValue;
import org.xipki.util.misc.StringUtil;

import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static org.xipki.ca.gateway.acme.AcmeConstants.*;

/**
 * ACME Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeResponder {

  private static class HttpRespAuditException extends Exception {

    private final int httpStatus;

    private final String auditMessage;

    private final AuditLevel auditLevel;

    private final AuditStatus auditStatus;

    public HttpRespAuditException(
        int httpStatus, String auditMessage, AuditLevel auditLevel, AuditStatus auditStatus) {
      this.httpStatus = httpStatus;
      this.auditMessage = Args.notBlank(auditMessage, "auditMessage");
      this.auditLevel = Args.notNull(auditLevel, "auditLevel");
      this.auditStatus = Args.notNull(auditStatus, "auditStatus");
    }

    public int httpStatus() {
      return httpStatus;
    }

    public String auditMessage() {
      return auditMessage;
    }

    public AuditLevel auditLevel() {
      return auditLevel;
    }

    public AuditStatus auditStatus() {
      return auditStatus;
    }

  } // class HttpRespAuditException

  private static class StringContainer {
    String text;
  }

  private static final Logger LOG = LoggerFactory.getLogger(AcmeResponder.class);

  private static final Map<String, SignAlgo> joseAlgMap = new HashMap<>();

  private final SdkClient sdk;

  private final PopControl popControl;

  private final SecurityFactory securityFactory;

  private final ContactVerifier contactVerifier;

  private final NonceManager nonceManager;

  private static final Set<String> knownCommands;

  private final boolean termsOfServicePresent;

  /**
   * Link header to the terms of service, sent with the error userActionRequired
   * (RFC 8555, Section 7.3.3), or null if no terms of service are configured.
   */
  private final String termsOfServiceLinkHeader;

  private final byte[] directoryBytes;

  private final String directoryHeader;

  private final String host;

  private final String host2;

  private final String baseUrl;

  private final String accountPrefix;

  private final List<AcmeProtocolConf.CaProfile> caProfiles;

  private final Set<String> challengeTypes;

  private final SecureRandom rnd;

  private final AcmeRepo repo;

  private final Map<String, byte[][]> cacertsMap = new ConcurrentHashMap<>();

  private final int tokenNumBytes;

  private final AcmeProtocolConf.CleanupOrderConf cleanOrderConf;

  private final ChallengeValidator challengeValidator;

  private final CertEnroller certEnroller;

  private final AtomicLong lastOrdersCleaned = new AtomicLong(0);

  /**
   * The supported JWS algorithms, sorted, for the error badSignatureAlgorithm.
   */
  private static final List<String> supportedJwsAlgorithms;

  private final boolean externalAccountRequired;

  /**
   * MAC keys for the external account binding, by key identifier.
   */
  private final Map<String, byte[]> externalAccountKeys;

  static {
    knownCommands = CollectionUtil.asUnmodifiableSet(
        CMD_directory,  CMD_newNonce,  CMD_newAccount, CMD_newOrder,
        CMD_revokeCert, CMD_keyChange, CMD_account,    CMD_order,
        CMD_orders,     CMD_authz,     CMD_chall,      CMD_finalize, CMD_cert);

    // See https://www.rfc-editor.org/rfc/rfc7518.html#section-3.1
    // ECDSA using P-256 and SHA-256
    joseAlgMap.put("ES256", SignAlgo.ECDSA_SHA256);
    // ECDSA using P-234 and SHA-384
    joseAlgMap.put("ES384", SignAlgo.ECDSA_SHA384);
    // ECDSA using P-521 and SHA-512
    joseAlgMap.put("ES512", SignAlgo.ECDSA_SHA512);

    // RSASSA-PKCS1-v1_5 using SHA-256
    joseAlgMap.put("RS256", SignAlgo.RSA_SHA256);
    // RSASSA-PKCS1-v1_5 using SHA-384
    joseAlgMap.put("RS384", SignAlgo.RSA_SHA384);
    // RSASSA-PKCS1-v1_5 using SHA-512
    joseAlgMap.put("RS512", SignAlgo.RSA_SHA512);

    // RSASSA-PSS using SHA-256 and MGF1 with SHA-256
    joseAlgMap.put("PS256", SignAlgo.RSAPSS_SHA256);
    // RSASSA-PSS using SHA-384 and MGF1 with SHA-384
    joseAlgMap.put("PS384", SignAlgo.RSAPSS_SHA384);
    // RSASSA-PSS using SHA-512 and MGF1 with SHA-512
    joseAlgMap.put("PS512", SignAlgo.RSAPSS_SHA512);

    List<String> algs = new ArrayList<>(joseAlgMap.keySet());
    Collections.sort(algs);
    supportedJwsAlgorithms = Collections.unmodifiableList(algs);
  }

  public AcmeResponder(SdkClient sdk, SecurityFactory securityFactory,
                      PopControl popControl, AcmeProtocolConf.Acme conf)
      throws InvalidConfException {
    this.sdk = Args.notNull(sdk, "sdk");
    this.popControl = Args.notNull(popControl, "popControl");
    this.securityFactory = Args.notNull(securityFactory, "securityFactory");

    this.baseUrl = Args.notBlank(conf.baseUrl(), "baseUrl");
    this.accountPrefix = this.baseUrl + "acct/";

    AcmeProtocolConf.CleanupOrderConf cleanOrder = conf.cleanupOrder();
    int expiredOrderDays = (cleanOrder == null) ? 365 : Math.max(10, cleanOrder.expiredOrderDays());
    int expiredCertDays  = (cleanOrder == null) ? 365 : Math.max(10, cleanOrder.expiredCertDays());
    this.cleanOrderConf = new AcmeProtocolConf.CleanupOrderConf(expiredCertDays, expiredOrderDays);

    try {
      URL url = new URL(baseUrl);
      String host0 = url.getHost();
      int port = url.getPort();
      int dfltPort = url.getDefaultPort();

      if (port == -1) {
        this.host  = host0;
        this.host2 = host0 + ":" + dfltPort;
      } else {
        this.host  = host0 + ":" + port;
        this.host2 = (port == dfltPort) ? host0 : host;
      }
    } catch (MalformedURLException e) {
      throw new InvalidConfException("invalid baseUrl '" + baseUrl + "'");
    }

    this.nonceManager = new NonceManager(conf.nonceNumBytes());
    this.tokenNumBytes = conf.tokenNumBytes();
    this.directoryHeader = "<" + baseUrl + "directory>;rel=\"index\"";
    this.caProfiles = conf.caProfiles();
    if (conf.challengeTypes() != null) {
      List<String> types = conf.challengeTypes();
      if (types.isEmpty()) {
        throw new InvalidConfException("challengeTypes must not be empty");
      }

      for (String type : types) {
        if (!(DNS_01.equals(type) || HTTP_01.equals(type) || TLS_ALPN_01.equals(type))) {
          throw new InvalidConfException("invalid challengeType '" + type + "'");
        }
      }
      challengeTypes = new HashSet<>(types);
    } else {
      challengeTypes = new HashSet<>(4);
      challengeTypes.add(DNS_01);
      challengeTypes.add(HTTP_01);
      challengeTypes.add(TLS_ALPN_01);
    }
    LOG.info("challenge types: {}", challengeTypes);

    JsonMap json = new JsonMap();
    json.put("newNonce",   baseUrl + CMD_newNonce);
    json.put("newAccount", baseUrl + CMD_newAccount);
    json.put("newOrder",   baseUrl + CMD_newOrder);
    // newAuthz is not supported
    //addJsonField(sb, "newAuthz", baseUrl + CMD_newAuthz);
    json.put("revokeCert", baseUrl + CMD_revokeCert);
    json.put("keyChange",  baseUrl + CMD_keyChange);

    JsonMap meta = new JsonMap();
    json.put("meta", meta);

    if (StringUtil.isNotBlank(conf.website())) {
      meta.put("website", conf.website());
    }

    this.termsOfServicePresent = StringUtil.isNotBlank(conf.termsOfService());
    this.termsOfServiceLinkHeader = termsOfServicePresent
        ? "<" + conf.termsOfService() + ">;rel=\"terms-of-service\"" : null;
    if (termsOfServicePresent) {
      meta.put("termsOfService", conf.termsOfService());
    }

    if (CollectionUtil.isNotEmpty(conf.caaIdentities())) {
      meta.putStrings("caaIdentities", conf.caaIdentities());
    }

    this.externalAccountRequired = conf.externalAccountRequired();
    meta.put("externalAccountRequired", externalAccountRequired);

    this.externalAccountKeys = new HashMap<>();
    if (conf.externalAccountKeys() != null) {
      for (AcmeProtocolConf.ExternalAccountKey key : conf.externalAccountKeys()) {
        byte[] keyBytes;
        try {
          keyBytes = Base64.decodeFast(key.key());
        } catch (IllegalArgumentException ex) {
          throw new InvalidConfException("invalid key of the external account key " + key.kid());
        }

        if (keyBytes.length < 16) {
          throw new InvalidConfException("key of the external account key " + key.kid()
              + " is too short");
        }

        if (externalAccountKeys.put(key.kid(), keyBytes) != null) {
          throw new InvalidConfException("duplicated external account key " + key.kid());
        }
      }
    }

    this.directoryBytes = StringUtil.toUtf8Bytes(JsonBuilder.toJson(json));

    String str = conf.contactVerifier();
    if (str != null) {
      str = str.trim();
    }

    if (str == null || str.isEmpty()) {
      this.contactVerifier = new ContactVerifier.DfltContactVerifier();
    } else {
      try {
        this.contactVerifier = ReflectiveUtil.newInstance(str);
      } catch (ObjectCreationException ex) {
        throw new InvalidConfException("invalid contactVerifier '" + str + "'", ex);
      }
    }

    rnd = new SecureRandom();

    if (conf.dbConf() == null) {
      throw new InvalidConfException("dbConf is not specified");
    }

    try {
      FileOrValue fileOrValue = FileOrValue.ofFile(conf.dbConf());
      DataSourceWrapper dataSource0 =
          new DataSourceFactory().createDataSource("acme-db", fileOrValue);
      repo = new AcmeRepo(new AcmeDataSource(dataSource0), conf.cacheSize(), conf.syncDbSeconds());
    } catch (Exception ex) {
      throw new InvalidConfException("could not initialize database", ex);
    }

    this.challengeValidator = new ChallengeValidator(repo, conf);
    this.certEnroller = new CertEnroller(repo, sdk);
  }

  public void start() {
    Thread t = new Thread(challengeValidator);
    t.setName("challengeValidator");
    t.setDaemon(true);
    t.start();

    t = new Thread(certEnroller);
    t.setName("certEnroller");
    t.setDaemon(true);
    t.start();

    repo.start();
  }

  public void close() {
    challengeValidator.close();
    certEnroller.close();
    nonceManager.close();

    repo.close();
  }

  public HttpResponse service(XiHttpRequest servletReq, byte[] request, AuditEvent event) {
    StringContainer command = new StringContainer();

    AuditStatus auditStatus = AuditStatus.SUCCESSFUL;
    AuditLevel auditLevel = AuditLevel.INFO;
    String auditMessage = null;

    HttpResponse resp;
    try {
      try {
        resp = doService(servletReq, request, event, command);
        int sc = resp.statusCode();
        if (sc >= 300 || sc < 200) {
          auditStatus = AuditStatus.FAILED;
          auditLevel = AuditLevel.ERROR;
        }
      } catch (HttpRespAuditException ex) {
        auditStatus = ex.auditStatus();
        auditLevel = ex.auditLevel();
        auditMessage = ex.auditMessage();

        // RFC 8555, Section 6.3: e.g. 405 with the error malformed
        int sc = ex.httpStatus();
        AcmeError error = sc >= 500 ? AcmeError.serverInternal : AcmeError.malformed;
        resp = buildProblemResp(sc, new Problem(error.qualifiedCode(), ex.auditMessage(), null));
      } catch (AcmeProtocolException ex) {
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = ex.getMessage();
        // RFC 8555, Section 6.2: badSignatureAlgorithm MUST include the field algorithms.
        List<String> algorithms = (ex.acmeError() == AcmeError.badSignatureAlgorithm)
            ? supportedJwsAlgorithms : null;
        Problem problem = new Problem(ex.acmeError().qualifiedCode(), ex.acmeDetail(), null,
            algorithms);
        resp = buildProblemResp(ex.httpError(), problem);
        if (ex.acmeError() == AcmeError.userActionRequired && termsOfServiceLinkHeader != null) {
          resp.putHeader(HDR_LINK, termsOfServiceLinkHeader);
        }
      } catch (DataAccessException | CodecException | AcmeSystemException ex) {
        LogUtil.error(LOG, ex, null);
        auditLevel = AuditLevel.ERROR;
        auditStatus = AuditStatus.FAILED;
        if (ex instanceof DataAccessException) {
          auditMessage = "database error";
        } else {
          auditMessage = "ACME system exception";
        }
        resp = buildProblemResp(SC_INTERNAL_SERVER_ERROR,
            new Problem(AcmeError.serverInternal.qualifiedCode(), null, null));
      }
    } catch (Throwable th) {
      LOG.error("Throwable thrown, this should not happen!", th);
      auditLevel = AuditLevel.ERROR;
      auditStatus = AuditStatus.FAILED;
      auditMessage = "internal error";
      resp = new HttpResponse(SC_INTERNAL_SERVER_ERROR, null, null, null);
    } finally {
      event.setStatus(auditStatus);
      event.setLevel(auditLevel);
      if (auditMessage != null) {
        event.addEventData(CaAuditConstants.NAME_message, auditMessage);
      }
    }

    // RFC 8555, Section 6.5: Replay-Nonce in every response to a POST, and in error
    // responses (MUST for badNonce).
    boolean directorySucc = CMD_directory.equals(command.text) && resp.statusCode() == SC_OK;
    if (!directorySucc) {
      String nonce = nonceManager.newNonce();
      resp.putHeader("Replay-Nonce", nonce).putHeader(HDR_LINK, directoryHeader);
    }

    return resp;
  }

  private HttpResponse doService(
      XiHttpRequest servletReq, byte[] request, AuditEvent event, StringContainer commandContainer)
      throws HttpRespAuditException, AcmeProtocolException,
      AcmeSystemException, DataAccessException, CodecException {
    String method = servletReq.getMethod();
    String path = (String) servletReq.getAttribute(HttpConstants.ATTR_XIPKI_PATH);

    String[] tokens;
    String hdrHost = servletReq.getHeader(HDR_HOST);
    if (!host.equals(hdrHost) && !host2.equals(hdrHost)) {
      String message = "invalid header host '" + hdrHost + "'";
      LOG.error(message);
      throw new HttpRespAuditException(SC_BAD_REQUEST, message,
          AuditLevel.ERROR, AuditStatus.FAILED);
    }

    if (path.isEmpty()) {
      path = "/";
    }

    // the first char is always '/'
    String coreUri = path.substring("/".length());
    tokens = coreUri.split("/");

    if (tokens.length < 1) {
      String message = "invalid path " + path;
      LOG.error(message);
      throw new HttpRespAuditException(SC_NOT_FOUND,
          message, AuditLevel.ERROR, AuditStatus.FAILED);
    }

    String command = tokens[0].toLowerCase(Locale.ROOT);
    if (StringUtil.isBlank(command)) {
      command = CMD_directory;
    }
    commandContainer.text = command;

    event.addEventType(command);

    if (!knownCommands.contains(command)) {
      String message = "invalid command '" + command + "'";
      LOG.error(message);
      throw new HttpRespAuditException(SC_NOT_FOUND, message, AuditLevel.INFO, AuditStatus.FAILED);
    }

    if (CMD_newNonce.equalsIgnoreCase(command)) {
      int sc = "HEAD".equals(method) ? SC_OK : "GET" .equals(method) ? SC_NO_CONTENT : 0;
      if (sc == 0) {
        throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
            "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
      }

      return new HttpResponse(sc, null, null, null)
          .putHeader("Cache-Control", "no-store");
    } else if (CMD_directory.equalsIgnoreCase(command)) {
      if (!"GET".equals(method)) {
        throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
            "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
      }

      HttpRespContent respContent = HttpRespContent.ofOk(CT_JSON, false, directoryBytes);
      return new HttpResponse(SC_OK, respContent.contentType(), null,
          respContent.isBase64(), respContent.content());
    }

    if (!"POST".equals(method)) {
      throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
          "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
    }

    String contentType = servletReq.getContentType();
    if (!CT_JOSE_JSON.equals(contentType)) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "invalid Content-Type '" + contentType + "'");
    }

    JoseMessage body = JoseMessage.parse(toJsonMap(request));
    JsonMap protected_= toJsonMap(decodeFast(body.getProtected()));

    String protectedUrl = protected_.getString("url");
    if (protectedUrl == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed, "url is not present");
    }

    if (!protectedUrl.equals(baseUrl + path.substring(1))) {
      // RFC 8555, Section 6.4: MUST reject the request as unauthorized
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "url is not valid: '" + protectedUrl + "'");
    }

    String nonce = protected_.getString("nonce");
    if (nonce == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badNonce, "nonce is not present");
    }

    if (!nonceManager.removeNonce(nonce)) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badNonce, null);
    }

    final int MASK_JWK = 1; // jwk is allowed
    final int MASK_KID = 2; // kid is allowed

    int verificationKeyRequirement = CMD_newAccount.equals(command) ? MASK_JWK
        : CMD_revokeCert.equals(command) ? MASK_JWK | MASK_KID : MASK_KID;

    Map<String, String> jwk = protected_.getStringMap("jwk");
    String kid = protected_.getString("kid");

    AcmeAccount account = null;
    PublicKey pubKey;

    if (kid != null && jwk != null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "Both jwk and kid are specified, but exactly one of them is allowed");
    } else if (jwk != null) {
      if ((verificationKeyRequirement & MASK_JWK) == 0) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "jwk is specified, but only kid is allowed");
      }

      try {
        pubKey = AcmeUtils.jwkPublicKey(jwk);
      } catch (Exception ex) {
        LogUtil.error(LOG, ex, "jwkPublicKey");
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badPublicKey, null);
      }
    } else if (kid != null) {
      if ((verificationKeyRequirement & MASK_KID) == 0) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "kid is specified, but only jwk is allowed");
      }

      // extract the location
      if (kid.startsWith(accountPrefix)) {
        Long id = toLongId(kid.substring(accountPrefix.length()));
        if (id != null) {
          account = repo.getAccount(id);
        }
      }

      if (account == null) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.accountDoesNotExist, null);
      }

      try {
        pubKey = account.getPublicKey();
      } catch (InvalidKeySpecException e) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.badPublicKey, null);
      }
    } else {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "None of jwk and kid is specified, but one of them is required");
    }

    // pre-check
    if (CMD_account.equals(command)) {
      if (!protectedUrl.equals(kid)) {
        // the account may only access its own account URL
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
            "kid and url do not match");
      }
    }

    // assert the account is valid
    if (account != null) {
      if (account.status() != AccountStatus.valid) {
        // RFC 8555, Section 7.3.6: 401 for a deactivated account (MUST)
        throw new AcmeProtocolException(SC_UNAUTHORIZED,
            AcmeError.unauthorized, "account is not valid");
      }
    }

    verifySignature(protected_.getString("alg"), pubKey, body);

    switch (command) {
      case CMD_newAccount: {
        NewAccountPayload reqPayload = NewAccountPayload.parse(toJsonMap(
            decodeFast(body.payload())));

        AcmeAccount existingAccount = repo.getAccountForJwk(jwk);
        if (existingAccount != null) {
          return buildSuccJsonResp(SC_OK, existingAccount.toResponse(baseUrl))
              .putHeader(HDR_LOCATION, existingAccount.getLocation(baseUrl));
        }

        Boolean onlyReturnExisting = reqPayload.onlyReturnExisting();
        if (onlyReturnExisting != null && onlyReturnExisting) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.accountDoesNotExist, null);
        }

        // create a new account
        Boolean b = reqPayload.termsOfServiceAgreed();
        boolean tosAgreed = !termsOfServicePresent || (b != null && b);

        if (!tosAgreed) {
          throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.userActionRequired,
              "terms of service has not been agreed");
        }

        // RFC 8555, Section 7.3.4
        JoseMessage eab = reqPayload.externalAccountBinding();
        String eabKid = null;
        if (eab != null) {
          eabKid = verifyExternalAccountBinding(eab, protectedUrl, jwk);
        } else if (externalAccountRequired) {
          throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.externalAccountRequired,
              "external account binding is required");
        }

        List<String> contacts = reqPayload.contact();
        if (contacts != null && !contacts.isEmpty()) {
          verifyContacts(contacts);
        }

        AcmeAccount newAccount = repo.newAcmeAccount();
        if (contacts != null && !contacts.isEmpty()) {
          newAccount.setContact(contacts);
        }
        newAccount.setExternalAccountBinding(eab);
        newAccount.setEabKid(eabKid);
        if (b != null && b) {
          newAccount.setTermsOfServiceAgreed(true);
        }

        newAccount.setJwk(jwk);
        newAccount.setStatus(AccountStatus.valid);

        if (eabKid == null) {
          repo.addAccount(newAccount);
        } else {
          // one account per key of the external account binding
          synchronized (externalAccountKeys) {
            if (repo.hasAccountForEabKid(eabKid)) {
              throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                  "the external account key is already bound to another account");
            }
            repo.addAccount(newAccount);
          }
        }

        AccountResponse resp = newAccount.toResponse(baseUrl);

        LOG.info("created new account {}", newAccount.idText());
        return buildSuccJsonResp(SC_CREATED, resp)
            .putHeader(HDR_LOCATION, newAccount.getLocation(baseUrl));
      }
      case CMD_keyChange: {
        JoseMessage reqPayload = JoseMessage.parse(toJsonMap(decodeFast(body.payload())));
        JsonMap innerProtected = toJsonMap(decodeFast(reqPayload.getProtected()));

        Map<String, String> newJwk = innerProtected.getStringMap("jwk");
        AcmeAccount accountForNewJwk = repo.getAccountForJwk(newJwk);
        if (accountForNewJwk != null) {
          // jwk not exists.
          return toHttpResponse(HttpRespContent.of(SC_CONFLICT, null, null))
              .putHeader(HDR_LOCATION, accountForNewJwk.getLocation(baseUrl));
        }

        // RFC 8555 Section 7.3.5: the inner JWS MUST have the same "url" as the outer JWS
        if (!protectedUrl.equals(innerProtected.getString("url"))) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "inner url does not match the outer url");
        }

        // check payload.account, and payload.oldKey
        JsonMap innerPayload = toJsonMap(decodeFast(reqPayload.payload()));
        String innerAccount = innerPayload.getString("account");
        if (!kid.equals(innerAccount)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "invalid payload.account");
        }

        Map<String, String> oldKey = innerPayload.getStringMap("oldKey");
        if (!account.hasJwk(oldKey)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "oldKey does not match the account");
        }

        // check inner signature (by the new key)
        PublicKey newPubKey;
        try {
          newPubKey = AcmeUtils.jwkPublicKey(newJwk);
        } catch (InvalidKeySpecException e) {
          LogUtil.error(LOG, e, "jwkPublicKey");
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badPublicKey, null);
        }

        verifySignature(innerProtected.getString("alg"), newPubKey, reqPayload);

        account.setJwk(newJwk);

        LOG.info("changed key of account {}", account.idText());
        return buildSuccJsonResp(SC_OK, account.toResponse(baseUrl))
            .putHeader(HDR_LOCATION, account.getLocation(baseUrl));
      }
      case CMD_account: {
        AccountResponse reqPayload = AccountResponse.parse(toJsonMap(decodeFast(body.payload())));
        AccountStatus status = reqPayload.status();

        if (status == AccountStatus.revoked) {
          throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
              "status revoked is not allowed");
        }

        if (status == AccountStatus.deactivated) {
          // 7.3.6.  Account Deactivation
          account.setStatus(AccountStatus.deactivated);
        }

        // 7.3.2.  Account Update
        List<String> contacts = reqPayload.contact();
        if (contacts != null && !contacts.isEmpty()) {
          verifyContacts(contacts);
          account.setContact(contacts);
        }

        LOG.info("updated account {}", account.idText());
        return buildSuccJsonResp(SC_OK, account.toResponse(baseUrl));
      }
      case CMD_revokeCert: {
        RevokeCertPayload reqPayload = RevokeCertPayload.parse(
            toJsonMap(decodeFast(body.payload())));
        Integer reasonCode = reqPayload.reason();
        CrlReason reason;
        try {
          reason = reasonCode == null ? CrlReason.UNSPECIFIED : CrlReason.forReasonCode(reasonCode);
        } catch (Exception e) {
          reason = null;
        }

        if (reason == null || !CrlReason.PERMITTED_CLIENT_CRLREASONS.contains(reason)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badRevocationReason,
              "bad revocation reason " + reasonCode);
        }

        byte[] certBytes = decodeFast(reqPayload.certificate());

        Certificate cert;
        byte[] encodedIssuer;
        try {
          cert = Certificate.getInstance(certBytes);
          encodedIssuer = cert.getIssuer().getEncoded();
        } catch (Exception e) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "malformed certificate");
        }

        LOG.info("try to revoke certificate with (subject={}, issuer={}, serialNumber={})",
            cert.getSubject(), cert.getIssuer(), cert.getSerialNumber());

        if (jwk != null) {
          // request is signed with the private paired with the certificate.
          boolean jwkAndCertMatch;
          try {
            jwkAndCertMatch = AcmeUtils.matchKey(jwk, cert.getSubjectPublicKeyInfo());
          } catch (InvalidKeySpecException e) {
            LogUtil.error(LOG, e, "matchKey");
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badPublicKey, "bad jwk");
          }
          if (!jwkAndCertMatch) {
            throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                "jwk and certificate do not match");
          }
        }

        AcmeOrder order = Optional.ofNullable(
            repo.getOrderForCert(certBytes)).orElseThrow(
                () -> new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                    "certificate not enrolled through this ACME server"));

        if (jwk == null) {
          // account is non-null here.
          // request is signed with the account keypair.
          // RFC 8555, Section 7.6: the account must have issued the certificate, or hold
          // authorizations for all identifiers in the certificate.
          if (order.accountId() != account.id() && !holdsAuthorizations(account, cert)) {
            throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                "account and certificate do not match");
          }
        }

        RevokeCertsRequest.Entry sdkEntry = new RevokeCertsRequest.Entry(
            cert.getSerialNumber().getPositiveValue(), reason, null);

        RevokeCertsRequest sdkReq = new RevokeCertsRequest(null,
            new X500NameType(encodedIssuer), null,
            new RevokeCertsRequest.Entry[]{sdkEntry});

        RevokeCertsResponse sdkResp;
        try {
          sdkResp = sdk.revokeCerts(sdkReq);
          LOG.info("revoked certificate");
        } catch (SdkErrorResponseException e) {
          LogUtil.error(LOG, e, "sdk.revokeCerts");
          throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
              "error revoking the certificate");
        }

        ErrorEntry errorEntry = sdkResp.entries()[0].error();
        if (errorEntry == null) {
          return toHttpResponse(HttpRespContent.of(SC_OK, null, null));
        } else {
          int errCode = errorEntry.code();
          if (errCode == ErrorCode.CERT_REVOKED.code()) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.alreadyRevoked, null);
          } else if (errCode == ErrorCode.UNKNOWN_CERT.code()) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
                "certificate is unknown");
          } else {
            throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized, null);
          }
        }
      }
      case CMD_orders: {
        // clean the orders.
        cleanOrders();

        Long id = tokens.length == 2 ? toLongId(tokens[1]) : null;
        if (id == null || id != account.id()) {
          throw new AcmeProtocolException(SC_NOT_FOUND, AcmeError.accountDoesNotExist, null);
        }

        List<Long> orderIds = repo.getOrderIds(id);
        int size = orderIds == null ? 0 : orderIds.size();
        List<String> urls = new ArrayList<>(size);
        if (orderIds != null) {
          for (Long orderId : orderIds) {
            urls.add(baseUrl + "order/" + AcmeUtils.toBase64(orderId));
          }
        }
        return buildSuccJsonResp(SC_OK, new OrdersResponse(urls));
      }
      case CMD_newOrder: {
        NewOrderPayload newOrderReq = NewOrderPayload.parse(toJsonMap(decodeFast(body.payload())));
        List<Identifier> identifiers = newOrderReq.identifiers();
        int size = identifiers == null ? 0 : identifiers.size();

        if (size == 0) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "no identifier is specified");
        }

        int numChalls = 0;
        for (Identifier identifier : identifiers) {
          String type = identifier.type();
          String value = identifier.value();

          if ("dns".equals(type)) {
            // Canonicalize and validate early so challenge workers never process
            // localhost, IP literals, or malformed/non-FQDN identifiers.
            value = AcmeUtils.normalizeAndValidateDnsIdentifier(value);
            int numChallsForIdentifier = 0;

            if (!value.startsWith("*.")) {
              if (challengeTypes.contains(HTTP_01)) {
                numChallsForIdentifier++;
              }

              if (challengeTypes.contains(TLS_ALPN_01)) {
                numChallsForIdentifier++;
              }
            }

            if (challengeTypes.contains(DNS_01)) {
              numChallsForIdentifier++;
            }

            if (numChallsForIdentifier == 0) {
              throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
                  "unsupported identifier '" + type + "/" + value + "'");
            }

            numChalls += numChallsForIdentifier;
          } else {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
                "unsupported identifier type '" + type + "'");
          }
        }

        // 7 days validity
        Instant expires = Instant.now().truncatedTo(ChronoUnit.SECONDS)
                          .plus(7, ChronoUnit.DAYS);

        List<AcmeAuthz> authzs = new ArrayList<>(size);

        AcmeRepo.IdsForOrder ids = repo.newIdsForOrder(size, numChalls);
        int[] authzIds = ids.authzSubIds();
        int[] challIds = ids.challSubIds();

        int authzIdOffset = 0;
        int challIdOffset = 0;

        for (Identifier identifier : identifiers) {
          String type = identifier.type();
          String value = identifier.value();

          if ("dns".equals(type)) {
            value = AcmeUtils.normalizeAndValidateDnsIdentifier(value);
            identifier = new Identifier(type, value);
          }

          // RFC 8555, Section 7.1.4: the identifier of the authorization for a wildcard domain
          // name has no prefix "*.", and the field wildcard is true.
          AcmeAuthz authz = new AcmeAuthz(authzIds[authzIdOffset++], identifier.toAcmeIdentifier());
          authzs.add(authz);

          authz.setStatus(AuthzStatus.pending);
          authz.setExpires(expires);

          String token = rndToken();

          if ("dns".equals(type)) {
            String v = value;
            if (v.startsWith("*.")) {
              v = v.substring(2);
            }

            if (v.indexOf('*') != -1) {
              throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
                  "unsupported identifier '" + value + "'");
            }

            String jwkSha256 = account.getJwkSha256();

            String authorization = token + "." + jwkSha256;
            String authorizationSha256 = Base64.getUrlNoPaddingEncoder()
                .encodeToString(HashAlgo.SHA256.hash(
                    authorization.getBytes(StandardCharsets.UTF_8)));

            List<AcmeChallenge> challenges = new ArrayList<>(3);
            if (!value.startsWith("*.")) {
              if (challengeTypes.contains(HTTP_01)) {
                challenges.add(newChall(challIds[challIdOffset++], HTTP_01, token, authorization));
              }

              if (challengeTypes.contains(TLS_ALPN_01)) {
                challenges.add(newChall(challIds[challIdOffset++], TLS_ALPN_01,
                    token, authorizationSha256));
              }
            }

            if (challengeTypes.contains(DNS_01)) {
              challenges.add(newChall(challIds[challIdOffset++], DNS_01,
                  token, authorizationSha256));
            }
            authz.setChallenges(challenges);
          } else {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
                "unsupported identifier type '" + type + "'");
          }
        }

        AcmeOrder order = repo.newAcmeOrder(account.id(), ids.orderId());
        order.setAuthzs(authzs);

        Instant notBefore = null;
        Instant notAfter = null;
        if (newOrderReq.notBefore() != null) {
          notBefore = AcmeUtils.parseTimestamp(newOrderReq.notBefore());
        }

        if (newOrderReq.notAfter() != null) {
          notAfter = AcmeUtils.parseTimestamp(newOrderReq.notAfter());
        }

        order.setExpires(expires);

        if (notBefore != null || notAfter != null)  {
          CertReqMeta certReqMeta = new CertReqMeta();
          certReqMeta.setNotBefore(notBefore);
          certReqMeta.setNotAfter(notAfter);
          order.setCertReqMeta(certReqMeta);
        }

        repo.addOrder(order);
        OrderResponse orderResp = order.toResponse(baseUrl);

        if (LOG.isInfoEnabled()) {
          LOG.info("added new order {} for identifiers {}: {}", order.idText(),
              identifiers, JsonBuilder.toJson(orderResp.toCodec()));
        }

        return buildSuccJsonResp(SC_CREATED, orderResp)
            .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
      }
      case CMD_order: {
        AcmeOrder order = getOrder(tokens, account);
        return buildSuccJsonResp(SC_OK, order.toResponse(baseUrl))
            .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
      }
      case CMD_finalize: {
        AcmeOrder order = getOrder(tokens, account);
        order.updateStatus();

        // check whether all authorizations have been finished
        switch (order.status()) {
          case ready:
            break;
          case pending:
            throw new AcmeProtocolException(SC_FORBIDDEN,
                AcmeError.orderNotReady, "Order is not ready");
          case invalid:
            throw new AcmeProtocolException(SC_FORBIDDEN,
                AcmeError.orderNotReady, "Order is invalid");
          case processing:
            throw new AcmeProtocolException(SC_FORBIDDEN,
                AcmeError.orderNotReady, "Enrolling certificate is processing");
          case valid:
            throw new AcmeProtocolException(SC_FORBIDDEN,
                AcmeError.orderNotReady, "Certificate has been issued");
          default:
            throw new RuntimeException(
                "should not reach here, invalid order status " + order.status());
        }

        FinalizeOrderPayload finalizeOrderReq = FinalizeOrderPayload.parse(
            toJsonMap(decodeFast(body.payload())));

        byte[] csrBytes;
        CertificationRequest csr;
        try {
          csrBytes = decodeFast(finalizeOrderReq.csr());
          csr = GatewayUtil.parseCsrInRequest(csrBytes);
        } catch (Exception e) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR, "could not parse CSR");
        }

        String keyAlgOid = csr.getCertificationRequestInfo()
            .getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId();

        AcmeProtocolConf.CaProfile caProfile = Optional.ofNullable(
            getCaProfile(keyAlgOid)).orElseThrow(
                () -> new AcmeProtocolException(SC_BAD_REQUEST,
                    AcmeError.badCSR, "unsupported key type " + keyAlgOid));

        // verify the CSR
        // RFC 8555, Section 7.4: the CSR MUST indicate exactly the identifiers of the order,
        // in the commonName, in the extension subjectAltName, or in both.
        List<String> orderIdentifiers = new ArrayList<>(order.authzs().size());
        for (AcmeAuthz authz : order.authzs()) {
          orderIdentifiers.add(authz.orderIdentifier().value());
        }

        X500Name csrSubject = csr.getCertificationRequestInfo().getSubject();
        String cn = X509Util.getCommonName(csrSubject);
        Extensions csrExtensions = X509Util.getExtensions(csr.getCertificationRequestInfo());
        byte[] sanExtnValue = csrExtensions == null ? null
            : X509Util.getCoreExtValue(csrExtensions, OIDs.Extn.subjectAlternativeName);
        GeneralNames sans = (sanExtnValue == null) ? null : GeneralNames.getInstance(sanExtnValue);

        String firstSanValue = checkCsrIdentifiers(orderIdentifiers, cn, sans);

        try {
          if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
                "could not verify signature of CSR");
          }
        } catch (Exception ex) {
          LogUtil.error(LOG, ex, "error verifying CSR");
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR, null);
        }

        // a copy: a change of the object in the order would not be written to the database.
        CertReqMeta certReqMeta = order.certReqMeta() == null
            ? new CertReqMeta() : order.certReqMeta().copy();

        if (cn == null || cn.isEmpty()) {
          // DNS
          certReqMeta.setSubject("CN=" + firstSanValue);
        }

        certReqMeta.setCa(caProfile.ca());
        certReqMeta.setCertProfile(caProfile.tlsProfile());

        order.setCertReqMeta(certReqMeta);
        order.setCsr(csrBytes);
        order.setStatus(OrderStatus.processing);

        LOG.info("finalized order {}", order.idText());

        return buildSuccJsonResp(SC_OK, order.toResponse(baseUrl))
            .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
      }
      case CMD_cert: {
        AcmeOrder order = getOrder(tokens, account);
        byte[] certBytes = Optional.ofNullable(repo.getCert(order)).orElseThrow(
            () -> new AcmeProtocolException(SC_NOT_FOUND,
                AcmeError.orderNotReady, "found no certificate"));

        byte[] encodedIssuer = X509Util.extractCertIssuer(certBytes);
        String hexIssuer = Hex.encode(encodedIssuer);
        byte[][] cacerts = cacertsMap.get(hexIssuer);

        if (cacerts == null) {
          try {
            cacerts = sdk.cacertsBySubject(encodedIssuer);
          } catch (SdkErrorResponseException e) {
            throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                "could not retrieve CA certificate chain");
          }

          String hexCaSubject = Hex.encode(X509Util.extractCertSubject(cacerts[0]));

          if (!hexIssuer.equals(hexCaSubject)) {
            throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                "could not retrieve CA certificate chain");
          }
          cacertsMap.put(hexCaSubject, cacerts);
        }

        byte[][] certchain = new byte[1 + cacerts.length][];
        certchain[0] = certBytes;
        System.arraycopy(cacerts, 0, certchain, 1, cacerts.length);

        byte[] respBytes = StringUtil.toUtf8Bytes(X509Util.encodeCertificates(certchain));

        LOG.info("downloaded certificate of order {}", order.idText());
        return toHttpResponse(HttpRespContent.ofOk(CT_PEM_CERTIFICATE_CHAIN, respBytes));
      }
      case CMD_authz: {
        if (tokens.length != 2) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        AuthzId id;
        try {
          id = new AuthzId(decodeFast(tokens[1]));
        } catch (AcmeProtocolException | IllegalArgumentException ex) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }
        AcmeAuthz authz = repo.getAuthz(id);
        if (authz == null || !ownedBy(id.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        byte[] authzPayload = decodeFast(body.payload());
        if (authzPayload.length > 0) {
          // RFC 8555, Section 7.5.2: deactivating an authorization
          String status;
          try {
            status = toJsonMap(authzPayload).getString("status");
          } catch (CodecException ex) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
                "invalid status");
          }
          if (!AuthzStatus.deactivated.name().equals(status)) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
                "only the status deactivated may be set");
          }

          if (authz.status() != AuthzStatus.pending && authz.status() != AuthzStatus.valid) {
            throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                "authorization with status " + authz.status() + " cannot be deactivated");
          }

          authz.setStatus(AuthzStatus.deactivated);
          if (authz.order() != null) {
            authz.order().updateStatus();
          }
          LOG.info("deactivated authz {}", id);
        }

        if (LOG.isInfoEnabled()) {
          LOG.info("downloaded authz {}: {}", id, JsonBuilder.toJson(
              authz.toResponse(baseUrl, id.orderId()).toCodec()));
        }
        return buildSuccJsonResp(SC_OK, authz.toResponse(baseUrl, id.orderId()));
      }
      case CMD_chall: {
        if (tokens.length != 2) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown challenge",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        ChallId challId;
        try {
          challId = new ChallId(decodeFast(tokens[1]));
        } catch (AcmeProtocolException | IllegalArgumentException ex) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown challenge",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }
        AcmeChallenge2 chall2 = repo.getChallenge(challId);
        if (chall2 == null || !ownedBy(challId.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown challenge",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        AcmeChallenge chall = chall2.challenge();

        // RFC 8555, Section 7.5.1: a POST with the payload {} starts the validation,
        // a POST-as-GET (empty payload) only returns the challenge.
        byte[] challPayload = decodeFast(body.payload());
        if (challPayload.length > 0) {
          toJsonMap(challPayload);
          AcmeAuthz challAuthz = chall.authz();
          if (chall.status() == ChallengeStatus.pending
              && (challAuthz == null || challAuthz.status() == AuthzStatus.pending)) {
            chall.setStatus(ChallengeStatus.processing);
            LOG.info("Received ready for challenge {} of order {}", challId, challId.orderId());
          }
        }

        ChallengeResponse resp = chall.toChallengeResponse(baseUrl,
            challId.orderId(), challId.authzId());

        //.putHeader(HDR_RETRY_AFTER, "2"); // wait for 2 seconds
        HttpResponse ret = buildSuccJsonResp(SC_OK, resp);
        String authzUrl = chall2.challenge().authz().getUrl(baseUrl);
        ret.putHeader(HDR_LINK, "<" + authzUrl + ">;rel=\"up\"");
        return ret;
      }
      default: {
        throw new HttpRespAuditException(SC_NOT_FOUND,
            "unknown command " + command, AuditLevel.ERROR, AuditStatus.FAILED);
      }
    }
  } // method service

  private HttpResponse toHttpResponse(HttpRespContent respContent) {
    return (respContent == null)
        ? new HttpResponse(SC_OK)
        : new HttpResponse(respContent.statusCode(), respContent.contentType(), null,
            respContent.isBase64(), respContent.content());
  }

  /**
   * Returns the order of the path, if it exists and belongs to the account (RFC 8555,
   * Section 7.4). For the orders of other accounts, the answer is the same as for unknown
   * orders.
   */
  private AcmeOrder getOrder(String[] tokens, AcmeAccount account)
      throws HttpRespAuditException, AcmeSystemException {
    Long id = (tokens.length == 2) ? toLongId(tokens[1]) : null;
    AcmeOrder order = (id == null) ? null : repo.getOrder(id);
    if (order == null || order.accountId() != account.id()) {
      throw new HttpRespAuditException(SC_NOT_FOUND, "unknown order",
          AuditLevel.ERROR, AuditStatus.FAILED);
    }
    return order;
  }

  private boolean ownedBy(long orderId, AcmeAccount account) throws AcmeSystemException {
    AcmeOrder order = repo.getOrder(orderId);
    return order != null && order.accountId() == account.id();
  }

  /**
   * Checks the identifiers in the CSR against those of the order (RFC 8555, Section 7.4).
   *
   * @param orderIdentifiers the values of the dns identifiers of the order.
   * @param cn the commonName of the subject of the CSR, may be {@code null}.
   * @param sans the extension subjectAltName in the CSR, may be {@code null}.
   * @return the first dNSName in the subjectAltName, {@code null} if there is none.
   * @throws AcmeProtocolException with badCSR if the identifiers do not match.
   */
  static String checkCsrIdentifiers(List<String> orderIdentifiers, String cn, GeneralNames sans)
      throws AcmeProtocolException {
    Set<String> csrNames = new HashSet<>();
    if (cn != null && !cn.isEmpty()) {
      if (!orderIdentifiers.contains(cn)) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
            "invalid commonName in CSR");
      }
      csrNames.add(cn);
    }

    String firstSanValue = null;
    if (sans != null) {
      for (GeneralName gn : sans.getNames()) {
        if (gn.getTagNo() != GeneralName.dNSName) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
              "unsupported name in the extension subjectAlternativeName in CSR.");
        }

        String value = Asn1Util.getIA5String(gn.getName());
        if (!orderIdentifiers.contains(value)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
              "invalid DNS identifier in the extension subjectAlternativeName in CSR: " + value);
        }

        if (firstSanValue == null) {
          firstSanValue = value;
        }
        csrNames.add(value);
      }
    }

    List<String> missing = new ArrayList<>();
    for (String id : orderIdentifiers) {
      if (!csrNames.contains(id)) {
        missing.add(id);
      }
    }

    if (!missing.isEmpty()) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "missing identifier in CSR: " + missing);
    }

    return firstSanValue;
  }

  /**
   * Whether the account holds valid authorizations for all dns identifiers in the
   * certificate (RFC 8555, Section 7.6).
   */
  private boolean holdsAuthorizations(AcmeAccount account, Certificate cert)
      throws AcmeSystemException {
    Set<String> names = certDnsNames(cert);
    if (names.isEmpty()) {
      return false;
    }

    Instant now = Instant.now();
    for (Long orderId : repo.getOrderIds(account.id())) {
      AcmeOrder order = repo.getOrder(orderId);
      if (order == null || order.accountId() != account.id() || order.authzs() == null) {
        continue;
      }

      for (AcmeAuthz authz : order.authzs()) {
        boolean valid = authz.status() == AuthzStatus.valid
            && (authz.expires() == null || authz.expires().isAfter(now))
            && "dns".equals(authz.identifier().type());
        if (valid) {
          names.remove(authz.orderIdentifier().value().toLowerCase(Locale.ROOT));
        }
      }

      if (names.isEmpty()) {
        return true;
      }
    }

    return false;
  }

  /**
   * The dNSNames in the extension subjectAltName, or the commonName if the certificate has no
   * extension subjectAltName, in lower case.
   */
  static Set<String> certDnsNames(Certificate cert) {
    Set<String> names = new HashSet<>();
    Extensions extns = cert.getTBSCertificate().getExtensions();
    GeneralNames sans = (extns == null) ? null
        : GeneralNames.fromExtensions(extns, Extension.subjectAlternativeName);
    if (sans != null) {
      for (GeneralName gn : sans.getNames()) {
        if (gn.getTagNo() == GeneralName.dNSName) {
          names.add(Asn1Util.getIA5String(gn.getName()).toLowerCase(Locale.ROOT));
        }
      }
    } else {
      String cn = X509Util.getCommonName(cert.getSubject());
      if (cn != null && !cn.isEmpty()) {
        names.add(cn.toLowerCase(Locale.ROOT));
      }
    }
    return names;
  }

  /**
   * Verifies the external account binding (RFC 8555, Section 7.3.4).
   *
   * @param eab the external account binding.
   * @param outerUrl the url of the newAccount request.
   * @param jwk the account key of the newAccount request.
   * @return the key identifier of the binding.
   * @throws AcmeProtocolException if the binding is invalid.
   */
  private String verifyExternalAccountBinding(
      JoseMessage eab, String outerUrl, Map<String, String> jwk) throws AcmeProtocolException {
    try {
      return verifyExternalAccountBinding0(eab, outerUrl, jwk);
    } catch (CodecException ex) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "invalid externalAccountBinding");
    }
  }

  private String verifyExternalAccountBinding0(
      JoseMessage eab, String outerUrl, Map<String, String> jwk)
      throws AcmeProtocolException, CodecException {
    if (eab.getProtected() == null || eab.payload() == null || eab.signature() == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "invalid externalAccountBinding");
    }

    JsonMap eabProtected = toJsonMap(decodeFast(eab.getProtected()));
    String alg = eabProtected.getString("alg");
    String macAlgo = "HS256".equals(alg) ? "HmacSHA256" : "HS384".equals(alg) ? "HmacSHA384"
        : "HS512".equals(alg) ? "HmacSHA512" : null;
    if (macAlgo == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "unsupported MAC algorithm of externalAccountBinding: " + alg);
    }

    if (eabProtected.getString("nonce") != null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "externalAccountBinding must not contain nonce");
    }

    if (!outerUrl.equals(eabProtected.getString("url"))) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "url of externalAccountBinding does not match");
    }

    String eabKid = eabProtected.getString("kid");
    byte[] macKey = (eabKid == null) ? null : externalAccountKeys.get(eabKid);
    if (macKey == null) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "unknown key identifier of externalAccountBinding");
    }

    Map<String, String> eabJwk = toJsonMap(decodeFast(eab.payload())).toStringMap();

    if (!AcmeUtils.jwkSha256(jwk).equals(AcmeUtils.jwkSha256(eabJwk))) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "payload of externalAccountBinding is not the account key");
    }

    byte[] expectedMac;
    try {
      Mac mac = Mac.getInstance(macAlgo);
      mac.init(new SecretKeySpec(macKey, macAlgo));
      mac.update(eab.getProtected().getBytes(StandardCharsets.US_ASCII));
      mac.update((byte) '.');
      mac.update(eab.payload().getBytes(StandardCharsets.US_ASCII));
      expectedMac = mac.doFinal();
    } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "could not compute MAC");
    }

    if (!MessageDigest.isEqual(expectedMac, decodeFast(eab.signature()))) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "invalid MAC of externalAccountBinding");
    }
    return eabKid;
  }

  private HttpResponse buildSuccJsonResp(int statusCode, JsonEncodable body) {
    return toHttpResponse(HttpRespContent.of(statusCode, CT_JSON,
        StringUtil.toUtf8Bytes(JsonBuilder.toJson(body.toCodec()))));
  }

  private HttpResponse buildProblemResp(int statusCode, Problem problem) {
    String text = JsonBuilder.toJson(problem.toCodec());
    byte[] bytes = StringUtil.toUtf8Bytes(text);
    return toHttpResponse(HttpRespContent.of(statusCode, CT_PROBLEM_JSON, bytes));
  }

  private void verifySignature(String sigAlg, PublicKey pubKey, JoseMessage joseMessage)
      throws AcmeProtocolException {
    if (sigAlg == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed, "alg is not present");
    }

    sigAlg = sigAlg.toUpperCase(Locale.ROOT);
    SignAlgo signAlgo = joseAlgMap.get(sigAlg);
    if (signAlgo == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badSignatureAlgorithm,
          "unsupported signature algorithm " + sigAlg);
    }

    try {
      Signature sig = signAlgo.newSignature();
      sig.initVerify(pubKey);
      sig.update(joseMessage.getProtected().getBytes(StandardCharsets.UTF_8));
      sig.update((byte) 0x2e); // 0x2e = '.'
      sig.update(joseMessage.payload().getBytes(StandardCharsets.UTF_8));
      byte[] sigValue = decodeFast(joseMessage.signature());
      if (signAlgo.isECDSASigAlgo()) {
        // RFC 7518 Section 3.4: JWS ECDSA signature is R || S, each of the curve's field size.
        int expectedLen = signAlgo == SignAlgo.ECDSA_SHA256 ? 64
            : signAlgo == SignAlgo.ECDSA_SHA384 ? 96 : 132;
        if (sigValue.length != expectedLen) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "signature is not valid");
        }
        sigValue = org.xipki.util.codec.asn1.Asn1Util.dsaSigPlainToX962(sigValue);
      }
      boolean sigValid = sig.verify(sigValue);
      if (!sigValid) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "signature is not valid");
      }
    } catch (NoSuchAlgorithmException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badSignatureAlgorithm,
          e.getMessage());
    } catch (InvalidKeyException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badPublicKey, "public key is bad");
    } catch (SignatureException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "signature is not valid");
    }
  }

  private void verifyContacts(List<String> contacts) throws AcmeProtocolException {
    if (contacts == null || contacts.isEmpty()) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.invalidContact,
          "no contact is specified");
    }

    for (String contact : contacts) {
      int rc = contactVerifier.verfifyContact(contact);
      if (rc == ContactVerifier.unsupportedContact) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedContact,
            "unsupported contact '" + contact + "'");
      } else if (rc == ContactVerifier.invalidContact) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.invalidContact,
            "invalid contact '" + contact + "'");
      }
    }
  }

  private String rndToken() {
    byte[] token = new byte[tokenNumBytes];
    rnd.nextBytes(token);
    return Base64.getUrlNoPaddingEncoder().encodeToString(token);
  }

  private AcmeChallenge newChall(
      int subId, String type, String token, String expectedAuthorization) {
    return new AcmeChallenge(type, subId, token, expectedAuthorization,
        ChallengeStatus.pending);
  }

  private void cleanOrders() {
    synchronized (lastOrdersCleaned) {
      Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
      Instant last = Instant.ofEpochSecond(lastOrdersCleaned.get());
      if (Duration.between(last, now).compareTo(Duration.ofDays(1)) < 0) {
        // last cleanup was still within 1 day
        return;
      }

      lastOrdersCleaned.set(now.getEpochSecond());
      Instant certExpired = now.minus(cleanOrderConf.expiredCertDays(), ChronoUnit.DAYS);
      Instant notFinishedOrderExpires =
          now.minus(cleanOrderConf.expiredOrderDays(), ChronoUnit.DAYS);

      Thread thread = new Thread(() -> {
        try {
          int num = repo.cleanOrders(certExpired, notFinishedOrderExpires);
          LOG.info("removed {} orders with cert.notAfter < {} or not-finished-order.expires < {}",
              num, certExpired, notFinishedOrderExpires);
        } catch (Exception e) {
          LogUtil.error(LOG, e, "error cleaning orders");
        }
      });
      thread.setDaemon(true);
      thread.start();
    }
  }

  private static Long toLongId(String id) {
    if (id.length() != 11) {
      return null;
    }

    try {
      return Pack.littleEndianToLong(Base64.decodeFast(id), 0);
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  private static byte[] decodeFast(String b64) throws AcmeProtocolException {
    try {
      return Base64.decodeFast(b64);
    } catch (IllegalArgumentException ex) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "invalid base64url encoding");
    }
  }

  private AcmeProtocolConf.CaProfile getCaProfile(String keyAlgId) {
    for (AcmeProtocolConf.CaProfile caProfile : caProfiles) {
      if (caProfile.keyTypes().contains(keyAlgId)) {
        return caProfile;
      }
    }

    return null;
  }

  private static JsonMap toJsonMap(byte[] bytes) throws AcmeProtocolException {
    try {
      return JsonParser.parseMap(bytes, false);
    } catch (CodecException e) {
      LOG.warn("could not parse request", e);
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed, "invalid request");
    }
  }

}
