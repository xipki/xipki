// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.acme.AcmeAccount;
import org.xipki.ca.gateway.acme.AcmeAuthz;
import org.xipki.ca.gateway.acme.AcmeChallenge2;
import org.xipki.ca.gateway.acme.AcmeChallenge;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.AcmeDataSource;
import org.xipki.ca.gateway.acme.AcmeIdentifier;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeProtocolException;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.AcmeSystemException;
import org.xipki.ca.gateway.acme.AcmeUtils;
import org.xipki.ca.gateway.acme.AuthzId;
import org.xipki.ca.gateway.acme.ChallId;
import org.xipki.ca.gateway.acme.ChallengeValidator;
import org.xipki.ca.gateway.acme.ContactVerifier;
import org.xipki.ca.gateway.acme.NonceManager;
import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.MtcCertResponse;
import org.xipki.ca.sdk.ErrorEntry;
import org.xipki.ca.sdk.NameType;
import org.xipki.ca.sdk.RevokeCertsRequest;
import org.xipki.ca.sdk.RevokeCertsResponse;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.ca.sdk.SdkErrorResponseException;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.Pack;
import org.xipki.codec.util.ReflectiveUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.x509.*;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.conf.FileOrValue;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.RandomUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.CertificateException;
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

import static org.xipki.ca.gateway.acme.AcmeConstants.*;
import static org.xipki.ca.gateway.acme.AcmeUtils.decodeBase64Url;

/**
 * ACME Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeResponder {

  private static class StringContainer {
    String text;
  }

  private static final Logger LOG = LoggerFactory.getLogger(X509AcmeResponder.class);

  private static final Map<String, SignAlgo> joseAlgMap = new HashMap<>();

  private static final Map<String, Integer> ecdsaFieldByteSizeMap = new HashMap<>();

  private final SdkClient sdk;

  /**
   * The format of the certificates and CSRs.
   */
  /**
   * Verifies the proof of possession of the CSRs, as configured in the gateway.
   */
  private final X509CsrVerifier csrVerifier;

  private final ContactVerifier contactVerifier;

  private final NonceManager nonceManager;

  private static final Set<String> knownCommands;

  private final boolean termsOfServicePresent;

  private final String termsOfService;

  private final byte[] directoryBytes;

  private final String directoryHeader;

  private final String host;

  private final String host2;

  private final String baseUrl;

  private final String accountPrefix;

  private final List<AcmeConf.CaProfile> caProfiles;

  /**
   * The key types of {@link #caProfiles}, at the same index, in the form of
   * {@link X509AcmeCsr#keyType()}.
   */
  private final List<Set<String>> caProfileKeyTypes;

  private final Set<String> challengeTypes;

  private final SecureRandom rnd;

  private final AcmeRepo repo;

  private final Map<String, byte[][]> cacertsMap = new ConcurrentHashMap<>();

  private final int tokenNumBytes;

  private final AcmeConf.CleanupOrderConf cleanOrderConf;

  private final ChallengeValidator challengeValidator;

  private final int maxProcessingChallengesPerAccount;

  private final int maxIdentifiersPerOrder;

  private final X509CertEnroller certEnroller;

  private final AtomicLong lastOrdersCleaned = new AtomicLong(0);

  private final boolean externalAccountRequired;

  private final Map<String, byte[]> eabKeys;

  static {
    knownCommands = CollectionUtil.asUnmodifiableSet(
        CMD_directory,  CMD_newNonce,  CMD_newAccount, CMD_newOrder,
        CMD_revokeCert, CMD_keyChange, CMD_account,    CMD_order,
        CMD_orders,     CMD_authz,     CMD_chall,      CMD_finalize, CMD_cert,
        CMD_certAlt);

    // See https://www.rfc-editor.org/rfc/rfc7518.html#section-3.1
    // ECDSA using P-256 and SHA-256
    joseAlgMap.put("ES256", SignAlgo.ECDSA_SHA256);
    ecdsaFieldByteSizeMap.put("ES256", 32);
    // ECDSA using P-234 and SHA-384
    joseAlgMap.put("ES384", SignAlgo.ECDSA_SHA384);
    ecdsaFieldByteSizeMap.put("ES384", 48);
    // ECDSA using P-521 and SHA-512
    joseAlgMap.put("ES512", SignAlgo.ECDSA_SHA512);
    ecdsaFieldByteSizeMap.put("ES512", 66);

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
  }

  /** RFC 8555, Section 6.2: the supported signature algorithms. */
  private static final List<String> SUPPORTED_ALGS;

  static {
    List<String> algs = new ArrayList<>(joseAlgMap.keySet());
    Collections.sort(algs);
    SUPPORTED_ALGS = Collections.unmodifiableList(algs);
  }

  /**
   * Constructor.
   *
   * @param sdk the client of the CA.
   * @param csrVerifier verifies the proof of possession of the CSRs.
   * @param conf the ACME configuration.
   * @param basedir the base directory of relative paths.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public X509AcmeResponder(SdkClient sdk, X509CsrVerifier csrVerifier, AcmeConf.Acme conf,
                       String basedir)
      throws InvalidConfException {
    this.sdk = Args.notNull(sdk, "sdk");
    this.csrVerifier = Args.notNull(csrVerifier, "csrVerifier");

    this.baseUrl = Args.notBlank(conf.baseUrl(), "baseUrl");
    this.accountPrefix = this.baseUrl + "acct/";

    AcmeConf.CleanupOrderConf cleanOrder = conf.cleanupOrder();
    int expiredOrderDays = (cleanOrder == null) ? 365 : Math.max(10, cleanOrder.expiredOrderDays());
    int expiredCertDays  = (cleanOrder == null) ? 365 : Math.max(10, cleanOrder.expiredCertDays());
    this.cleanOrderConf = new AcmeConf.CleanupOrderConf(expiredCertDays, expiredOrderDays);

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

    this.nonceManager = new NonceManager(conf.nonceNumBytes(), basedir);
    this.tokenNumBytes = conf.tokenNumBytes();
    this.directoryHeader = "<" + baseUrl + "directory>;rel=\"index\"";
    this.caProfiles = conf.caProfiles();
    this.caProfileKeyTypes = new ArrayList<>(caProfiles.size());
    for (AcmeConf.CaProfile caProfile : caProfiles) {
      caProfileKeyTypes.add(X509AcmeCertUtil.parseKeyTypes(caProfile.keyTypes()));
    }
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
    this.termsOfService = termsOfServicePresent ? conf.termsOfService() : null;
    if (termsOfServicePresent) {
      meta.put("termsOfService", conf.termsOfService());
    }

    if (CollectionUtil.isNotEmpty(conf.caaIdentities())) {
      meta.putStrings("caaIdentities", conf.caaIdentities());
    }

    this.externalAccountRequired = conf.externalAccountRequired();
    this.eabKeys = conf.eabKeys();
    meta.put("externalAccountRequired", externalAccountRequired);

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
      } catch (GenerationException ex) {
        throw new InvalidConfException("invalid contactVerifier '" + str + "'", ex);
      }
    }

    rnd = RandomUtil.random();

    if (conf.dbConf() == null) {
      throw new InvalidConfException("dbConf is not specified");
    }

    try {
      FileOrValue fileOrValue = FileOrValue.ofFile(conf.dbConf());
      DataSourceWrapper dataSource0 =
          new DataSourceFactory().createDataSource("acme-db", fileOrValue, basedir);
      String error = X509AcmeCertUtil.checkCertFormat(dataSource0.getDbSchema(null),
          "ACME database " + dataSource0.name());
      if (error != null) {
        dataSource0.close();
        throw new InvalidConfException(error);
      }
      repo = new AcmeRepo(new AcmeDataSource(dataSource0), conf.cacheSize(), conf.syncDbSeconds());
    } catch (InvalidConfException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new InvalidConfException("could not initialize database", ex);
    }

    this.maxProcessingChallengesPerAccount = conf.maxProcessingChallengesPerAccount();
    this.maxIdentifiersPerOrder = conf.maxIdentifiersPerOrder();
    this.challengeValidator = new ChallengeValidator(repo, conf, basedir);
    this.certEnroller = new X509CertEnroller(repo, sdk);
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
        // RFC 8555, Sections 6.3 and 6.7: also 404 and 405 with a problem document.
        resp = buildProblemResp(ex.httpStatus(),
            new X509Problem(AcmeError.malformed.qualifiedCode(), ex.auditMessage(), null));
      } catch (AcmeProtocolException ex) {
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = ex.getMessage();
        // RFC 8555, Section 6.2: badSignatureAlgorithm with the supported algorithms.
        List<String> algorithms = (ex.acmeError() == AcmeError.badSignatureAlgorithm)
            ? SUPPORTED_ALGS : null;
        X509Problem problem = new X509Problem(ex.acmeError().qualifiedCode(),
            ex.acmeDetail(), null, algorithms);
        resp = buildProblemResp(ex.httpError(), problem);
        if (ex.link() != null) {
          resp.putHeader(HDR_LINK, ex.link());
        }
        if (ex.retryAfter() != null) {
          resp.putHeader(HDR_RETRY_AFTER, ex.retryAfter().toString());
        }
      } catch (CodecException ex) {
        // all CodecExceptions thrown in doService are caused by decoding the request.
        LOG.warn("could not decode request: {}", ex.getMessage());
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = "invalid request";
        X509Problem problem =
            new X509Problem(AcmeError.malformed.qualifiedCode(), "invalid request", null);
        resp = buildProblemResp(SC_BAD_REQUEST, problem);
      } catch (DataAccessException | AcmeSystemException ex) {
        LogUtil.error(LOG, ex, null);
        auditLevel = AuditLevel.ERROR;
        auditStatus = AuditStatus.FAILED;
        if (ex instanceof DataAccessException) {
          auditMessage = "database error";
        } else {
          auditMessage = "ACME system exception";
        }
        return new HttpResponse(SC_INTERNAL_SERVER_ERROR, null, null, null);
      }
    } catch (Throwable th) {
      LOG.error("Throwable thrown, this should not happen!", th);
      auditLevel = AuditLevel.ERROR;
      auditStatus = AuditStatus.FAILED;
      auditMessage = "internal error";
      return new HttpResponse(SC_INTERNAL_SERVER_ERROR, null, null, null);
    } finally {
      event.setStatus(auditStatus);
      event.setLevel(auditLevel);
      if (auditMessage != null) {
        event.addEventData(CaAuditConstants.NAME_message, auditMessage);
      }
    }

    // RFC 8555, Section 6.5: a fresh nonce in every response except the directory (GET), also
    // in the error responses.
    if (command.text != null
        && (!CMD_directory.equals(command.text) || "POST".equals(servletReq.getMethod()))) {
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
    commandContainer.text = command;

    if (StringUtil.isBlank(command)) {
      command = CMD_directory;
    }

    event.addEventType(command);

    if (!knownCommands.contains(command)) {
      String message = "invalid command '" + command + "'";
      LOG.error(message);
      throw new HttpRespAuditException(SC_NOT_FOUND, message, AuditLevel.INFO, AuditStatus.FAILED);
    }

    // RFC 8555, Section 6.3: GET and POST-as-GET for the directory and newNonce resources.
    if (CMD_newNonce.equalsIgnoreCase(command) && !"POST".equals(method)) {
      int sc = "HEAD".equals(method) ? SC_OK : "GET" .equals(method) ? SC_NO_CONTENT : 0;
      if (sc == 0) {
        throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
            "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
      }

      return new HttpResponse(sc, null, null, null)
          .putHeader("Cache-Control", "no-store");
    } else if (CMD_directory.equalsIgnoreCase(command) && !"POST".equals(method)) {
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

    // RFC 8555, Section 6.2: 415 if the Content-Type is not application/jose+json.
    String contentType = servletReq.getContentType();
    if (!CT_JOSE_JSON.equals(mediaType(contentType))) {
      throw new AcmeProtocolException(SC_UNSUPPORTED_MEDIA_TYPE, AcmeError.malformed,
          "invalid Content-Type '" + contentType + "'");
    }

    X509JoseMessage body = X509JoseMessage.parse(toJsonMap(request));
    JsonMap protected_= toJsonMap(decodeBase64Url(body.getProtected(), "protected"));

    String protectedUrl = protected_.getString("url");
    if (protectedUrl == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed, "url is not present");
    }

    // RFC 8555, Section 6.4: reject the request as unauthorized (403, see eabError).
    if (!protectedUrl.equals(baseUrl + path.substring(1))) {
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
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
            "kid and url do not match");
      }
    }

    // assert the account is valid
    if (account != null) {
      if (account.status() != AccountStatus.valid) {
        throw new AcmeProtocolException(SC_UNAUTHORIZED,
            AcmeError.unauthorized, "account is not valid");
      }
    }

    verifySignature(protected_.getString("alg"), pubKey, body);

    boolean postAsGet = body.payload() == null || body.payload().isEmpty();

    switch (command) {
      case CMD_newNonce: {
        // POST-as-GET, the nonce is added in service().
        return new HttpResponse(SC_NO_CONTENT, null, null, null)
            .putHeader("Cache-Control", "no-store");
      }
      case CMD_directory: {
        HttpRespContent respContent = HttpRespContent.ofOk(CT_JSON, false, directoryBytes);
        return new HttpResponse(SC_OK, respContent.contentType(), null,
            respContent.isBase64(), respContent.content());
      }
      case CMD_newAccount: {
        X509NewAccountPayload reqPayload = X509NewAccountPayload.parse(toJsonMap(
            decodeBase64Url(body.payload(), "payload")));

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
        // RFC 8555, Section 7.3: the agreement is only required if there are terms of service.
        Boolean b = reqPayload.termsOfServiceAgreed();
        if (termsOfServicePresent && (b == null || !b)) {
          // RFC 8555, Section 7.3.3: 403 with a Link header field to the terms of service.
          throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.userActionRequired,
              "terms of service has not been agreed")
              .setLink("<" + termsOfService + ">;rel=\"terms-of-service\"");
        }

        X509JoseMessage eab = verifyExternalAccountBinding(
            reqPayload.externalAccountBinding(), protectedUrl, jwk);

        AcmeAccount newAccount = repo.newAcmeAccount();
        List<String> contacts = reqPayload.contact();
        if (contacts != null && !contacts.isEmpty()) {
          verifyContacts(contacts);
          newAccount.setContact(contacts);
        }
        newAccount.setExternalAccountBinding(eab);
        if (b != null && b) {
          newAccount.setTermsOfServiceAgreed(true);
        }

        newAccount.setJwk(jwk);
        newAccount.setStatus(AccountStatus.valid);
        if (eab == null) {
          repo.addAccount(newAccount);
        } else {
          // one account per key identifier of the external account binding
          newAccount.setEabKid(toJsonMap(decodeBase64Url(eab.getProtected(), "eab protected"))
              .getString("kid"));
          if (!repo.addAccountWithEabKid(newAccount)) {
            throw eabError("kid of externalAccountBinding is already bound to an account");
          }
        }

        X509AccountResponse resp = newAccount.toResponse(baseUrl);

        LOG.info("created new account {}", newAccount.idText());
        return buildSuccJsonResp(SC_CREATED, resp)
            .putHeader(HDR_LOCATION, newAccount.getLocation(baseUrl));
      }
      case CMD_keyChange: {
        // RFC 8555, Section 7.3.5
        X509JoseMessage reqPayload = X509JoseMessage.parse(
            toJsonMap(decodeBase64Url(body.payload(), "payload")));
        JsonMap innerProtected = toJsonMap(
            decodeBase64Url(reqPayload.getProtected(), "inner protected"));

        Map<String, String> newJwk = innerProtected.getStringMap("jwk");
        if (newJwk == null) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "inner JWS does not have the jwk header parameter");
        }

        if (innerProtected.getString("nonce") != null) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "inner JWS must not have the nonce header parameter");
        }

        if (!protectedUrl.equals(innerProtected.getString("url"))) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "url of the inner JWS and outer JWS do not match");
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

        // check payload.account, and payload.oldKey
        X509KeyChangeInnerPayload innerPayload = X509KeyChangeInnerPayload.parse(toJsonMap(
            decodeBase64Url(reqPayload.payload(), "inner payload")));
        String innerAccount = innerPayload.account();
        if (!kid.equals(innerAccount)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "invalid payload.account");
        }

        Map<String, String> oldKey = innerPayload.oldKey();
        if (!account.hasJwk(oldKey)) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "oldKey does not match the account");
        }

        AcmeAccount accountForNewJwk = repo.getAccountForJwk(newJwk);
        if (accountForNewJwk != null) {
          // the new key is already used by an account.
          return toHttpResponse(HttpRespContent.of(SC_CONFLICT, null, null))
              .putHeader(HDR_LOCATION, accountForNewJwk.getLocation(baseUrl));
        }

        account.setJwk(newJwk);

        LOG.info("changed key of account {}", account.idText());
        return buildSuccJsonResp(SC_OK, account.toResponse(baseUrl))
            .putHeader(HDR_LOCATION, account.getLocation(baseUrl));
      }
      case CMD_account: {
        String payload = body.payload();
        if (payload == null || payload.isEmpty()) {
          // RFC 8555, Section 7.3: POST-as-GET returns the account.
          return buildSuccJsonResp(SC_OK, account.toResponse(baseUrl))
              .putHeader(HDR_LOCATION, account.getLocation(baseUrl));
        }

        X509AccountResponse reqPayload = X509AccountResponse.parse(
            toJsonMap(decodeBase64Url(body.payload(), "payload")));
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
        X509RevokeCertPayload reqPayload = X509RevokeCertPayload.parse(
            toJsonMap(decodeBase64Url(body.payload(), "payload")));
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

        byte[] certBytes = decodeBase64Url(reqPayload.certificate(), "certificate");

        X509AcmeCert cert;
        byte[] encodedIssuer;
        try {
          cert = X509AcmeCertUtil.parseCert(certBytes);
          encodedIssuer = cert.encodedIssuer();
        } catch (Exception e) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "malformed certificate");
        }

        LOG.info("try to revoke certificate with (subject={}, issuer={}, serialNumber={})",
            cert.subjectText(), cert.issuerText(), cert.serialNumber());

        if (jwk != null) {
          // request is signed with the private paired with the certificate.
          boolean jwkAndCertMatch;
          try {
            jwkAndCertMatch = cert.matchKey(jwk);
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
          // assert the certificate is owned by the account
          // RFC 8555, Section 7.6: the account that issued the certificate, or an account that
          // holds authorizations for all identifiers in the certificate.
          if (order.accountId() != account.id()
              && !repo.holdsAuthorizations(account.id(), cert.dnsNames())) {
            throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
                "account is not authorized to revoke the certificate");
          }
        }

        RevokeCertsRequest.Entry sdkEntry = new RevokeCertsRequest.Entry(
            cert.serialNumber(), reason, null);

        RevokeCertsRequest sdkReq = new RevokeCertsRequest(null,
            new NameType(encodedIssuer), null,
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
        return buildSuccJsonResp(SC_OK, new X509OrdersResponse(urls));
      }
      case CMD_newOrder: {
        X509NewOrderPayload newOrderReq = X509NewOrderPayload.parse(
            toJsonMap(decodeBase64Url(body.payload(), "payload")));
        List<X509Identifier> identifiers = newOrderReq.identifiers();
        int size = identifiers == null ? 0 : identifiers.size();

        if (size == 0) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "no identifier is specified");
        }

        if (size > maxIdentifiersPerOrder) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
              "too many identifiers, at most " + maxIdentifiersPerOrder + " are allowed");
        }

        int numChalls = 0;
        for (X509Identifier identifier : identifiers) {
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

        for (X509Identifier identifier : identifiers) {
          String type = identifier.type();
          String value = identifier.value();

          if ("dns".equals(type)) {
            value = AcmeUtils.normalizeAndValidateDnsIdentifier(value);
            identifier = new X509Identifier(type, value);
          }

          AcmeAuthz authz = new AcmeAuthz(authzIds[authzIdOffset++],
              new AcmeIdentifier(identifier.type(), identifier.value()));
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
        X509OrderResponse orderResp = order.toResponse(baseUrl);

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
            // RFC 8555, Section 7.4: orderNotReady for every order that is not ready.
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

        X509FinalizeOrderPayload finalizeOrderReq = X509FinalizeOrderPayload.parse(
            toJsonMap(decodeBase64Url(body.payload(), "payload")));

        byte[] csrBytes;
        X509AcmeCsr csr;
        try {
          csrBytes = decodeBase64Url(finalizeOrderReq.csr(), "csr");
          csr = X509AcmeCertUtil.parseCsr(csrBytes);
        } catch (Exception e) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR, "could not parse CSR");
        }

        String keyAlgOid = csr.keyType();

        AcmeConf.CaProfile caProfile = Optional.ofNullable(
            getCaProfile(keyAlgOid)).orElseThrow(
                () -> new AcmeProtocolException(SC_BAD_REQUEST,
                    AcmeError.badCSR, "unsupported key type " + keyAlgOid));

        // verify the CSR
        Set<X509Identifier> identifiers = new HashSet<>();
        for (AcmeAuthz authz : order.authzs()) {
          identifiers.add(authz.identifier().toIdentifier());
        }

        String cn = csr.commonName();
        if (cn != null && !cn.isEmpty()) {
          boolean match = false;
          for (X509Identifier identifier : identifiers) {
            if (identifier.value().equalsIgnoreCase(cn)) {
              match = true;
              break;
            }
          }

          if (!match) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
                "invalid commonName in CSR");
          }
        }

        // RFC 8555, Section 7.4: the DNS identifiers in the commonName, in the extension
        // subjectAltName, or both.
        List<String> sanNames = csr.subjectAltNames();
        if (sanNames == null || sanNames.isEmpty()) {
          if (cn == null || cn.isEmpty()) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
                "neither commonName nor extension subjectAlternativeName in CSR");
          }
          sanNames = Collections.singletonList(cn);
        }

        String firstSanValue = null;
        for (String sanName : sanNames) {
          // null: not a dNSName
          if (sanName != null) {
            String value = sanName;
            if (firstSanValue == null) {
              firstSanValue = value;
            }

            X509Identifier matchedId = null;
            for (X509Identifier identifier : identifiers) {
              if ("dns".equalsIgnoreCase(identifier.type())
                  && value.equalsIgnoreCase(identifier.value())) {
                matchedId = identifier;
                break;
              }
            }

            if (matchedId != null) {
              identifiers.remove(matchedId);
            } else {
              throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
                  "invalid DNS identifier in the extension subjectAlternativeName in CSR: "
                      + value);
            }
          } else {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
                "unsupported name in the extension subjectAlternativeName in CSR.");
          }
        }

        if (!identifiers.isEmpty()) {
          throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
              "missing identifier in the extension subjectAlternativeName in CSR: " + identifiers);
        }

        try {
          if (!csrVerifier.verify(csr)) {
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

        // Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs, section 9.2)
        X509Certificate mtcCert = X509AcmeMtc.parseMtcCertificate(certBytes);
        if (mtcCert != null) {
          String altLink = "<" + baseUrl + CMD_certAlt + "/" + tokens[1] + ">;rel=\""
              + X509AcmeMtc.REL_ACME_OPTIONAL_ALTERNATE + "\"";
          if (X509AcmeMtc.acceptsProperties(servletReq.getHeader(HDR_ACCEPT))) {
            byte[] respBytes;
            try {
              respBytes = X509AcmeMtc.standaloneBody(mtcCert);
            } catch (CodecException e) {
              throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                  "could not encode the certificate properties");
            }
            LOG.info("downloaded Merkle Tree Certificate of order {}", order.idText());
            return toHttpResponse(HttpRespContent.ofOk(
                X509AcmeMtc.CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES, respBytes))
                .putHeader(HDR_LINK, altLink);
          }

          // the CA certificate is the trust anchor and is not part of the chain
          byte[] respBytes = StringUtil.toUtf8Bytes(
              X509AcmeCertUtil.encodePemCertificates(new byte[][]{certBytes}));
          LOG.info("downloaded Merkle Tree Certificate of order {}", order.idText());
          return toHttpResponse(HttpRespContent.ofOk(CT_PEM_CERTIFICATE_CHAIN, respBytes))
              .putHeader(HDR_LINK, altLink);
        }

        byte[] encodedIssuer;
        try {
          encodedIssuer = X509AcmeCertUtil.parseCert(certBytes).encodedIssuer();
        } catch (CertificateException e) {
          throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
              "could not parse the certificate");
        }
        String hexIssuer = Hex.encode(encodedIssuer);
        byte[][] cacerts = cacertsMap.get(hexIssuer);

        if (cacerts == null) {
          try {
            cacerts = sdk.cacertsBySubject(encodedIssuer);
          } catch (SdkErrorResponseException e) {
            throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                "could not retrieve CA certificate chain");
          }

          String hexCaSubject;
          try {
            hexCaSubject = Hex.encode(X509AcmeCertUtil.parseCert(cacerts[0]).encodedSubject());
          } catch (CertificateException e) {
            throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                "could not parse the CA certificate");
          }

          if (!hexIssuer.equals(hexCaSubject)) {
            throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
                "could not retrieve CA certificate chain");
          }
          cacertsMap.put(hexCaSubject, cacerts);
        }

        byte[][] certchain = new byte[1 + cacerts.length][];
        certchain[0] = certBytes;
        System.arraycopy(cacerts, 0, certchain, 1, cacerts.length);

        byte[] respBytes = StringUtil.toUtf8Bytes(
            X509AcmeCertUtil.encodePemCertificates(certchain));

        LOG.info("downloaded certificate of order {}", order.idText());
        return toHttpResponse(HttpRespContent.ofOk(CT_PEM_CERTIFICATE_CHAIN, respBytes));
      }
      case CMD_certAlt: {
        // draft-ietf-plants-merkle-tree-certs, section 9.1: the landmark-relative certificate
        AcmeOrder order = getOrder(tokens, account);
        byte[] certBytes = repo.getCert(order);
        X509Certificate mtcCert = certBytes == null ? null
            : X509AcmeMtc.parseMtcCertificate(certBytes);
        if (mtcCert == null) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "no alternate certificate",
              AuditLevel.INFO, AuditStatus.FAILED);
        }

        MtcCertResponse sdkResp;
        try {
          sdkResp = sdk.getMtcLandmarkCert(order.certReqMeta().ca(),
              NameVariant.ofX509(mtcCert.getTBSCertificate().getIssuer()),
              mtcCert.getTBSCertificate().getSerialNumber().getValue());
        } catch (SdkErrorResponseException e) {
          throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
              "could not retrieve the landmark-relative certificate");
        }

        if (sdkResp.cert() == null) {
          LOG.info("landmark-relative certificate of order {} is not yet available",
              order.idText());
          return new HttpResponse(SC_ACCEPTED, null, null, null)
              .putHeader(HDR_RETRY_AFTER, Long.toString(Math.max(1, sdkResp.retryAfter())));
        }

        byte[] respBytes;
        try {
          respBytes = X509AcmeMtc.landmarkBody(X509Certificate.fromEncoded(sdkResp.cert()),
              sdkResp.logNumber(), sdkResp.landmarkNumber());
        } catch (CodecException e) {
          throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
              "could not encode the landmark-relative certificate");
        }

        LOG.info("downloaded landmark-relative certificate of order {}", order.idText());
        return toHttpResponse(HttpRespContent.ofOk(
            X509AcmeMtc.CT_PEM_CERTIFICATE_CHAIN_WITH_PROPERTIES, respBytes));
      }
      case CMD_authz: {
        if (tokens.length != 2) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        AuthzId id = toAuthzId(tokens[1]);
        AcmeAuthz authz = (id == null) ? null : repo.getAuthz(id);
        if (authz == null || !ownedBy(id.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        if (!postAsGet) {
          // RFC 8555, Section 7.5.2: deactivating an authorization.
          JsonMap reqPayload = toJsonMap(decodeBase64Url(body.payload(), "payload"));
          String status = reqPayload.getString("status");
          if (!AuthzStatus.deactivated.name().equals(status)) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
                "only status deactivated is allowed");
          }

          deactivateAuthz(authz, id.orderId());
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

        ChallId challId = toChallId(tokens[1]);
        AcmeChallenge2 chall2 = (challId == null) ? null : repo.getChallenge(challId);
        if (chall2 == null || !ownedBy(challId.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown challenge",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        AcmeChallenge chall = chall2.challenge();

        // RFC 8555, Section 7.5.1: a POST with a payload (e.g. {}) triggers the validation,
        // POST-as-GET only returns the challenge.
        ChallengeStatus status = chall.status();
        if (!postAsGet && status == ChallengeStatus.pending
            && chall.authz().status() == AuthzStatus.pending) {
          // the challenges of an expired order are not validated
          AcmeOrder order = chall.authz().order();
          order.updateStatus();
          if (order.status() == OrderStatus.pending
              && !repo.startValidation(order, chall, maxProcessingChallengesPerAccount)) {
            throw new AcmeProtocolException(SC_TOO_MANY_REQUESTS, AcmeError.rateLimited,
                "too many challenges of the account are being validated").setRetryAfter(5);
          }
        }
        X509ChallengeResponse resp = chall.toChallengeResponse(baseUrl,
            challId.orderId(), challId.authzId());

        LOG.info("Received ready for challenge {} of order {}", challId, challId.orderId());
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

  private AcmeOrder getOrder(String[] tokens, AcmeAccount account)
      throws HttpRespAuditException, AcmeSystemException {
    Long id = (tokens.length == 2) ? toLongId(tokens[1]) : null;
    AcmeOrder order = (id == null) ? null : repo.getOrder(id);
    // RFC 8555, Section 7.1: only the account that owns the order may access it.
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
   * RFC 8555, Section 7.5.2: deactivates a pending or valid authorization.
   */
  private void deactivateAuthz(AcmeAuthz authz, long orderId)
      throws AcmeProtocolException, AcmeSystemException {
    AuthzStatus status = authz.status();
    if (status != AuthzStatus.pending && status != AuthzStatus.valid
        && status != AuthzStatus.deactivated) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.malformed,
          "authorization with status " + status + " cannot be deactivated");
    }

    if (status != AuthzStatus.deactivated) {
      authz.setStatus(AuthzStatus.deactivated);
      AcmeOrder order = repo.getOrder(orderId);
      if (order != null) {
        order.updateStatus();
      }
      LOG.info("deactivated authorization {} of order {}", authz.subId(), orderId);
    }
  }

  /**
   * RFC 8555, Section 7.3.4: verifies the external account binding.
   *
   * @return the binding to store in the account, or {@code null} if it is not verified.
   */
  private X509JoseMessage verifyExternalAccountBinding(
      X509JoseMessage eab, String outerUrl, Map<String, String> outerJwk)
      throws AcmeProtocolException {
    if (eab == null) {
      if (externalAccountRequired) {
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.externalAccountRequired,
            "externalAccountBinding is required");
      }
      return null;
    }

    if (eabKeys.isEmpty()) {
      // the binding is not verified, and must not be reflected in the account.
      return null;
    }

    try {
      JsonMap header = toJsonMap(decodeBase64Url(eab.getProtected(), "eab protected"));
      String alg = header.getString("alg");
      String macAlg = "HS256".equals(alg) ? "HmacSHA256"
          : "HS384".equals(alg) ? "HmacSHA384"
          : "HS512".equals(alg) ? "HmacSHA512" : null;

      if (macAlg == null) {
        throw eabError("alg of externalAccountBinding is not a MAC algorithm: " + alg);
      }

      String eabKid = header.getString("kid");
      byte[] macKey = (eabKid == null) ? null : eabKeys.get(eabKid);
      if (macKey == null) {
        throw eabError("unknown kid of externalAccountBinding");
      }

      if (header.getString("nonce") != null) {
        throw eabError("externalAccountBinding must not have the nonce header parameter");
      }

      if (!outerUrl.equals(header.getString("url"))) {
        throw eabError("url of externalAccountBinding and outer JWS do not match");
      }

      Mac mac = Mac.getInstance(macAlg);
      mac.init(new SecretKeySpec(macKey, macAlg));
      byte[] expected = mac.doFinal((eab.getProtected() + "." + eab.payload())
          .getBytes(StandardCharsets.US_ASCII));
      byte[] tag = decodeBase64Url(eab.signature(), "eab signature");
      if (!MessageDigest.isEqual(expected, tag)) {
        throw eabError("invalid MAC of externalAccountBinding");
      }

      // the payload is the account key (JWK).
      Map<String, String> eabJwk =
          toJsonMap(decodeBase64Url(eab.payload(), "eab payload")).toStringMap();
      if (!AcmeUtils.jwkSha256(eabJwk).equals(AcmeUtils.jwkSha256(outerJwk))) {
        throw eabError("key of externalAccountBinding and the account key do not match");
      }

      return eab;
    } catch (AcmeProtocolException ex) {
      throw ex;
    } catch (Exception ex) {
      LogUtil.warn(LOG, ex, "error verifying externalAccountBinding");
      throw eabError("invalid externalAccountBinding");
    }
  }

  /**
   * 403, not 401: HTTP clients and proxies may handle a 401 themselves as a request for
   * credentials and drop the problem document. RFC 8555 requires 401 only for a deactivated
   * account (Section 7.3.6).
   */
  private static AcmeProtocolException eabError(String detail) {
    return new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized, detail);
  }

  private HttpResponse buildSuccJsonResp(int statusCode, JsonEncodable body) {
    return toHttpResponse(HttpRespContent.of(statusCode, CT_JSON,
        StringUtil.toUtf8Bytes(JsonBuilder.toJson(body.toCodec()))));
  }

  private HttpResponse buildProblemResp(int statusCode, X509Problem problem) {
    String text = JsonBuilder.toJson(problem.toCodec());
    byte[] bytes = StringUtil.toUtf8Bytes(text);
    return toHttpResponse(HttpRespContent.of(statusCode, CT_PROBLEM_JSON, bytes));
  }

  private void verifySignature(String sigAlg, PublicKey pubKey, X509JoseMessage joseMessage)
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

    byte[] sigValue = decodeBase64Url(joseMessage.signature(), "signature");
    if (signAlgo.isECDSASigAlgo()) {
      // RFC 7518, Section 3.4: the JWS ECDSA signature is R || S, not DER-encoded.
      sigValue = AcmeUtils.ecdsaJwsSigToDer(sigValue, ecdsaFieldByteSizeMap.get(sigAlg));
    }

    try {
      Signature sig = signAlgo.newSignature();
      sig.initVerify(pubKey);
      sig.update(joseMessage.getProtected().getBytes(StandardCharsets.UTF_8));
      sig.update((byte) 0x2e); // 0x2e = '.'
      sig.update(joseMessage.payload().getBytes(StandardCharsets.UTF_8));
      boolean sigValid = sig.verify(sigValue);
      if (!sigValid) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "signature is not valid");
      }
    } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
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

    if (contacts.size() > MAX_CONTACTS) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.invalidContact,
          "too many contacts, at most " + MAX_CONTACTS + " are allowed");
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
    byte[] bytes = (id.length() != 11) ? null : AcmeUtils.decodeBase64UrlOrNull(id);
    return (bytes == null || bytes.length != 8) ? null : Pack.littleEndianToLong(bytes, 0);
  }

  private static AuthzId toAuthzId(String id) {
    byte[] bytes = AcmeUtils.decodeBase64UrlOrNull(id);
    return (bytes == null || bytes.length != 10) ? null : new AuthzId(bytes);
  }

  private static ChallId toChallId(String id) {
    byte[] bytes = AcmeUtils.decodeBase64UrlOrNull(id);
    return (bytes == null || bytes.length != 12) ? null : new ChallId(bytes);
  }

  private AcmeConf.CaProfile getCaProfile(String keyAlgId) {
    for (int i = 0; i < caProfiles.size(); i++) {
      if (caProfileKeyTypes.get(i).contains(keyAlgId)) {
        return caProfiles.get(i);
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

  /** Returns the media type without parameters, in lower case. */
  private static String mediaType(String contentType) {
    if (contentType == null) {
      return null;
    }
    int idx = contentType.indexOf(';');
    return (idx == -1 ? contentType : contentType.substring(0, idx)).trim()
        .toLowerCase(Locale.ROOT);
  }

}
