// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.acme.AcmeAccount;
import org.xipki.ca.gateway.acme.AcmeAuthz;
import org.xipki.ca.gateway.acme.AcmeChallenge2;
import org.xipki.ca.gateway.acme.AcmeChallenge;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.AcmeDataSource;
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
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.ErrorEntry;
import org.xipki.ca.sdk.MtcCertResponse;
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
import org.xipki.codec.util.Args;
import org.xipki.codec.util.Pack;
import org.xipki.codec.util.ReflectiveUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.c509.C509AccountResponse;
import org.xipki.pkix.acme.c509.C509Acme;
import org.xipki.pkix.acme.c509.C509AcmeObject;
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
import org.xipki.pkix.acme.c509.C509OrdersResponse;
import org.xipki.pkix.acme.c509.C509Problem;
import org.xipki.pkix.acme.c509.C509RevokeCertPayload;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cose.CoseAlgorithm;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.pkix.cose.CoseUtil;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.conf.FileOrValue;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.RandomUtil;

import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.xipki.ca.gateway.acme.AcmeConstants.*;

/**
 * CBOR ACME responder (draft-liao-acme-c509) for natively signed C509 certificates.
 * The protocol flow is that of RFC 8555, see the JSON ACME responder
 * {@link org.xipki.ca.gateway.acme.x509.X509AcmeResponder}.
 *
 * @author Lijun Liao (xipki)
 */
public class C509AcmeResponder {

  private static final Logger LOG = LoggerFactory.getLogger(C509AcmeResponder.class);

  private static final Set<String> knownCommands = CollectionUtil.asUnmodifiableSet(
      CMD_directory,  CMD_newNonce,  CMD_newAccount, CMD_newOrder,
      CMD_revokeCert, CMD_keyChange, CMD_account,    CMD_order,
      CMD_orders,     CMD_authz,     CMD_chall,      CMD_finalize, CMD_cert,
      CMD_certAlt);

  private final SdkClient sdk;

  private final C509CsrVerifier csrVerifier;

  private final ContactVerifier contactVerifier;

  private final NonceManager nonceManager;

  private final boolean termsOfServicePresent;

  private final String termsOfService;

  private final boolean externalAccountRequired;

  private final Map<String, byte[]> eabKeys;

  private final byte[] directoryBytes;

  private final String directoryHeader;

  private final String host;

  private final String host2;

  private final String baseUrl;

  private final String accountPrefix;

  private final List<AcmeConf.CaProfile> caProfiles;

  private final Set<String> challengeTypes;

  private final SecureRandom rnd;

  private final AcmeRepo repo;

  private final Map<String, byte[][]> cacertsMap = new ConcurrentHashMap<>();

  private final int tokenNumBytes;

  private final AcmeConf.CleanupOrderConf cleanOrderConf;

  private final ChallengeValidator challengeValidator;

  private final int maxProcessingChallengesPerAccount;

  private final int maxIdentifiersPerOrder;

  private final C509CertEnroller certEnroller;

  private final AtomicLong lastOrdersCleaned = new AtomicLong(0);

  /**
   * Constructor.
   *
   * @param sdk the client of the C509 CA.
   * @param csrVerifier verifies the proof of possession of the CSRs.
   * @param conf the ACME configuration.
   * @param basedir the base directory of relative paths.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public C509AcmeResponder(SdkClient sdk, C509CsrVerifier csrVerifier, AcmeConf.Acme conf,
                           String basedir) throws InvalidConfException {
    this.sdk = Args.notNull(sdk, "sdk");
    this.csrVerifier = Args.notNull(csrVerifier, "csrVerifier");

    this.baseUrl = Args.notBlank(conf.baseUrl(), "baseUrl");
    this.accountPrefix = this.baseUrl + CMD_account + "/";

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

    this.tokenNumBytes = conf.tokenNumBytes();
    this.directoryHeader = "<" + baseUrl + "directory>;rel=\"index\"";
    this.caProfiles = Args.notNull(conf.caProfiles(), "conf.caProfiles");

    if (conf.challengeTypes() != null) {
      List<String> types = conf.challengeTypes();
      if (types.isEmpty()) {
        throw new InvalidConfException("challengeTypes must not be empty");
      }

      for (String type : types) {
        if (TLS_ALPN_01.equals(type)) {
          // draft-liao-acme-c509: tls-alpn-01 needs a TLS implementation with the C509
          // certificate type.
          throw new InvalidConfException("challengeType tls-alpn-01 is not supported in CBOR ACME");
        }

        if (!(DNS_01.equals(type) || HTTP_01.equals(type))) {
          throw new InvalidConfException("invalid challengeType '" + type + "'");
        }
      }
      challengeTypes = new HashSet<>(types);
    } else {
      challengeTypes = new HashSet<>(4);
      challengeTypes.add(DNS_01);
      challengeTypes.add(HTTP_01);
    }
    LOG.info("CBOR ACME challenge types: {}", challengeTypes);

    this.termsOfServicePresent = StringUtil.isNotBlank(conf.termsOfService());
    this.termsOfService = termsOfServicePresent ? conf.termsOfService() : null;
    this.externalAccountRequired = conf.externalAccountRequired();
    this.eabKeys = conf.eabKeys();
    C509Directory.Meta meta = new C509Directory.Meta(
        termsOfServicePresent ? conf.termsOfService() : null,
        StringUtil.isNotBlank(conf.website()) ? conf.website() : null,
        CollectionUtil.isNotEmpty(conf.caaIdentities()) ? conf.caaIdentities() : null,
        externalAccountRequired);
    // newAuthz is not supported
    C509Directory directory = new C509Directory(baseUrl + CMD_newNonce, baseUrl + CMD_newAccount,
        baseUrl + CMD_newOrder, null, baseUrl + CMD_revokeCert, baseUrl + CMD_keyChange, meta);
    this.directoryBytes = directory.getEncoded();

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
          new DataSourceFactory().createDataSource("acme-c509-db", fileOrValue, basedir);
      String error = C509AcmeCertUtil.checkCertFormat(dataSource0.getDbSchema(null),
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

    // not the file of the X.509 ACME service in the same base directory
    this.nonceManager = new NonceManager(conf.nonceNumBytes(), basedir, ".nonces-c509");
    this.maxProcessingChallengesPerAccount = conf.maxProcessingChallengesPerAccount();
    this.maxIdentifiersPerOrder = conf.maxIdentifiersPerOrder();
    this.challengeValidator = new ChallengeValidator(repo, conf, basedir);
    this.certEnroller = new C509CertEnroller(repo, sdk);
  }

  public void start() {
    Thread t = new Thread(challengeValidator);
    t.setName("cborAcmeChallengeValidator");
    t.setDaemon(true);
    t.start();

    t = new Thread(certEnroller);
    t.setName("cborAcmeCertEnroller");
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
    String[] command = new String[1];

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
            new C509Problem(AcmeError.malformed.qualifiedCode(), ex.auditMessage()));
      } catch (AcmeProtocolException ex) {
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = ex.getMessage();
        C509Problem problem = new C509Problem(ex.acmeError().qualifiedCode(), ex.acmeDetail());
        if (ex.acmeError() == AcmeError.badSignatureAlgorithm) {
          // RFC 8555, Section 6.2: the supported algorithms.
          problem.setAlgorithms(SUPPORTED_ALGS);
        }
        resp = buildProblemResp(ex.httpError(), problem);
        if (ex.link() != null) {
          resp.putHeader(HDR_LINK, ex.link());
        }
        if (ex.retryAfter() != null) {
          resp.putHeader(HDR_RETRY_AFTER, ex.retryAfter().toString());
        }
      } catch (CoseKey.UnsupportedKeyException ex) {
        // a COSE_Key in kccs, in the EAB CWT, or in oldKey that the server does not support,
        // e.g. with a compressed EC point.
        LOG.warn("unsupported COSE_Key: {}", ex.getMessage());
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = "unsupported public key";
        resp = buildProblemResp(SC_BAD_REQUEST,
            new C509Problem(AcmeError.badPublicKey.qualifiedCode(), ex.getMessage()));
      } catch (CodecException ex) {
        // all CodecExceptions thrown in doService are caused by decoding the request.
        LOG.warn("could not decode request: {}", ex.getMessage());
        auditLevel = AuditLevel.WARN;
        auditStatus = AuditStatus.FAILED;
        auditMessage = "invalid request";
        resp = buildProblemResp(SC_BAD_REQUEST,
            new C509Problem(AcmeError.malformed.qualifiedCode(), "invalid request"));
      } catch (DataAccessException | AcmeSystemException ex) {
        LogUtil.error(LOG, ex, null);
        auditLevel = AuditLevel.ERROR;
        auditStatus = AuditStatus.FAILED;
        auditMessage = (ex instanceof DataAccessException) ? "database error"
            : "ACME system exception";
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
    if (command[0] != null
        && (!CMD_directory.equals(command[0]) || "POST".equals(servletReq.getMethod()))) {
      resp.putHeader("Replay-Nonce", nonceManager.newNonce())
          .putHeader(HDR_LINK, directoryHeader);
    }

    return resp;
  }

  private HttpResponse doService(
      XiHttpRequest servletReq, byte[] request, AuditEvent event, String[] commandContainer)
      throws HttpRespAuditException, AcmeProtocolException,
      AcmeSystemException, DataAccessException, CodecException {
    String method = servletReq.getMethod();
    String path = (String) servletReq.getAttribute(HttpConstants.ATTR_XIPKI_PATH);

    String hdrHost = servletReq.getHeader(HDR_HOST);
    if (!host.equals(hdrHost) && !host2.equals(hdrHost)) {
      String message = "invalid header host '" + hdrHost + "'";
      LOG.error(message);
      throw new HttpRespAuditException(SC_BAD_REQUEST, message,
          AuditLevel.ERROR, AuditStatus.FAILED);
    }

    if (path == null || path.isEmpty()) {
      path = "/";
    }

    // the first char is always '/'
    String[] tokens = path.substring(1).split("/");

    String command = tokens[0].toLowerCase(Locale.ROOT);
    if (StringUtil.isBlank(command)) {
      command = CMD_directory;
    }

    commandContainer[0] = command;
    event.addEventType(command);

    if (!knownCommands.contains(command)) {
      String message = "invalid command '" + command + "'";
      LOG.error(message);
      throw new HttpRespAuditException(SC_NOT_FOUND, message, AuditLevel.INFO, AuditStatus.FAILED);
    }

    // RFC 8555, Section 6.3: GET and POST-as-GET for the directory and newNonce resources.
    if (CMD_newNonce.equals(command) && !"POST".equals(method)) {
      int sc = "HEAD".equals(method) ? SC_OK : "GET".equals(method) ? SC_NO_CONTENT : 0;
      if (sc == 0) {
        throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
            "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
      }

      return new HttpResponse(sc, null, null, null).putHeader("Cache-Control", "no-store");
    } else if (CMD_directory.equals(command) && !"POST".equals(method)) {
      if (!"GET".equals(method)) {
        throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
            "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
      }

      return new HttpResponse(SC_OK, C509Acme.CT_ACME_CBOR, null, directoryBytes);
    }

    if (!"POST".equals(method)) {
      throw new HttpRespAuditException(SC_METHOD_NOT_ALLOWED,
          "HTTP method not allowed: " + method, AuditLevel.INFO, AuditStatus.FAILED);
    }

    // RFC 8555, Section 6.2, with application/cwt in place of application/jose+json.
    String contentType = servletReq.getContentType();
    if (!C509Acme.CT_CWT.equals(mediaType(contentType))) {
      throw new AcmeProtocolException(SC_UNSUPPORTED_MEDIA_TYPE, AcmeError.malformed,
          "invalid Content-Type '" + contentType + "'");
    }

    if (request == null || request.length == 0) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed, "empty request");
    }

    C509AcmeRequestCwt cwt = C509AcmeRequestCwt.parse(request);

    String requestUrl = baseUrl + path.substring(1);
    // RFC 8555, Section 6.4, with aud in place of url: reject the request as unauthorized
    // (403, see eabError).
    if (!requestUrl.equals(cwt.aud())) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "aud is not valid: '" + cwt.aud() + "'");
    }

    byte[] nonce = cwt.nonce();
    if (nonce == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badNonce, "nonce is not present");
    }

    if (!nonceManager.removeNonce(Base64.getUrlNoPaddingEncoder().encodeToString(nonce))) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badNonce, null);
    }

    final int MASK_KCCS = 1; // kccs is allowed
    final int MASK_KID = 2;  // kid is allowed

    int keyRequirement = CMD_newAccount.equals(command) ? MASK_KCCS
        : CMD_revokeCert.equals(command) ? MASK_KCCS | MASK_KID : MASK_KID;

    CoseKey kccsKey = cwt.key();
    String kid = cwt.kidText();

    AcmeAccount account = null;
    CoseKey verificationKey;

    if (kccsKey != null) {
      if ((keyRequirement & MASK_KCCS) == 0) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "kccs is specified, but only kid is allowed");
      }
      verificationKey = kccsKey;
    } else if (kid != null) {
      if ((keyRequirement & MASK_KID) == 0) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
            "kid is specified, but only kccs is allowed");
      }

      if (kid.startsWith(accountPrefix)) {
        Long id = toLongId(kid.substring(accountPrefix.length()));
        if (id != null) {
          account = repo.getAccount(id);
        }
      }

      if (account == null) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.accountDoesNotExist, null);
      }

      verificationKey = account.getCoseKey();
      if (verificationKey == null) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.badPublicKey,
            "account has no COSE_Key");
      }
    } else {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "None of kid and kccs is specified, but one of them is required");
    }

    if (CMD_account.equals(command) && !requestUrl.equals(kid)) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "kid and aud do not match");
    }

    if (account != null && account.status() != AccountStatus.valid) {
      throw new AcmeProtocolException(SC_UNAUTHORIZED, AcmeError.unauthorized,
          "account is not valid");
    }

    verifySignature(cwt, verificationKey);

    switch (command) {
      case CMD_newNonce:
        // POST-as-GET, the nonce is added in service().
        return new HttpResponse(SC_NO_CONTENT, null, null, null)
            .putHeader("Cache-Control", "no-store");
      case CMD_directory:
        return new HttpResponse(SC_OK, C509Acme.CT_ACME_CBOR, null, directoryBytes);
      case CMD_newAccount:
        return newAccount(cwt, kccsKey);
      case CMD_keyChange:
        return keyChange(cwt, account, kid);
      case CMD_account:
        return updateAccount(cwt, account);
      case CMD_revokeCert:
        return revokeCert(cwt, account, kccsKey);
      case CMD_orders: {
        cleanOrders();
        Long id = tokens.length == 2 ? toLongId(tokens[1]) : null;
        if (id == null || id != account.id()) {
          throw new AcmeProtocolException(SC_NOT_FOUND, AcmeError.accountDoesNotExist, null);
        }

        List<Long> orderIds = repo.getOrderIds(id);
        List<String> urls = new ArrayList<>(orderIds == null ? 0 : orderIds.size());
        if (orderIds != null) {
          for (Long orderId : orderIds) {
            urls.add(baseUrl + CMD_order + "/" + AcmeUtils.toBase64(orderId));
          }
        }
        return buildSuccResp(SC_OK, new C509OrdersResponse(urls));
      }
      case CMD_newOrder:
        return newOrder(cwt, account);
      case CMD_order: {
        AcmeOrder order = getOrder(tokens, account);
        return buildSuccResp(SC_OK, toOrder(order))
            .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
      }
      case CMD_finalize:
        return finalizeOrder(cwt, getOrder(tokens, account));
      case CMD_cert:
        return downloadCert(getOrder(tokens, account), servletReq.getHeader(HDR_ACCEPT));
      case CMD_certAlt:
        return downloadAlternate(getOrder(tokens, account), servletReq.getHeader(HDR_ACCEPT));
      case CMD_authz: {
        AuthzId id = (tokens.length == 2) ? toAuthzId(tokens[1]) : null;
        AcmeAuthz authz = (id == null) ? null : repo.getAuthz(id);
        if (authz == null || !ownedBy(id.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown authz",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        if (cwt.payloadPresent()) {
          // RFC 8555, Section 7.5.2: deactivating an authorization.
          // the payload {status: deactivated}
          Integer status = CoseUtil.getInt(cwt.payloadMap(), 1, "status");
          if (status == null || status != C509Acme.STATUS_DEACTIVATED) {
            throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
                "only status deactivated is allowed");
          }
          deactivateAuthz(authz, id.orderId());
        }

        return buildSuccResp(SC_OK, toAuthorization(authz, id.orderId()));
      }
      case CMD_chall: {
        ChallId challId = (tokens.length == 2) ? toChallId(tokens[1]) : null;
        AcmeChallenge2 chall2 = (challId == null) ? null : repo.getChallenge(challId);
        if (chall2 == null || !ownedBy(challId.orderId(), account)) {
          throw new HttpRespAuditException(SC_NOT_FOUND, "unknown challenge",
              AuditLevel.ERROR, AuditStatus.FAILED);
        }

        AcmeChallenge chall = chall2.challenge();
        // POST-as-GET only returns the challenge, a POST with payload starts the validation.
        if (cwt.payloadPresent() && chall.status() == ChallengeStatus.pending
            && chall.authz().status() == AuthzStatus.pending) {
          // the challenges of an expired order are not validated
          AcmeOrder order = chall.authz().order();
          order.updateStatus();
          if (order.status() == OrderStatus.pending) {
            if (!repo.startValidation(order, chall, maxProcessingChallengesPerAccount)) {
              throw new AcmeProtocolException(SC_TOO_MANY_REQUESTS, AcmeError.rateLimited,
                  "too many challenges of the account are being validated").setRetryAfter(5);
            }
            LOG.info("Received ready for challenge {} of order {}", challId, challId.orderId());
          }
        }

        String authzUrl = chall.authz().getUrl(baseUrl);
        return buildSuccResp(SC_OK, toChallenge(chall, challId.orderId(), challId.authzId()))
            .putHeader(HDR_LINK, "<" + authzUrl + ">;rel=\"up\"");
      }
      default:
        throw new HttpRespAuditException(SC_NOT_FOUND,
            "unknown command " + command, AuditLevel.ERROR, AuditStatus.FAILED);
    }
  }

  private HttpResponse newAccount(C509AcmeRequestCwt cwt, CoseKey key)
      throws AcmeProtocolException, AcmeSystemException, DataAccessException, CodecException {
    C509NewAccountPayload reqPayload = C509NewAccountPayload.parse(cwt.payloadMap());

    AcmeAccount existingAccount = repo.getAccountForKeyThumbprint(thumbprint(key));
    if (existingAccount != null) {
      return buildSuccResp(SC_OK, toAccount(existingAccount))
          .putHeader(HDR_LOCATION, existingAccount.getLocation(baseUrl));
    }

    Boolean onlyReturnExisting = reqPayload.onlyReturnExisting();
    if (onlyReturnExisting != null && onlyReturnExisting) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.accountDoesNotExist, null);
    }

    // RFC 8555, Section 7.3: the agreement is only required if there are terms of service.
    Boolean b = reqPayload.termsOfServiceAgreed();
    if (termsOfServicePresent && (b == null || !b)) {
      // RFC 8555, Section 7.3.3: 403 with a Link header field to the terms of service.
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.userActionRequired,
          "terms of service has not been agreed")
          .setLink("<" + termsOfService + ">;rel=\"terms-of-service\"");
    }

    byte[] eab = verifyExternalAccountBinding(reqPayload.externalAccountBinding(), cwt.aud(), key);

    AcmeAccount newAccount = repo.newAcmeAccount();
    List<String> contacts = reqPayload.contact();
    if (contacts != null && !contacts.isEmpty()) {
      verifyContacts(contacts);
      newAccount.setContact(contacts);
    }
    newAccount.setCborExternalAccountBinding(eab);
    if (b != null && b) {
      newAccount.setTermsOfServiceAgreed(true);
    }

    newAccount.setCoseKey(key);
    newAccount.setStatus(AccountStatus.valid);
    if (eab == null) {
      repo.addAccount(newAccount);
    } else {
      // one account per key identifier of the external account binding
      newAccount.setEabKid(new String(C509EabCwt.parse(CoseUtil.decode(eab)).kid(),
          StandardCharsets.UTF_8));
      if (!repo.addAccountWithEabKid(newAccount)) {
        throw eabError("kid of externalAccountBinding is already bound to an account");
      }
    }

    LOG.info("created new account {}", newAccount.idText());
    return buildSuccResp(SC_CREATED, toAccount(newAccount))
        .putHeader(HDR_LOCATION, newAccount.getLocation(baseUrl));
  }

  private HttpResponse keyChange(C509AcmeRequestCwt cwt, AcmeAccount account, String kid)
      throws AcmeProtocolException, AcmeSystemException, CodecException {
    // RFC 8555, Section 7.3.5; draft-liao-acme-c509, Section "Key Change"
    if (!(cwt.payload() instanceof byte[])) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "payload is not a byte string");
    }

    C509AcmeRequestCwt inner = C509AcmeRequestCwt.parse((byte[]) cwt.payload());
    CoseKey newKey = inner.key();
    if (newKey == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "inner CWT does not have the kccs header parameter");
    }

    if (inner.nonce() != null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "inner CWT must not have the acme_nonce claim");
    }

    if (!cwt.aud().equals(inner.aud())) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "aud of the inner CWT and outer CWT do not match");
    }

    // check inner signature (by the new key)
    verifySignature(inner, newKey);

    C509KeyChangeInnerPayload innerPayload = C509KeyChangeInnerPayload.parse(inner.payloadMap());
    if (!kid.equals(innerPayload.account())) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "invalid payload.account");
    }

    if (!innerPayload.oldKey().sameKey(account.getCoseKey())) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "oldKey does not match the account");
    }

    AcmeAccount accountForNewKey = repo.getAccountForKeyThumbprint(thumbprint(newKey));
    if (accountForNewKey != null) {
      // the new key is already used by an account.
      return new HttpResponse(SC_CONFLICT, null, null, null)
          .putHeader(HDR_LOCATION, accountForNewKey.getLocation(baseUrl));
    }

    account.setCoseKey(newKey);

    LOG.info("changed key of account {}", account.idText());
    return buildSuccResp(SC_OK, toAccount(account))
        .putHeader(HDR_LOCATION, account.getLocation(baseUrl));
  }

  private HttpResponse updateAccount(C509AcmeRequestCwt cwt, AcmeAccount account)
      throws AcmeProtocolException, CodecException {
    if (!cwt.payloadPresent()) {
      // POST-as-GET
      return buildSuccResp(SC_OK, toAccount(account));
    }

    C509AccountResponse reqPayload = C509AccountResponse.parse(cwt.payloadMap());
    Integer status = reqPayload.status();
    if (status != null) {
      if (status == C509Acme.STATUS_DEACTIVATED) {
        // 7.3.6.  Account Deactivation
        account.setStatus(AccountStatus.deactivated);
      } else if (status != C509Acme.STATUS_VALID) {
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
            "status " + status + " is not allowed");
      }
    }

    // 7.3.2.  Account Update
    List<String> contacts = reqPayload.contact();
    if (contacts != null && !contacts.isEmpty()) {
      verifyContacts(contacts);
      account.setContact(contacts);
    }

    LOG.info("updated account {}", account.idText());
    return buildSuccResp(SC_OK, toAccount(account));
  }

  private HttpResponse revokeCert(C509AcmeRequestCwt cwt, AcmeAccount account, CoseKey kccsKey)
      throws AcmeProtocolException, AcmeSystemException, CodecException {
    C509RevokeCertPayload reqPayload = C509RevokeCertPayload.parse(cwt.payloadMap());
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

    byte[] certBytes = reqPayload.certificate();
    C509AcmeCert cert;
    try {
      cert = C509AcmeCertUtil.parseCert(certBytes);
    } catch (CodecException | RuntimeException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "malformed certificate");
    }

    LOG.info("try to revoke certificate with (subject={}, issuer={}, serialNumber={})",
        cert.subjectText(), cert.issuerText(), cert.serialNumber());

    if (kccsKey != null) {
      // request is signed with the private key of the certificate.
      boolean match;
      try {
        match = cert.matchKey(kccsKey);
      } catch (InvalidKeySpecException e) {
        match = false;
      }

      if (!match) {
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
            "kccs and certificate do not match");
      }
    }

    AcmeOrder order = repo.getOrderForCert(certBytes);
    if (order == null) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "certificate not enrolled through this ACME server");
    }

    // RFC 8555, Section 7.6: with the account key, the account that issued the certificate, or
    // an account that holds authorizations for all identifiers in the certificate.
    if (kccsKey == null && order.accountId() != account.id()
        && !repo.holdsAuthorizations(account.id(), cert.dnsNames())) {
      throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized,
          "account is not authorized to revoke the certificate");
    }

    RevokeCertsRequest.Entry sdkEntry = new RevokeCertsRequest.Entry(
        cert.serialNumber(), reason, null);
    RevokeCertsRequest sdkReq = new RevokeCertsRequest(null, new NameType(cert.encodedIssuer()),
        null, new RevokeCertsRequest.Entry[]{sdkEntry});

    RevokeCertsResponse sdkResp;
    try {
      sdkResp = sdk.revokeCerts(sdkReq);
    } catch (SdkErrorResponseException e) {
      LogUtil.error(LOG, e, "sdk.revokeCerts");
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "error revoking the certificate");
    }

    ErrorEntry errorEntry = sdkResp.entries()[0].error();
    if (errorEntry == null) {
      LOG.info("revoked certificate");
      return new HttpResponse(SC_OK, null, null, null);
    }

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

  private HttpResponse newOrder(C509AcmeRequestCwt cwt, AcmeAccount account)
      throws AcmeProtocolException, AcmeSystemException, DataAccessException, CodecException {
    C509NewOrderPayload newOrderReq = C509NewOrderPayload.parse(cwt.payloadMap());
    List<C509Identifier> identifiers = newOrderReq.identifiers();
    int size = identifiers == null ? 0 : identifiers.size();
    if (size == 0) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "no identifier is specified");
    }

    if (size > maxIdentifiersPerOrder) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "too many identifiers, at most " + maxIdentifiersPerOrder + " are allowed");
    }

    // canonicalize and validate the identifiers
    List<C509Identifier> canonIds = new ArrayList<>(size);
    int numChalls = 0;
    for (C509Identifier identifier : identifiers) {
      String type = identifier.type();
      if (!"dns".equals(type)) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
            "unsupported identifier type '" + type + "'");
      }

      String value = AcmeUtils.normalizeAndValidateDnsIdentifier(identifier.value());
      String v = value.startsWith("*.") ? value.substring(2) : value;
      if (v.indexOf('*') != -1) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
            "unsupported identifier '" + value + "'");
      }

      int n = 0;
      if (!value.startsWith("*.") && challengeTypes.contains(HTTP_01)) {
        n++;
      }
      if (challengeTypes.contains(DNS_01)) {
        n++;
      }

      if (n == 0) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.unsupportedIdentifier,
            "unsupported identifier '" + type + "/" + value + "'");
      }

      numChalls += n;
      canonIds.add(new C509Identifier(type, value));
    }

    // 7 days validity
    Instant expires = Instant.now().truncatedTo(ChronoUnit.SECONDS).plus(7, ChronoUnit.DAYS);

    AcmeRepo.IdsForOrder ids = repo.newIdsForOrder(size, numChalls);
    int[] authzIds = ids.authzSubIds();
    int[] challIds = ids.challSubIds();
    int authzIdOffset = 0;
    int challIdOffset = 0;

    String thumbprint = account.getJwkSha256();
    List<AcmeAuthz> authzs = new ArrayList<>(size);
    for (C509Identifier identifier : canonIds) {
      String value = identifier.value();
      AcmeAuthz authz = new AcmeAuthz(authzIds[authzIdOffset++],
          new org.xipki.ca.gateway.acme.AcmeIdentifier(identifier.type(), value));
      authz.setStatus(AuthzStatus.pending);
      authz.setExpires(expires);

      // draft-liao-acme-c509, Section "Key Authorization":
      // base64url(token) || '.' || base64url(COSE Key Thumbprint)
      String token = rndToken();
      String keyAuthorization = token + "." + thumbprint;
      String keyAuthorizationSha256 = Base64.getUrlNoPaddingEncoder().encodeToString(
          HashAlgo.SHA256.hash(keyAuthorization.getBytes(StandardCharsets.UTF_8)));

      List<AcmeChallenge> challenges = new ArrayList<>(2);
      if (!value.startsWith("*.") && challengeTypes.contains(HTTP_01)) {
        challenges.add(new AcmeChallenge(HTTP_01, challIds[challIdOffset++], token,
            keyAuthorization, ChallengeStatus.pending));
      }

      if (challengeTypes.contains(DNS_01)) {
        challenges.add(new AcmeChallenge(DNS_01, challIds[challIdOffset++], token,
            keyAuthorizationSha256, ChallengeStatus.pending));
      }
      authz.setChallenges(challenges);
      authzs.add(authz);
    }

    AcmeOrder order = repo.newAcmeOrder(account.id(), ids.orderId());
    order.setAuthzs(authzs);
    order.setExpires(expires);

    Long notBefore = newOrderReq.notBefore();
    Long notAfter = newOrderReq.notAfter();
    if (notBefore != null || notAfter != null) {
      CertReqMeta certReqMeta = new CertReqMeta();
      certReqMeta.setNotBefore(notBefore == null ? null : Instant.ofEpochSecond(notBefore));
      certReqMeta.setNotAfter(notAfter == null ? null : Instant.ofEpochSecond(notAfter));
      order.setCertReqMeta(certReqMeta);
    }

    repo.addOrder(order);
    C509OrderResponse orderResp = toOrder(order);
    LOG.info("added new order {} for identifiers {}: {}", order.idText(), canonIds, orderResp);

    return buildSuccResp(SC_CREATED, orderResp)
        .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
  }

  private HttpResponse finalizeOrder(C509AcmeRequestCwt cwt, AcmeOrder order)
      throws AcmeProtocolException, CodecException {
    order.updateStatus();

    // check whether all authorizations have been finished
    switch (order.status()) {
      case ready:
        break;
      case pending:
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.orderNotReady,
            "Order is not ready");
      case invalid:
        // RFC 8555, Section 7.4: orderNotReady for every order that is not ready.
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.orderNotReady,
            "Order is invalid");
      case processing:
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.orderNotReady,
            "Enrolling certificate is processing");
      case valid:
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.orderNotReady,
            "Certificate has been issued");
      default:
        throw new IllegalStateException("invalid order status " + order.status());
    }

    byte[] csrBytes = C509FinalizeOrderPayload.parse(cwt.payloadMap()).csr();

    C509AcmeCsr csr;
    try {
      csr = C509AcmeCertUtil.parseCsr(csrBytes);
    } catch (CodecException | RuntimeException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "could not parse CSR: " + e.getMessage());
    }

    C509CertificationRequest c509Csr = csr.csr();
    if (KemPopHandler.isKeyRef(c509Csr) || KemPopHandler.hasKemPopNonce(c509Csr)) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "KEM-based proof of possession is not supported");
    }

    String keyType = csr.keyType();
    AcmeConf.CaProfile caProfile = getCaProfile(keyType);
    if (caProfile == null) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "unsupported key type " + keyType);
    }

    // verify the CSR
    Set<String> dnsNames = new HashSet<>();
    for (AcmeAuthz authz : order.authzs()) {
      dnsNames.add(authz.identifier().value().toLowerCase(Locale.ROOT));
    }

    String cn = csr.commonName();
    if (cn != null && !cn.isEmpty() && !dnsNames.contains(cn.toLowerCase(Locale.ROOT))) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "invalid commonName in CSR");
    }

    // RFC 8555, Section 7.4: the DNS identifiers in the common name, in the extension
    // subjectAltName, or both.
    List<String> sanNames = csr.subjectAltNames();
    if (sanNames == null || sanNames.isEmpty()) {
      if (cn == null || cn.isEmpty()) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
            "neither common name nor extension subjectAltName in CSR");
      }
      sanNames = Collections.singletonList(cn);
    }

    String firstSanValue = null;
    for (String sanName : sanNames) {
      if (sanName == null) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
            "unsupported name in the extension subjectAltName in CSR");
      }

      if (firstSanValue == null) {
        firstSanValue = sanName;
      }

      if (!dnsNames.remove(sanName.toLowerCase(Locale.ROOT))) {
        throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
            "invalid DNS identifier in the extension subjectAltName in CSR: " + sanName);
      }
    }

    if (!dnsNames.isEmpty()) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "missing identifier in the extension subjectAltName in CSR: " + dnsNames);
    }

    boolean popValid;
    try {
      popValid = csrVerifier.verify(c509Csr);
    } catch (Exception ex) {
      LogUtil.error(LOG, ex, "error verifying CSR");
      popValid = false;
    }

    if (!popValid) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badCSR,
          "could not verify signature of CSR");
    }

    // a copy: a change of the object in the order would not be written to the database.
    CertReqMeta certReqMeta = order.certReqMeta() == null
        ? new CertReqMeta() : order.certReqMeta().copy();

    if (cn == null || cn.isEmpty()) {
      certReqMeta.setSubject("CN=" + firstSanValue);
    }

    certReqMeta.setCa(caProfile.ca());
    certReqMeta.setCertProfile(caProfile.tlsProfile());

    order.setCertReqMeta(certReqMeta);
    order.setCsr(csrBytes);
    order.setStatus(OrderStatus.processing);

    LOG.info("finalized order {}", order.idText());
    return buildSuccResp(SC_OK, toOrder(order))
        .putHeader(HDR_LOCATION, order.getLocation(baseUrl));
  }

  private HttpResponse downloadCert(AcmeOrder order, String accept)
      throws AcmeProtocolException, AcmeSystemException {
    byte[] certBytes = repo.getCert(order);
    if (certBytes == null) {
      throw new AcmeProtocolException(SC_NOT_FOUND, AcmeError.orderNotReady,
          "found no certificate");
    }

    C509AcmeCert cert;
    try {
      cert = C509AcmeCertUtil.parseCert(certBytes);
    } catch (CodecException e) {
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "could not parse the certificate");
    }

    boolean withProperties = C509AcmeMtc.acceptsProperties(accept);

    if (MtcVerifier.isMtcCertificate(cert.certificate())) {
      // the CA certificate is the trust anchor and is not part of the chain
      HttpResponse resp;
      try {
        resp = buildChainResp(withProperties
            ? C509AcmeMtc.standaloneProperties(cert.certificate()) : null,
            Collections.singletonList(certBytes), withProperties);
      } catch (CodecException e) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
            "could not encode the certificate properties");
      }
      LOG.info("downloaded Merkle Tree Certificate of order {}", order.idText());
      return resp.putHeader(HDR_LINK, "<" + baseUrl + CMD_certAlt + "/"
          + AcmeUtils.toBase64(order.id()) + ">;rel=\""
          + C509AcmeMtc.REL_ACME_OPTIONAL_ALTERNATE + "\"");
    }

    byte[] encodedIssuer = cert.encodedIssuer();
    String hexIssuer = Hex.encode(encodedIssuer);
    byte[][] cacerts = cacertsMap.get(hexIssuer);
    if (cacerts == null) {
      try {
        cacerts = sdk.cacertsBySubject(encodedIssuer);
      } catch (SdkErrorResponseException e) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
            "could not retrieve CA certificate chain");
      }

      boolean match;
      try {
        match = cacerts != null && cacerts.length > 0 && Arrays.equals(encodedIssuer,
            C509AcmeCertUtil.parseCert(cacerts[0]).encodedSubject());
      } catch (CodecException e) {
        match = false;
      }

      if (!match) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
            "could not retrieve CA certificate chain");
      }
      cacertsMap.put(hexIssuer, cacerts);
    }

    HttpResponse resp;
    try {
      List<byte[]> chain = new ArrayList<>(1 + cacerts.length);
      chain.add(certBytes);
      for (byte[] cacert : cacerts) {
        // a chain with properties does not contain the certificate of the trust anchor
        if (!(withProperties
            && C509AcmeCertUtil.parseCert(cacert).certificate().isSelfSigned())) {
          chain.add(cacert);
        }
      }
      resp = buildChainResp(null, chain, withProperties);
    } catch (CodecException e) {
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "could not parse the CA certificate");
    }

    LOG.info("downloaded certificate of order {}", order.idText());
    return resp;
  }

  /**
   * draft-liao-acme-c509, section "Merkle Tree Certificates": the landmark-relative
   * certificate, or 202 (Accepted) if it is not yet available.
   */
  private HttpResponse downloadAlternate(AcmeOrder order, String accept)
      throws AcmeProtocolException, AcmeSystemException, HttpRespAuditException {
    C509Certificate cert = null;
    byte[] certBytes = repo.getCert(order);
    if (certBytes != null) {
      try {
        cert = C509AcmeCertUtil.parseCert(certBytes).certificate();
      } catch (CodecException e) {
        throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
            "could not parse the certificate");
      }
    }

    if (cert == null || !MtcVerifier.isMtcCertificate(cert)) {
      throw new HttpRespAuditException(SC_NOT_FOUND, "no alternate certificate",
          AuditLevel.INFO, AuditStatus.FAILED);
    }

    MtcCertResponse sdkResp;
    try {
      sdkResp = sdk.getMtcLandmarkCert(order.certReqMeta().ca(),
          NameVariant.ofC509(cert.issuer()), cert.serialNumber());
    } catch (SdkErrorResponseException e) {
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "could not retrieve the landmark-relative certificate");
    }

    if (sdkResp.cert() == null) {
      LOG.info("landmark-relative certificate of order {} is not yet available", order.idText());
      return new HttpResponse(SC_ACCEPTED, null, null, null)
          .putHeader(HDR_RETRY_AFTER, Long.toString(Math.max(1, sdkResp.retryAfter())));
    }

    boolean withProperties = C509AcmeMtc.acceptsProperties(accept);
    HttpResponse resp;
    try {
      resp = buildChainResp(withProperties
          ? C509AcmeMtc.landmarkProperties(cert, sdkResp.logNumber(), sdkResp.landmarkNumber())
          : null, Collections.singletonList(sdkResp.cert()), withProperties);
    } catch (CodecException e) {
      throw new AcmeProtocolException(SC_INTERNAL_SERVER_ERROR, AcmeError.serverInternal,
          "could not encode the landmark-relative certificate");
    }

    LOG.info("downloaded landmark-relative certificate of order {}", order.idText());
    return resp;
  }

  private static HttpResponse buildChainResp(byte[] properties, List<byte[]> certs,
                                             boolean withProperties) throws CodecException {
    CoseC509 chain = CoseC509.ofEncoded(certs);
    return withProperties
        ? new HttpResponse(SC_OK, C509Acme.CT_CERT_CHAIN_WITH_PROPERTIES, null,
            C509AcmeMtc.body(properties, chain))
        : new HttpResponse(SC_OK, C509Acme.CT_CERT_CHAIN, null, chain.getEncoded());
  }

  private C509AccountResponse toAccount(AcmeAccount account) throws CodecException {
    byte[] eab = account.cborExternalAccountBinding();
    return new C509AccountResponse().setStatus(C509Acme.statusCode(account.status().name()))
        .setContact(account.contact())
        .setTermsOfServiceAgreed(account.termsOfServiceAgreed())
        .setExternalAccountBinding(eab == null ? null : CoseUtil.decode(eab))
        .setOrders(baseUrl + CMD_orders + "/" + AcmeUtils.toBase64(account.id()));
  }

  private C509OrderResponse toOrder(AcmeOrder order) {
    List<String> authzUrls = new ArrayList<>(order.authzs().size());
    List<C509Identifier> identifiers = new ArrayList<>(order.authzs().size());
    for (AcmeAuthz authz : order.authzs()) {
      authzUrls.add(baseUrl + CMD_authz + "/" + new AuthzId(order.id(), authz.subId()).toIdText());
      identifiers.add(new C509Identifier(authz.identifier().type(), authz.identifier().value()));
    }

    String id = AcmeUtils.toBase64(order.id());
    CertReqMeta meta = order.certReqMeta();
    return new C509OrderResponse().setStatus(C509Acme.statusCode(order.status().name()))
        .setExpires(order.expires() == null ? null : order.expires().getEpochSecond())
        .setIdentifiers(identifiers)
        .setNotBefore(meta == null || meta.notBefore() == null ? null
            : meta.notBefore().getEpochSecond())
        .setNotAfter(meta == null || meta.notAfter() == null ? null
            : meta.notAfter().getEpochSecond())
        .setAuthorizations(authzUrls)
        .setFinalizeUrl(baseUrl + CMD_finalize + "/" + id)
        .setCertificate(order.status() == OrderStatus.valid ? baseUrl + CMD_cert + "/" + id : null);
  }

  private C509AuthzResponse toAuthorization(AcmeAuthz authz, long orderId) {
    List<C509ChallengeResponse> challenges = new ArrayList<>(authz.challenges().size());
    for (AcmeChallenge chall : authz.challenges()) {
      challenges.add(toChallenge(chall, orderId, authz.subId()));
    }

    // RFC 8555, Sections 7.1.3 and 7.1.4: the identifier of a wildcard name without "*.", and
    // the field wildcard with the value true.
    String value = authz.identifier().value();
    boolean wildcard = value.startsWith("*.");
    return new C509AuthzResponse()
        .setIdentifier(new C509Identifier(authz.identifier().type(),
            wildcard ? value.substring(2) : value))
        .setWildcard(wildcard ? Boolean.TRUE : null)
        .setStatus(C509Acme.statusCode(authz.status().name()))
        .setExpires(authz.expires() == null ? null : authz.expires().getEpochSecond())
        .setChallenges(challenges);
  }

  private C509ChallengeResponse toChallenge(AcmeChallenge chall, long orderId, int authzId) {
    ChallId challId = new ChallId(orderId, authzId, chall.subId());
    return new C509ChallengeResponse().setType(chall.type())
        .setUrl(baseUrl + CMD_chall + "/" + challId.toIdText())
        .setStatus(C509Acme.statusCode(chall.status().name()))
        .setValidated(chall.validated() == null ? null : chall.validated().getEpochSecond())
        .setToken(AcmeUtils.decodeBase64UrlOrNull(chall.token()));
  }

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
   * RFC 8555, Section 7.3.4, and draft-liao-acme-c509, Section "External Account Binding":
   * verifies the EAB CWT. The kid of the EAB CWT is the UTF-8 encoding of the configured kid.
   *
   * @return the encoded EAB CWT to store in the account, or {@code null} if it is not verified.
   */
  private byte[] verifyExternalAccountBinding(Object eab, String outerAud, CoseKey accountKey)
      throws AcmeProtocolException, CodecException {
    if (eab == null) {
      if (externalAccountRequired) {
        throw new AcmeProtocolException(SC_FORBIDDEN, AcmeError.externalAccountRequired,
            "externalAccountBinding is required");
      }
      return null;
    }

    C509EabCwt eabCwt = C509EabCwt.parse(eab);
    if (eabKeys.isEmpty()) {
      // the binding is not verified, and must not be reflected in the account.
      return null;
    }

    byte[] macKey = eabKeys.get(new String(eabCwt.kid(), StandardCharsets.UTF_8));
    if (macKey == null) {
      throw eabError("unknown kid of externalAccountBinding");
    }

    if (!outerAud.equals(eabCwt.aud())) {
      throw eabError("aud of externalAccountBinding and outer CWT do not match");
    }

    boolean valid;
    try {
      valid = eabCwt.verify(macKey);
    } catch (Exception ex) {
      // also a non-MAC algorithm
      LogUtil.warn(LOG, ex, "error verifying externalAccountBinding");
      valid = false;
    }

    if (!valid) {
      throw eabError("invalid MAC of externalAccountBinding");
    }

    if (!thumbprint(eabCwt.key()).equals(thumbprint(accountKey))) {
      throw eabError("key of externalAccountBinding and the account key do not match");
    }

    return CoseUtil.encode(eabCwt.toCbor());
  }

  /**
   * 403, not 401: HTTP clients and proxies may handle a 401 themselves as a request for
   * credentials and drop the problem document. RFC 8555 requires 401 only for a deactivated
   * account (Section 7.3.6).
   */
  private static AcmeProtocolException eabError(String detail) {
    return new AcmeProtocolException(SC_FORBIDDEN, AcmeError.unauthorized, detail);
  }

  private static String mediaType(String contentType) {
    if (contentType == null) {
      return null;
    }
    int idx = contentType.indexOf(';');
    return (idx == -1 ? contentType : contentType.substring(0, idx)).trim()
        .toLowerCase(Locale.ROOT);
  }

  private static String thumbprint(CoseKey key) {
    return Base64.getUrlNoPaddingEncoder().encodeToString(key.thumbprint());
  }

  private static HttpResponse buildSuccResp(int statusCode, C509AcmeObject body) {
    return new HttpResponse(statusCode, C509Acme.CT_ACME_CBOR, null, body.getEncoded());
  }

  private static HttpResponse buildProblemResp(int statusCode, C509Problem problem) {
    return new HttpResponse(statusCode, C509Acme.CT_PROBLEM, null, problem.getEncoded());
  }

  /** RFC 8555, Section 6.2: the supported signature algorithms (COSE identifiers). */
  private static final List<Integer> SUPPORTED_ALGS;

  static {
    List<Integer> algs = new ArrayList<>();
    for (CoseAlgorithm alg : CoseAlgorithm.values()) {
      if (!alg.isMac()) {
        algs.add(alg.id());
      }
    }
    SUPPORTED_ALGS = Collections.unmodifiableList(algs);
  }

  private static void verifySignature(C509AcmeRequestCwt cwt, CoseKey key)
      throws AcmeProtocolException {
    boolean valid;
    try {
      valid = cwt.verify(key);
    } catch (NoSuchAlgorithmException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badSignatureAlgorithm,
          e.getMessage());
    } catch (InvalidKeyException e) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.badPublicKey,
          "public key is bad");
    }

    if (!valid) {
      throw new AcmeProtocolException(SC_BAD_REQUEST, AcmeError.malformed,
          "signature is not valid");
    }
  }

  private void verifyContacts(List<String> contacts) throws AcmeProtocolException {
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

  private AcmeConf.CaProfile getCaProfile(String keyType) {
    for (AcmeConf.CaProfile caProfile : caProfiles) {
      List<String> keyTypes = caProfile.keyTypes();
      if (keyTypes != null && keyTypes.contains(keyType)) {
        return caProfile;
      }
    }
    return null;
  }

}
