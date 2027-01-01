// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.rest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extensions;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.key.C509PEM;
import org.xipki.c509.key.C509PrivateKey;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayResponder;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.*;
import org.xipki.codec.Base64;
import org.xipki.codec.Hex;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.crypto.core.pem.PemObject;
import org.xipki.crypto.core.pem.PemReader;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.auth.RequestorAuthenticator;
import org.xipki.pkix.auth.TlsHelper;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.PemEncoder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

import static org.xipki.ca.sdk.ErrorCode.BAD_CERT_TEMPLATE;
import static org.xipki.ca.sdk.ErrorCode.BAD_POP;
import static org.xipki.ca.sdk.ErrorCode.BAD_REQUEST;
import static org.xipki.ca.sdk.ErrorCode.DATABASE_FAILURE;
import static org.xipki.ca.sdk.ErrorCode.NOT_PERMITTED;
import static org.xipki.ca.sdk.ErrorCode.SYSTEM_FAILURE;
import static org.xipki.util.audit.AuditLevel.ERROR;
import static org.xipki.util.audit.AuditLevel.INFO;
import static org.xipki.util.audit.AuditStatus.FAILED;

/**
 * REST Responder for X.509 (URL prefix /rest/) and C509 (URL prefix /crest/).
 *
 * @author Lijun Liao (xipki)
 */
public class RestResponder implements GatewayResponder {

  private static final String CT_pkcs10 = "application/pkcs10";

  private static final String CT_pkix_crl = "application/pkix-crl";

  private static final String CT_pkix_cert = "application/pkix-cert";

  private static final String CT_c509_pkcs10 = "application/cose-c509-pkcs10+cbor";

  private static final String CT_c509_crl = "application/c509-crl+cbor";

  private static final String CT_c509_cert = "application/cose-c509-cert+cbor";

  private static final String CT_cose_c509 = "application/cose-c509+cbor";

  private static final String CT_cose_c509_chain = "application/cose-c509+cbor;usage=chain";

  private static final String CT_c509_cose_pem = "application/cose-c509-pem+cbor";

  private static final String CT_pem_file = "application/x-pem-file";

  private static final String CT_octetStream = "application/octet-stream";

  private static final String HEADER_PKISTATUS = "X-xipki-pkistatus";

  private static final String PKISTATUS_accepted = "accepted";

  private static final String PKISTATUS_rejection = "rejection";

  private static final String HEADER_failInfo = "X-xipki-fail-info";

  private static final String FAILINFO_badRequest = "badRequest";

  private static final String FAILINFO_badCertId = "badCertId";

  private static final String FAILINFO_badPOP = "badPOP";

  private static final String FAILINFO_certRevoked = "certRevoked";

  private static final String FAILINFO_badCertTemplate = "badCertTemplate";

  private static final String FAILINFO_notAuthorized = "notAuthorized";

  private static final String FAILINFO_systemUnavail = "systemUnavail";

  private static final String FAILINFO_systemFailure = "systemFailure";

  private static final String CMD_cacert = "cacert";

  private static final String CMD_cacerts = "cacerts";

  private static final String CMD_dh_pop_certs = "dh-pop-certs";

  private static final String CMD_revoke_cert = "revoke-cert";

  private static final String CMD_unsuspend_cert = "unsuspend-cert";

  private static final String CMD_enroll_cert = "enroll-cert";

  private static final String CMD_rekey_cert = "rekey-cert";

  private static final String CMD_enroll_cross_cert = "enroll-cross-cert";

  private static final String CMD_enroll_serverkeygen = "enroll-serverkeygen";

  private static final String CMD_rekey_serverkeygen = "rekey-serverkeygen";

  private static final String CMD_enroll_cert_twin = "enroll-cert-twin";

  private static final String CMD_enroll_serverkeygen_twin = "enroll-serverkeygen-twin";

  private static final String CMD_crl = "crl";

  /**
   * KEM challenge for the proof of possession of KEM and static DH keys
   * (X.509: draft-ietf-ace-coap-est-oscore, C509: draft-liao-ace-est-c509).
   */
  private static final String CMD_kemc = "kemc";

  private static final String PARAM_profile = "profile";

  private static final String PARAM_reason = "reason";

  private static final String PARAM_not_before = "not-before";

  private static final String PARAM_not_after = "not-after";

  private static final String PARAM_invalidity_time = "invalidity-time";

  private static final String PARAM_crl_number = "crl-number";

  private static final String PARAM_ca_sha1 = "ca-sha1";

  private static final String PARAM_serial_number = "serial-number";

  private static final String PARAM_oldcert_serial = "oldcert-serial";

  private static final Logger LOG = LoggerFactory.getLogger(RestResponder.class);

  /** Subject, extensions and public key of a request, the latter two encoded. */
  private static final class CertTemplateParts {

    private final NameVariant subject;

    private final byte[] extensions;

    private final byte[] subjectPublicKey;

    private final Instant notAfter;

    private CertTemplateParts(NameVariant subject, byte[] extensions, byte[] subjectPublicKey,
                              Instant notAfter) {
      this.subject = subject;
      this.extensions = extensions;
      this.subjectPublicKey = subjectPublicKey;
      this.notAfter = notAfter;
    }

  }

  private final boolean c509;

  private final SdkClient sdk;

  private final SecurityFactory securityFactory;

  private final PopControl popControl;

  private final GatewayConf.CaProfilesControl caProfilesControl;

  private final RequestorAuthenticator authenticator;

  private final String reverseProxyMode;

  /** Content type of a single certificate. */
  private final String ctCert;

  /** Content type of the certification request. */
  private final String ctCsr;

  private static final Set<String> knownCommands;

  private final KemPopHandler kemPop;

  static {
    knownCommands = CollectionUtil.asUnmodifiableSet(
        CMD_cacert,             CMD_cacerts,
        CMD_dh_pop_certs,       CMD_revoke_cert,
        CMD_unsuspend_cert,     CMD_enroll_cert,
        CMD_enroll_cross_cert,  CMD_enroll_serverkeygen,
        CMD_enroll_cert_twin,   CMD_enroll_serverkeygen_twin,
        CMD_crl,                CMD_rekey_cert,
        CMD_rekey_serverkeygen, CMD_kemc);
  }

  public RestResponder(
      CertFormat certFormat, SdkClient sdk, SecurityFactory securityFactory,
      RequestorAuthenticator authenticator, PopControl popControl,
      GatewayConf.CaProfilesControl caProfiles, String reverseProxyMode,
      KemPopHandler kemPop) {
    this.c509 = Args.notNull(certFormat, "certFormat") == CertFormat.C509;
    this.kemPop = Args.notNull(kemPop, "kemPop");
    this.sdk = Args.notNull(sdk, "sdk");
    this.securityFactory = Args.notNull(securityFactory, "securityFactory");
    this.authenticator = Args.notNull(authenticator, "authenticator");
    this.popControl = Args.notNull(popControl, "popControl");
    this.caProfilesControl = Args.notNull(caProfiles, "caProfiles");
    this.reverseProxyMode = reverseProxyMode;
    this.ctCert = c509 ? CT_c509_cert : CT_pkix_cert;
    this.ctCsr = c509 ? CT_c509_pkcs10 : CT_pkcs10;
  }

  private Requestor.PasswordRequestor getRequestor(String user) {
    return authenticator.getPasswordRequestorByUser(Requestor.Protocol.REST, user);
  }

  private Requestor.X509CertRequestor getRequestor(X509Cert cert) {
    return authenticator.getCertRequestor(Requestor.Protocol.REST, cert);
  }

  @Override
  public HttpResponse service(String path, byte[] request,
                              XiHttpRequest httpRetriever, AuditEvent event) {
    AuditLevel auditLevel = INFO;
    AuditStatus auditStatus = AuditStatus.SUCCESSFUL;
    String auditMessage = null;

    try {
      if (path.isEmpty()) {
        String message = "blank path is not allowed";
        LOG.error(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, ERROR, FAILED);
      }

      String caName;
      String certProfile;
      String command;

      // the first char is always '/'
      String coreUri = path.substring(1);
      String[] tokens = StringUtil.splitAsArray(coreUri, "/");
      assert tokens != null;

      if (tokens.length == 1) {
        // URL: host:port/rest/<command>
        command = tokens[0];

        GatewayConf.CaProfileConf caProfileConf = caProfilesControl.getCaProfile("default");
        if (caProfileConf == null) {
          String message = "unknown alias default";
          LOG.warn(message);
          return new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
        }

        caName = caProfileConf.ca();
        certProfile = caProfileConf.certprofile();
      } else if (tokens.length == 2) {
        // URL: host:port/rest/<alias or CA-name>/<command>
        command = tokens[1];
        String alias = tokens[0];
        GatewayConf.CaProfileConf caProfileConf = caProfilesControl.getCaProfile(alias);
        if (caProfileConf == null) {
          // URL: host:port/rest/<CA-name>/<command>?pofile=<cert profile name>
          caName = alias;
          certProfile = httpRetriever.getParameter(PARAM_profile);
        } else {
          // URL: host:port/rest/<alias>/<command>
          caName = caProfileConf.ca();
          certProfile = caProfileConf.certprofile();
        }
      } else {
        caName = null;
        certProfile = null;
        command = null;
      }

      if (StringUtil.isBlank(command)) {
        String message = "command is not specified";
        LOG.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, INFO, FAILED);
      }

      if (StringUtil.isBlank(caName)) {
        String message = "CA is not specified";
        LOG.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, INFO, FAILED);
      }

      event.addEventData(CaAuditConstants.NAME_ca, caName);
      event.addEventType(command);

      if (!knownCommands.contains(command)) {
        String message = "invalid command '" + command + "'";
        LOG.error(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, INFO, FAILED);
      }

      if ((StringUtil.isBlank(certProfile))) {
        switch (command) {
          case CMD_enroll_cross_cert:
          case CMD_enroll_cert:
          case CMD_enroll_serverkeygen:
          case CMD_enroll_cert_twin:
          case CMD_enroll_serverkeygen_twin:
            String message = "certprofile is not specified";
            LOG.warn(message);
            throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, INFO, FAILED);
        }
      }

      switch (command) {
        case CMD_cacert:
          return toHttpResponse(HttpRespContent.ofOk(ctCert, sdk.cacert(caName)));
        case CMD_cacerts:
          return toHttpResponse(encodeCaCerts(sdk.cacerts(caName)));
        case CMD_crl:
          return toHttpResponse(getCrl(caName, httpRetriever));
        case CMD_dh_pop_certs:
          return toHttpResponse(getDhPopCerts());
      }

      Requestor requestor;
      // Retrieve the user:password
      String hdrValue = httpRetriever.getHeader("Authorization");
      if (hdrValue != null && hdrValue.startsWith("Basic ")) {
        String user = null;
        byte[] password = null;
        if (hdrValue.length() > 6) {
          String b64 = hdrValue.substring(6);
          byte[] userPwd;
          try {
            // RFC 7617: standard base64 encoding
            userPwd = Base64.decode(b64.trim());
          } catch (IllegalArgumentException ex) {
            // malformed, will be rejected as unauthorized below
            userPwd = new byte[0];
          }
          int idx = -1;
          for (int i = 0; i < userPwd.length; i++) {
            if (userPwd[i] == ':') {
              idx = i;
              break;
            }
          }

          if (idx != -1 && idx < userPwd.length - 1) {
            user = StringUtil.toUtf8String(Arrays.copyOfRange(userPwd, 0, idx));
            password = Arrays.copyOfRange(userPwd, idx + 1, userPwd.length);
          }
        }

        if (user == null) {
          throw new HttpRespAuditException(HttpStatusCode.SC_UNAUTHORIZED,
              "invalid Authorization information", INFO, FAILED);
        }

        Requestor.PasswordRequestor requestor0 = getRequestor(user);
        requestor = requestor0;

        boolean authorized = requestor0 != null && requestor0.authenticate(password);
        if (!authorized) {
          throw new HttpRespAuditException(HttpStatusCode.SC_UNAUTHORIZED,
              "could not authenticate user " + user, INFO, FAILED);
        }
      } else {
        X509Cert clientCert = Optional.ofNullable(
            TlsHelper.getTlsClientCert(httpRetriever, reverseProxyMode))
            .orElseThrow(() -> new HttpRespAuditException(
                HttpStatusCode.SC_UNAUTHORIZED, "no client certificate", INFO, FAILED)).x509();

        requestor = Optional.ofNullable(getRequestor(clientCert))
            .orElseThrow(() -> new OperationException(NOT_PERMITTED, "no requestor specified"));
      }

      event.addEventData(CaAuditConstants.NAME_requestor, requestor.name());

      HttpRespContent respContent;

      switch (command) {
        case CMD_enroll_cross_cert:
          respContent = enrollCrossCert(caName, certProfile, requestor,
                          request, httpRetriever, event);
          break;
        case CMD_enroll_cert:
        case CMD_enroll_serverkeygen:
        case CMD_enroll_cert_twin:
        case CMD_enroll_serverkeygen_twin:
        case CMD_rekey_cert:
        case CMD_rekey_serverkeygen:
          respContent = enrollCerts(command, caName, certProfile, requestor,
                          request, httpRetriever, event);
          break;
        case CMD_revoke_cert:
        case CMD_unsuspend_cert:
          unRevoke(command, caName, requestor, httpRetriever, event);
          respContent = null;
          break;
        case CMD_kemc:
          respContent = HttpRespContent.ofOk(KemPopHandler.responseContentType(c509),
              kemPop.challenge(c509, httpRetriever.getHeader("Content-Type"), request,
                  requestor, caName, certProfile, event));
          break;
        default:
          // should not reach here
          throw new IllegalStateException("invalid command '" + command + "'");
      }

      return toHttpResponse(respContent);
    } catch (OperationException | SdkErrorResponseException ex0) {
      OperationException ex = ex0 instanceof OperationException ? (OperationException) ex0
          : GatewayUtil.toOperationException((SdkErrorResponseException) ex0);
      ErrorCode code = ex.errorCode();
      if (LOG.isWarnEnabled()) {
        String msg = StringUtil.concat("generate certificate, OperationException: code=",
            code.name(), ", message=", ex.errorMessage());
        LogUtil.warn(LOG, ex, msg);
      }

      int sc;
      String failureInfo;
      switch (code) {
        case ALREADY_ISSUED:
        case BAD_REQUEST:
        case INVALID_EXTENSION:
        case UNKNOWN_CERT_PROFILE:
        case CERT_UNREVOKED:
          sc = HttpStatusCode.SC_BAD_REQUEST;
          failureInfo = FAILINFO_badRequest;
          break;
        case BAD_CERT_TEMPLATE:
          sc = HttpStatusCode.SC_BAD_REQUEST;
          failureInfo = FAILINFO_badCertTemplate;
          break;
        case CERT_REVOKED:
          sc = HttpStatusCode.SC_CONFLICT;
          failureInfo = FAILINFO_certRevoked;
          break;
        case NOT_PERMITTED:
        case UNAUTHORIZED:
          sc = HttpStatusCode.SC_UNAUTHORIZED;
          failureInfo = FAILINFO_notAuthorized;
          break;
        case SYSTEM_UNAVAILABLE:
          sc = HttpStatusCode.SC_SERVICE_UNAVAILABLE;
          failureInfo = FAILINFO_systemUnavail;
          break;
        case UNKNOWN_CERT:
          sc = HttpStatusCode.SC_BAD_REQUEST;
          failureInfo = FAILINFO_badCertId;
          break;
        case BAD_POP:
          sc = HttpStatusCode.SC_BAD_REQUEST;
          failureInfo = FAILINFO_badPOP;
          break;
        case PATH_NOT_FOUND:
          sc = HttpStatusCode.SC_NOT_FOUND;
          failureInfo = FAILINFO_systemUnavail;
          break;
        case CRL_FAILURE:
        case DATABASE_FAILURE:
        case SYSTEM_FAILURE:
        default:
          sc = HttpStatusCode.SC_INTERNAL_SERVER_ERROR;
          failureInfo = FAILINFO_systemFailure;
          break;
      } // end switch (code)

      event.setStatus(FAILED);
      event.addEventData(CaAuditConstants.NAME_message, code.name());

      auditMessage = code.name();
      if (code != DATABASE_FAILURE && code != SYSTEM_FAILURE) {
        auditMessage += ": " + ex.errorMessage();
      }

      Map<String, String> headers = new HashMap<>();
      headers.put(HEADER_PKISTATUS, PKISTATUS_rejection);

      if (StringUtil.isNotBlank(failureInfo)) {
        headers.put(HEADER_failInfo, failureInfo);
      }
      return new HttpResponse(sc, null, headers, null);
    } catch (HttpRespAuditException ex) {
      auditStatus = ex.auditStatus();
      auditLevel = ex.auditLevel();
      auditMessage = ex.auditMessage();
      return new HttpResponse(ex.httpStatus(), null, null, null);
    } catch (Throwable th) {
      if (th instanceof EOFException) {
        LogUtil.warn(LOG, th, "connection reset by peer");
      } else {
        LOG.error("Throwable thrown, this should not happen!", th);
      }
      auditLevel = ERROR;
      auditStatus = FAILED;
      auditMessage = "internal error";
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR, null, null, null);
    } finally {
      event.setStatus(auditStatus);
      event.setLevel(auditLevel);
      if (auditMessage != null) {
        event.addEventData(CaAuditConstants.NAME_message, auditMessage);
      }
    }
  } // method service

  private HttpRespContent encodeCaCerts(byte[][] certsBytes) throws CodecException {
    if (!c509) {
      return HttpRespContent.ofOk(CT_pem_file,
          StringUtil.toUtf8Bytes(X509Util.encodePemCertificates(certsBytes)));
    }

    List<C509Certificate> certs = new ArrayList<>(certsBytes.length);
    for (byte[] certBytes : certsBytes) {
      certs.add(C509Certificate.parse(certBytes));
    }
    return HttpRespContent.ofOk(CT_cose_c509_chain, new CoseC509(certs).getEncoded());
  }

  private HttpRespContent getDhPopCerts() throws HttpRespAuditException {
    X509Cert[] x509Certs = c509 ? null : popControl.dhCertificates();
    C509Cert[] c509Certs = c509 ? popControl.c509DhCertificates() : null;
    if (x509Certs == null && c509Certs == null) {
      String message = "no certificate for DH-based POP is configured";
      LOG.warn(message);
      throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message, INFO, FAILED);
    }

    if (x509Certs != null) {
      return HttpRespContent.ofOk(CT_pem_file,
          StringUtil.toUtf8Bytes(X509Util.encodePemCertificates(x509Certs)));
    }

    List<C509Certificate> certs = new ArrayList<>(c509Certs.length);
    for (C509Cert cert : c509Certs) {
      certs.add(cert.getCert());
    }
    return HttpRespContent.ofOk(CT_cose_c509, new CoseC509(certs).getEncoded());
  }

  private HttpResponse toHttpResponse(HttpRespContent respContent) {
    Map<String, String> headers = new HashMap<>();
    headers.put(HEADER_PKISTATUS, PKISTATUS_accepted);

    if (respContent == null) {
      return new HttpResponse(HttpStatusCode.SC_OK, null, headers, null);
    }

    return new HttpResponse(HttpStatusCode.SC_OK, respContent.contentType(),
        headers, respContent.isBase64(), respContent.content());
  }

  /**
   * Parses the certification request.
   * @param verify whether to verify the POP. If false, only the subject and extensions are used.
   *        A request that refers to the key of a KEM challenge is verified with the MAC, and
   *        the KEM public key of the challenge replaces the key reference.
   */
  private CertTemplateParts parseCsr(byte[] request, boolean verify, Requestor requestor,
                                     AuditEvent event)
      throws OperationException {
    if (c509) {
      C509CertificationRequest csr = GatewayUtil.parseC509CsrInRequest(request);
      byte[] publicKey = null;
      if (KemPopHandler.isKeyRef(csr)) {
        if (!verify) {
          throw new OperationException(BAD_REQUEST, "kemKeyRef is not allowed");
        }
        publicKey = kemPop.verify(csr, requestor, event).getEncoded();
      } else if (KemPopHandler.hasKemPopNonce(csr)) {
        throw new OperationException(BAD_REQUEST, "KEM PoP nonce is only allowed with kemKeyRef");
      } else if (verify) {
        if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
          throw new OperationException(BAD_POP);
        }
        publicKey = csr.body().subjectPublicKey().getEncoded();
      }

      C509Extensions extns = csr.requestedExtensions();
      return new CertTemplateParts(NameVariant.ofC509(csr.body().subject()),
          extns == null ? null : extns.getEncoded(), publicKey, null);
    } else {
      X509CertificationRequest csr = GatewayUtil.parseCsrInRequest(request);
      byte[] publicKey = null;
      if (KemPopHandler.isKeyRef(csr)) {
        if (!verify) {
          throw new OperationException(BAD_REQUEST, "kemKeyRef is not allowed");
        }
        publicKey = kemPop.verify(csr, requestor, event).getEncoded();
      } else if (verify) {
        if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
          throw new OperationException(BAD_POP);
        }
        publicKey = csr.getCertificationRequestInfo().getSubjectPKInfo().getEncoded();
      }

      Extensions extns = csr.getExtensionRequest();
      return new CertTemplateParts(NameVariant.ofX509(csr.getSubject()),
          extns == null ? null : extns.getEncoded(), publicKey, null);
    }
  }

  /**
   * Verifies the CSR, and checks that it matches the target certificate of the cross
   * certificate.
   * @return subject, extensions, public key and notAfter of the target certificate.
   */
  private CertTemplateParts parseCrossCertRequest(byte[] csrBytes, byte[] targetCertBytes)
      throws OperationException, HttpRespAuditException {
    try {
      if (c509) {
        C509CertificationRequest csr = GatewayUtil.parseC509CsrInRequest(csrBytes);
        if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
          throw new OperationException(BAD_POP);
        }

        C509Certificate targetCert = C509Certificate.parse(targetCertBytes);
        C509Util.assertCsrAndCertMatch(csr, targetCert, true);

        C509Extensions extns = targetCert.body().extensions();
        C509SubjectPublicKeyInfo spki = targetCert.subjectPublicKey();
        return new CertTemplateParts(NameVariant.ofC509(targetCert.body().subject()),
            extns == null ? null : extns.getEncoded(),
            spki == null ? null : spki.getEncoded(), targetCert.notAfter());
      } else {
        X509CertificationRequest csr = GatewayUtil.parseCsrInRequest(csrBytes);
        if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
          throw new OperationException(BAD_POP);
        }

        X509Certificate targetCert = X509Certificate.fromEncoded(targetCertBytes);
        X509Util.assertCsrAndCertMatch(csr, targetCert, true);

        Extensions extns = targetCert.getTBSCertificate().getExtensions();
        return new CertTemplateParts(NameVariant.ofX509(targetCert.getSubject()),
            extns == null ? null : extns.getEncoded(),
            targetCert.getSubjectPublicKeyInfo().getEncoded(), targetCert.notAfter());
      }
    } catch (XiSecurityException | CodecException ex) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          ex.getMessage(), INFO, FAILED);
    }
  }

  private HttpRespContent enrollCerts(
      String command, String caName, String profile, Requestor requestor,
      byte[] request, XiHttpRequest httpRetriever, AuditEvent event)
      throws HttpRespAuditException, OperationException, IOException, SdkErrorResponseException {
    boolean twin = CMD_enroll_cert_twin.equals(command)
                    || CMD_enroll_serverkeygen_twin.equals(command);
    boolean caGenKeyPair = CMD_enroll_serverkeygen.equals(command)
                    || CMD_enroll_serverkeygen_twin.equals(command)
                    || CMD_rekey_serverkeygen.equals(command);
    boolean rekey = CMD_rekey_cert.equals(command)
                    || CMD_rekey_serverkeygen.equals(command);

    Requestor.Permission permission = rekey
        ? Requestor.Permission.REENROLL_CERT : Requestor.Permission.ENROLL_CERT;
    if (!requestor.isPermitted(permission)) {
      throw new OperationException(NOT_PERMITTED, permission + " is not allowed");
    }

    if (caGenKeyPair && !requestor.isPermitted(Requestor.Permission.GEN_KEYPAIR)) {
      throw new OperationException(NOT_PERMITTED, "GEN_KEYPAIR is not allowed");
    }

    String profileEnc = null;

    if (profile != null) {
      profileEnc = twin ? profile + "-enc" : null;
      checkProfile(requestor, caName, profile);
      if (profileEnc != null && !requestor.isCertprofilePermitted(caName, profileEnc)) {
        throw new OperationException(NOT_PERMITTED,
            "certprofile " + profileEnc + " is not allowed");
      }
    } else if (!requestor.isAllCertprofilesPermitted(caName)) {
      // the CA may use any certprofile, e.g. that of the old certificate.
      throw new OperationException(NOT_PERMITTED,
          "certprofile is not specified, and not all certprofiles are allowed");
    }

    Instant notBefore = parseUtcTimeyyyyMMddhhmmss(httpRetriever, PARAM_not_before);
    Instant notAfter = parseUtcTimeyyyyMMddhhmmss(httpRetriever, PARAM_not_after);

    CertTemplateParts parts;

    String ct = httpRetriever.getHeader("Content-Type");
    if (caGenKeyPair) {
      if (ct != null && ct.startsWith("text/plain")) {
        Properties props = new Properties();
        try (InputStream is = new ByteArrayInputStream(request)) {
          props.load(is);
        }
        String strSubject = props.getProperty("subject");
        NameVariant subject = null;
        if (strSubject != null) {
          try {
            subject = c509 ? NameVariant.ofC509(strSubject) : NameVariant.ofX509(strSubject);
          } catch (Exception ex) {
            throw new OperationException(BAD_CERT_TEMPLATE, "invalid subject");
          }
        } else {
          if (!rekey) {
            throw new OperationException(BAD_CERT_TEMPLATE, "subject is not specified");
          }
        }

        parts = new CertTemplateParts(subject, null, null, null);
      } else if (ctCsr.equalsIgnoreCase(ct)) {
        // The CSR will only be used for transport of subject and extensions.
        // The associated key will not be used, so the verification of POP is skipped.
        parts = parseCsr(request, false, requestor, event);
      } else {
        throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
            "unsupported media type " + ct, INFO, FAILED);
      }
    } else {
      if (!ctCsr.equalsIgnoreCase(ct)) {
        throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
            "unsupported media type " + ct, INFO, FAILED);
      }

      parts = parseCsr(request, true, requestor, event);
    }

    NameVariant subject = parts.subject;

    BigInteger certId = BigInteger.ONE;
    BigInteger certIdEnc = twin ? BigInteger.valueOf(2) : null;

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertReqId(certId);
    template.setCertprofile(profile);

    // subject is null only for rekey: the CA re-uses the subject of the old certificate.
    if (subject != null) {
      template.setSubject(new NameType(subject));
    }
    template.setNotBefore(notBefore);
    template.setNotAfter(notAfter);
    if (rekey) {
      BigInteger certSerialNo;
      byte[] caSha1;
      try {
        String strCertSerialNo = httpRetriever.getParameter(PARAM_oldcert_serial);

        if (StringUtil.isBlank(strCertSerialNo)) {
          throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
              "required parameter " + PARAM_oldcert_serial + " not specified", INFO, FAILED);
        }
        certSerialNo = StringUtil.toBigInt(strCertSerialNo);

        String strCaSha1 = httpRetriever.getParameter(PARAM_ca_sha1);
        if (StringUtil.isBlank(strCaSha1)) {
          throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
              "required parameter " + PARAM_ca_sha1 + " not specified", INFO, FAILED);
        }
        caSha1 = Hex.decode(strCaSha1);
      } catch (RuntimeException ex) {
        throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
            "error parsing parameters: " + ex.getMessage(), INFO, FAILED);
      }

      OldCertInfo.BySha1FpAndSerial byFsn = new OldCertInfo.BySha1FpAndSerial(caSha1, certSerialNo);
      OldCertInfo oldCertInfo = new OldCertInfo(false, byFsn);
      template.setOldCertInfo(oldCertInfo);
    }

    if (profile != null) {
      event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    }
    if (subject != null) {
      event.addEventData(CaAuditConstants.NAME_req_subject, "\"" + subject.nameText() + "\"");
    }

    template.setExtensions(parts.extensions);
    template.setSubjectPublicKey(parts.subjectPublicKey);

    List<EnrollCertsRequest.Entry> templates = new ArrayList<>(twin ? 2 : 1);
    templates.add(template);

    if (twin) {
      template = new EnrollCertsRequest.Entry();
      template.setCertReqId(certIdEnc);
      template.setCertprofile(profileEnc);
      template.setSubject(new NameType(subject));
      template.setNotBefore(notBefore);
      template.setNotAfter(notAfter);

      event.addEventData(CaAuditConstants.NAME_certprofile, profileEnc);
      event.addEventData(CaAuditConstants.NAME_req_subject, "\"" + subject.nameText() + "\"");

      template.setExtensions(parts.extensions);
      templates.add(template);
    }

    EnrollCertsRequest sdkReq = new EnrollCertsRequest();
    sdkReq.setEntries(templates.toArray(new EnrollCertsRequest.Entry[0]));
    sdkReq.setExplicitConfirm(false);
    sdkReq.setGroupEnroll(twin);
    sdkReq.setCaCertMode(EmbedCertsMode.NONE);

    EnrollOrPollCertsResponse sdkResp = rekey
        ? sdk.reenrollCerts(caName, sdkReq)
        : sdk.enrollCerts(caName, sdkReq);
    GatewayUtil.checkResponse(templates.size(), sdkResp);

    EnrollOrPollCertsResponse.Entry entry = GatewayUtil.getEntry(sdkResp.entries(), certId);
    EnrollOrPollCertsResponse.Entry twinEntry =
        twin ? GatewayUtil.getEntry(sdkResp.entries(), certIdEnc) : null;
    return c509 ? encodeC509EnrollResult(entry, twinEntry, caGenKeyPair)
        : encodeX509EnrollResult(entry, twinEntry, caGenKeyPair);
  }

  private static HttpRespContent encodeX509EnrollResult(
      EnrollOrPollCertsResponse.Entry entry, EnrollOrPollCertsResponse.Entry twinEntry,
      boolean caGenKeyPair) throws IOException {
    if (!(caGenKeyPair || twinEntry != null)) {
      return HttpRespContent.ofOk(CT_pkix_cert, entry.cert());
    }

    try (ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
      if (caGenKeyPair) {
        bo.write(PemEncoder.encode(entry.privateKey(), PemEncoder.PemLabel.PRIVATE_KEY));
      }

      bo.write(PemEncoder.encode(entry.cert(), PemEncoder.PemLabel.CERTIFICATE));

      if (twinEntry != null) {
        bo.write(PemEncoder.encode(twinEntry.privateKey(), PemEncoder.PemLabel.PRIVATE_KEY));
        bo.write(PemEncoder.encode(twinEntry.cert(), PemEncoder.PemLabel.CERTIFICATE));
      }
      bo.flush();

      return HttpRespContent.ofOk(CT_pem_file, bo.toByteArray());
    }
  }

  private static HttpRespContent encodeC509EnrollResult(
      EnrollOrPollCertsResponse.Entry entry, EnrollOrPollCertsResponse.Entry twinEntry,
      boolean caGenKeyPair) throws IOException, HttpRespAuditException {
    C509PrivateKey privateKey = null;
    C509Certificate cert;
    C509PrivateKey twinPrivateKey = null;
    C509Certificate twinCert = null;

    try {
      if (caGenKeyPair) {
        privateKey = C509PrivateKey.fromPrivateKeyInfo(
                PrivateKeyInfo.fromEncoded(entry.privateKey()));
      }

      cert = C509Certificate.parse(entry.cert());

      if (twinEntry != null) {
        twinPrivateKey = C509PrivateKey.fromPrivateKeyInfo(
            PrivateKeyInfo.fromEncoded(twinEntry.privateKey()));
        twinCert = C509Certificate.parse(twinEntry.cert());
      }
    } catch (CodecException ex) {
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          "error parsing result returned by CA: " + ex.getMessage(), INFO, FAILED);
    }

    if (twinEntry != null) {
      try (ByteArrayOutputStream bout = new ByteArrayOutputStream(1024)) {
        if (privateKey != null) {
          bout.write(PemEncoder.encode(
              privateKey.getEncoded(), PemEncoder.PemLabel.C509_PRIVATE_KEY));
        }
        bout.write(PemEncoder.encode(cert.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE));

        bout.write(PemEncoder.encode(
            twinPrivateKey.getEncoded(), PemEncoder.PemLabel.C509_PRIVATE_KEY));
        bout.write(PemEncoder.encode(twinCert.getEncoded(), PemEncoder.PemLabel.C509_CERTIFICATE));

        return HttpRespContent.ofOk(CT_pem_file, bout.toByteArray());
      }
    } else if (privateKey != null) {
      C509PEM keyCert = new C509PEM(privateKey, CoseC509.of(cert));
      return HttpRespContent.ofOk(CT_c509_cose_pem, keyCert.getEncoded());
    } else {
      return HttpRespContent.ofOk(CT_c509_cert, entry.cert());
    }
  }

  private static Instant parseUtcTimeyyyyMMddhhmmss(
      XiHttpRequest request, String param) throws OperationException {
    String str = request.getParameter(param);
    if (str == null) {
      return null;
    }

    try {
      return DateUtil.parseUtcTimeyyyyMMddhhmmss(str);
    } catch (CodecException ex) {
      throw new OperationException(BAD_REQUEST, "invalid " + param + " " + str);
    }
  }

  private HttpRespContent enrollCrossCert(
      String caName, String profile, Requestor requestor, byte[] request,
      XiHttpRequest httpRetriever, AuditEvent event)
      throws HttpRespAuditException, OperationException, IOException, SdkErrorResponseException {
    if (!requestor.isPermitted(Requestor.Permission.ENROLL_CROSS)) {
      throw new OperationException(NOT_PERMITTED, "ENROLL_CROSS is not allowed");
    }

    checkProfile(requestor, caName, profile);

    String ct = httpRetriever.getHeader("Content-Type");
    if (!CT_pem_file.equalsIgnoreCase(ct)) {
      String message = "unsupported media type " + ct;
      throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
          message, INFO, FAILED);
    }

    Instant notBefore = parseUtcTimeyyyyMMddhhmmss(httpRetriever, PARAM_not_before);
    Instant notAfter = parseUtcTimeyyyyMMddhhmmss(httpRetriever, PARAM_not_after);

    String csrPemType = (c509 ? PemEncoder.PemLabel.C509_CERTIFICATE_REQUEST
        : PemEncoder.PemLabel.CERTIFICATE_REQUEST).type();
    String certPemType = (c509 ? PemEncoder.PemLabel.C509_CERTIFICATE
        : PemEncoder.PemLabel.CERTIFICATE).type();

    byte[] csrBytes = null;
    byte[] targetCertBytes = null;

    try (PemReader pemReader = new PemReader(
        new InputStreamReader(new ByteArrayInputStream(request)))) {
      while (true) {
        PemObject pemObject = pemReader.readPemObject();
        if (pemObject == null) {
          break;
        }

        String type = pemObject.getType();
        if (csrPemType.equals(type)) {
          if (csrBytes != null) {
            throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
                "duplicated PEM CSRs", INFO, FAILED);
          }
          csrBytes = pemObject.getContent();
        } else if (certPemType.equals(type)) {
          if (targetCertBytes != null) {
            throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
                "duplicated PEM certificates", INFO, FAILED);
          }
          targetCertBytes = pemObject.getContent();
        } else {
          throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
              "unknown PEM object type " + type, INFO, FAILED);
        }
      }
    }

    if (csrBytes == null) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "PEM CSR is not specified", INFO, FAILED);
    }

    if (targetCertBytes == null) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "PEM CERTIFICATE is not specified", INFO, FAILED);
    }

    CertTemplateParts parts = parseCrossCertRequest(csrBytes, targetCertBytes);
    BigInteger certId = BigInteger.ONE;

    if (notAfter == null || notAfter.isAfter(parts.notAfter)) {
      notAfter = parts.notAfter;
    }

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertReqId(certId);
    template.setCertprofile(profile);
    template.setSubject(new NameType(parts.subject));
    template.setNotBefore(notBefore);
    template.setNotAfter(notAfter);

    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + parts.subject.nameText() + "\"");

    template.setExtensions(parts.extensions);
    template.setSubjectPublicKey(parts.subjectPublicKey);

    EnrollCertsRequest.Entry[] templates = new EnrollCertsRequest.Entry[]{template};

    EnrollCertsRequest sdkReq = new EnrollCertsRequest();
    sdkReq.setEntries(templates);
    sdkReq.setExplicitConfirm(false);
    sdkReq.setGroupEnroll(false);
    sdkReq.setCaCertMode(EmbedCertsMode.NONE);

    EnrollOrPollCertsResponse sdkResp = sdk.enrollCrossCerts(caName, sdkReq);
    GatewayUtil.checkResponse(templates.length, sdkResp);

    EnrollOrPollCertsResponse.Entry entry = GatewayUtil.getEntry(sdkResp.entries(), certId);
    return HttpRespContent.ofOk(ctCert, entry.cert());
  }

  /**
   * Checks the result of the CA for the single certificate of a revoke or unsuspend request.
   */
  private static void checkSingleEntryResponse(String command, SingleCertSerialEntry[] entries)
      throws OperationException {
    if (entries == null || entries.length != 1) {
      throw new OperationException(SYSTEM_FAILURE, command + ": expected exactly one entry "
          + "in CA response, but received " + (entries == null ? 0 : entries.length));
    }

    ErrorEntry error = entries[0].error();
    if (error != null) {
      throw new OperationException(GatewayUtil.toErrorCode(error.code()), error.message());
    }
  }

  private static void checkProfile(Requestor requestor, String caName, String profile)
      throws HttpRespAuditException, OperationException {
    if (StringUtil.isBlank(profile)) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "certificate profile is not specified", INFO, FAILED);
    }
    profile = profile.toLowerCase();

    if (!requestor.isCertprofilePermitted(caName, profile)) {
      throw new OperationException(NOT_PERMITTED, "certprofile " + profile + " is not allowed");
    }
  }

  private void unRevoke(
      String command, String caName, Requestor requestor, XiHttpRequest httpRetriever,
      AuditEvent event)
      throws OperationException, HttpRespAuditException, SdkErrorResponseException {
    boolean revoke = command.equals(CMD_revoke_cert);
    Requestor.Permission permission = revoke
        ? Requestor.Permission.REVOKE_CERT
        : Requestor.Permission.UNSUSPEND_CERT;

    if (!requestor.isPermitted(permission)) {
      throw new OperationException(NOT_PERMITTED, command + " is not allowed");
    }

    // the CA of the URL must be one of the revokeCas of the requestor
    if (caName == null || !requestor.isRevokeCaPermitted(caName)) {
      throw new OperationException(NOT_PERMITTED, command + " at CA " + caName
          + " is not allowed");
    }

    String strCaSha1 = httpRetriever.getParameter(PARAM_ca_sha1);
    if (StringUtil.isBlank(strCaSha1)) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "required parameter " + PARAM_ca_sha1 + " not specified", INFO, FAILED);
    }
    byte[] caSha1;
    try {
      caSha1 = Hex.decode(strCaSha1);
    } catch (RuntimeException ex) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "invalid parameter " + PARAM_ca_sha1, INFO, FAILED);
    }

    // the certificate must be issued by the CA of the URL
    byte[] caCertSha1 = sdk.getHash(HashAlgo.SHA1, caName);
    if (caCertSha1 == null) {
      throw new OperationException(SYSTEM_FAILURE, "could not get the certificate of CA "
          + caName);
    }
    if (!Arrays.equals(caSha1, caCertSha1)) {
      throw new OperationException(NOT_PERMITTED, PARAM_ca_sha1
          + " is not the SHA-1 fingerprint of the certificate of CA " + caName);
    }

    String strSerialNumber = httpRetriever.getParameter(PARAM_serial_number);
    if (StringUtil.isBlank(strSerialNumber)) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          "required parameter " + PARAM_serial_number + " not specified", INFO, FAILED);
    }

    BigInteger serialNumber;
    try {
      serialNumber = StringUtil.toBigInt(strSerialNumber);
    } catch (NumberFormatException ex) {
      throw new OperationException(ErrorCode.BAD_REQUEST, ex.getMessage());
    }

    event.addEventData(CaAuditConstants.NAME_serial, LogUtil.formatCsn(serialNumber));

    if (!revoke) {
      UnsuspendOrRemoveCertsRequest sdkReq = new UnsuspendOrRemoveCertsRequest(
          caSha1, null, null, new BigInteger[]{serialNumber});
      checkSingleEntryResponse(command, sdk.unsuspendCerts(sdkReq).entries());
    } else {
      String strReason = httpRetriever.getParameter(PARAM_reason);
      CrlReason reason;
      try {
        reason = (strReason == null) ? CrlReason.UNSPECIFIED
            : CrlReason.forNameOrText(strReason);
      } catch (IllegalArgumentException ex) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "invalid parameter " + PARAM_reason);
      }

      if (reason == CrlReason.REMOVE_FROM_CRL) {
        throw new OperationException(ErrorCode.BAD_REQUEST,
            "reason " + CrlReason.REMOVE_FROM_CRL.description() + " is not allowed!");
      }
      event.addEventData(CaAuditConstants.NAME_reason, reason);

      // the invalidity time is supported only for X.509
      Instant invalidityTime = c509 ? null
          : parseUtcTimeyyyyMMddhhmmss(httpRetriever, PARAM_invalidity_time);

      RevokeCertsRequest.Entry entry =
          new RevokeCertsRequest.Entry(serialNumber, reason, invalidityTime);

      RevokeCertsRequest sdkReq = new RevokeCertsRequest(caSha1,
          null, null, new RevokeCertsRequest.Entry[]{entry});
      checkSingleEntryResponse(command, sdk.revokeCerts(sdkReq).entries());
    }
  }

  private HttpRespContent getCrl(String caName, XiHttpRequest httpRetriever)
      throws HttpRespAuditException, SdkErrorResponseException {
    String strCrlNumber = httpRetriever.getParameter(PARAM_crl_number);
    Long crlNumber = null;
    if (StringUtil.isNotBlank(strCrlNumber)) {
      try {
        crlNumber = StringUtil.toLong(strCrlNumber);
      } catch (NumberFormatException ex) {
        String message = "invalid crlNumber '" + strCrlNumber + "'";
        LOG.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
      }
    }

    byte[] respBytes = sdk.currentCrl(caName, crlNumber, null, null);
    if (respBytes == null) {
      String message = "could not get CRL";
      LOG.warn(message);
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          message, INFO, FAILED);
    }

    return HttpRespContent.ofOk(c509 ? CT_c509_crl : CT_pkix_crl, respBytes);
  }

}
