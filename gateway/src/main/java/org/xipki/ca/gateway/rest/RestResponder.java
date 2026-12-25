// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.rest;

import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.CertificationRequestInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.OldCertInfo;
import org.xipki.ca.sdk.RevokeCertsRequest;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.ca.sdk.SdkErrorResponseException;
import org.xipki.ca.sdk.UnsuspendOrRemoveCertsRequest;
import org.xipki.ca.sdk.X500NameType;
import org.xipki.security.HashAlgo;
import org.xipki.security.SecurityFactory;
import org.xipki.security.auth.Requestor;
import org.xipki.security.auth.RequestorAuthenticator;
import org.xipki.security.encap.KEMUtil;
import org.xipki.security.exception.ErrorCode;
import org.xipki.security.exception.OperationException;
import org.xipki.security.exception.XiSecurityException;
import org.xipki.security.pkix.CrlReason;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.util.SecretKeyWithAlias;
import org.xipki.security.util.TlsHelper;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Args;
import org.xipki.util.codec.Base64;
import org.xipki.util.codec.Hex;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.http.HttpRespContent;
import org.xipki.util.extra.http.HttpResponse;
import org.xipki.util.extra.http.HttpStatusCode;
import org.xipki.util.extra.http.XiHttpRequest;
import org.xipki.util.extra.misc.CollectionUtil;
import org.xipki.util.extra.misc.DateUtil;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.extra.misc.PemEncoder;
import org.xipki.util.extra.misc.PemEncoder.PemLabel;
import org.xipki.util.extra.type.EmbedCertsMode;
import org.xipki.util.misc.StringUtil;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

import static org.xipki.security.exception.ErrorCode.BAD_CERT_TEMPLATE;
import static org.xipki.security.exception.ErrorCode.BAD_POP;
import static org.xipki.security.exception.ErrorCode.DATABASE_FAILURE;
import static org.xipki.security.exception.ErrorCode.NOT_PERMITTED;
import static org.xipki.security.exception.ErrorCode.SYSTEM_FAILURE;
import static org.xipki.util.extra.audit.AuditLevel.ERROR;
import static org.xipki.util.extra.audit.AuditLevel.INFO;
import static org.xipki.util.extra.audit.AuditStatus.FAILED;

/**
 * Rest Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class RestResponder {

  private static class HttpRespAuditException extends Exception {

    private final int httpStatus;

    private final String auditMessage;

    private final AuditLevel auditLevel;

    private final AuditStatus auditStatus;

    public HttpRespAuditException(int httpStatus, String auditMessage,
                                  AuditLevel auditLevel, AuditStatus auditStatus) {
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

  private static final String CT_pkcs10 = "application/pkcs10";

  private static final String CT_pkix_crl = "application/pkix-crl";

  private static final String CT_pkix_cert = "application/pkix-cert";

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

  private static final String CMD_kem_encapkey = "kem-encapkey";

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

  private final SdkClient sdk;

  private final SecurityFactory securityFactory;

  private final PopControl popControl;

  private final GatewayConf.CaProfilesControl caProfilesControl;

  private final RequestorAuthenticator authenticator;

  private final String reverseProxyMode;

  private static final Set<String> knownCommands;

  static {
    knownCommands = CollectionUtil.asUnmodifiableSet(
        CMD_cacert,             CMD_cacerts,
        CMD_dh_pop_certs,       CMD_revoke_cert,
        CMD_unsuspend_cert,     CMD_enroll_cert,
        CMD_enroll_cross_cert,  CMD_enroll_serverkeygen,
        CMD_enroll_cert_twin,   CMD_enroll_serverkeygen_twin,
        CMD_crl,                CMD_rekey_cert,
        CMD_rekey_serverkeygen, CMD_kem_encapkey);
  }

  public RestResponder(
      SdkClient sdk, SecurityFactory securityFactory,
      RequestorAuthenticator authenticator, PopControl popControl,
      GatewayConf.CaProfilesControl caProfiles, String reverseProxyMode) {
    this.sdk = Args.notNull(sdk, "sdk");
    this.securityFactory = Args.notNull(securityFactory, "securityFactory");
    this.authenticator = Args.notNull(authenticator, "authenticator");
    this.popControl = Args.notNull(popControl, "popControl");
    this.caProfilesControl = Args.notNull(caProfiles, "caProfiles");
    this.reverseProxyMode = reverseProxyMode;
  }

  private Requestor.PasswordRequestor getRequestor(String user) {
    return authenticator.getPasswordRequestorByUser(Requestor.Protocol.REST, user);
  }

  private Requestor.CertRequestor getRequestor(X509Cert cert) {
    return authenticator.getCertRequestor(Requestor.Protocol.REST, cert);
  }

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
          return toHttpResponse(HttpRespContent.ofOk(CT_pkix_cert, sdk.cacert(caName)));
        case CMD_cacerts: {
          byte[][] certsBytes = sdk.cacerts(caName);
          return toHttpResponse(HttpRespContent.ofOk(CT_pem_file,
              StringUtil.toUtf8Bytes(X509Util.encodeCertificates(certsBytes))));
        }
        case CMD_crl:
          return toHttpResponse(getCrl(caName, httpRetriever));
        case CMD_dh_pop_certs: {
          X509Cert[] certs = popControl.dhCertificates();
          return toHttpResponse(HttpRespContent.ofOk(CT_pem_file,
              StringUtil.toUtf8Bytes(X509Util.encodeCertificates(certs))));
        }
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
            userPwd = Base64.decodeFast(b64);
          } catch (IllegalArgumentException ex) {
            throw new HttpRespAuditException(HttpStatusCode.SC_UNAUTHORIZED,
                "invalid Authorization information", INFO, FAILED);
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
                HttpStatusCode.SC_UNAUTHORIZED, "no client certificate", INFO, FAILED));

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
        case CMD_kem_encapkey:
          respContent = generateKemEncapKey(request);
          break;
        default:
          // should not reach here
          throw new IllegalStateException("invalid command '" + command + "'");
      }

      return toHttpResponse(respContent);
    } catch (OperationException ex) {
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

  private HttpResponse toHttpResponse(HttpRespContent respContent) {
    Map<String, String> headers = new HashMap<>();
    headers.put(HEADER_PKISTATUS, PKISTATUS_accepted);

    if (respContent == null) {
      return new HttpResponse(HttpStatusCode.SC_OK, null, headers, null);
    }

    return new HttpResponse(HttpStatusCode.SC_OK, respContent.contentType(),
        headers, respContent.isBase64(), respContent.content());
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

    // the key pair of the encryption certificate in twin is always generated by the CA.
    if ((caGenKeyPair || twin) && !requestor.isPermitted(Requestor.Permission.GEN_KEYPAIR)) {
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
    } else if (rekey && !requestor.isCertprofilePermitted(caName, "all")) {
      // the CA uses the profile of the old certificate, which is unknown here.
      // Only allowed if the requestor is permitted all profiles.
      throw new OperationException(NOT_PERMITTED, "certprofile must be specified");
    }

    String strNotBefore = httpRetriever.getParameter(PARAM_not_before);
    Instant notBefore = (strNotBefore == null) ? null
        :  DateUtil.parseUtcTimeyyyyMMddhhmmss(strNotBefore);

    String strNotAfter = httpRetriever.getParameter(PARAM_not_after);
    Instant notAfter = (strNotAfter == null) ? null
        : DateUtil.parseUtcTimeyyyyMMddhhmmss(strNotAfter);

    X500Name subject = null;
    Extensions extensions;
    SubjectPublicKeyInfo subjectPublicKeyInfo = null;

    String ct = httpRetriever.getHeader("Content-Type");
    if (caGenKeyPair) {
      if (ct.startsWith("text/plain")) {
        Properties props = new Properties();
        try (InputStream is = new ByteArrayInputStream(request)) {
          props.load(is);
        }
        String strSubject = props.getProperty("subject");
        if (strSubject != null) {
          try {
            subject = new X500Name(strSubject);
          } catch (Exception ex) {
            throw new OperationException(BAD_CERT_TEMPLATE, "invalid subject");
          }
        } else {
          if (!rekey) {
            throw new OperationException(BAD_CERT_TEMPLATE, "subject is not specified");
          }
        }

        extensions = null;
      } else if (CT_pkcs10.equalsIgnoreCase(ct)) {
        // The PKCS#10 will only be used for transport of subject and extensions.
        // The associated key will not be used, so the verification of POP is skipped.
        CertificationRequest csr = GatewayUtil.parseCsrInRequest(request);
        CertificationRequestInfo certTemp = csr.getCertificationRequestInfo();
        subject = certTemp.getSubject();
        extensions = X509Util.getExtensions(certTemp);
      } else {
        throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
            "unsupported media type " + ct, INFO, FAILED);
      }
    } else {
      if (!CT_pkcs10.equalsIgnoreCase(ct)) {
        throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
            "unsupported media type " + ct, INFO, FAILED);
      }

      CertificationRequest csr = GatewayUtil.parseCsrInRequest(request);
      if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
        throw new OperationException(BAD_POP);
      }

      CertificationRequestInfo certTemp = csr.getCertificationRequestInfo();

      subject = certTemp.getSubject();
      subjectPublicKeyInfo = certTemp.getSubjectPublicKeyInfo();
      extensions = X509Util.getExtensions(certTemp);
    }

    BigInteger certId = BigInteger.ONE;
    BigInteger certIdEnc = twin ? BigInteger.valueOf(2) : null;

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertReqId(certId);
    template.setCertprofile(profile);

    if (subject != null) {
      // subject may be null only for rekey, then the subject of the old certificate is used.
      template.setSubject(new X500NameType(subject));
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
      event.addEventData(CaAuditConstants.NAME_req_subject,
          "\"" + X509Util.x500NameText(subject) + "\"");
    }

    try {
      template.extensions(extensions);
    } catch (IOException e) {
      String message  ="could not encode extensions";
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
    }

    try {
      template.subjectPublicKey(subjectPublicKeyInfo);
    } catch (IOException e) {
      String message  ="could not encode SubjectPublicKeyInfo";
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
    }

    List<EnrollCertsRequest.Entry> templates = new ArrayList<>(twin ? 2 : 1);
    templates.add(template);

    if (twin) {
      template = new EnrollCertsRequest.Entry();
      template.setCertReqId(certIdEnc);
      template.setCertprofile(profileEnc);
      template.setSubject(new X500NameType(subject));
      template.setNotBefore(notBefore);
      template.setNotAfter(notAfter);

      event.addEventData(CaAuditConstants.NAME_certprofile, profileEnc);
      event.addEventData(CaAuditConstants.NAME_req_subject,
          "\"" + X509Util.x500NameText(subject) + "\"");

      try {
        template.extensions(extensions);
      } catch (IOException e) {
        String message  ="could not encode extensions";
        throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
      }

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
    checkResponse(templates.size(), sdkResp);

    EnrollOrPollCertsResponse.Entry entry = getEntry(sdkResp.entries(), certId);
    if (!(caGenKeyPair || twin)) {
      return HttpRespContent.ofOk(CT_pkix_cert, entry.cert());
    }

    try (ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
      if (caGenKeyPair) {
        bo.write(PemEncoder.encode(entry.privateKey(), PemLabel.PRIVATE_KEY));
      }

      bo.write(PemEncoder.encode(entry.cert(), PemLabel.CERTIFICATE));

      if (twin) {
        entry = getEntry(sdkResp.entries(), certIdEnc);
        bo.write(PemEncoder.encode(entry.privateKey(), PemLabel.PRIVATE_KEY));
        bo.write(PemEncoder.encode(entry.cert(), PemLabel.CERTIFICATE));
      }
      bo.flush();

      return HttpRespContent.ofOk(CT_pem_file, bo.toByteArray());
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

    String strNotBefore = httpRetriever.getParameter(PARAM_not_before);
    Instant notBefore = (strNotBefore == null) ? null
        : DateUtil.parseUtcTimeyyyyMMddhhmmss(strNotBefore);

    String strNotAfter = httpRetriever.getParameter(PARAM_not_after);
    Instant notAfter = (strNotAfter == null) ? null
        : DateUtil.parseUtcTimeyyyyMMddhhmmss(strNotAfter);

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
        if (PemLabel.CERTIFICATE_REQUEST.type().equals(type)) {
          if (csrBytes != null) {
            throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
                "duplicated PEM CSRs", INFO, FAILED);
          }
          csrBytes = pemObject.getContent();
        } else if (PemLabel.CERTIFICATE.type().equals(type)) {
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

    CertificationRequest csr = GatewayUtil.parseCsrInRequest(csrBytes);
    if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
      throw new OperationException(BAD_POP);
    }

    Certificate targetCert = Certificate.getInstance(targetCertBytes);
    try {
      X509Util.assertCsrAndCertMatch(csr, targetCert, true);
    } catch (XiSecurityException ex) {
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST,
          ex.getMessage(), INFO, FAILED);
    }

    SubjectPublicKeyInfo subjectPublicKeyInfo = targetCert.getSubjectPublicKeyInfo();
    Extensions extensions = targetCert.getTBSCertificate().getExtensions();
    X500Name subject = targetCert.getSubject();
    BigInteger certId = BigInteger.ONE;

    Instant targetCertEndDate = targetCert.getEndDate().getDate().toInstant();
    if (notAfter == null || notAfter.isAfter(targetCertEndDate)) {
      notAfter = targetCertEndDate;
    }

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertReqId(certId);
    template.setCertprofile(profile);
    template.setSubject(new X500NameType(subject));
    template.setNotBefore(notBefore);
    template.setNotAfter(notAfter);

    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + X509Util.x500NameText(subject) + "\"");

    try {
      template.extensions(extensions);
    } catch (IOException e) {
      String message  ="could not encode extensions";
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
    }

    try {
      template.subjectPublicKey(subjectPublicKeyInfo);
    } catch (IOException e) {
      String message  ="could not encode SubjectPublicKeyInfo";
      throw new HttpRespAuditException(HttpStatusCode.SC_BAD_REQUEST, message, INFO, FAILED);
    }

    EnrollCertsRequest.Entry[] templates = new EnrollCertsRequest.Entry[]{template};

    EnrollCertsRequest sdkReq = new EnrollCertsRequest();
    sdkReq.setEntries(templates);
    sdkReq.setExplicitConfirm(false);
    sdkReq.setGroupEnroll(false);
    sdkReq.setCaCertMode(EmbedCertsMode.NONE);

    EnrollOrPollCertsResponse sdkResp = sdk.enrollCrossCerts(caName, sdkReq);
    checkResponse(templates.length, sdkResp);

    EnrollOrPollCertsResponse.Entry entry = getEntry(sdkResp.entries(), certId);
    return HttpRespContent.ofOk(CT_pkix_cert, entry.cert());
  }

  private static void checkResponse(int expectedSize, EnrollOrPollCertsResponse resp)
      throws HttpRespAuditException {
    EnrollOrPollCertsResponse.Entry[] entries = resp.entries();
    if (entries != null) {
      for (EnrollOrPollCertsResponse.Entry entry : entries) {
        if (entry.error() != null) {
          throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
              entry.error().toString(), INFO, FAILED);
        }
      }
    }

    int n = entries == null ? 0 : entries.length;
    if (n != expectedSize) {
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          "expected " + expectedSize + " cert, but received " + n, INFO, FAILED);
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

  private static EnrollOrPollCertsResponse.Entry getEntry(
      EnrollOrPollCertsResponse.Entry[] entries, BigInteger certReqId)
      throws HttpRespAuditException {
    for (EnrollOrPollCertsResponse.Entry m : entries) {
      if (certReqId.equals(m.id())) {
        return m;
      }
    }
    throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
        "found no response entry with certReqId " + certReqId, INFO, FAILED);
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
    byte[] caSha1 = Hex.decode(strCaSha1);

    // the certificate must be issued by the CA of the URL
    byte[] caCertSha1 = sdk.getHash(HashAlgo.SHA1, caName);
    if (caCertSha1 == null) {
      throw new OperationException(SYSTEM_FAILURE, "could not get the certificate of CA " + caName);
    }
    if (!Arrays.areEqual(caSha1, caCertSha1)) {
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
      sdk.unsuspendCerts(sdkReq);
    } else {
      String strReason = httpRetriever.getParameter(PARAM_reason);
      CrlReason reason = (strReason == null) ? CrlReason.UNSPECIFIED
          : CrlReason.forNameOrText(strReason);

      if (reason == CrlReason.REMOVE_FROM_CRL) {
        throw new OperationException(ErrorCode.BAD_REQUEST,
            "reason " + CrlReason.REMOVE_FROM_CRL.description() + " is not allowed!");
      }
      event.addEventData(CaAuditConstants.NAME_reason, reason);

      Instant invalidityTime = null;
      String strInvalidityTime = httpRetriever.getParameter(PARAM_invalidity_time);
      if (StringUtil.isNotBlank(strInvalidityTime)) {
        invalidityTime = DateUtil.parseUtcTimeyyyyMMddhhmmss(strInvalidityTime);
      }

      RevokeCertsRequest.Entry entry =
          new RevokeCertsRequest.Entry(serialNumber, reason, invalidityTime);

      RevokeCertsRequest sdkReq = new RevokeCertsRequest(caSha1,
          null, null, new RevokeCertsRequest.Entry[]{entry});
      sdk.revokeCerts(sdkReq);
    }
  }

  private HttpRespContent getCrl(String caName, XiHttpRequest httpRetriever)
      throws HttpRespAuditException, SdkErrorResponseException {
    String strCrlNumber = httpRetriever.getParameter(PARAM_crl_number);
    BigInteger crlNumber = null;
    if (StringUtil.isNotBlank(strCrlNumber)) {
      try {
        crlNumber = StringUtil.toBigInt(strCrlNumber);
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

    return HttpRespContent.ofOk(CT_pkix_crl, respBytes);
  }

  private HttpRespContent generateKemEncapKey(byte[] request)
      throws HttpRespAuditException {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(request);
    SecretKeyWithAlias mk = popControl.defaultKemMasterKey();
    if (mk == null) {
      String message = "could not find master key to generate the KEM encap key";
      LOG.warn(message);
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          message, INFO, FAILED);
    }

    byte[] respBytes;
    try {
      respBytes = KEMUtil.generateKemEncapKey(spki, mk, securityFactory.random4Sign()).getEncoded();
    } catch (Exception e) {
      String message = "error generating KEM encap key";
      LOG.warn(message);
      throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
          message, INFO, FAILED);
    }

    return HttpRespContent.ofOk(CT_octetStream, respBytes);
  }

}
