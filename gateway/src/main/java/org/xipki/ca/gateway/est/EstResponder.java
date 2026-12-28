// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.est;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayResponder;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.ca.sdk.SdkErrorResponseException;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.auth.RequestorAuthenticator;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.LogUtil;

import java.io.EOFException;
import java.math.BigInteger;
import java.util.Locale;

/**
 * The parts of the EST responders for X.509 and C509 which do not depend on the certificate
 * format: the parsing of the path, the checks of the enrollment requests, the call to the CA and
 * the error handling and auditing.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class EstResponder implements GatewayResponder {

  /** The logger of the subclass. */
  private final Logger log = LoggerFactory.getLogger(getClass());

  protected final String reverseProxyMode;

  protected final SdkClient sdk;

  protected final SecurityFactory securityFactory;

  protected final PopControl popControl;

  protected final RequestorAuthenticator authenticator;

  private final GatewayConf.CaProfilesControl caProfilesControl;

  protected EstResponder(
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

  /**
   * Returns whether the command is known.
   * @param command the command, in lower case.
   * @return whether the command is known.
   */
  protected abstract boolean isKnownCommand(String command);

  /**
   * Returns the HTTP method of the command.
   * @param command the known command.
   * @return the HTTP method, or null if any method is allowed.
   */
  protected abstract String httpMethod(String command);

  /**
   * Processes the known command, called after the path has been parsed and checked.
   * @param command the command, in lower case.
   * @param caName the name of the CA.
   * @param profile the name of the certificate profile.
   * @param request the content of the request.
   * @param httpRequest the HTTP request.
   * @param event the audit event.
   * @return the HTTP response.
   * @throws Exception if an error occurs, handled by {@link #service}.
   */
  protected abstract HttpResponse service(
      String command, String caName, String profile, byte[] request,
      XiHttpRequest httpRequest, AuditEvent event) throws Exception;

  @Override
  public HttpResponse service(
      String path, byte[] request, XiHttpRequest httpRequest, AuditEvent event) {
    AuditLevel auditLevel = AuditLevel.INFO;
    AuditStatus auditStatus = AuditStatus.SUCCESSFUL;
    String auditMessage = null;

    try {
      // the first char is always '/'
      String coreUri = path.substring(1);
      String[] tokens = StringUtil.splitAsArray(coreUri, "/");

      String caName;
      String profile;
      String command;
      if (tokens != null && (tokens.length == 1 || tokens.length == 2)) {
        String alias = tokens.length == 1 ? "default" : tokens[0].trim();
        GatewayConf.CaProfileConf caProfileConf = caProfilesControl.getCaProfile(alias);
        if (caProfileConf == null) {
          String message = "unknown alias " + alias;
          log.warn(message);
          throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
              AuditLevel.INFO, AuditStatus.FAILED);
        }

        caName = caProfileConf.ca();
        profile = caProfileConf.certprofile();
      } else if (tokens != null && tokens.length == 3) {
        caName = tokens[0].toLowerCase(Locale.ROOT);
        profile = tokens[1].toLowerCase(Locale.ROOT);
      } else {
        String message = "invalid path " + path;
        log.error(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
            AuditLevel.ERROR, AuditStatus.FAILED);
      }
      command = tokens[tokens.length - 1].toLowerCase(Locale.ROOT);

      if (StringUtil.isBlank(caName)) {
        String message = "CA is not specified";
        log.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
            AuditLevel.INFO, AuditStatus.FAILED);
      }

      if (StringUtil.isBlank(profile)) {
        String message = "profile is not specified";
        log.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
            AuditLevel.INFO, AuditStatus.FAILED);
      }

      if (StringUtil.isBlank(command)) {
        String message = "command is not specified";
        log.warn(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
            AuditLevel.INFO, AuditStatus.FAILED);
      }

      event.addEventData(CaAuditConstants.NAME_ca, caName);
      event.addEventType(command);

      if (!isKnownCommand(command)) {
        String message = "invalid command '" + command + "'";
        log.error(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND, message,
            AuditLevel.INFO, AuditStatus.FAILED);
      }

      String expectedMethod = httpMethod(command);
      if (expectedMethod != null && !expectedMethod.equalsIgnoreCase(httpRequest.getMethod())) {
        auditStatus = AuditStatus.FAILED;
        auditMessage = "method " + httpRequest.getMethod() + " is not allowed";
        return new HttpResponse(HttpStatusCode.SC_METHOD_NOT_ALLOWED)
            .putHeader("Allow", expectedMethod);
      }

      return service(command, caName, profile, request, httpRequest, event);
    } catch (OperationException | SdkErrorResponseException ex0) {
      OperationException ex = ex0 instanceof OperationException ? (OperationException) ex0
          : GatewayUtil.toOperationException((SdkErrorResponseException) ex0);
      ErrorCode code = ex.errorCode();
      if (log.isWarnEnabled()) {
        String msg = StringUtil.concat("generate certificate, OperationException: code=",
            code.name(), ", message=", ex.errorMessage());
        LogUtil.warn(log, ex, msg);
      }

      int sc;
      switch (code) {
        case ALREADY_ISSUED:
        case BAD_REQUEST:
        case INVALID_EXTENSION:
        case UNKNOWN_CERT_PROFILE:
        case CERT_UNREVOKED:
        case BAD_CERT_TEMPLATE:
        case UNKNOWN_CERT:
        case BAD_POP:
          sc = HttpStatusCode.SC_BAD_REQUEST;
          break;
        case CERT_REVOKED:
          sc = HttpStatusCode.SC_CONFLICT;
          break;
        case NOT_PERMITTED:
        case UNAUTHORIZED:
          sc = HttpStatusCode.SC_UNAUTHORIZED;
          break;
        case SYSTEM_UNAVAILABLE:
          sc = HttpStatusCode.SC_SERVICE_UNAVAILABLE;
          break;
        case PATH_NOT_FOUND:
          sc = HttpStatusCode.SC_NOT_FOUND;
          break;
        case CRL_FAILURE:
        case DATABASE_FAILURE:
        case SYSTEM_FAILURE:
        default:
          sc = HttpStatusCode.SC_INTERNAL_SERVER_ERROR;
          break;
      } // end switch (code)

      event.setStatus(AuditStatus.FAILED);
      event.addEventData(CaAuditConstants.NAME_message, code.name());

      auditMessage = code.name();
      if (code != ErrorCode.DATABASE_FAILURE && code != ErrorCode.SYSTEM_FAILURE) {
        auditMessage += ": " + ex.errorMessage();
      }

      return new HttpResponse(sc);
    } catch (HttpRespAuditException ex) {
      auditStatus = ex.auditStatus();
      auditLevel = ex.auditLevel();
      auditMessage = ex.auditMessage();
      return new HttpResponse(ex.httpStatus());
    } catch (Throwable th) {
      if (th instanceof EOFException) {
        LogUtil.warn(log, th, "connection reset by peer");
      } else {
        log.error("Throwable thrown, this should not happen!", th);
      }
      auditLevel = AuditLevel.ERROR;
      auditStatus = AuditStatus.FAILED;
      auditMessage = "internal error";
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    } finally {
      event.setStatus(auditStatus);
      event.setLevel(auditLevel);
      if (auditMessage != null) {
        event.addEventData(CaAuditConstants.NAME_message, auditMessage);
      }
    }
  } // method service

  /**
   * Checks the content type of an enrollment request and whether the requestor may send it.
   * @param httpRequest the HTTP request.
   * @param contentType the expected content type.
   * @param requestor the requestor.
   * @param caName the name of the CA.
   * @param profile the name of the certificate profile.
   * @param reenroll whether the request re-enrolls a certificate.
   * @param serverKeygen whether the CA generates the key pair.
   * @throws HttpRespAuditException if the content type is not the expected one.
   * @throws OperationException if the requestor is not permitted.
   */
  protected static void checkEnrollRequest(
      XiHttpRequest httpRequest, String contentType, Requestor requestor,
      String caName, String profile, boolean reenroll, boolean serverKeygen)
      throws HttpRespAuditException, OperationException {
    String ct = httpRequest.getHeader("Content-Type");
    if (!contentType.equalsIgnoreCase(ct)) {
      String message = "unsupported media type " + ct;
      throw new HttpRespAuditException(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE,
          message, AuditLevel.INFO, AuditStatus.FAILED);
    }

    Requestor.Permission permission = reenroll
        ? Requestor.Permission.REENROLL_CERT : Requestor.Permission.ENROLL_CERT;
    if (!requestor.isPermitted(permission)) {
      throw new OperationException(ErrorCode.NOT_PERMITTED, permission + " is not allowed");
    }

    if (serverKeygen && !requestor.isPermitted(Requestor.Permission.GEN_KEYPAIR)) {
      throw new OperationException(ErrorCode.NOT_PERMITTED, "GEN_KEYPAIR is not allowed");
    }

    if (!requestor.isCertprofilePermitted(caName, profile)) {
      throw new OperationException(ErrorCode.NOT_PERMITTED,
          "certprofile " + profile + " is not allowed");
    }
  }

  /**
   * Sends one certificate template to the CA.
   * @param caName the name of the CA.
   * @param template the template, its request id is set here.
   * @param reenroll whether to re-enroll a certificate.
   * @return the entry of the response.
   * @throws OperationException if the CA rejected the request.
   * @throws HttpRespAuditException if the response of the CA is invalid.
   * @throws SdkErrorResponseException if the CA returned an error.
   */
  protected EnrollOrPollCertsResponse.Entry enrollCert(
      String caName, EnrollCertsRequest.Entry template, boolean reenroll)
      throws OperationException, SdkErrorResponseException, HttpRespAuditException {
    BigInteger reqId = BigInteger.ONE;
    template.setCertReqId(reqId);

    EnrollCertsRequest sdkReq = new EnrollCertsRequest();
    sdkReq.setEntries(new EnrollCertsRequest.Entry[]{template});
    sdkReq.setExplicitConfirm(false);
    sdkReq.setCaCertMode(EmbedCertsMode.NONE);

    EnrollOrPollCertsResponse sdkResp = reenroll
        ? sdk.reenrollCerts(caName, sdkReq) : sdk.enrollCerts(caName, sdkReq);
    GatewayUtil.checkResponse(1, sdkResp);
    return GatewayUtil.getEntry(sdkResp.entries(), reqId);
  }

  protected static HttpResponse toHttpResponse(HttpRespContent respContent) {
    if (respContent == null) {
      return new HttpResponse(HttpStatusCode.SC_OK);
    }

    HttpResponse resp = new HttpResponse(HttpStatusCode.SC_OK, respContent.contentType(),
              null, respContent.isBase64(), respContent.content());
    resp.setIgnoreBase64CTE(true);
    return resp;
  }

}
