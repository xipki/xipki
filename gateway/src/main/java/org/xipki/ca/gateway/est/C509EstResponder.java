// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.est;

import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509ChangeSubjectName;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509TBSCertificationRequest;
import org.xipki.c509.csrt.C509AlgorithmList;
import org.xipki.c509.csrt.C509CertificationRequestTemplate;
import org.xipki.c509.csrt.C509ExtensionTemplate;
import org.xipki.c509.csrt.C509ExtensionsTemplate;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.key.C509PEM;
import org.xipki.c509.key.C509PrivateKey;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.*;
import org.xipki.codec.c509.C509ServerKeyGenSubjectPublicKeyInfo;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.auth.RequestorAuthenticator;
import org.xipki.pkix.auth.TlsHelper;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.id.ExtendedId;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.util.C509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.HttpRespAuditException;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.misc.CollectionUtil;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Est Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class C509EstResponder extends EstResponder {

  // commands
  private static final String CMD_caps = "caps";

  private static final String CMD_cacerts = "cacerts";

  // CRL info
  private static final String CMD_crli = "crli";

  private static final String CMD_crl = "crl";

  private static final String CMD_simpleenroll = "simpleenroll";

  private static final String CMD_simplereenroll = "simplereenroll";

  private static final String CMD_serverkeygen = "serverkeygen";

  private static final String CMD_csrattrs = "csrattrs";

  /** KEM challenge of draft-liao-ace-est-c509. */
  private static final String CMD_kemc = "kemc";

  // parameters of the commands crl and crli
  private static final String PARAM_crlnumber = "crlnumber";

  private static final String PARAM_crldp = "crldp";

  // content types
  private static final String CT_caps = "text/plain;charset=utf-8";

  private static final String CT_c509_cert = "application/cose-c509-cert+cbor";

  private static final String CT_cose_c509 = "application/cose-c509+cbor";

  private static final String CT_cose_c509_chain = CT_cose_c509 + ";usage=chain";

  private static final String CT_c509_crl = "application/c509-crl+cbor";

  private static final String CT_c509_crlinfo = "application/c509-crlinfo+cbor";

  private static final String CT_c509_pkcs10 = "application/cose-c509-pkcs10+cbor";

  private static final String CT_c509_crtemplate = "application/cose-c509-crtemplate+cbor";

  private static final String CT_c509_cose_pem = "application/cose-c509-pem+cbor";

  /** Commands which use the method GET. */
  private static final Set<String> getCommands = CollectionUtil.asUnmodifiableSet(
      CMD_caps, CMD_cacerts, CMD_csrattrs, CMD_crli, CMD_crl);

  /** Commands which use the method POST. */
  private static final Set<String> postCommands = CollectionUtil.asUnmodifiableSet(
      CMD_simpleenroll, CMD_simplereenroll, CMD_serverkeygen, CMD_kemc);

  /** The response of caps: one command per line, each line is terminated by CRLF. */
  private static final byte[] capsResp = (String.join("\r\n", CMD_cacerts, CMD_crli, CMD_crl,
      CMD_csrattrs, CMD_simpleenroll, CMD_simplereenroll, CMD_serverkeygen, CMD_kemc) + "\r\n")
      .getBytes(StandardCharsets.US_ASCII);

  private final KemPopHandler kemPop;

  public C509EstResponder(
      SdkClient sdk, SecurityFactory securityFactory,
      RequestorAuthenticator authenticator, PopControl popControl,
      GatewayConf.CaProfilesControl caProfiles, String reverseProxyMode,
      KemPopHandler kemPop) {
    super(sdk, securityFactory, authenticator, popControl, caProfiles, reverseProxyMode);
    this.kemPop = Args.notNull(kemPop, "kemPop");
  }

  private Requestor getRequestor(CertVariant cert) {
    return cert.hasX509()
        ? authenticator.getCertRequestor(Requestor.Protocol.EST, cert.x509())
        : authenticator.getCertRequestor(Requestor.Protocol.EST, cert.c509());
  }

  @Override
  protected boolean isKnownCommand(String command) {
    return getCommands.contains(command) || postCommands.contains(command);
  }

  @Override
  protected String httpMethod(String command) {
    return getCommands.contains(command) ? "GET" : "POST";
  }

  @Override
  protected HttpResponse service(
      String command, String caName, String profile, byte[] request,
      XiHttpRequest httpRequest, AuditEvent event) throws Exception {
    // All commands require a TLS client certificate, so that they are available only via
    // HTTPS. HTTP basic authentication is not supported.
    CertVariant clientCert = Optional.ofNullable(
        TlsHelper.getTlsClientCert(httpRequest, reverseProxyMode))
        .orElseThrow(() -> new HttpRespAuditException(
            HttpStatusCode.SC_UNAUTHORIZED, "no client certificate",
            AuditLevel.INFO, AuditStatus.FAILED));

    Requestor requestor = Optional.ofNullable(getRequestor(clientCert)).orElseThrow(
        () -> new OperationException(ErrorCode.NOT_PERMITTED, "no requestor specified"));

    event.addEventData(CaAuditConstants.NAME_requestor, requestor.name());

    switch (command) {
      case CMD_caps:
        return toHttpResponse(HttpRespContent.ofOk(CT_caps, false, capsResp));
      case CMD_cacerts:
        return toHttpResponse(getCaCerts(caName, httpRequest.getHeader("Accept")));
      case CMD_crli:
        return toHttpResponse(HttpRespContent.ofOk(CT_c509_crlinfo, true,
            sdk.currentCrlInfo(caName, getCrlNumber(httpRequest), null,
                httpRequest.getParameter(PARAM_crldp))));
      case CMD_crl:
        return toHttpResponse(HttpRespContent.ofOk(CT_c509_crl, true,
            sdk.currentCrl(caName, getCrlNumber(httpRequest), null,
                httpRequest.getParameter(PARAM_crldp))));
      case CMD_csrattrs:
        return toHttpResponse(getCertificationRequestTemplate(caName, profile));
      case CMD_kemc:
        return toHttpResponse(HttpRespContent.ofOk(KemPopHandler.responseContentType(true), true,
          kemPop.challenge(true, httpRequest.getHeader("Content-Type"), request,
              requestor, caName, profile, event)));
      default:
    }

    boolean reenroll = CMD_simplereenroll.equals(command);
    checkEnrollRequest(httpRequest, CT_c509_pkcs10, requestor, caName, profile, reenroll,
        CMD_serverkeygen.equals(command));

    C509CertificationRequest csr = GatewayUtil.parseC509CsrInRequest(request);
    C509SubjectPublicKeyInfo publicKey = csr.subjectPublicKey();
    if (KemPopHandler.isKeyRef(csr)) {
      if (CMD_serverkeygen.equals(command)) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "kemKeyRef is not allowed");
      }
      // the KEM public key of the challenge replaces the key reference
      publicKey = kemPop.verify(csr, requestor, event);
    } else if (KemPopHandler.hasKemPopNonce(csr)) {
      throw new OperationException(ErrorCode.BAD_REQUEST,
          "KEM PoP nonce is only allowed with kemKeyRef");
    } else if (!CMD_serverkeygen.equals(command)) {
      if (!GatewayUtil.verifyCsr(csr, securityFactory, popControl)) {
        throw new OperationException(ErrorCode.BAD_POP);
      }
    }

    HttpRespContent respContent = reenroll
        ? reenrollCert(command, caName, profile, csr, publicKey, event)
        : enrollCert(command, caName, profile, csr, publicKey, event);

    return toHttpResponse(respContent);
  } // method service

  /** Returns the parameter crlnumber, or null if it is not present. */
  private static Long getCrlNumber(XiHttpRequest httpRequest) throws OperationException {
    String str = httpRequest.getParameter(PARAM_crlnumber);
    if (str == null) {
      return null;
    }

    // at most 19 digits: Long.MAX_VALUE
    if (str.matches("[0-9]{1,19}")) {
      try {
        return Long.valueOf(str);
      } catch (NumberFormatException ex) {
        // too large, rejected below
      }
    }
    throw new OperationException(ErrorCode.BAD_REQUEST, "invalid crlnumber '" + str + "'");
  }

  private HttpRespContent getCaCerts(String caName, String accept)
      throws SdkErrorResponseException, CodecException, HttpRespAuditException {
    String ct = selectCaCertsType(accept);
    if (ct == null) {
      throw new HttpRespAuditException(HttpStatusCode.SC_NOT_ACCEPTABLE,
          "cacerts: not acceptable '" + accept + "'", AuditLevel.INFO, AuditStatus.FAILED);
    }

    if (CT_c509_cert.equals(ct)) {
      return HttpRespContent.ofOk(ct, true, sdk.cacert(caName));
    }

    // the certificates returned are a sorted chain, so no sort here.
    byte[][] cacerts = sdk.cacerts(caName);
    List<C509Certificate> certList = new ArrayList<>(cacerts.length);
    for (byte[] cacert : cacerts) {
      certList.add(C509Certificate.parse(cacert));
    }
    return HttpRespContent.ofOk(ct, true, new CoseC509(certList).getEncoded());
  }

  /**
   * Selects the content type of the CA certificates.
   * @param accept the header Accept, may be null.
   * @return the supported content type with the highest quality value, the certificate set if
   *         there is no preference, or null if none is acceptable.
   */
  static String selectCaCertsType(String accept) {
    if (StringUtil.isBlank(accept)) {
      return CT_cose_c509;
    }

    String best = null;
    double bestQ = 0;
    for (String range : accept.split(",")) {
      String[] tokens = range.split(";");
      StringBuilder sb = new StringBuilder(tokens[0].trim().toLowerCase(Locale.ROOT));
      double q = 1;
      for (int i = 1; i < tokens.length; i++) {
        String param = tokens[i].replace("\"", "").replace(" ", "").toLowerCase(Locale.ROOT);
        if (param.startsWith("q=")) {
          try {
            q = Double.parseDouble(param.substring(2));
          } catch (NumberFormatException ex) {
            q = 0;
          }
        } else if (!param.isEmpty()) {
          sb.append(';').append(param);
        }
      }

      String type = sb.toString();
      if ("*/*".equals(type) || "application/*".equals(type)) {
        type = CT_cose_c509;
      }

      if (q > bestQ && StringUtil.orEqualsIgnoreCase(type, CT_cose_c509, CT_cose_c509_chain,
          CT_c509_cert)) {
        best = type;
        bestQ = q;
      }
    }

    return best;
  }

  private HttpRespContent enrollCert(
      String command, String caName, String profile, C509CertificationRequest csr,
      C509SubjectPublicKeyInfo publicKey, AuditEvent event)
      throws OperationException, HttpRespAuditException, SdkErrorResponseException, CodecException {
    boolean caGenKeyPair = CMD_serverkeygen.equals(command);

    C509Name subject = csr.subject();

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertprofile(profile);
    template.setSubject(new NameType(subject));

    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + C509Util.nameText(subject) + "\"");

    if (caGenKeyPair) {
      if (csr.subjectPublicKey() instanceof C509ServerKeyGenSubjectPublicKeyInfo) {
        template.setKeypairAlgorithm(
            ((C509ServerKeyGenSubjectPublicKeyInfo) csr.subjectPublicKey()).keyAlgorithm());
      }
    } else {
      template.subjectPublicKey(publicKey);
    }
    template.extensions(csr.requestedExtensions());

    EnrollOrPollCertsResponse.Entry entry = enrollCert(caName, template, false);
    if (caGenKeyPair) {
      C509PrivateKey privateKey = C509PrivateKey.fromPrivateKeyInfo
          (PrivateKeyInfo.fromEncoded(entry.privateKey()));
      C509Certificate cert = C509Certificate.parse(entry.cert());
      C509PEM keyCert = new C509PEM(privateKey, new CoseC509(List.of(cert)));
      return HttpRespContent.ofOk(CT_c509_cose_pem, true, keyCert.getEncoded());
    } else {
      return HttpRespContent.ofOk(CT_c509_cert, true, entry.cert());
    }
  } // method enrollCert

  private HttpRespContent reenrollCert(
      String command, String caName, String profile, C509CertificationRequest csr,
      C509SubjectPublicKeyInfo publicKey, AuditEvent event)
      throws OperationException, HttpRespAuditException, SdkErrorResponseException {
    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    C509Name oldSubject = csr.body().subject();

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertprofile(profile);
    if (publicKey != null) {
      template.subjectPublicKey(publicKey);
    }

    // set the oldCertInfo
    C509Extensions csrExtns = csr.requestedExtensions();
    C509AltName extnValue = (csrExtns == null) ? null : csrExtns.subjectAltName();

    OldCertInfo oldCertInfo = new OldCertInfo(false,
        new OldCertInfo.BySubject(oldSubject.getEncoded(),
            extnValue == null ? null : extnValue.getEncoded()));

    template.setOldCertInfo(oldCertInfo);

    C509Attribute attr = C509Util.getAttribute(csr, ConstAttributeType.changeSubjectName);
    C509Extensions requestedExtns = csrExtns;
    C509Name requestedSubject = oldSubject;

    if (attr != null) {
      C509ChangeSubjectName change = attr.value(C509ChangeSubjectName.class);

      if (change.subject() != null) {
        requestedSubject = change.subject();
      }

      if (change.subjectAlt() != null) {
        // replace the subjectAltNames extension
        List<C509Extension> v = new LinkedList<>();

        long sanOid = ConstExtensionId.subjectAltName;
        C509Extension sanExtn = null;

        // copy the extensions except SAN.
        if (csrExtns != null) {
          sanExtn = csrExtns.get(sanOid);
          long[] csrExtnOids = csrExtns.ids();
          for (long oid : csrExtnOids) {
            // ignore extension SAN
            if (sanOid != oid) {
              v.add(csrExtns.get(oid));
            }
          }
        }

        // set the extension SAN
        boolean critical = sanExtn != null && sanExtn.isCritical();
        v.add(new C509Extension(ConstExtensionId.subjectAltName, critical, change.subjectAlt()));

        requestedExtns = new C509Extensions(v);
      }
    }

    template.setSubject(new NameType(requestedSubject));
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + C509Util.nameText(requestedSubject) + "\"");

    template.extensions(requestedExtns);

    EnrollOrPollCertsResponse.Entry entry = enrollCert(caName, template, true);
    return HttpRespContent.ofOk(CT_c509_cert, true, entry.cert());
  } // method reenrollCert

  /**
   * The C509 integer IDs of the extensions, given as OID or name. Extensions without
   * integer ID cannot be part of a C509 certificate and are ignored.
   */
  private static long[] toLongs(String[] strings) {
    return strings == null ? null : Arrays.stream(strings)
        .map(m -> ExtensionID.ofText(m).id())
        .filter(ExtendedId::hasLongId)
        .mapToLong(ExtendedId::nonNullLongId).toArray();
  }

  private HttpRespContent getCertificationRequestTemplate(String caName, String profile)
      throws SdkErrorResponseException {
    CertprofileInfoResponse sdkResp = sdk.profileInfo(caName, profile);

    int[] requestTypes = new int[] {C509TBSCertificationRequest.TYPE_NATIVE};
    List<C509ExtensionTemplate> list = new ArrayList<>();

    long[] requiredExtIds = toLongs(sdkResp.requiredExtensionTypes());
    if (requiredExtIds != null) {
      for (long extnId : requiredExtIds) {
        list.add(C509ExtensionTemplate.open(extnId, false));
      }
    }

    long[] optionalExtIds = toLongs(sdkResp.optionalExtensionTypes());
    if (optionalExtIds != null) {
      for (long extnId : optionalExtIds) {
        list.add(C509ExtensionTemplate.open(extnId, true));
      }
    }

    C509ExtensionsTemplate extensionsTemplate = null;
    if (!list.isEmpty()) {
      extensionsTemplate = new C509ExtensionsTemplate(list);
    }

    KeySpec[] keySpecs = sdkResp.keyTypes();
    int[] keyTypes = null;
    if (keySpecs != null) {
      keyTypes = new int[keySpecs.length];
      int i = 0;
      for (KeySpec keySpec : keySpecs) {
        if (keySpec.c509AlgId() != null) {
          keyTypes[i++] = keySpec.c509AlgId();
        }
      }

      if (i == 0) {
        keyTypes = null;
      } else if (i < keyTypes.length) {
        keyTypes = Arrays.copyOf(keyTypes, i);
      }
    }

    C509AlgorithmList keyAlgs = keyTypes == null ? null : C509AlgorithmList.keyAlgorithms(keyTypes);

    C509CertificationRequestTemplate template = new C509CertificationRequestTemplate(
        requestTypes, null, null, keyAlgs, extensionsTemplate);
    return HttpRespContent.ofOk(CT_c509_crtemplate, true, template.getEncoded());
  }
}
