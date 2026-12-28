// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.est;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.cms.CertificateChoice;
import org.xipki.asn1.cms.ContentInfo;
import org.xipki.asn1.cms.RevocationInfoChoice;
import org.xipki.asn1.cms.SignedData;
import org.xipki.asn1.cms.SignerInfos;
import org.xipki.asn1.est.AttrOrOID;
import org.xipki.asn1.est.ChangeSubjectName;
import org.xipki.asn1.est.CsrAttrs;
import org.xipki.asn1.est.EstAttribute;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.KemPopHandler;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.*;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.CmsOIDs;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.auth.Requestor;
import org.xipki.pkix.auth.RequestorAuthenticator;
import org.xipki.pkix.auth.TlsHelper;
import org.xipki.pkix.cert.X509Cert;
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
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.misc.RandomUtil;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

/**
 * Est Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class X509EstResponder extends EstResponder {

  private static final byte[] NEWLINE = new byte[]{'\r', '\n'};

  private static final byte[] __NEWLINE = new byte[]{'-', '-', '\r', '\n'};

  private static final String CMD_cacerts = "cacerts";

  private static final String CMD_simpleenroll = "simpleenroll";

  private static final String CMD_simplereenroll = "simplereenroll";

  private static final String CMD_serverkeygen = "serverkeygen";

  /**
   * XiPKI own command. The response returns the CA's capabilities.
   */
  private static final String CMD_ucaps = "ucaps";

  /**
   * XiPKI own command. The response returns the CA's certificate as raw
   * certificate.
   */
  private static final String CMD_ucacert = "ucacert";

  /**
   * XiPKI own command. Same as cacerts, but returns the CA's certificates in
   * a PEM file.
   */
  private static final String CMD_ucacerts = "ucacerts";

  /**
   * XiPKI own command. Returns the meta information of the latest CRL.
   */
  private static final String CMD_ucrlinfo = "ucrlinfo";

  /**
   * XiPKI own command. Returns the raw latest CRL.
   */
  private static final String CMD_ucrl = "ucrl";

  /**
   * XiPKI own command. Same as simpleenroll, but returns the raw certificate.
   */
  private static final String CMD_usimpleenroll = "usimpleenroll";

  /**
   * XiPKI own command. Same as simplereenroll, but returns the raw certificate.
   */
  private static final String CMD_usimplereenroll = "usimplereenroll";

  /**
   * XiPKI own command. Same as serverkeygen, but returns the raw certificate
   * in the certificate part.
   */
  private static final String CMD_userverkeygen = "userverkeygen";

  private static final String CMD_csrattrs = "csrattrs";

  private static final String CMD_fullcmc = "fullcmc";

  /**
   * KEM challenge for the proof of possession of KEM and static DH keys
   * (draft-ietf-ace-coap-est-oscore).
   */
  private static final String CMD_kemc = "kemc";

  private static final String CT_text_plain = "text/plain";

  private static final String CT_pkix_cert = "application/pkix-cert";

  private static final String CT_pkix_crl = "application/pkix-crl";

  private static final String CT_pkcs8 = "application/pkcs8";

  private static final String CT_pkcs10 = "application/pkcs10";

  private static final String CT_csrattrs = "application/csrattrs";

  private static final String CT_pkcs7_mime = "application/pkcs7-mime";

  private static final String CT_multipart_mixed = "multipart/mixed";

  private static final String CT_pkcs7_mime_certyonly = CT_pkcs7_mime + ";smime-type=certs-only";

  private static final String CT_pem_file = "application/x-pem-file";

  private static final Logger LOG = LoggerFactory.getLogger(X509EstResponder.class);

  private final Random random = RandomUtil.random();

  private static final Set<String> knownCommands;

  private static final byte[] ucapsResp;

  static {
    knownCommands = CollectionUtil.asUnmodifiableSet(
        CMD_cacerts, CMD_simpleenroll, CMD_simplereenroll, CMD_serverkeygen,
        CMD_cacerts, CMD_csrattrs, CMD_fullcmc, CMD_ucaps, CMD_ucacerts, CMD_ucacert,
        CMD_ucrlinfo, CMD_ucrl, CMD_usimpleenroll, CMD_usimplereenroll, CMD_userverkeygen,
        CMD_kemc);
    StringBuilder buf = new StringBuilder();
    for (String m : knownCommands) {
      if (!CMD_fullcmc.equals(m)) {
        buf.append(m).append("\n");
      }
    }
    ucapsResp = buf.toString().getBytes(StandardCharsets.US_ASCII);
  }

  private final KemPopHandler kemPop;

  public X509EstResponder(
      SdkClient sdk, SecurityFactory securityFactory,
      RequestorAuthenticator authenticator, PopControl popControl,
      GatewayConf.CaProfilesControl caProfiles, String reverseProxyMode,
      KemPopHandler kemPop) {
    super(sdk, securityFactory, authenticator, popControl, caProfiles, reverseProxyMode);
    this.kemPop = Args.notNull(kemPop, "kemPop");
  }

  private Requestor.PasswordRequestor getRequestor(String user) {
    return authenticator.getPasswordRequestorByUser(Requestor.Protocol.EST, user);
  }

  private Requestor.X509CertRequestor getRequestor(X509Cert cert) {
    return authenticator.getCertRequestor(Requestor.Protocol.EST, cert);
  }

  @Override
  protected boolean isKnownCommand(String command) {
    return knownCommands.contains(command);
  }

  @Override
  protected String httpMethod(String command) {
    return CMD_kemc.equals(command) ? "POST" : null;
  }

  @Override
  protected HttpResponse service(
      String command, String caName, String profile, byte[] request,
      XiHttpRequest httpRequest, AuditEvent event) throws Exception {
    switch (command) {
      case CMD_ucaps:
        return toHttpResponse(HttpRespContent.ofOk(CT_text_plain,false, ucapsResp));
      case CMD_cacerts: {
        byte[][] certsBytes = sdk.cacerts(caName);
        return toHttpResponse(HttpRespContent.ofOk(CT_pkcs7_mime,
            true, buildCertsOnly(certsBytes)));
      }
      case CMD_ucacerts: {
        byte[][] certsBytes = sdk.cacerts(caName);
        return toHttpResponse(HttpRespContent.ofOk(CT_pem_file,
            StringUtil.toUtf8Bytes(X509Util.encodePemCertificates(certsBytes))));
      }
      case CMD_ucacert:
        return toHttpResponse(HttpRespContent.ofOk(CT_pkix_cert, true, sdk.cacert(caName)));
      case CMD_ucrlinfo:
        return toHttpResponse(HttpRespContent.ofOk(CT_text_plain,false,
            sdk.currentCrlInfo(caName)));
      case CMD_ucrl: {
        byte[] crlBytes = sdk.currentCrl(caName);
        if (crlBytes == null) {
          String message = "could not get CRL";
          LOG.warn(message);
          throw new HttpRespAuditException(HttpStatusCode.SC_INTERNAL_SERVER_ERROR,
              message, AuditLevel.INFO, AuditStatus.FAILED);
        }

        return toHttpResponse(HttpRespContent.ofOk(CT_pkix_crl, true, crlBytes));
      }
      case CMD_csrattrs:
        return toHttpResponse(getCsrAttrs(caName, profile));
      case CMD_fullcmc: {
        String message = "unsupported command '" + command + "'";
        LOG.error(message);
        throw new HttpRespAuditException(HttpStatusCode.SC_NOT_FOUND,
            message, AuditLevel.INFO, AuditStatus.FAILED);
      }
    }

    Requestor requestor;
    // Retrieve the user:password
    String hdrValue = httpRequest.getHeader("Authorization");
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
            "invalid Authorization information", AuditLevel.INFO, AuditStatus.FAILED);
      }

      Requestor.PasswordRequestor requestor0 = getRequestor(user);
      requestor = requestor0;

      boolean authorized = requestor0 != null && requestor0.authenticate(password);
      if (!authorized) {
        throw new HttpRespAuditException(HttpStatusCode.SC_UNAUTHORIZED,
            "could not authenticate user " + user, AuditLevel.INFO, AuditStatus.FAILED);
      }
    } else {
      X509Cert clientCert = Optional.ofNullable(
          TlsHelper.getTlsClientCert(httpRequest, reverseProxyMode))
          .orElseThrow(() -> new HttpRespAuditException(
              HttpStatusCode.SC_UNAUTHORIZED, "no client certificate",
              AuditLevel.INFO, AuditStatus.FAILED)).x509();

      requestor = Optional.ofNullable(getRequestor(clientCert)).orElseThrow(
          () -> new OperationException(ErrorCode.NOT_PERMITTED, "no requestor specified"));
    }

    event.addEventData(CaAuditConstants.NAME_requestor, requestor.name());

    if (CMD_kemc.equals(command)) {
      return toHttpResponse(HttpRespContent.ofOk(KemPopHandler.responseContentType(false), true,
          kemPop.challenge(false, httpRequest.getHeader("Content-Type"), request,
              requestor, caName, profile, event)));
    }

    boolean reenroll = CMD_simplereenroll.equals(command)
        || CMD_usimplereenroll.equals(command);
    boolean serverKeyGen = CMD_serverkeygen.equals(command)
        || CMD_userverkeygen.equals(command);
    checkEnrollRequest(httpRequest, CT_pkcs10, requestor, caName, profile, reenroll,
        serverKeyGen);

    X509CertificationRequest csr = GatewayUtil.parseCsrInRequest(request);
    SubjectPublicKeyInfo publicKey = csr.getSubjectPKInfo();
    if (KemPopHandler.isKeyRef(csr)) {
      if (serverKeyGen) {
        throw new OperationException(ErrorCode.BAD_REQUEST, "kemKeyRef is not allowed");
      }
      // the KEM public key of the challenge replaces the key reference
      publicKey = kemPop.verify(csr, requestor, event);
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

  private HttpRespContent enrollCert(
      String command, String caName, String profile, X509CertificationRequest csr,
      SubjectPublicKeyInfo publicKey, AuditEvent event)
      throws OperationException, HttpRespAuditException, IOException,
          SdkErrorResponseException, CodecException {
    boolean caGenKeyPair = CMD_serverkeygen.equals(command) || CMD_userverkeygen.equals(command);

    X500Name subject = csr.getSubject();

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertprofile(profile);
    template.setSubject(new NameType(subject));

    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + X509Util.nameText(subject) + "\"");

    if (!caGenKeyPair) {
      template.subjectPublicKey(publicKey);
    }
    template.extensions(csr.getExtensionRequest());

    EnrollOrPollCertsResponse.Entry entry = enrollCert(caName, template, false);
    if (!caGenKeyPair) {
      if (CMD_usimpleenroll.equals(command)) {
        return HttpRespContent.ofOk(CT_pkix_cert, true, entry.cert());
      } else {
        return HttpRespContent.ofOk(CT_pkcs7_mime_certyonly, true,
            buildCertsOnly(entry.cert()));
      }
    }

    if (CMD_userverkeygen.equals(command)) {
      try (ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
        bo.write(PemEncoder.encode(entry.privateKey(), PemEncoder.PemLabel.PRIVATE_KEY));
        bo.write(PemEncoder.encode(entry.cert(), PemEncoder.PemLabel.CERTIFICATE));
        bo.flush();

        return HttpRespContent.ofOk(CT_pem_file, bo.toByteArray());
      }
    }

    byte[] t = new byte[9]; // length must be multiple of 3
    random.nextBytes(t);
    // base64url: '/' and '=' are only allowed in a quoted boundary parameter
    String boundary = "estBoundary_" + Base64.getUrlNoPaddingEncoder().encodeToString(t);
    byte[] boundaryBytes = StringUtil.toUtf8Bytes("--" + boundary);

    try (ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
      writeLine(bo, "XiPKI EST server");

      // private key
      writeMultipartEntry(bo, boundaryBytes, CT_pkcs8, entry.privateKey());

      // certificate
      byte[] certBytes = buildCertsOnly(entry.cert());
      writeMultipartEntry(bo, boundaryBytes, CT_pkcs7_mime_certyonly, certBytes);

      // finalize the multipart
      bo.write(boundaryBytes);
      bo.write(__NEWLINE);

      bo.flush();

      return HttpRespContent.ofOk(CT_multipart_mixed + ";boundary=" + boundary,
          false, bo.toByteArray());
    }
  } // method enrollCert

  private static void writeMultipartEntry(
      OutputStream os, byte[] boundaryBytes, String ct, byte[] data) throws IOException {
    os.write(boundaryBytes);
    os.write(NEWLINE);
    writeLine(os, "Content-Type: " + ct);
    //writeLine(os, "Content-Transfer-Encoding: base64");
    os.write(NEWLINE);
    os.write(Base64.encodeToByte(data, true));
    os.write(NEWLINE);
  }

  private HttpRespContent reenrollCert(
      String command, String caName, String profile, X509CertificationRequest csr,
      SubjectPublicKeyInfo publicKey, AuditEvent event)
      throws OperationException, HttpRespAuditException, CodecException, SdkErrorResponseException {
    event.addEventData(CaAuditConstants.NAME_certprofile, profile);
    X500Name oldSubject = csr.getSubject();

    EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
    template.setCertprofile(profile);
    template.subjectPublicKey(publicKey);

    // set the oldCertInfo
    Extensions csrExtns = csr.getExtensionRequest();
    Extension extn = (csrExtns == null) ? null
        : csrExtns.getExtension(ExtensionOIDs.subjectAlternativeName);
    byte[] extnValue = (extn == null) ? null : extn.extnValue();

    OldCertInfo oldCertInfo = new OldCertInfo(false,
        new OldCertInfo.BySubject(oldSubject.getEncoded(), extnValue));

    template.setOldCertInfo(oldCertInfo);

    Attribute attr = X509Util.getAttribute(csr, AttributeOIDs.id_cmc_changeSubjectName);
    Extensions requestedExtns = csrExtns;
    X500Name requestedSubject = oldSubject;

    if (attr != null) {
      ChangeSubjectName change = attr.getChangeSubjectName();

      if (change.getSubject() != null) {
        requestedSubject = change.getSubject();
      }

      if (change.getSubjectAlt() != null) {
        // replace the subjectAltNames extension
        List<Extension> v = new LinkedList<>();

        Asn1Oid sanOid = ExtensionOIDs.subjectAlternativeName;
        Extension sanExtn = null;

        // copy the extensions except SAN.
        if (csrExtns != null) {
          sanExtn = csrExtns.getExtension(sanOid);
          Set<Asn1Oid> csrExtnOids = csrExtns.getExtensionIds();
          for (Asn1Oid oid : csrExtnOids) {
            // ignore extension SAN
            if (!sanOid.equals(oid)) {
              v.add(csrExtns.getExtension(oid));
            }
          }
        }

        // set the extension SAN
        boolean critical = sanExtn != null && sanExtn.isCritical();
        v.add(Extension.ofSubjectAlternativeName(critical, change.getSubjectAlt()));

        requestedExtns = new Extensions(v.toArray(new Extension[0]));
      }
    }

    template.setSubject(new NameType(requestedSubject));
    event.addEventData(CaAuditConstants.NAME_req_subject,
        "\"" + X509Util.nameText(requestedSubject) + "\"");

    template.extensions(requestedExtns);

    EnrollOrPollCertsResponse.Entry entry = enrollCert(caName, template, true);
    if (CMD_simplereenroll.equals(command)) {
      return HttpRespContent.ofOk(CT_pkcs7_mime_certyonly, true, buildCertsOnly(entry.cert()));
    } else { // CMD_usimplereenroll
      return HttpRespContent.ofOk(CT_pkix_cert, true, entry.cert());
    }
  } // method reenrollCert

  private HttpRespContent getCsrAttrs(String caName, String profile)
      throws SdkErrorResponseException {
    CertprofileInfoResponse sdkResp = sdk.profileInfo(caName, profile);
    List<AttrOrOID> csrAttrs = new LinkedList<>();

    String[] extnTypes = sdkResp.requiredExtensionTypes();
    if (extnTypes != null && extnTypes.length != 0) {
      // allowed extension IDs.
      List<Asn1Oid> asn1ExtnIds = new LinkedList<>();
      for (String extnType : extnTypes) {
        asn1ExtnIds.add(new Asn1Oid(extnType));
      }

      csrAttrs.add(AttrOrOID.ofAttribute(
          new EstAttribute(AttributeOIDs.pkcs9_at_extensionRequest, new Asn1Set(asn1ExtnIds))));
    }

    KeySpec[] keyTypes = sdkResp.keyTypes();
    if (keyTypes != null) {
      for (KeySpec keyType : keyTypes) {
        Asn1Oid typeOid = keyType.algorithmIdentifier().getAlgorithm();
        if (keyType.isWeierstrassEC()) {
          EcCurveEnum curve = keyType.ecCurve();
          assert curve != null;
          csrAttrs.add(AttrOrOID.ofAttribute(
              new EstAttribute(typeOid, new Asn1Set(curve.oid()))));
        } else {
          csrAttrs.add(AttrOrOID.ofOid(typeOid));
        }
      }
    }

    return HttpRespContent.ofOk(CT_csrattrs, true,
        new CsrAttrs(csrAttrs).getEncoded(Asn1Encoding.DER));
  }
  private static byte[] buildCertsOnly(byte[]... certsBytes) throws CodecException {
    List<CertificateChoice> v = new LinkedList<>();
    for (byte[] certBytes : certsBytes) {
      v.add(CertificateChoice.ofCertificate(X509Certificate.fromEncoded(certBytes)));
    }

    SignedData sd = new SignedData(new AlgorithmIdentifier.Set0(),
        new ContentInfo(CmsOIDs.data, null), new CertificateChoice.Set0(v),
        new RevocationInfoChoice.Set0(), new SignerInfos());

    ContentInfo ci = ContentInfo.build(CmsOIDs.signedData, sd);
    return ci.getEncoded(Asn1Encoding.DER);
  }

  private static void writeLine(OutputStream os, String line) throws IOException {
    os.write(StringUtil.toUtf8Bytes(line));
    os.write(NEWLINE);
  }

}
