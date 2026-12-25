// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.cmp;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cmp.*;
import org.bouncycastle.asn1.crmf.AttributeTypeAndValue;
import org.bouncycastle.asn1.crmf.CertId;
import org.bouncycastle.asn1.crmf.CertReqMessages;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertTemplate;
import org.bouncycastle.asn1.crmf.Controls;
import org.bouncycastle.asn1.crmf.OptionalValidity;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.CaNameSigners;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.*;
import org.xipki.security.HashAlgo;
import org.xipki.security.OIDs;
import org.xipki.security.SecurityFactory;
import org.xipki.security.auth.Requestor;
import org.xipki.security.auth.RequestorAuthenticator;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.cmp.CmpUtf8Pairs;
import org.xipki.security.cmp.CmpUtil;
import org.xipki.security.exception.ErrorCode;
import org.xipki.security.exception.OperationException;
import org.xipki.security.pkix.CrlReason;
import org.xipki.security.util.Asn1Util;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Hex;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.exception.InsufficientPermissionException;
import org.xipki.util.extra.misc.DateUtil;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.misc.StringUtil;

import java.io.IOException;
import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.bouncycastle.asn1.cmp.PKIFailureInfo.badCertId;
import static org.bouncycastle.asn1.cmp.PKIFailureInfo.badCertTemplate;
import static org.bouncycastle.asn1.cmp.PKIFailureInfo.badPOP;
import static org.bouncycastle.asn1.cmp.PKIFailureInfo.badRequest;
import static org.bouncycastle.asn1.cmp.PKIFailureInfo.notAuthorized;
import static org.bouncycastle.asn1.cmp.PKIFailureInfo.systemFailure;
import static org.bouncycastle.asn1.cmp.PKIStatus.GRANTED;
import static org.bouncycastle.asn1.cmp.PKIStatus.GRANTED_WITH_MODS;
import static org.bouncycastle.asn1.cmp.PKIStatus.WAITING;
import static org.bouncycastle.asn1.cmp.PKIStatus.granted;
import static org.bouncycastle.asn1.cmp.PKIStatus.rejection;

/**
 * CMP Responder.
 *
 * @author Lijun Liao (xipki)
 */
public class CmpResponder extends BaseCmpResponder {

  private static final Logger LOG = LoggerFactory.getLogger(CmpResponder.class);

  public CmpResponder(
      CmpControl cmpControl, SdkClient sdk, SecurityFactory securityFactory,
      CaNameSigners signers, RequestorAuthenticator authenticator, PopControl popControl)
      throws NoSuchAlgorithmException {
    super(cmpControl, sdk, securityFactory, signers, authenticator, popControl);
  }

  private CertRepMessage processCertReqMessages(
      CmpVersion cmpVersion, String caName, String dfltCertprofileName,
      boolean groupEnroll, PKIMessage request, Requestor requestor,
      ASN1OctetString tid, CertReqMessages cr, AuditEvent event)
      throws InsufficientPermissionException, IOException, SdkErrorResponseException {
    CertReqMsg[] certReqMsgs = cr.toCertReqMsgArray();
    final int n = certReqMsgs.length;

    boolean reenroll = request.getBody().getType() == PKIBody.TYPE_KEY_UPDATE_REQ;
    String[] certprofileNames = CmpUtil.extractCertProfile(request.getHeader().getGeneralInfo());

    int numCertprofileNames = certprofileNames == null ? 0 : certprofileNames.length;

    if (numCertprofileNames == 0) {
      certprofileNames = new String[n];
    } else if (numCertprofileNames < n) {
      certprofileNames = Arrays.copyOf(certprofileNames, n);
    }

    if (certprofileNames.length == n && StringUtil.isNotBlank(dfltCertprofileName)) {
      for (int i = 0; i < n; i++) {
        if (StringUtil.isBlank(certprofileNames[i])) {
          certprofileNames[i] = dfltCertprofileName;
        }
      }
    }

    boolean withNullProfileNames = false;
    for (int i = 0; i < n; i++) {
      if (StringUtil.isBlank(certprofileNames[i])) {
        withNullProfileNames = true;
        break;
      }
    }

    // more cert profile names than allowed
    if (numCertprofileNames > n ||
        // cert profile names specified are not enough
        (!reenroll && withNullProfileNames)) {
      CertResponse[] certResps = new CertResponse[n];
      for (int i = 0; i < n; i++) {
        certResps[i] = new CertResponse(certReqMsgs[i].getCertReq().getCertReqId(),
            generateRejectionStatus(badCertTemplate,
                "number of specified cert profile names is not correct"));
      }

      event.setStatus(AuditStatus.FAILED);
      return new CertRepMessage(null, certResps);
    }

    List<EnrollCertsRequest.Entry> certTemplateDatas = new ArrayList<>(n);

    Map<Integer, CertResponse> failureResps = new HashMap<>();

    // pre-process requests
    for (int i = 0; i < n; i++) {
      CertReqMsg reqMsg = certReqMsgs[i];
      ASN1Integer certReqId = reqMsg.getCertReq().getCertReqId();
      CertificateRequestMessage req = new CertificateRequestMessage(reqMsg);
      CertTemplate certTemp = req.getCertTemplate();

      SubjectPublicKeyInfo publicKey = certTemp.getPublicKey();
      X500Name subject = certTemp.getSubject();

      OptionalValidity validity = certTemp.getValidity();

      Instant notBefore = null;
      Instant notAfter = null;
      if (validity != null) {
        if (validity.getNotBefore() != null) {
          notBefore = Instant.ofEpochMilli(validity.getNotBefore().getDate().getTime());
        }
        if (validity.getNotAfter() != null) {
          notAfter = Instant.ofEpochMilli(validity.getNotAfter().getDate().getTime());
        }
      }

      OldCertInfo oldCertInfo = null;

      if (reenroll) {
        // The regCtl-oldCertID will be ignored by calling
        // req.getControl(OIDs.CMP.regCtrl_oldCertID);
        Controls controls = reqMsg.getCertReq().getControls();
        AttributeTypeAndValue oldCertIdAtv = null;
        if (controls != null) {
          ASN1Sequence seq;
          try {
            seq = ASN1Sequence.getInstance(controls.getEncoded());
          } catch (IOException ex) {
            addErrCertResp(failureResps, i, certReqId, systemFailure,
                "could not parse the controls");
            continue;
          }

          final int seqSize = seq.size();
          for (int j = 0; j < seqSize; j++) {
            AttributeTypeAndValue atv = AttributeTypeAndValue.getInstance(seq.getObjectAt(j));
            if (atv.getType().equals(OIDs.CMP.regCtrl_oldCertID)) {
              oldCertIdAtv = atv;
              break;
            }
          }
        }

        if (oldCertIdAtv == null) {
          addErrCertResp(failureResps, i, certReqId, badCertTemplate,
              "no getCtrl oldCertID is specified");
          continue;
        }

        CertId oldCertId = CertId.getInstance(oldCertIdAtv.getValue());
        if (GeneralName.directoryName != oldCertId.getIssuer().getTagNo()) {
          addErrCertResp(failureResps, i, certReqId, badCertId, "invalid regCtrl oldCertID");
          continue;
        }

        boolean reuseOldPublicKey = publicKey == null;
        oldCertInfo = new OldCertInfo(reuseOldPublicKey, new OldCertInfo.ByIssuerAndSerial(
                new X500NameType(oldCertId.getIssuer().getName().toASN1Primitive().getEncoded()),
                oldCertId.getSerialNumber().getValue()));
      } // end if(reenroll)

      String certprofileName = certprofileNames[i];
      if (StringUtil.isNotBlank(certprofileName)) {
        if (!requestor.isCertprofilePermitted(caName, certprofileName)) {
          addErrCertResp(failureResps, i, certReqId, notAuthorized,
              "certprofile " + certprofileName + " is not allowed");
          continue;
        }
      } else if (!requestor.isCertprofilePermitted(caName, "all")) {
        // reenroll without certprofile: the CA uses the profile of the old certificate,
        // which is unknown here. Only allowed if the requestor is permitted all profiles.
        addErrCertResp(failureResps, i, certReqId, notAuthorized,
            "certprofile must be specified");
        continue;
      }

      if (publicKey != null) {
        if (!req.hasProofOfPossession()) {
          addErrCertResp(failureResps, i, certReqId, badPOP, "no POP");
          continue;
        }

        if (!verifyPop(req, publicKey)) {
          LOG.warn("could not validate POP for request {}", certReqId.getValue());
          addErrCertResp(failureResps, i, certReqId, badPOP, "invalid POP");
          continue;
        }
      } else {
        checkPermission(requestor, Requestor.Permission.GEN_KEYPAIR);
      }

      EnrollCertsRequest.Entry template = new EnrollCertsRequest.Entry();
      template.setNotBefore(notBefore);
      template.setNotAfter(notAfter);
      template.setCertReqId(certReqId.getValue());
      if (StringUtil.isNotBlank(certprofileName)) {
        template.setCertprofile(certprofileName);
      }

      try {
        template.extensions(certTemp.getExtensions());
      } catch (IOException e) {
        LogUtil.warn(LOG, e, "could not encode extensions " + certReqId.getValue());
        addErrCertResp(failureResps, i, certReqId, badCertTemplate, "invalid extensions");
        continue;
      }

      if (publicKey != null) {
        try {
          template.setSubjectPublicKey(publicKey.getEncoded());
        } catch (IOException e) {
          LogUtil.warn(LOG, e, "could not encode extensions " + certReqId.getValue());
          addErrCertResp(failureResps, i, certReqId, badCertTemplate, "invalid public key");
          continue;
        }
      }

      if (subject != null) {
        template.setSubject(new X500NameType(subject));
      }

      if (oldCertInfo != null) {
        template.setOldCertInfo(oldCertInfo);
      }

      certTemplateDatas.add(template);
    } // end for

    if (certTemplateDatas.size() != n) {
      // at least one certRequest cannot be used to enroll certificate
      event.setStatus(AuditStatus.FAILED);

      CertResponse[] certResps = new CertResponse[n];
      for (int i = 0; i < n; i++) {
        certResps[i] = failureResps.get(i);
        if (certResps[i] == null) {
          certResps[i] = new CertResponse(certReqMsgs[i].getCertReq().getCertReqId(),
              generateRejectionStatus(badRequest,
                  "failure in the parallel entries in the same request"));
        }
      }
      return new CertRepMessage(null, certResps);
    }

    boolean cross = request.getBody().getType() == PKIBody.TYPE_CROSS_CERT_REQ;
    return enrollCerts(caName, groupEnroll, reenroll, cross, requestor, cmpVersion, tid,
        certTemplateDatas.toArray(new EnrollCertsRequest.Entry[0]), event);
  } // method processCertReqMessages

  /**
   * handle the PKI body with the choice {@code p10cr}<br/>
   * Since it is not possible to add attribute to the PKCS#10 request (CSR),
   * the certificate profile must be specified in the attribute
   * regInfo-utf8Pairs (1.3.6.1.5.5.7.5.2.1) within PKIHeader.generalInfo
   */
  private PKIBody processP10cr(
      CmpVersion cmpVersion, String caName, String dfltCertprofileName,
      Requestor requestor, ASN1OctetString tid, PKIHeader reqHeader,
      CertificationRequest p10cr, AuditEvent event) throws SdkErrorResponseException {
    // verify the POP first
    CertRepMessage certResp;
    ASN1Integer certReqId = new ASN1Integer(BigInteger.valueOf(-1));

    if (!GatewayUtil.verifyCsr(p10cr, securityFactory, popControl)) {
      LOG.warn("could not validate POP for the pkcs#10 requst");
      certResp = buildErrCertResp(certReqId, badPOP, "invalid POP");
    } else {
      InfoTypeAndValue[] generalInfo = reqHeader.getGeneralInfo();
      CmpUtf8Pairs keyvalues = CmpUtil.extractUtf8Pairs(generalInfo);

      // CertProfile name
      String certprofileName = null;
      String[] list = CmpUtil.extractCertProfile(generalInfo);
      if (list != null && list.length > 0) {
        certprofileName = list[0];
      }

      // NotBefore and NotAfter
      Instant notBefore = null;
      Instant notAfter = null;

      if (keyvalues != null) {
        String str = keyvalues.value(CmpUtf8Pairs.KEY_NOTBEFORE);
        if (str != null) {
          notBefore = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);
        }

        str = keyvalues.value(CmpUtf8Pairs.KEY_NOTAFTER);
        if (str != null) {
          notAfter = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);
        }
      }

      if (certprofileName == null) {
        certprofileName = dfltCertprofileName;
      }

      if (certprofileName == null) {
        LOG.warn("no certprofile is specified");
        certResp = buildErrCertResp(certReqId, badCertTemplate, "badCertTemplate");
      } else {
        certprofileName = certprofileName.toLowerCase();
        if (!requestor.isCertprofilePermitted(caName, certprofileName)) {
          String msg = "certprofile " + certprofileName + " is not allowed";
          certResp = buildErrCertResp(certReqId, notAuthorized, msg);
        } else {
          EnrollCertsRequest.Entry certTemplate = new EnrollCertsRequest.Entry();
          certTemplate.setCertprofile(certprofileName);
          certTemplate.setCertReqId(BigInteger.valueOf(-1));
          certTemplate.setNotBefore(notBefore);
          certTemplate.setNotAfter(notAfter);
          try {
            certTemplate.setP10req(p10cr.getEncoded());
          } catch (IOException e) {
            LogUtil.error(LOG, e);
            return buildErrorMsgPkiBody(rejection, badRequest, "invalid PKCS#10 request");
          }

          try {
            certResp = enrollCerts(caName, false, false, false,
                requestor, cmpVersion, tid, new EnrollCertsRequest.Entry[]{certTemplate}, event);
          } catch (IOException e) {
            LogUtil.error(LOG, e);
            return buildErrorMsgPkiBody(rejection, systemFailure, null);
          }
        }
      }
    }

    if (event.status() == null || event.status() != AuditStatus.FAILED) {
      PKIStatusInfo statusObj = certResp.getResponse()[0].getStatus();
      int status = statusObj.getStatus().intValue();
      if (status != GRANTED && status != GRANTED_WITH_MODS && status != WAITING) {
        event.setStatus(AuditStatus.FAILED);
        PKIFreeText statusStr = statusObj.getStatusString();
        if (statusStr != null) {
          event.addEventData(CaAuditConstants.NAME_message,
              statusStr.getStringAtUTF8(0).getString());
        }
      }
    }

    return new PKIBody(PKIBody.TYPE_CERT_REP, certResp);
  } // method processP10cr

  private CertRepMessage enrollCerts(
      String caName, boolean groupEnroll, boolean reenroll, boolean cross,
      Requestor requestor, CmpVersion cmpVersion, ASN1OctetString tid,
      EnrollCertsRequest.Entry[] templates, AuditEvent event)
      throws IOException, SdkErrorResponseException {
    String hexTid = Hex.encode(tid.getOctets());

    EnrollCertsRequest sdkReq = new EnrollCertsRequest();
    sdkReq.setExplicitConfirm(cmpControl.isConfirmCert());
    sdkReq.setGroupEnroll(groupEnroll);
    sdkReq.setConfirmWaitTimeMs((int) cmpControl.confirmWaitTime().toMillis());
    sdkReq.setCaCertMode(cmpControl.caCertsMode());
    sdkReq.setTransactionId(hexTid);
    sdkReq.setEntries(templates);

    for (EnrollCertsRequest.Entry m : templates) {
      event.addEventData(CaAuditConstants.NAME_certprofile, m.certprofile());
      X500Name subject = null;
      if (m.subject() != null) {
        subject = m.subject().toX500Name();
      } else if (m.p10req() != null) {
        CertificationRequest csr;
        try {
          csr = GatewayUtil.parseCsrInRequest(m.p10req());
        } catch (OperationException e) {
          throw new SdkErrorResponseException(ErrorCode.BAD_REQUEST,
              "error parsing PKCS#10 request");
        }
        subject = csr.getCertificationRequestInfo().getSubject();
      }
      if (subject != null) {
        event.addEventData(CaAuditConstants.NAME_req_subject,
            "\"" + X509Util.x500NameText(subject) + "\"");
      }
    }

    EnrollOrPollCertsResponse resp;
    if (cross) {
      resp = sdk.enrollCrossCerts(caName, sdkReq);
    } else {
      resp = reenroll ? sdk.reenrollCerts(caName, sdkReq) : sdk.enrollCerts(caName, sdkReq);
    }

    EnrollOrPollCertsResponse.Entry[] rentries = resp.entries();
    CertResponse[] certResponses = new CertResponse[rentries.length];
    EphemeralKeyPair ephemeralKeyPair = new EphemeralKeyPair();
    for (int i = 0; i < rentries.length; i++) {
      EnrollOrPollCertsResponse.Entry respEntry = rentries[i];
      ErrorEntry error = respEntry.error();
      if (error != null) {
        certResponses[i] = new CertResponse(new ASN1Integer(respEntry.id()),
            buildPKIStatusInfo(error.code(), error.message()));
      } else {
        certResponses[i] = postProcessCertInfo(
            cmpVersion, new ASN1Integer(respEntry.id()), requestor,
            respEntry.cert(), respEntry.privateKey(), ephemeralKeyPair);
      }
    }

    CMPCertificate[] caPubs = null;
    byte[][] extraCerts = resp.extraCerts();
    if (extraCerts != null && extraCerts.length > 0) {
      caPubs = new CMPCertificate[extraCerts.length];
      for (int i = 0; i < extraCerts.length; i++) {
        caPubs[i] = new CMPCertificate(Certificate.getInstance(extraCerts[i]));
      }
    }

    return new CertRepMessage(caPubs, certResponses);
  }

  private PKIBody unRevokeCertificates(
      String caName, RevReqContent rr, boolean revoke, AuditEvent event)
      throws SdkErrorResponseException {
    RevDetails[] revContent = rr.toRevDetailsArray();
    if (revContent == null || revContent.length == 0) {
      return buildErrorMsgPkiBody(rejection, badRequest, "no entry is specified");
    }

    List<RevokeCertsRequest.Entry> revokeEntries = revoke
        ? new ArrayList<>(revContent.length) : null;
    List<BigInteger> unrevokeEntries = revoke ? null : new ArrayList<>(revContent.length);
    X500Name issuer = null;
    byte[] aki = null;

    for (RevDetails revDetails : revContent) {
      CertTemplate certDetails = revDetails.getCertDetails();
      X500Name tIssuer = certDetails.getIssuer();
      if (tIssuer == null) {
        return buildErrorMsgPkiBody(rejection, badCertTemplate, "issuer is not present");
      }

      if (issuer == null) {
        issuer = tIssuer;
      } else if (!issuer.equals(tIssuer)) {
        return buildErrorMsgPkiBody(rejection, badCertTemplate,
            "not all issuers are of the same");
      }

      if (certDetails.getSerialNumber() == null) {
        return buildErrorMsgPkiBody(rejection, badCertTemplate, "serialNumber is not present");
      }

      BigInteger serialNumber = certDetails.getSerialNumber().getValue();

      /*
      CertTemplate ::= SEQUENCE {
      version      [0] Version               OPTIONAL,
      serialNumber [1] INTEGER               OPTIONAL,
      signingAlg   [2] AlgorithmIdentifier   OPTIONAL, -
      issuer       [3] Name                  OPTIONAL,
      validity     [4] OptionalValidity      OPTIONAL, -
      subject      [5] Name                  OPTIONAL, -
      publicKey    [6] SubjectPublicKeyInfo  OPTIONAL, -
      issuerUID    [7] UniqueIdentifier      OPTIONAL, -
      subjectUID   [8] UniqueIdentifier      OPTIONAL, -
      extensions   [9] Extensions            OPTIONAL }
       */

      ASN1Sequence seq = (ASN1Sequence) certDetails.toASN1Primitive();
      for (int i = 0; i < seq.size(); i++) {
        ASN1TaggedObject tagEle = (ASN1TaggedObject) seq.getObjectAt(i);
        int tagNo = tagEle.getTagNo();
        if (!(tagNo == 0 || tagNo == 1 || tagNo == 3 || tagNo == 9)) {
          return buildErrorMsgPkiBody(rejection, badCertTemplate,
              "only version, issuer and serialNumber in " +
              "RevDetails.certDetails are allowed, but more is specified");
        }
      }

      // authorityKeyIdentifier
      if (certDetails.getExtensions() != null) {
        Extensions exts = certDetails.getExtensions();
        ASN1ObjectIdentifier[] oids = exts.getCriticalExtensionOIDs();
        if (oids != null) {
          for (ASN1ObjectIdentifier oid : oids) {
            if (!OIDs.Extn.authorityKeyIdentifier.equals(oid)) {
              return buildErrorMsgPkiBody(rejection, badCertTemplate,
                  "unknown critical extension " + oid.getId());
            }
          }
        }

        Extension ext = exts.getExtension(OIDs.Extn.authorityKeyIdentifier);
        if (ext != null) {
          AuthorityKeyIdentifier tAki = AuthorityKeyIdentifier.getInstance(ext.getParsedValue());
          if (tAki.getKeyIdentifierOctets() == null) {
            return buildErrorMsgPkiBody(rejection, badCertTemplate, "issuer's AKI not present");
          }

          if (aki == null) {
            aki = tAki.getKeyIdentifierOctets();
          } else if (!Arrays.equals(aki, tAki.getKeyIdentifierOctets())) {
            return buildErrorMsgPkiBody(rejection, badCertTemplate,
                "not all AKIs are of the same");
          }
        }
      }

      if (revoke) {
        Instant invalidityDate = null;
        CrlReason reason = null;

        Extensions crlDetails = revDetails.getCrlEntryDetails();
        if (crlDetails != null) {
          ASN1ObjectIdentifier extId = OIDs.Extn.reasonCode;
          ASN1Encodable extValue = crlDetails.getExtensionParsedValue(extId);
          if (extValue != null) {
            int reasonCode = ASN1Enumerated.getInstance(extValue).getValue().intValue();
            reason = CrlReason.forReasonCode(reasonCode);
          }

          extId = OIDs.Extn.invalidityDate;
          extValue = crlDetails.getExtensionParsedValue(extId);
          if (extValue != null) {
            try {
              invalidityDate = ASN1GeneralizedTime.getInstance(extValue).getDate().toInstant();
            } catch (ParseException ex) {
              return buildErrorMsgPkiBody(rejection, badCertTemplate,
                  "invalid extension InvalidityDate");
            }
          }
        } // end if (crlDetails)

        if (reason == null) {
          reason = CrlReason.UNSPECIFIED;
        }
        event.addEventData(CaAuditConstants.NAME_reason, reason);

        revokeEntries.add(new RevokeCertsRequest.Entry(serialNumber, reason, invalidityDate));
      } else {
        unrevokeEntries.add(serialNumber);
      }
      event.addEventData(CaAuditConstants.NAME_serial, LogUtil.formatCsn(serialNumber));
    }

    // the certificates must be issued by the CA of the URL
    byte[] encodedCaCert = sdk.cacert(caName);
    if (encodedCaCert == null) {
      return buildErrorMsgPkiBody(rejection, systemFailure, "no CA certificate is available");
    }

    X509Cert caCert;
    try {
      caCert = new X509Cert(Certificate.getInstance(encodedCaCert), encodedCaCert);
    } catch (RuntimeException ex) {
      return buildErrorMsgPkiBody(rejection, systemFailure, "invalid CA certificate");
    }

    if (!caCert.subject().equals(issuer)
        || (aki != null && !Arrays.equals(aki, caCert.subjectKeyId()))) {
      event.setStatus(AuditStatus.FAILED);
      event.addEventData(CaAuditConstants.NAME_message, "NOT_PERMITTED");
      return buildErrorMsgPkiBody(rejection, notAuthorized,
          "the certificates are not issued by the CA " + caName);
    }

    // the SHA-1 fingerprint pins the CA: the CA server must not choose another CA with the same
    // subject (and key identifier).
    byte[] caCertSha1 = HashAlgo.SHA1.hash(encodedCaCert);

    SingleCertSerialEntry[] respEntries;

    X500NameType issuerType = new X500NameType(issuer);
    if (revoke) {
      RevokeCertsRequest req = new RevokeCertsRequest(caCertSha1, issuerType, aki,
          revokeEntries.toArray(new RevokeCertsRequest.Entry[0]));
      RevokeCertsResponse resp = sdk.revokeCerts(req);
      respEntries = resp.entries();
    } else {
      UnsuspendOrRemoveCertsRequest req = new UnsuspendOrRemoveCertsRequest(
          caCertSha1, issuerType, aki, unrevokeEntries.toArray(new BigInteger[0]));
      UnSuspendOrRemoveCertsResponse resp = sdk.unsuspendCerts(req);
      respEntries = resp.entries();
    }

    GeneralName caGn = new GeneralName(issuer);
    RevRepContentBuilder repContentBuilder = new RevRepContentBuilder();
    for (SingleCertSerialEntry m : respEntries) {
      ErrorEntry error = m.error();

      PKIStatusInfo status = error == null ? new PKIStatusInfo(granted)
          : buildPKIStatusInfo(error.code(), error.message());

      repContentBuilder.add(status, new CertId(caGn, m.serialNumber()));
    }

    return new PKIBody(PKIBody.TYPE_REVOCATION_REP, repContentBuilder.build());
  } // method unRevokeCertificates

  @Override
  protected PKIBody confirmCertificates(
      String caName, ASN1OctetString transactionId, CertConfirmContent certConf)
      throws SdkErrorResponseException {
    CertStatus[] certStatuses = certConf.toCertStatusArray();

    ConfirmCertsRequest.Entry[] entries = new ConfirmCertsRequest.Entry[certStatuses.length];

    for (int i = 0; i < entries.length; i++) {
      CertStatus certStatus = certStatuses[i];
      PKIStatusInfo statusInfo = certStatus.getStatusInfo();
      boolean accept = true;
      if (statusInfo != null) {
        int status = statusInfo.getStatus().intValue();
        if (GRANTED != status && GRANTED_WITH_MODS != status) {
          accept = false;
        }
      }

      // RFC 9810, section 5.3.18: hashAlg specifies the hash algorithm to compute the
      // certHash, if the signature algorithm of the certificate does not specify one.
      AlgorithmIdentifier hashAlg = certStatus.getHashAlg();
      String hashAlgo = (hashAlg == null) ? null : hashAlg.getAlgorithm().getId();

      entries[i] = new ConfirmCertsRequest.Entry(accept, certStatus.getCertReqId().getValue(),
          Asn1Util.getOctetStringOctets(certStatus.getCertHash()), hashAlgo);
    }

    ConfirmCertsRequest sdkReq =
        new ConfirmCertsRequest(Hex.encode(transactionId.getOctets()), entries);

    sdk.confirmCerts(caName, sdkReq);
    return new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);
  } // method confirmCertificates

  @Override
  protected PKIBody revokePendingCertificates(String caName, ASN1OctetString transactionId)
      throws SdkErrorResponseException {
    sdk.revokePendingCerts(caName, Hex.encode(transactionId.getOctets()));
    return new PKIBody(PKIBody.TYPE_CONFIRM, DERNull.INSTANCE);
  }

  @Override
  protected PKIBody cmpEnrollCert(
      CmpVersion cmpVersion, String caName, String dfltCertprofileName,
      boolean groupEnroll, PKIMessage request, PKIHeaderBuilder respHeader,
      PKIHeader reqHeader, PKIBody reqBody, Requestor requestor, ASN1OctetString tid,
      AuditEvent event) throws InsufficientPermissionException, SdkErrorResponseException {
    if (dfltCertprofileName != null) {
      dfltCertprofileName = dfltCertprofileName.toLowerCase(Locale.ROOT);
    }

    Duration confirmWaitTime = cmpControl.confirmWaitTime();

    PKIBody respBody;

    int type = reqBody.getType();
    try {
      switch (type) {
        case PKIBody.TYPE_INIT_REQ: {
          checkPermission(requestor, Requestor.Permission.ENROLL_CERT);
          CertReqMessages cr = CertReqMessages.getInstance(reqBody.getContent());

          CertRepMessage repMessage = processCertReqMessages(cmpVersion, caName,
              dfltCertprofileName, groupEnroll, request, requestor, tid, cr, event);

          respBody = new PKIBody(PKIBody.TYPE_INIT_REP, repMessage);
          break;
        }
        case PKIBody.TYPE_CERT_REQ: {
          checkPermission(requestor, Requestor.Permission.ENROLL_CERT);
          CertReqMessages cr = CertReqMessages.getInstance(reqBody.getContent());

          CertRepMessage repMessage = processCertReqMessages(cmpVersion, caName,
              dfltCertprofileName, groupEnroll, request, requestor, tid, cr, event);

          respBody = new PKIBody(PKIBody.TYPE_CERT_REP, repMessage);
          break;
        }
        case PKIBody.TYPE_KEY_UPDATE_REQ: {
          checkPermission(requestor, Requestor.Permission.REENROLL_CERT);
          CertReqMessages kur = CertReqMessages.getInstance(reqBody.getContent());

          CertRepMessage repMessage = processCertReqMessages(cmpVersion, caName,
              dfltCertprofileName, groupEnroll, request, requestor, tid, kur, event);

          respBody = new PKIBody(PKIBody.TYPE_KEY_UPDATE_REP, repMessage);
          break;
        }
        case PKIBody.TYPE_P10_CERT_REQ: {
          checkPermission(requestor, Requestor.Permission.ENROLL_CERT);
          respBody = processP10cr(cmpVersion, caName, dfltCertprofileName, requestor,
              tid, reqHeader, GatewayUtil.parseCsrInRequest(reqBody.getContent()), event);
          break;
        }
        case PKIBody.TYPE_CROSS_CERT_REQ: {
          checkPermission(requestor, Requestor.Permission.ENROLL_CROSS);

          CertReqMessages cr = CertReqMessages.getInstance(reqBody.getContent());

          CertRepMessage repMessage = processCertReqMessages(cmpVersion, caName,
              dfltCertprofileName, groupEnroll, request, requestor, tid, cr, event);

          respBody = new PKIBody(PKIBody.TYPE_CROSS_CERT_REP, repMessage);
          break;
        }
        default:
          throw new IllegalStateException("should not reach here");
      } // switch type
    } catch (OperationException | IOException e) {
      LogUtil.error(LOG, e);
      return buildErrorMsgPkiBody(rejection, systemFailure, null);
    }

    // TODO: evaluate the confirm and confirmTime of the response
    InfoTypeAndValue tv;
    if (!cmpControl.isConfirmCert() && CmpUtil.isImplicitConfirm(reqHeader)) {
      tv = CmpUtil.getImplicitConfirmGeneralInfo();
    } else {
      Instant now = Instant.now();
      respHeader.setMessageTime(new ASN1GeneralizedTime(Date.from(now)));
      tv = new InfoTypeAndValue(OIDs.CMP.it_confirmWaitTime,
          new ASN1GeneralizedTime(Date.from((Instant) confirmWaitTime.addTo(now))));
    }

    respHeader.setGeneralInfo(tv);
    return respBody;
  } // method cmpEnrollCert

  @Override
  protected PKIBody cmpUnRevokeCertificates(
      String caName, PKIMessage request, PKIHeaderBuilder respHeader,
      PKIHeader reqHeader, PKIBody reqBody, Requestor requestor, AuditEvent event)
      throws SdkErrorResponseException {
    RevReqContent rr = RevReqContent.getInstance(reqBody.getContent());
    RevDetails[] revContent = rr.toRevDetailsArray();
    if (revContent == null || revContent.length == 0) {
      return buildErrorMsgPkiBody(rejection, badRequest, "no entry is specified");
    }

    Requestor.Permission requiredPermission = null;
    boolean allRevdetailsOfSameType = true;

    for (RevDetails revDetails : revContent) {
      Extensions crlDetails = revDetails.getCrlEntryDetails();
      int reasonCode = CrlReason.UNSPECIFIED.code();
      if (crlDetails != null) {
        ASN1ObjectIdentifier extId = OIDs.Extn.reasonCode;
        ASN1Encodable extValue = crlDetails.getExtensionParsedValue(extId);
        if (extValue != null) {
          reasonCode = ASN1Enumerated.getInstance(extValue).getValue().intValue();
        }
      }

      /*
        unspecified             (0),
        keyCompromise           (1),
        cACompromise            (2),
        affiliationChanged      (3),
        superseded              (4),
        cessationOfOperation    (5),
        certificateHold         (6),
            -- value 7 is not used
        removeFromCRL           (8),
        privilegeWithdrawn      (9),
        aACompromise           (10)
       */
      if (reasonCode < 0 || reasonCode > 10 || reasonCode == 7) {
        return buildErrorMsgPkiBody(rejection, badRequest, "invalid CRLReason " + reasonCode);
      }

      if (reasonCode == CrlReason.REMOVE_FROM_CRL.code()) {
        if (requiredPermission == null) {
          event.addEventType(TYPE_rr_unrevoke);
          requiredPermission = Requestor.Permission.UNSUSPEND_CERT;
        } else if (requiredPermission != Requestor.Permission.UNSUSPEND_CERT) {
          allRevdetailsOfSameType = false;
          break;
        }
      } else {
        if (requiredPermission == null) {
          event.addEventType(TYPE_rr_revoke);
          requiredPermission = Requestor.Permission.REVOKE_CERT;
        } else if (requiredPermission != Requestor.Permission.REVOKE_CERT) {
          allRevdetailsOfSameType = false;
          break;
        }
      }
    } // end for

    if (!allRevdetailsOfSameType) {
      ErrorMsgContent emc = new ErrorMsgContent(
          new PKIStatusInfo(rejection, new PKIFreeText("not all revDetails are of the same type"),
          new PKIFailureInfo(badRequest)));

      return new PKIBody(PKIBody.TYPE_ERROR, emc);
    }

    try {
      checkPermission(requestor, requiredPermission);
    } catch (InsufficientPermissionException ex) {
      event.setStatus(AuditStatus.FAILED);
      event.addEventData(CaAuditConstants.NAME_message, "NOT_PERMITTED");
      return buildErrorMsgPkiBody(rejection, notAuthorized, null);
    }

    // the CA of the URL must be one of the revokeCas of the requestor
    if (!requestor.isRevokeCaPermitted(caName)) {
      event.setStatus(AuditStatus.FAILED);
      event.addEventData(CaAuditConstants.NAME_message, "NOT_PERMITTED");
      return buildErrorMsgPkiBody(rejection, notAuthorized,
          "revocation at CA " + caName + " is not allowed");
    }

    boolean revoke = requiredPermission == Requestor.Permission.REVOKE_CERT;
    return unRevokeCertificates(caName, rr, revoke, event);
  } // method cmpUnRevokeCertificates

}
