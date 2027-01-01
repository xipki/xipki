// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.servlet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.mgmt.*;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.KeypairGenEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.pkix.auth.TlsHelper;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * CA management servlet.
 *
 * @author Lijun Liao (xipki)
 */
class CaHttpMgmtServlet {

  private static final class MyException extends Exception {

    private final int status;

    public MyException(int status, String message) {
      super(message);
      this.status = status;
    }

    public int status() {
      return status;
    }

  }

  private static final Logger LOG = LoggerFactory.getLogger(CaHttpMgmtServlet.class);

  private static final String CT_RESPONSE = "application/json";

  private final boolean logReqResp;

  private final Set<CertVariant> mgmtCerts;

  private final CaManager caManager;

  private final String reverseProxyMode;

  public CaHttpMgmtServlet(CaManager caManager, String reverseProxyMode,
                           Collection<CertVariant> mgmtCerts, boolean logReqResp) {
    this.caManager = Args.notNull(caManager, "caManager");
    this.reverseProxyMode = reverseProxyMode;
    this.mgmtCerts = new HashSet<>(Args.notEmpty(mgmtCerts, "mgmtCerts"));
    this.logReqResp = logReqResp;
  }

  public void service(XiHttpRequest request, XiHttpResponse response) throws IOException {
    String method = request.getMethod();
    if (!"POST".equalsIgnoreCase(method)) {
      response.setStatus(HttpStatusCode.SC_METHOD_NOT_ALLOWED);
      return;
    }

    byte[] reqBody  = null;
    byte[] respBody = null;
    String path = null;
    try {
      CertVariant clientCert = Optional.ofNullable(
          TlsHelper.getTlsClientCert(request, reverseProxyMode)).orElseThrow(
              () -> new MyException(HttpStatusCode.SC_UNAUTHORIZED,
                  "remote management is not permitted if TLS client certificate is not present"));

      if (!mgmtCerts.contains(clientCert)) {
        throw new MyException(HttpStatusCode.SC_UNAUTHORIZED,
            "remote management is not permitted to the client without valid certificate");
      }

      path = (String) request.getAttribute(HttpConstants.ATTR_XIPKI_PATH);

      if (path == null || path.length() < 2) {
        throw new MyException(HttpStatusCode.SC_NOT_FOUND, "no action is specified");
      }

      String actionStr = path.substring(1);
      MgmtAction action = Optional.ofNullable(MgmtAction.ofName(actionStr))
          .orElseThrow(() -> new MyException(HttpStatusCode.SC_NOT_FOUND,
              "unknown action '" + actionStr + "'"));

      reqBody = IoUtil.readAllBytesAndClose(request.getInputStream());

      JsonMap json;
      try {
        json = (reqBody.length == 0) ? null : JsonParser.parseMap(reqBody, false);
      } catch (Exception e) {
        throw new MyException(HttpStatusCode.SC_BAD_REQUEST, "request is not well-formed json");
      }

      MgmtResponse resp = null;
      switch (action) {
        case addCa: {
          MgmtRequest.AddCa req = MgmtRequest.AddCa.parse(nonNullReq(json));
          caManager.addCa(req.caEntry());
          break;
        }
        case addCaAlias: {
          MgmtRequest.AddCaAlias req = MgmtRequest.AddCaAlias.parse(nonNullReq(json));
          caManager.addCaAlias(req.aliasName(), req.caName());
          break;
        }
        case addCertprofile: {
          MgmtRequest.AddCertprofile req = MgmtRequest.AddCertprofile.parse(nonNullReq(json));
          caManager.addCertprofile(req.certprofileEntry());
          break;
        }
        case addCertprofileToCa: {
          MgmtRequest.AddCertprofileToCa req =
              MgmtRequest.AddCertprofileToCa.parse(nonNullReq(json));
          caManager.addCertprofileToCa(req.profileName(), req.caName());
          break;
        }
        case addPublisher: {
          MgmtRequest.AddPublisher req = MgmtRequest.AddPublisher.parse(nonNullReq(json));
          caManager.addPublisher(req.publisherEntry());
          break;
        }
        case addPublisherToCa: {
          MgmtRequest.AddPublisherToCa req = MgmtRequest.AddPublisherToCa.parse(nonNullReq(json));
          caManager.addPublisherToCa(req.publisherName(), req.caName());
          break;
        }
        case addRequestor: {
          MgmtRequest.AddRequestor req = MgmtRequest.AddRequestor.parse(nonNullReq(json));
          caManager.addRequestor(req.requestorEntry());
          break;
        }
        case addRequestorToCa: {
          MgmtRequest.AddRequestorToCa req = MgmtRequest.AddRequestorToCa.parse(nonNullReq(json));
          caManager.addRequestorToCa(req.requestor(), req.caName());
          break;
        }
        case addSigner: {
          MgmtRequest.AddSigner req = MgmtRequest.AddSigner.parse(nonNullReq(json));
          caManager.addSigner(req.signerEntry());
          break;
        }
        case changeCa: {
          MgmtRequest.ChangeCa req = MgmtRequest.ChangeCa.parse(nonNullReq(json));
          caManager.changeCa(req.changeCaEntry());
          break;
        }
        case changeCertprofile: {
          MgmtRequest.ChangeTypeConfEntity req =
              MgmtRequest.ChangeTypeConfEntity.parse(nonNullReq(json));
          caManager.changeCertprofile(req.name(), req.type(), req.conf());
          break;
        }
        case changePublisher: {
          MgmtRequest.ChangeTypeConfEntity req =
              MgmtRequest.ChangeTypeConfEntity.parse(nonNullReq(json));
          caManager.changePublisher(req.name(), req.type(), req.conf());
          break;
        }
        case changeRequestor: {
          MgmtRequest.ChangeTypeConfEntity req =
              MgmtRequest.ChangeTypeConfEntity.parse(nonNullReq(json));
          caManager.changeRequestor(req.name(), req.type(), req.conf());
          break;
        }
        case changeSigner: {
          MgmtRequest.ChangeSigner req = MgmtRequest.ChangeSigner.parse(nonNullReq(json));
          caManager.changeSigner(req.name(), req.type(), req.conf(), req.base64Cert());
          break;
        }
        case exportConf: {
          MgmtRequest.ExportConf req = MgmtRequest.ExportConf.parse(nonNullReq(json));
          InputStream confStream = caManager.exportConf(req.caNames());
          resp = new MgmtResponse.ByteArray(IoUtil.readAllBytesAndClose(confStream));
          break;
        }
        case generateCertificate: {
          MgmtRequest.GenerateCert req = MgmtRequest.GenerateCert.parse(nonNullReq(json));
          CertVariant cert = caManager.generateCertificate(req.caName(),
              req.profileName(), req.encodedCsr(), req.notBefore(), req.notAfter());
          resp = toByteArray(cert);
          break;
        }
        case generateCrossCertificate: {
          MgmtRequest.GenerateCrossCertificate req =
              MgmtRequest.GenerateCrossCertificate.parse(nonNullReq(json));

          CertVariant cert = caManager.generateCrossCertificate(req.caName(), req.profileName(),
              req.encodedCsr(), req.encodedTargetCert(), req.notBefore(), req.notAfter());
          resp = toByteArray(cert);
          break;
        }
        case generateKeyCert: {
          MgmtRequest.GenerateKeyCert req = MgmtRequest.GenerateKeyCert.parse(nonNullReq(json));
          KeyCertBytesPair keyCertBytesPair = caManager.generateKeyCert(req.caName(),
              req.profileName(), req.subject(), req.notBefore(), req.notAfter());

          resp = new MgmtResponse.KeyCertBytes(keyCertBytesPair.key(), keyCertBytesPair.cert());
          break;
        }
        case generateCrlOnDemand: {
          resp = toByteArray(action,
                    caManager.generateCrlOnDemand(getNameFromRequest(nonNullReq(json))));
          break;
        }
        case generateRootCa: {
          MgmtRequest.GenerateRootCa req = MgmtRequest.GenerateRootCa.parse(nonNullReq(json));

          CertVariant cert = caManager.generateRootCa(req.caEntry(), req.profileName(),
              req.subject(), req.subjectAltNames(), req.serialNumber(),
              req.notBefore(), req.notAfter());
          resp = toByteArray(cert);
          break;
        }
        case getAliasesForCa: {
          resp = new MgmtResponse.StringSet(
                  caManager.getAliasesForCa(getNameFromRequest(nonNullReq(json))));
          break;
        }
        case getCa: {
          String name = getNameFromRequest(nonNullReq(json));
          CaEntry caEntry = Optional.ofNullable(caManager.getCa(name))
              .orElseThrow(() -> new CaMgmtException("Unknown CA " + name));
          resp = new MgmtResponse.GetCa(caEntry);
          break;
        }
        case getCertFormat: {
          resp = new MgmtResponse.StringResponse(caManager.getCertFormat().name());
          break;
        }
        case getCaCerts: {
          String name = getNameFromRequest(nonNullReq(json));
          List<CertVariant> caCerts = Optional.ofNullable(
              caManager.getCaCerts(name)).orElseThrow(
                  () -> new CaMgmtException("Unknown CA " + name));

          resp = new MgmtResponse.StringResponse(CertUtil.encodePemCertificates(
              caCerts.toArray(new CertVariant[0])));
          break;
        }
        case getCaAliasNames: {
          resp = new MgmtResponse.StringSet(caManager.getCaAliasNames());
          break;
        }
        case getCaNameForAlias: {
          String aliasName = getNameFromRequest(nonNullReq(json));
          resp = new MgmtResponse.StringResponse(caManager.getCaNameForAlias(aliasName));
          break;
        }
        case getCaNames: {
          resp = new MgmtResponse.StringSet(caManager.getCaNames());
          break;
        }
        case getCaSystemStatus: {
          resp = new MgmtResponse.GetCaSystemStatus(caManager.getCaSystemStatus());
          break;
        }
        case getCert: {
          MgmtRequest.GetCert req = MgmtRequest.GetCert.parse(nonNullReq(json));

          CertWithRevocationInfo cert;
          if (req.caName() != null) {
            cert = caManager.getCert(req.caName(), req.serialNumber());
          } else {
            NameVariant issuer = NameVariant.parse(
                caManager.getCertFormat(), req.encodedIssuerDn());
            cert = caManager.getCert(issuer, req.serialNumber());
          }

          if (cert != null) {
            resp = new MgmtResponse.GetCert(cert.cert().cert(), cert.revInfo(),
                cert.certprofile());
          } else {
            resp = new MgmtResponse.GetCert(null, null, null);
          }
          break;
        }
        case getCertStatistics: {
          MgmtRequest.GetCertStatistics req = MgmtRequest.GetCertStatistics.parse(json);
          CertStatistics statistics = caManager.getCertStatistics(req.getFrom(), req.getTo(),
              req.isRevokedOnly(), req.getCas(), req.getCertProfiles(), req.getRequestors());
          resp = new MgmtResponse.GetCertStatistics(statistics);
          break;
        }
        case getSimpleCertprofileInfo: {
          String name = getNameFromRequest(nonNullReq(json));
          SimpleProfileInfo result = Optional.ofNullable(caManager.getSimpleCertprofileInfo(name))
              .orElseThrow(() -> new CaMgmtException("Unknown Certprofile " + name));
          resp = new MgmtResponse.GetSimpleCertprofileInfo(result);
          break;
        }
        case getCertprofile: {
          String name = getNameFromRequest(nonNullReq(json));
          CertprofileEntry result = Optional.ofNullable(
              caManager.getCertprofile(name)).orElseThrow(
                  () -> new CaMgmtException("Unknown Certprofile " + name));
          resp = new MgmtResponse.GetCertprofile(result);
          break;
        }
        case getCertprofileNames: {
          resp = new MgmtResponse.StringSet(caManager.getCertprofileNames());
          break;
        }
        case getCertprofilesForCa: {
          Set<CaProfileEntry> list = caManager.getCertprofilesForCa(
              getNameFromRequest(nonNullReq(json)));
          Set<String> strList = new HashSet<>();
          for (CaProfileEntry entry : list) {
            strList.add(entry.getEncoded());
          }
          resp = new MgmtResponse.StringSet(strList);
          break;
        }
        case getCrl: {
          MgmtRequest.GetCrl req = MgmtRequest.GetCrl.parse(nonNullReq(json));
          CrlVariant crl = Optional.ofNullable(caManager.getCrl(req.caName(), req.crlNumber()))
              .orElseThrow(() -> new CaMgmtException("Found no CRL for CA " + req.caName() +
                  " with CRL number 0x" + Long.toString(req.crlNumber(), 16)));
          resp = toByteArray(action, crl);
          break;
        }
        case getCurrentCrl: {
          String caName = getNameFromRequest(nonNullReq(json));
          CrlVariant crl = Optional.ofNullable(caManager.getCurrentCrl(caName))
              .orElseThrow(() -> new CaMgmtException("No current CRL for CA " + caName));
          resp = toByteArray(action, crl);
          break;
        }
        case getFailedCaNames: {
          resp = new MgmtResponse.StringSet(caManager.getFailedCaNames());
          break;
        }
        case getInactiveCaNames: {
          resp = new MgmtResponse.StringSet(caManager.getInactiveCaNames());
          break;
        }
        case getPublisher: {
          String name = getNameFromRequest(nonNullReq(json));
          PublisherEntry result = Optional.ofNullable(caManager.getPublisher(name))
              .orElseThrow(() -> new CaMgmtException("Unknown publisher " + name));
          resp = new MgmtResponse.GetPublisher(result);
          break;
        }
        case getPublisherNames: {
          resp = new MgmtResponse.StringSet(caManager.getPublisherNames());
          break;
        }
        case getPublisherNamesForCa: {
          resp = new MgmtResponse.StringSet(caManager.getPublisherNamesForCa(
              getNameFromRequest(nonNullReq(json))));
          break;
        }
        case getRequestor: {
          String name = getNameFromRequest(nonNullReq(json));
          RequestorEntry result = Optional.ofNullable(caManager.getRequestor(name))
              .orElseThrow(() -> new CaMgmtException("Unknown requestor " + name));
          resp = new MgmtResponse.GetRequestor(result);
          break;
        }
        case getRequestorNames: {
          resp = new MgmtResponse.StringSet(caManager.getRequestorNames());
          break;
        }
        case getRequestorsForCa: {
          resp = new MgmtResponse.GetRequestorsForCa(
              caManager.getRequestorsForCa(getNameFromRequest(nonNullReq(json))));
          break;
        }
        case getSigner: {
          String name = getNameFromRequest(nonNullReq(json));
          SignerEntry result = Optional.ofNullable(caManager.getSigner(name))
              .orElseThrow(() -> new CaMgmtException("Unknown signer " + name));
          resp = new MgmtResponse.GetSigner(result);
          break;
        }
        case getSignerNames: {
          resp = new MgmtResponse.StringSet(caManager.getSignerNames());
          break;
        }
        case getSuccessfulCaNames: {
          resp = new MgmtResponse.StringSet(caManager.getSuccessfulCaNames());
          break;
        }
        case getSupportedCertprofileTypes: {
          resp = new MgmtResponse.StringSet(caManager.getSupportedCertprofileTypes());
          break;
        }
        case getSupportedPublisherTypes: {
          resp = new MgmtResponse.StringSet(caManager.getSupportedPublisherTypes());
          break;
        }
        case getSupportedSignerTypes: {
          resp = new MgmtResponse.StringSet(caManager.getSupportedSignerTypes());
          break;
        }
        case listCertificates: {
          MgmtRequest.ListCertificates req = MgmtRequest.ListCertificates.parse(nonNullReq(json));
          // the pattern is optional: null matches all subjects
          List<CertListInfo> result = caManager.listCertificates(
              req.caName(), req.subjectDnPattern(), req.validFrom(),
              req.validTo(), req.orderBy(), req.numEntries());
          resp = new MgmtResponse.ListCertificates(result);
          break;
        }
        case loadConf: {
          MgmtRequest.LoadConf req = MgmtRequest.LoadConf.parse(nonNullReq(json));
          caManager.loadConf(req.confBytes());
          break;
        }
        case notifyCaChange: {
          caManager.notifyCaChange();
          break;
        }
        case removeCa: {
          caManager.removeCa(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case removeCaAlias: {
          caManager.removeCaAlias(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case removeCertificate: {
          MgmtRequest.RemoveCertificate req = MgmtRequest.RemoveCertificate.parse(nonNullReq(json));
          caManager.removeCertificate(req.caName(), req.serialNumber());
          break;
        }
        case removeCertprofile: {
          caManager.removeCertprofile(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case removeCertprofileFromCa: {
          MgmtRequest.RemoveEntityFromCa req =
              MgmtRequest.RemoveEntityFromCa.parse(nonNullReq(json));
          caManager.removeCertprofileFromCa(req.entityName(), req.caName());
          break;
        }
        case removePublisher: {
          caManager.removePublisher(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case removePublisherFromCa: {
          MgmtRequest.RemoveEntityFromCa req =
              MgmtRequest.RemoveEntityFromCa.parse(nonNullReq(json));
          caManager.removePublisherFromCa(req.entityName(), req.caName());
          break;
        }
        case removeRequestor: {
          caManager.removeRequestor(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case removeRequestorFromCa: {
          MgmtRequest.RemoveEntityFromCa req =
              MgmtRequest.RemoveEntityFromCa.parse(nonNullReq(json));
          caManager.removeRequestorFromCa(req.entityName(), req.caName());
          break;
        }
        case removeSigner: {
          caManager.removeSigner(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case republishCertificates: {
          MgmtRequest.RepublishCertificates req =
              MgmtRequest.RepublishCertificates.parse(nonNullReq(json));
          caManager.republishCertificates(req.caName(), req.publisherNames(), req.numThreads());
          break;
        }
        case restartCa: {
          caManager.restartCa(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case restartCaSystem: {
          caManager.restartCaSystem();
          break;
        }
        case revokeCa: {
          MgmtRequest.RevokeCa req = MgmtRequest.RevokeCa.parse(nonNullReq(json));
          caManager.revokeCa(req.caName(), req.revocationInfo());
          break;
        }
        case revokeCertificate: {
          MgmtRequest.RevokeCertificate req = MgmtRequest.RevokeCertificate.parse(nonNullReq(json));
          caManager.revokeCertificate(req.caName(), req.serialNumber(),
              req.reason(), req.invalidityTime());
          break;
        }
        case getMtcInfo: {
          resp = new MgmtResponse.StringResponse(
              caManager.getMtcInfo(getNameFromRequest(nonNullReq(json))));
          break;
        }
        case checkMtcLog: {
          MgmtRequest.CheckMtcLog req = MgmtRequest.CheckMtcLog.parse(nonNullReq(json));
          resp = new MgmtResponse.StringResponse(
              caManager.checkMtcLog(req.caName(), req.isRepair()));
          break;
        }
        case startNewMtcLog: {
          int logNumber = caManager.startNewMtcLog(getNameFromRequest(nonNullReq(json)));
          resp = new MgmtResponse.StringResponse(Integer.toString(logNumber));
          break;
        }
        case tokenInfoP11: {
          MgmtRequest.TokenInfoP11 req = MgmtRequest.TokenInfoP11.parse(nonNullReq(json));
          String info = caManager.getTokenInfoP11(
              req.moduleName(), req.slotIndex(), req.isVerbose());
          resp = new MgmtResponse.StringResponse(info);
          break;
        }
        case unlockCa: {
          caManager.unlockCa();
          break;
        }
        case unrevokeCa: {
          caManager.unrevokeCa(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case unsuspendCertificate: {
          MgmtRequest.UnsuspendCertificate req =
              MgmtRequest.UnsuspendCertificate.parse(nonNullReq(json));
          caManager.unsuspendCertificate(req.caName(), req.serialNumber());
          break;
        }
        case addDbSchema: {
          MgmtRequest.AddOrChangeDbSchema req =
              MgmtRequest.AddOrChangeDbSchema.parse(nonNullReq(json));
          caManager.addDbSchema(req.name(), req.value());
          break;
        }
        case changeDbSchema: {
          MgmtRequest.AddOrChangeDbSchema req =
              MgmtRequest.AddOrChangeDbSchema.parse(nonNullReq(json));
          caManager.changeDbSchema(req.name(), req.value());
          break;
        }
        case removeDbSchema: {
          caManager.removeDbSchema(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case getDbSchemas: {
          MgmtRequest.GetDbSchemas req = MgmtRequest.GetDbSchemas.parse(json);
          resp = new MgmtResponse.GetDbSchemas(caManager.getDbSchemas(req.withReserved()));
          break;
        }
        case addKeypairGen: {
          MgmtRequest.AddKeypairGen req = MgmtRequest.AddKeypairGen.parse(nonNullReq(json));
          caManager.addKeypairGen(req.entry());
          break;
        }
        case changeKeypairGen: {
          MgmtRequest.ChangeTypeConfEntity req =
              MgmtRequest.ChangeTypeConfEntity.parse(nonNullReq(json));
          caManager.changeKeypairGen(req.name(), req.type(), req.conf());
          break;
        }
        case removeKeypairGen: {
          caManager.removeKeypairGen(getNameFromRequest(nonNullReq(json)));
          break;
        }
        case getKeypairGenNames: {
          resp = new MgmtResponse.StringSet(caManager.getKeypairGenNames());
          break;
        }
        case getKeypairGen: {
          String name = getNameFromRequest(nonNullReq(json));
          KeypairGenEntry result = Optional.ofNullable(caManager.getKeypairGen(name))
              .orElseThrow(() -> new CaMgmtException("Unknown KeypairGen " + name));
          resp = new MgmtResponse.GetKeypairGen(result);
          break;
        }
        default: {
          throw new MyException(HttpStatusCode.SC_NOT_FOUND, "unsupported action " + actionStr);
        }
      }

      respBody = (resp == null) ? new byte[0] : resp.getEncoded();
      new HttpResponse(HttpStatusCode.SC_OK, CT_RESPONSE, null, respBody)
          .fillResponse(response);
    } catch (MyException ex) {
      Map<String, String> headers = Collections.singletonMap(
          HttpConstants.HEADER_XIPKI_ERROR, headerValue(ex.getMessage()));

      new HttpResponse(ex.status(), null, headers, null).fillResponse(response);
    } catch (CaMgmtException | CodecException ex) {
      LOG.error("CaMgmtException", ex);
      Map<String, String> headers = Collections.singletonMap(
          HttpConstants.HEADER_XIPKI_ERROR, headerValue(ex.getMessage()));

      new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR, null, headers, null)
          .fillResponse(response);
    } catch (Throwable th) {
      LOG.error("Throwable thrown, this should not happen!", th);
      new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR).fillResponse(response);
    } finally {
      if (logReqResp && LOG.isDebugEnabled()) {
        String reqBodyStr = reqBody == null ? null : Base64.encodeToString( reqBody, true);
        String respBodyStr = respBody == null ? null : Base64.encodeToString(respBody, true);
        LOG.debug("HTTP CA-MGMT path: {}\nRequest:\n{}\nResponse:\n{}",
            path, reqBodyStr, respBodyStr);
      }
    }
  } // method doPost

  private static JsonMap nonNullReq(JsonMap req) throws MyException {
    if (req == null) {
      throw new MyException(HttpStatusCode.SC_BAD_REQUEST, "request body is empty");
    }
    return req;
  }

  private static MgmtResponse.ByteArray toByteArray(CertVariant cert) {
    if (cert == null) {
      return new MgmtResponse.ByteArray(null);
    }

    byte[] encoded = cert.getEncoded();
    return new MgmtResponse.ByteArray(encoded);
  } // method toByteArray

  private static MgmtResponse.ByteArray toByteArray(MgmtAction action, CrlVariant crl) {
    if (crl == null) {
      return new MgmtResponse.ByteArray(null);
    }

    return new MgmtResponse.ByteArray(crl.getEncoded());
  } // method toByteArray

  /**
   * The specified stream is closed after this method call.
   */
  private static String getNameFromRequest(JsonMap json) throws CodecException {
    return MgmtRequest.Name.parse(json).name();
  } // method getNameFromRequest

  private static final int MAX_HEADER_VALUE_LEN = 1000;

  /**
   * The text as value of an HTTP header: control characters (e.g. the line breaks of database
   * messages) are replaced by spaces, the length is limited.
   */
  static String headerValue(String text) {
    if (text == null) {
      return null;
    }
    int len = Math.min(text.length(), MAX_HEADER_VALUE_LEN);
    StringBuilder sb = new StringBuilder(len);
    for (int i = 0; i < len; i++) {
      char c = text.charAt(i);
      sb.append((c < 0x20 || c == 0x7F) ? ' ' : c);
    }
    return sb.toString();
  }

}
