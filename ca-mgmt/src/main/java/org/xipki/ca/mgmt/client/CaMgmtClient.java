// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.mgmt.*;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.mgmt.entry.KeypairGenEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.SslContextConf;
import org.xipki.util.http.SslContextConfWrapper;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CA Mgmt Client.
 *
 * @author Lijun Liao (xipki)
 */
public class CaMgmtClient implements CaManager {

  private static final Logger LOG = LoggerFactory.getLogger(CaMgmtClient.class);

  private static final String REQUEST_CT = "application/json";

  private static final String RESPONSE_CT = "application/json";

  private final Map<MgmtAction, URL> actionUrlMap = new HashMap<>(50);

  private SslContextConf sslContextConf;

  private SSLSocketFactory sslSocketFactory;

  private HostnameVerifier hostnameVerifier;

  private boolean initialized;

  private int connectTimeoutMs;

  private int readTimeoutMs;

  private CaMgmtException initException;

  static {
    LOG.info("XiPKI CA Management Client version {}",
        StringUtil.getBundleVersion(CaMgmtClient.class));
  }

  public void init(SslContextConfWrapper sslConf, String serverUrl)
      throws GenerationException, MalformedURLException {
    this.sslContextConf = sslConf == null ? null : sslConf.toSslContextConf();
    if (this.sslContextConf != null) {
      this.sslContextConf.init();
    }

    setServerUrl(serverUrl);
  }

  public synchronized void initIfNotDone() throws CaMgmtException {
    if (initException != null) {
      throw initException;
    }

    if (initialized) {
      return;
    }

    try {
      if (sslContextConf != null) {
        sslSocketFactory = sslContextConf.getSslSocketFactory();
        hostnameVerifier = sslContextConf.getHostnameVerifier();
      }
    } catch (Exception ex) {
      initException = new CaMgmtException(
          "could not initialize CaMgmtClient: " + ex.getMessage(), ex);

      throw initException;
    } finally {
      initialized = true;
    }
  } // method initIfNotDone

  /**
   * Sets the timeouts of each request.
   * @param connectTimeoutMs connect timeout in milliseconds, 0 for no timeout.
   * @param readTimeoutMs read timeout in milliseconds, 0 for no timeout.
   */
  public void setTimeouts(int connectTimeoutMs, int readTimeoutMs) {
    this.connectTimeoutMs = Args.notNegative(connectTimeoutMs, "connectTimeoutMs");
    this.readTimeoutMs = Args.notNegative(readTimeoutMs, "readTimeoutMs");
  }

  public void setServerUrl(String serverUrl) throws MalformedURLException {
    Args.notBlank(serverUrl, "serverUrl");
    if (!serverUrl.endsWith("/") ) {
      serverUrl += "/";
    }

    for (MgmtAction action : MgmtAction.values()) {
      actionUrlMap.put(action, new URL(serverUrl + action));
    }
  }

  @Override
  public CaSystemStatus getCaSystemStatus() throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCaSystemStatus, null);
    try {
      return MgmtResponse.GetCaSystemStatus.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void unlockCa() throws CaMgmtException {
    voidTransmit(MgmtAction.unlockCa, null);
  }

  @Override
  public void notifyCaChange() throws CaMgmtException {
    voidTransmit(MgmtAction.notifyCaChange, null);
  }

  @Override
  public void addDbSchema(String name, String value) throws CaMgmtException {
    voidTransmit(MgmtAction.addDbSchema, new MgmtRequest.AddOrChangeDbSchema(name, value));
  }

  @Override
  public void changeDbSchema(String name, String value) throws CaMgmtException {
    voidTransmit(MgmtAction.changeDbSchema, new MgmtRequest.AddOrChangeDbSchema(name, value));
  }

  @Override
  public void removeDbSchema(String name) throws CaMgmtException {
    removeEntity(MgmtAction.removeDbSchema, name);
  }

  @Override
  public Map<String, String> getDbSchemas(boolean withReserved) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getDbSchemas,
        new MgmtRequest.GetDbSchemas(withReserved));
    try {
      return MgmtResponse.GetDbSchemas.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void republishCertificates(String caName, List<String> publisherNames, int numThreads)
      throws CaMgmtException {
    MgmtRequest.RepublishCertificates req =
        new MgmtRequest.RepublishCertificates(caName, publisherNames, numThreads);
    voidTransmit(MgmtAction.republishCertificates, req);
  }

  @Override
  public void removeCa(String caName) throws CaMgmtException {
    removeEntity(MgmtAction.removeCa, caName);
  }

  @Override
  public void restartCa(String caName) throws CaMgmtException {
    voidTransmit(MgmtAction.restartCa, new MgmtRequest.Name(caName));
  }

  @Override
  public void restartCaSystem() throws CaMgmtException {
    voidTransmit(MgmtAction.restartCaSystem, null);
  }

  @Override
  public void addCaAlias(String aliasName, String caName) throws CaMgmtException {
    voidTransmit(MgmtAction.addCaAlias, new MgmtRequest.AddCaAlias(caName, aliasName));
  }

  @Override
  public void removeCaAlias(String aliasName) throws CaMgmtException {
    removeEntity(MgmtAction.removeCaAlias, aliasName);
  }

  @Override
  public Set<String> getAliasesForCa(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getAliasesForCa, new MgmtRequest.Name(caName));
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public String getMtcInfo(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getMtcInfo, new MgmtRequest.Name(caName));
    try {
      return MgmtResponse.StringResponse.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public String checkMtcLog(String caName, boolean repair) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.checkMtcLog,
        new MgmtRequest.CheckMtcLog(caName, repair));
    try {
      return MgmtResponse.StringResponse.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public int startNewMtcLog(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.startNewMtcLog, new MgmtRequest.Name(caName));
    try {
      return Integer.parseInt(MgmtResponse.StringResponse.parse(respJson).result());
    } catch (CodecException | NumberFormatException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public String getCaNameForAlias(String aliasName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCaNameForAlias, new MgmtRequest.Name(aliasName));
    try {
      return MgmtResponse.StringResponse.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public Set<String> getCaAliasNames() throws CaMgmtException {
    return getNames(MgmtAction.getCaAliasNames);
  }

  @Override
  public Set<String> getCertprofileNames() throws CaMgmtException {
    return getNames(MgmtAction.getCertprofileNames);
  }

  @Override
  public Set<String> getKeypairGenNames() throws CaMgmtException {
    return getNames(MgmtAction.getKeypairGenNames);
  }

  @Override
  public Set<String> getPublisherNames() throws CaMgmtException {
    return getNames(MgmtAction.getPublisherNames);
  }

  @Override
  public Set<String> getRequestorNames() throws CaMgmtException {
    return getNames(MgmtAction.getRequestorNames);
  }

  @Override
  public Set<String> getSignerNames() throws CaMgmtException {
    return getNames(MgmtAction.getSignerNames);
  }

  @Override
  public Set<String> getCaNames() throws CaMgmtException {
    return getNames(MgmtAction.getCaNames);
  }

  @Override
  public Set<String> getSuccessfulCaNames() throws CaMgmtException {
    return getNames(MgmtAction.getSuccessfulCaNames);
  }

  @Override
  public Set<String> getFailedCaNames() throws CaMgmtException {
    return getNames(MgmtAction.getFailedCaNames);
  }

  @Override
  public Set<String> getInactiveCaNames() throws CaMgmtException {
    return getNames(MgmtAction.getInactiveCaNames);
  }

  private Set<String> getNames(MgmtAction action) throws CaMgmtException {
    JsonMap respJson = transmitJson(action, null);
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void addCa(CaEntry caEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.addCa, new MgmtRequest.AddCa(caEntry));
  }

  @Override
  public List<CertVariant> getCaCerts(String caName) throws CaMgmtException {
    MgmtRequest.Name req = new MgmtRequest.Name(caName);
    JsonMap respJson = transmitJson(MgmtAction.getCaCerts, req);
    try {
      String str = MgmtResponse.StringResponse.parse(respJson).result();
      return CertUtil.parseCerts(str.getBytes(StandardCharsets.UTF_8));
    } catch (CodecException | CertificateException ex) {
      throw new CaMgmtException(ex);
    }
  }

  @Override
  public CaEntry getCa(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCa, new MgmtRequest.Name(caName));
    try {
      return MgmtResponse.GetCa.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertFormat getCertFormat() throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCertFormat, null);
    try {
      String str = MgmtResponse.StringResponse.parse(respJson).result();
      return CertFormat.valueOf(str.toUpperCase(Locale.ROOT).replace(".", ""));
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void changeCa(ChangeCaEntry changeCaEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.changeCa, new MgmtRequest.ChangeCa(changeCaEntry));
  }

  @Override
  public void removeCertprofileFromCa(String profileName, String caName)
      throws CaMgmtException {
    voidTransmit(MgmtAction.removeCertprofileFromCa,
        new MgmtRequest.RemoveEntityFromCa(caName, profileName));
  }

  @Override
  public void addCertprofileToCa(String profileNameAndAliases, String caName)
      throws CaMgmtException {
    voidTransmit(MgmtAction.addCertprofileToCa,
        new MgmtRequest.AddCertprofileToCa(caName, profileNameAndAliases));
  }

  @Override
  public void removePublisherFromCa(String publisherName, String caName) throws CaMgmtException {
    MgmtRequest.RemoveEntityFromCa req = new MgmtRequest.RemoveEntityFromCa(caName, publisherName);
    voidTransmit(MgmtAction.removePublisherFromCa, req);
  }

  @Override
  public void addPublisherToCa(String publisherName, String caName) throws CaMgmtException {
    voidTransmit(MgmtAction.addPublisherToCa,
        new MgmtRequest.AddPublisherToCa(caName, publisherName));
  }

  @Override
  public Set<CaProfileEntry> getCertprofilesForCa(String caName) throws CaMgmtException {
    MgmtRequest.Name req = new MgmtRequest.Name(caName);
    JsonMap respJson = transmitJson(MgmtAction.getCertprofilesForCa, req);

    Set<String> list;
    try {
      list = MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }

    if (list == null) {
      return Collections.emptySet();
    }

    Set<CaProfileEntry> ret = new HashSet<>();
    for (String m : list) {
      ret.add(CaProfileEntry.decode(m));
    }
    return ret;
  }

  @Override
  public Set<CaHasRequestorEntry> getRequestorsForCa(String caName) throws CaMgmtException {
    MgmtRequest.Name req = new MgmtRequest.Name(caName);
    JsonMap respJson = transmitJson(MgmtAction.getRequestorsForCa, req);
    try {
      return MgmtResponse.GetRequestorsForCa.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public RequestorEntry getRequestor(String name) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getRequestor, new MgmtRequest.Name(name));
    try {
      return MgmtResponse.GetRequestor.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void addRequestor(RequestorEntry requestorEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.addRequestor, new MgmtRequest.AddRequestor(requestorEntry));
  }

  @Override
  public void removeRequestor(String requestorName) throws CaMgmtException {
    removeEntity(MgmtAction.removeRequestor, requestorName);
  }

  @Override
  public void changeRequestor(String name, String type, String conf) throws CaMgmtException {
    voidTransmit(MgmtAction.changeRequestor,
        new MgmtRequest.ChangeTypeConfEntity(name, type, conf));
  }

  @Override
  public void removeRequestorFromCa(String requestorName, String caName) throws CaMgmtException {
    voidTransmit(MgmtAction.removeRequestorFromCa,
        new MgmtRequest.RemoveEntityFromCa(caName, requestorName));
  }

  @Override
  public void addRequestorToCa(CaHasRequestorEntry requestor, String caName)
      throws CaMgmtException {
    voidTransmit(MgmtAction.addRequestorToCa, new MgmtRequest.AddRequestorToCa(caName, requestor));
  }

  @Override
  public KeypairGenEntry getKeypairGen(String name) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getKeypairGen, new MgmtRequest.Name(name));
    try {
      return MgmtResponse.GetKeypairGen.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void removeKeypairGen(String name) throws CaMgmtException {
    removeEntity(MgmtAction.removeKeypairGen, name);
  }

  @Override
  public void changeKeypairGen(String name, String type, String conf) throws CaMgmtException {
    voidTransmit(MgmtAction.changeKeypairGen,
        new MgmtRequest.ChangeTypeConfEntity(name, type, conf));
  }

  @Override
  public void addKeypairGen(KeypairGenEntry keypairGenEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.addKeypairGen, new MgmtRequest.AddKeypairGen(keypairGenEntry));
  }

  @Override
  public SimpleProfileInfo getSimpleCertprofileInfo(String profileName) throws CaMgmtException {
    MgmtRequest.Name req = new MgmtRequest.Name(profileName);
    JsonMap respJson = transmitJson(MgmtAction.getSimpleCertprofileInfo, req);
    try {
      return MgmtResponse.GetSimpleCertprofileInfo.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertprofileEntry getCertprofile(String profileName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCertprofile, new MgmtRequest.Name(profileName));
    try {
      return MgmtResponse.GetCertprofile.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void removeCertprofile(String profileName) throws CaMgmtException {
    removeEntity(MgmtAction.removeCertprofile, profileName);
  }

  @Override
  public void changeCertprofile(String name, String type, String conf) throws CaMgmtException {
    voidTransmit(MgmtAction.changeCertprofile,
        new MgmtRequest.ChangeTypeConfEntity(name, type, conf));
  }

  @Override
  public void addCertprofile(CertprofileEntry certprofileEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.addCertprofile, new MgmtRequest.AddCertprofile(certprofileEntry));
  }

  @Override
  public void addSigner(SignerEntry signerEntry) throws CaMgmtException {
    voidTransmit(MgmtAction.addSigner, new MgmtRequest.AddSigner(signerEntry));
  }

  @Override
  public void removeSigner(String name) throws CaMgmtException {
    removeEntity(MgmtAction.removeSigner, name);
  }

  @Override
  public SignerEntry getSigner(String name) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getSigner, new MgmtRequest.Name(name));
    try {
      return MgmtResponse.GetSigner.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void changeSigner(String name, String type, String conf, String base64Cert)
      throws CaMgmtException {
    MgmtRequest.ChangeSigner req = new MgmtRequest.ChangeSigner(name);
    req.setType(type);
    req.setConf(conf);
    req.setBase64Cert(base64Cert);
    voidTransmit(MgmtAction.changeSigner, req);
  }

  @Override
  public void addPublisher(PublisherEntry entry) throws CaMgmtException {
    MgmtRequest.AddPublisher req = new MgmtRequest.AddPublisher(entry);
    voidTransmit(MgmtAction.addPublisher, req);
  }

  @Override
  public Set<String> getPublisherNamesForCa(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getPublisherNamesForCa,
                          new MgmtRequest.Name(caName));
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public PublisherEntry getPublisher(String publisherName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getPublisher, new MgmtRequest.Name(publisherName));
    try {
      return MgmtResponse.GetPublisher.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void removePublisher(String publisherName) throws CaMgmtException {
    removeEntity(MgmtAction.removePublisher, publisherName);
  }

  @Override
  public void changePublisher(String name, String type, String conf) throws CaMgmtException {
    MgmtRequest.ChangeTypeConfEntity req = new MgmtRequest.ChangeTypeConfEntity(name, type, conf);
    voidTransmit(MgmtAction.changePublisher, req);
  }

  @Override
  public void revokeCa(String caName, CertRevocationInfo revocationInfo) throws CaMgmtException {
    MgmtRequest.RevokeCa req = new MgmtRequest.RevokeCa(caName, revocationInfo);
    voidTransmit(MgmtAction.revokeCa, req);
  }

  @Override
  public void unrevokeCa(String caName) throws CaMgmtException {
    MgmtRequest.Name req = new MgmtRequest.Name(caName);
    voidTransmit(MgmtAction.unrevokeCa, req);
  }

  @Override
  public void revokeCertificate(String caName, BigInteger serialNumber, CrlReason reason,
                                Instant invalidityTime) throws CaMgmtException {
    voidTransmit(MgmtAction.revokeCertificate,
        new MgmtRequest.RevokeCertificate(caName, serialNumber, reason, invalidityTime));
  }

  @Override
  public void unsuspendCertificate(String caName, BigInteger serialNumber) throws CaMgmtException {
    voidTransmit(MgmtAction.unsuspendCertificate,
        new MgmtRequest.UnsuspendCertificate(caName, serialNumber));
  }

  @Override
  public void removeCertificate(String caName, BigInteger serialNumber) throws CaMgmtException {
    voidTransmit(MgmtAction.removeCertificate,
        new MgmtRequest.RemoveCertificate(caName, serialNumber));
  }

  @Override
  public CertVariant generateCrossCertificate(
      String caName, String profileName, byte[] encodedCsr, byte[] encodedTargetCert,
      Instant notBefore, Instant notAfter) throws CaMgmtException {
    MgmtRequest.GenerateCrossCertificate req = new MgmtRequest.GenerateCrossCertificate(
        caName, profileName, encodedCsr, encodedTargetCert, notBefore, notAfter);

    JsonMap respJson = transmitJson(MgmtAction.generateCrossCertificate, req);
    try {
      return parseCert(MgmtResponse.ByteArray.parse(respJson).result());
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertVariant generateCertificate(
      String caName, String profileName, byte[] encodedCsr, Instant notBefore, Instant notAfter)
      throws CaMgmtException {
    MgmtRequest.GenerateCert req = new MgmtRequest.GenerateCert(
        caName, profileName, notBefore, notAfter, encodedCsr);

    JsonMap respJson = transmitJson(MgmtAction.generateCertificate, req);
    try {
      return parseCert(MgmtResponse.ByteArray.parse(respJson).result());
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public KeyCertBytesPair generateKeyCert(
      String caName, String profileName, String subject, Instant notBefore, Instant notAfter)
      throws CaMgmtException {
    MgmtRequest.GenerateKeyCert req = new MgmtRequest.GenerateKeyCert(
        caName, profileName, notBefore, notAfter, subject);

    JsonMap respJson = transmitJson(MgmtAction.generateKeyCert, req);
    try {
      MgmtResponse.KeyCertBytes resp = MgmtResponse.KeyCertBytes.parse(respJson);
    return new KeyCertBytesPair(resp.key(), resp.cert());
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertVariant generateRootCa(
      CaEntry caEntry, String certprofileName, String subject, List<String> subjectAltNames,
      String serialNumber, Instant notBefore, Instant notAfter) throws CaMgmtException {
    MgmtRequest.GenerateRootCa req = new MgmtRequest.GenerateRootCa(
        caEntry, certprofileName, subject);
    req.setSubjectAltNames(subjectAltNames);
    req.setSerialNumber(serialNumber);
    req.setNotBefore(notBefore);
    req.setNotAfter(notAfter);

    JsonMap respJson = transmitJson(MgmtAction.generateRootCa, req);
    try {
      return parseCert(MgmtResponse.ByteArray.parse(respJson).result());
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CrlVariant generateCrlOnDemand(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.generateCrlOnDemand, new MgmtRequest.Name(caName));
    return parseCrl(respJson);
  }

  @Override
  public CrlVariant getCrl(String caName, long crlNumber) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCrl, new MgmtRequest.GetCrl(caName, crlNumber));
    return parseCrl(respJson);
  }

  @Override
  public CrlVariant getCurrentCrl(String caName) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCurrentCrl, new MgmtRequest.Name(caName));
    return parseCrl(respJson);
  }

  @Override
  public CertWithRevocationInfo getCert(String caName, BigInteger serialNumber)
      throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getCert,
                        new MgmtRequest.GetCert(caName, serialNumber));
    try {
      return MgmtResponse.GetCert.parse(respJson).toCertWithRevocationInfo();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertWithRevocationInfo getCert(NameVariant issuer, BigInteger serialNumber)
      throws CaMgmtException {
    MgmtRequest.GetCert req = new MgmtRequest.GetCert(issuer.getEncoded(), serialNumber);

    JsonMap respJson = transmitJson(MgmtAction.getCert, req);
    try {
      return MgmtResponse.GetCert.parse(respJson).toCertWithRevocationInfo();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public void loadConf(byte[] zippedConfBytes) throws CaMgmtException, IOException {
    try (InputStream is = new ByteArrayInputStream(zippedConfBytes)) {
      loadConfAndClose(is);
    }
  }

  @Override
  public void loadConfAndClose(InputStream zippedConfStream) throws CaMgmtException, IOException {
    MgmtRequest.LoadConf req = new MgmtRequest.LoadConf(IoUtil.readAllBytes(zippedConfStream));
    voidTransmit(MgmtAction.loadConf, req);
  }

  @Override
  public InputStream exportConf(List<String> caNames) throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.exportConf, new MgmtRequest.ExportConf(caNames));
    try {
      MgmtResponse.ByteArray resp = MgmtResponse.ByteArray.parse(respJson);
      return new ByteArrayInputStream(resp.result());
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public List<CertListInfo> listCertificates(
      String caName, String subjectPattern, Instant validFrom,
      Instant validTo, CertListOrderBy orderBy, int numEntries) throws CaMgmtException {
    MgmtRequest.ListCertificates req = new MgmtRequest.ListCertificates(caName);
    if (subjectPattern != null) {
      req.setSubjectDnPattern(subjectPattern);
    }

    req.setValidFrom(validFrom);
    req.setValidTo(validTo);
    req.setOrderBy(orderBy);
    req.setNumEntries(numEntries);

    JsonMap respJson = transmitJson(MgmtAction.listCertificates, req);
    try {
      return MgmtResponse.ListCertificates.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public Set<String> getSupportedSignerTypes() throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getSupportedSignerTypes, null);
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public Set<String> getSupportedCertprofileTypes() throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getSupportedCertprofileTypes, null);
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public Set<String> getSupportedPublisherTypes() throws CaMgmtException {
    JsonMap respJson = transmitJson(MgmtAction.getSupportedPublisherTypes, null);
    try {
      return MgmtResponse.StringSet.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public String getTokenInfoP11(String module, Integer slotIndex, boolean verbose)
      throws CaMgmtException {
    MgmtRequest.TokenInfoP11 req = new MgmtRequest.TokenInfoP11(module, slotIndex, verbose);
    JsonMap respJson = transmitJson(MgmtAction.tokenInfoP11, req);
    try {
      return MgmtResponse.StringResponse.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  @Override
  public CertStatistics getCertStatistics(
      String from, String to, boolean revokedOnly, List<String> cas, List<String> certProfiles,
      List<String> requestors) throws CaMgmtException {
    MgmtRequest.GetCertStatistics req = new MgmtRequest.GetCertStatistics(
        from, to, revokedOnly, cas, certProfiles, requestors);
    JsonMap respJson = transmitJson(MgmtAction.getCertStatistics, req);
    try {
      return MgmtResponse.GetCertStatistics.parse(respJson).result();
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }
  }

  private CertVariant parseCert(byte[] certBytes) throws CaMgmtException {
    try {
      return CertUtil.parseCert(certBytes);
    } catch (CertificateException ex) {
      throw new CaMgmtException("could not parse X.509 certificate", ex);
    }
  }

  private CrlVariant parseCrl(JsonMap respJson) throws CaMgmtException {
    MgmtResponse.ByteArray resp;
    try {
      resp = MgmtResponse.ByteArray.parse(respJson);
    } catch (CodecException e) {
      throw new CaMgmtException(e);
    }

    try {
      return CertUtil.parseCrl(resp.result());
    } catch (CRLException ex) {
      throw new CaMgmtException("could not parse X.509 CRL", ex);
    }
  }

  private void removeEntity(MgmtAction action, String name) throws CaMgmtException {
    voidTransmit(action, new MgmtRequest.Name(name));
  }

  private void voidTransmit(MgmtAction action, MgmtRequest req) throws CaMgmtException {
    transmit(action, req, true);
  }

  private JsonMap transmitJson(MgmtAction action, MgmtRequest req) throws CaMgmtException {
    byte[] respBytes = transmit(action, req, false);
    if (respBytes == null) {
      throw new CaMgmtException("bad response: no response body");
    }

    try {
      return JsonParser.parseMap(respBytes, false);
    } catch (CodecException e) {
      throw new CaMgmtException("bad response: " + e.getMessage(), e);
    }
  }

  private byte[] transmit(MgmtAction action, MgmtRequest req, boolean voidReturn)
      throws CaMgmtException {
    initIfNotDone();

    byte[] reqBytes = req == null ? null : req.getEncoded();
    int size = reqBytes == null ? 0 : reqBytes.length;

    URL url = actionUrlMap.get(action);

    try {
      HttpURLConnection httpUrlConnection = IoUtil.openHttpConn(url);
      if (httpUrlConnection instanceof HttpsURLConnection) {
        if (sslSocketFactory != null) {
          ((HttpsURLConnection) httpUrlConnection).setSSLSocketFactory(sslSocketFactory);
        }
        if (hostnameVerifier != null) {
          ((HttpsURLConnection) httpUrlConnection).setHostnameVerifier(hostnameVerifier);
        }
      }

      httpUrlConnection.setDoOutput(true);
      httpUrlConnection.setUseCaches(false);
      // a redirect could replay a management request or send it to another endpoint
      httpUrlConnection.setInstanceFollowRedirects(false);
      httpUrlConnection.setConnectTimeout(connectTimeoutMs);
      httpUrlConnection.setReadTimeout(readTimeoutMs);

      httpUrlConnection.setRequestMethod("POST");
      httpUrlConnection.setRequestProperty("Content-Type", REQUEST_CT);
      httpUrlConnection.setRequestProperty("Content-Length", Integer.toString(size));
      OutputStream outputstream = httpUrlConnection.getOutputStream();
      if (size != 0) {
        outputstream.write(reqBytes);
      }
      outputstream.flush();

      if (httpUrlConnection.getResponseCode() == HttpURLConnection.HTTP_OK) {
        InputStream in = httpUrlConnection.getInputStream();

        boolean inClosed = false;
        try {
          String responseContentType = httpUrlConnection.getContentType();
          if (!RESPONSE_CT.equals(responseContentType)) {
            throw new CaMgmtException("bad response: mime type " +
                responseContentType + " not supported!");
          }

          if (voidReturn) {
            return null;
          } else {
            inClosed = true;
            return IoUtil.readAllBytesAndClose(httpUrlConnection.getInputStream());
          }
        } finally {
          if (in != null & !inClosed) {
            in.close();
          }
        }
      } else {
        String errorMessage = httpUrlConnection.getHeaderField(HttpConstants.HEADER_XIPKI_ERROR);
        if (errorMessage == null) {
          StringBuilder sb = new StringBuilder(100);
          sb.append("server returns ").append(httpUrlConnection.getResponseCode());
          String respMsg = httpUrlConnection.getResponseMessage();
          if (StringUtil.isNotBlank(respMsg)) {
            sb.append(" ").append(respMsg);
          }
          throw new CaMgmtException(sb.toString());
        } else {
          throw new CaMgmtException(errorMessage);
        }
      }
    } catch (IOException ex) {
      throw new CaMgmtException("IOException while sending message to the server: " +
          ex.getMessage(), ex);
    }
  } // method transmit

}
