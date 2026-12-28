// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.SslContextConf;
import org.xipki.util.http.XiHttpClient;
import org.xipki.util.misc.LogUtil;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.math.BigInteger;
import java.time.Instant;

import static org.xipki.ca.sdk.SdkConstants.*;

/**
 * Sdk Client.
 *
 * @author Lijun Liao (xipki)
 */
public class SdkClient {

  private static final Logger LOG = LoggerFactory.getLogger(SdkClient.class);

  private static final String CONTENT_TYPE_CBOR = "application/cbor";

  private final String serverUrl;

  private final XiHttpClient client;

  private boolean logReqResp = false;

  /**
   * Whether the server supports the command {@code cacert_hash}, false after the first answer of
   * a server that does not.
   */
  private volatile boolean cacertHashSupported = true;

  public SdkClient(SdkClientConf conf) throws GenerationException {
    this(conf, null);
  }

  /**
   * Constructor.
   * @param conf the configuration.
   * @param basedir the base directory, against which relative files in the SSL configuration
   *                are resolved. May be {@code null}.
   * @throws GenerationException if error occurs while creating the HTTP client.
   */
  public SdkClient(SdkClientConf conf, String basedir) throws GenerationException {
    this.serverUrl = conf.serverUrl();
    this.client = new XiHttpClient(SslContextConf.ofSslConf(conf.ssl(), basedir));
  }

  public SdkClient(String serverUrl, SSLSocketFactory sslSocketFactory,
                  HostnameVerifier hostnameVerifier) {
    this.serverUrl = serverUrl;
    this.client = new XiHttpClient(sslSocketFactory, hostnameVerifier);
  }

  public void setLogReqResp(boolean logReqResp) {
    this.logReqResp = logReqResp;
  }

  public byte[] send(String ca, String command, SdkRequest request)
      throws SdkErrorResponseException {
    String ct = request == null ? null : CONTENT_TYPE_CBOR;
    HttpRespContent resp = null;

    String prefix = ca == null ? serverUrl + "-/" : serverUrl + ca + "/";
    boolean viaPost = request != null;

    byte[] encodedReq = null;
    try {
      if (viaPost) {
        try {
          encodedReq = request.encode();
        } catch (CodecException e) {
          LogUtil.warn(LOG, e, e.getMessage());
          throw new SdkErrorResponseException(ErrorCode.CLIENT_REQUEST_ENCODE_ERROR,
              e.getMessage());
        }

        resp = client.httpPost(prefix + command, ct, encodedReq, CONTENT_TYPE_CBOR);
      } else {
        resp = client.httpGet(prefix + command);
      }
    } catch (IOException ex) {
      throw new SdkErrorResponseException(ErrorCode.SYSTEM_UNAVAILABLE,
          "IO error sending request to the CA");
    } finally {
      if (logReqResp && LOG.isDebugEnabled()) {
        LogUtil.logReqResp("SDK Gateway", LOG, logReqResp, viaPost,
            command, encodedReq, resp == null ? null : resp.content());
      }
    }

    if (resp != null && resp.isOK()) {
      return resp.content();
    }

    byte[] errorContent = resp == null ? null : resp.content();
    if (errorContent == null) {
      throw new SdkErrorResponseException(ErrorCode.SYSTEM_FAILURE, null);
    } else {
      try {
        throw new SdkErrorResponseException(ErrorResponse.decode(errorContent));
      } catch (CodecException e) {
        throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
      }
    }
  } // method send

  public boolean healthy(String ca) {
    try {
      send(ca, CMD_health, null);
      return true;
    } catch (Exception e) {
      return false;
    }
  }

  public byte[] cacert(String ca) throws SdkErrorResponseException {
    byte[] respBytes = send(ca, CMD_cacert, null);
    CertChainResponse resp;
    try {
      resp = CertChainResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    byte[][] certs = resp.certificates();
    return certs == null || certs.length == 0 ? null : certs[0];
  }

  /**
   * Returns the hash value of the encoded certificate of the given CA, e.g. the SHA-1
   * fingerprint used as {@code ca-sha1} to identify the CA.
   * @param hashAlgo the hash algorithm.
   * @param caName the CA name.
   * @return the hash value, {@code null} if the CA has no certificate.
   * @throws SdkErrorResponseException if the certificate could not be retrieved.
   */
  public byte[] getHash(HashAlgo hashAlgo, String caName) throws SdkErrorResponseException {
    if (cacertHashSupported) {
      try {
        byte[] respBytes = send(caName, CMD_cacert_hash,
            new CaCertHashRequest(hashAlgo.oid().getId()));
        return PayloadResponse.decode(respBytes).payload();
      } catch (CodecException e) {
        throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR,
            e.getMessage());
      } catch (SdkErrorResponseException e) {
        ErrorResponse error = e.errorResponse();
        if (error == null || error.code() != ErrorCode.PATH_NOT_FOUND) {
          throw e;
        }
        // either the CA is unknown, or the server does not support the command (CA server
        // before 7.0.0): get the certificate.
      }
    }

    byte[] cert = cacert(caName);
    if (cacertHashSupported) {
      // the CA is known: the server does not support the command.
      LOG.info("the CA server does not support the command {}, use {}",
          CMD_cacert_hash, CMD_cacert);
      cacertHashSupported = false;
    }
    return cert == null ? null : hashAlgo.hash(cert);
  }

  public byte[][] cacerts(String ca) throws SdkErrorResponseException {
    byte[] respBytes = send(ca, CMD_cacerts, null);
    CertChainResponse resp;
    try {
      resp = CertChainResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    return resp.certificates();
  }

  public byte[] cacertBySubject(byte[] subject) throws SdkErrorResponseException {
    NameType issuer = new NameType(subject);
    CaIdentifierRequest req = new CaIdentifierRequest(null, issuer, null);

    byte[] respBytes = send(null, CMD_cacert2, req);
    CertChainResponse resp;
    try {
      resp = CertChainResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    byte[][] certs = resp.certificates();
    return certs == null || certs.length == 0 ? null : certs[0];
  }

  public byte[][] cacertsBySubject(byte[] subject) throws SdkErrorResponseException {
    NameType issuer = new NameType(subject);
    CaIdentifierRequest req = new CaIdentifierRequest(null, issuer, null);
    byte[] respBytes = send(null, CMD_cacerts2, req);
    CertChainResponse resp;
    try {
      resp = CertChainResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    return resp.certificates();
  }

  public CaNameResponse caNameBySubject(byte[] subject) throws SdkErrorResponseException {
    NameType issuer = new NameType(subject);
    CaIdentifierRequest req = new CaIdentifierRequest(null, issuer, null);
    byte[] respBytes = send(null, CMD_caname, req);
    try {
      return CaNameResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public CertprofileInfoResponse profileInfo(String ca, String profileName)
      throws SdkErrorResponseException {
    CertprofileInfoRequest req = new CertprofileInfoRequest(profileName);
    byte[] respBytes = send(ca, CMD_profileinfo, req);
    try {
      return CertprofileInfoResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public byte[] generateCrl(String ca, String crldp) throws SdkErrorResponseException {
    GenCrlRequest req = new GenCrlRequest(crldp);
    byte[] respBytes = send(ca, CMD_gen_crl, req);
    CrlResponse resp;
    try {
      resp = CrlResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }

    return resp.crl();
  }

  public byte[] currentCrlInfo(String ca) throws SdkErrorResponseException {
    return currentCrlInfo(ca, null, null, null);
  }

  public byte[] currentCrlInfo(String ca, Long crlNumber, Instant thisUpdate, String crlDp)
      throws SdkErrorResponseException {
    GetCrlRequest req = new GetCrlRequest(crlNumber, thisUpdate, crlDp);
    byte[] respBytes = send(ca, CMD_crlinfo, req);
    CrlInfoResponse resp;
    try {
      resp = CrlInfoResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    return resp.crlInfo();
  }

  public byte[] currentCrl(String ca) throws SdkErrorResponseException {
    return currentCrl(ca, null, null, null);
  }

  public byte[] currentCrl(String ca, Long crlNumber, Instant thisUpdate, String crlDp)
      throws SdkErrorResponseException {
    GetCrlRequest req = new GetCrlRequest(crlNumber, thisUpdate, crlDp);
    byte[] respBytes = send(ca, CMD_crl, req);
    CrlResponse resp;
    try {
      resp = CrlResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    return resp.crl();
  }

  private byte[] enrollCert0(String func, String cmd, String ca, EnrollCertsRequest.Entry reqEntry)
      throws SdkErrorResponseException {
    EnrollOrPollCertsResponse.Entry rEntry = enrollOne(cmd, ca, reqEntry);
    if (rEntry.cert() == null) {
      throw new SdkErrorResponseException(ErrorCode.SYSTEM_FAILURE, "error " + func);
    }
    return rEntry.cert();
  }

  private KeyCertBytesPair enrollCertCaGenKeypair0(
      String func, String cmd, String ca, EnrollCertsRequest.Entry reqEntry)
      throws SdkErrorResponseException {
    EnrollOrPollCertsResponse.Entry rEntry = enrollOne(cmd, ca, reqEntry);
    if (rEntry.cert() == null || rEntry.privateKey() == null) {
      throw new SdkErrorResponseException(ErrorCode.SYSTEM_FAILURE, "error " + func);
    }
    return new KeyCertBytesPair(rEntry.privateKey(), rEntry.cert());
  }

  /** Sends an enrollment request with one entry and returns the response entry without error. */
  private EnrollOrPollCertsResponse.Entry enrollOne(
      String cmd, String ca, EnrollCertsRequest.Entry reqEntry)
      throws SdkErrorResponseException {
    EnrollCertsRequest req = new EnrollCertsRequest();
    req.setCaCertMode(EmbedCertsMode.NONE);
    req.setEntries(new EnrollCertsRequest.Entry[]{reqEntry});

    byte[] respBytes = send(ca, cmd, req);
    EnrollOrPollCertsResponse resp;
    try {
      resp = EnrollOrPollCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }

    EnrollOrPollCertsResponse.Entry rEntry = resp.entries()[0];
    assertNoError(rEntry);
    return rEntry;
  }

  /** Throws the error of the CA for this entry, with its code and message. */
  private static void assertNoError(EnrollOrPollCertsResponse.Entry entry)
      throws SdkErrorResponseException {
    ErrorEntry error = entry.error();
    if (error != null) {
      ErrorCode code;
      try {
        code = ErrorCode.ofCode(error.code());
      } catch (IllegalArgumentException ex) {
        code = ErrorCode.SYSTEM_FAILURE;
      }
      throw new SdkErrorResponseException(code, error.message());
    }
  }

  public byte[] enrollCert(String ca, String certprofile, byte[] p10Req)
      throws SdkErrorResponseException {
    EnrollCertsRequest.Entry reqEntry = new EnrollCertsRequest.Entry();
    reqEntry.setP10req(p10Req);
    reqEntry.setCertprofile(certprofile);
    return enrollCert0("enrollCert", CMD_enroll, ca, reqEntry);
  }

  public KeyCertBytesPair enrollCertCaGenKeypair(String ca, String certprofile, NameVariant subject)
      throws SdkErrorResponseException {
    EnrollCertsRequest.Entry reqEntry = new EnrollCertsRequest.Entry();
    reqEntry.setSubject(new NameType(subject));
    reqEntry.setCertprofile(certprofile);
    return enrollCertCaGenKeypair0("enrollCertCaGenKeypair", CMD_enroll, ca, reqEntry);
  }

  private static NameType toNameType(NameVariant name) {
    return name == null ? null : new NameType(name);
  }

  public byte[] reenrollCert(
      String ca, String certprofile, byte[] p10Req, NameVariant oldCertIssuer,
      BigInteger oldCertSerialNumber) throws SdkErrorResponseException {
    return reenrollCert(ca, certprofile, p10Req, toNameType(oldCertIssuer), oldCertSerialNumber);
  }

  private byte[] reenrollCert(
      String ca, String certprofile, byte[] p10Req, NameType oldCertIssuer,
      BigInteger oldCertSerialNumber) throws SdkErrorResponseException {
    EnrollCertsRequest.Entry reqEntry = new EnrollCertsRequest.Entry();
    reqEntry.setCertprofile(certprofile);
    reqEntry.setP10req(p10Req);
    OldCertInfo oldCertInfo = new OldCertInfo(false,
        new OldCertInfo.ByIssuerAndSerial(oldCertIssuer, oldCertSerialNumber));
    reqEntry.setOldCertInfo(oldCertInfo);
    return enrollCert0("reenrollCert", CMD_reenroll, ca, reqEntry);
  }

  public KeyCertBytesPair reenrollCertCaGenKeypair(
      String ca, String certprofile, NameVariant subject, NameVariant oldCertIssuer,
      BigInteger oldCertSerialNumber) throws SdkErrorResponseException {
    EnrollCertsRequest.Entry reqEntry = new EnrollCertsRequest.Entry();
    reqEntry.setCertprofile(certprofile);
    reqEntry.setSubject(toNameType(subject));
    OldCertInfo oldCertInfo = new OldCertInfo(false,
        new OldCertInfo.ByIssuerAndSerial(toNameType(oldCertIssuer), oldCertSerialNumber));
    reqEntry.setOldCertInfo(oldCertInfo);
    return enrollCertCaGenKeypair0("reenrollCertCaGenKeypair", CMD_reenroll, ca, reqEntry);
  }

  public EnrollOrPollCertsResponse enrollCerts(String ca, EnrollCertsRequest req)
      throws SdkErrorResponseException {
    checkEnrollCertsRequest(req);
    byte[] respBytes = send(ca, CMD_enroll, req);
    return checkEnrollResp(respBytes, req);
  }

  public EnrollOrPollCertsResponse enrollCrossCerts(String ca, EnrollCertsRequest req)
      throws SdkErrorResponseException {
    checkEnrollCertsRequest(req);
    byte[] respBytes = send(ca, CMD_enroll_cross, req);
    return checkEnrollResp(respBytes, req);
  }

  private static void checkEnrollCertsRequest(EnrollCertsRequest req)
      throws SdkErrorResponseException {
    for (EnrollCertsRequest.Entry m : req.entries()) {
      String profile = m.certprofile();
      if (StringUtil.isBlank(profile)) {
        throw new SdkErrorResponseException(ErrorCode.UNKNOWN_CERT_PROFILE, "cert profile not set");
      }
    }
  }

  public EnrollOrPollCertsResponse reenrollCerts(String ca, EnrollCertsRequest req)
      throws SdkErrorResponseException {
    byte[] respBytes = send(ca, CMD_reenroll, req);
    return checkEnrollResp(respBytes, req);
  }

  private EnrollOrPollCertsResponse checkEnrollResp(byte[] respBytes, EnrollCertsRequest req)
      throws SdkErrorResponseException {
    EnrollOrPollCertsResponse resp;
    try {
      resp = EnrollOrPollCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }

    EnrollOrPollCertsResponse.Entry[] entries = resp.entries();
    int expectedSize = req.entries().length;
    int size = entries == null ? 0 : entries.length;
    if (expectedSize != size) {
      throw new SdkErrorResponseException(ErrorCode.SYSTEM_FAILURE,
          "expected " + expectedSize + " entries, but received " + size);
    }
    return resp;
  }

  public void confirmCerts(String ca, ConfirmCertsRequest req) throws SdkErrorResponseException {
    send(ca, CMD_confirm_enroll, req);
  }

  public void revokePendingCerts(String ca, String tid) throws SdkErrorResponseException {
    TransactionIdRequest req = new TransactionIdRequest(tid);
    send(ca, CMD_revoke_pending_cert, req);
  }

  public EnrollOrPollCertsResponse pollCerts(PollCertRequest req) throws SdkErrorResponseException {
    byte[] respBytes = send(null, CMD_poll_cert, req);
    try {
      return EnrollOrPollCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public RevokeCertsResponse revokeCerts(RevokeCertsRequest req) throws SdkErrorResponseException {
    byte[] respBytes = send(null, CMD_revoke_cert, req);
    try {
      return RevokeCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public UnSuspendOrRemoveCertsResponse unsuspendCerts(UnsuspendOrRemoveCertsRequest req)
      throws SdkErrorResponseException {
    byte[] respBytes = send(null, CMD_unsuspend_cert, req);
    try {
      return UnSuspendOrRemoveCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public UnSuspendOrRemoveCertsResponse removeCerts(UnsuspendOrRemoveCertsRequest req)
      throws SdkErrorResponseException {
    byte[] respBytes = send(null, CMD_remove_cert, req);
    try {
      return UnSuspendOrRemoveCertsResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  public byte[] getCert(String caName, NameVariant issuer, BigInteger serialNumber)
      throws SdkErrorResponseException {
    return getCert(caName, toNameType(issuer), serialNumber);
  }

  /**
   * Gets the landmark-relative Merkle Tree Certificate
   * (draft-ietf-plants-merkle-tree-certs, section 6.3) of a standalone one.
   *
   * @param caName name of the CA.
   * @param issuer issuer of the certificate.
   * @param serialNumber serial number of the certificate.
   * @return the response, its certificate is {@code null} if not yet available.
   * @throws SdkErrorResponseException if error occurs.
   */
  public MtcCertResponse getMtcLandmarkCert(String caName, NameVariant issuer,
                                            BigInteger serialNumber)
      throws SdkErrorResponseException {
    GetCertRequest req = new GetCertRequest(serialNumber, toNameType(issuer));
    byte[] respBytes = send(caName, CMD_get_mtc_cert, req);
    try {
      return MtcCertResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
  }

  private byte[] getCert(String caName, NameType issuer, BigInteger serialNumber)
      throws SdkErrorResponseException {
    GetCertRequest req = new GetCertRequest(serialNumber, issuer);

    byte[] respBytes = send(caName, CMD_get_cert, req);
    PayloadResponse resp;
    try {
      resp = PayloadResponse.decode(respBytes);
    } catch (CodecException e) {
      throw new SdkErrorResponseException(ErrorCode.CLIENT_RESPONSE_DECODE_ERROR, e.getMessage());
    }
    return resp.payload();
  }

}
