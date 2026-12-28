// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.http.Curl;
import org.xipki.util.misc.RandomUtil;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The part of the HTTP OCSP requestors which is the same for X.509 and C509.
 *
 * @author Lijun Liao (xipki)
 */
abstract class AbstractHttpOcspRequestor {

  private static final Logger LOG = LoggerFactory.getLogger(AbstractHttpOcspRequestor.class);

  // result in maximal 254 Base-64 encoded octets
  private static final int MAX_LEN_GET = 190;

  private final String requestContentType;

  private final String responseContentType;

  private SecurityFactory securityFactory;

  private ConcurrentSigner signer;

  private String confFile = "xipki/etc/ocsp-client.json";

  private final SecureRandom random = RandomUtil.random();

  private final AtomicBoolean initFinished = new AtomicBoolean(false);

  private final AtomicBoolean initSucc = new AtomicBoolean(false);

  AbstractHttpOcspRequestor(String requestContentType, String responseContentType) {
    this.requestContentType = requestContentType;
    this.responseContentType = responseContentType;
  }

  /**
   * Sends the request to the OCSP responder.
   * @param request
   *          Request. Must not be {@code null}.
   * @param responderUrl
   *          Responder URL. Must not be {@code null}.
   * @param requestOptions
   *           Request options. Must not be {@code null}.
   * @return received response
   * @throws IOException
   *           if the transmission failed.
   */
  byte[] send(byte[] request, URL responderUrl, RequestOptions requestOptions)
      throws IOException {
    Args.notNull(responderUrl, "responderUrl");

    int size = Args.notNull(request, "request").length;
    HttpURLConnection httpUrlConnection;
    if (size <= MAX_LEN_GET &&
        Args.notNull(requestOptions, "requestOptions").isUseHttpGetForRequest()) {
      String b64Request = Base64.getEncoder().encodeToString(request);
      String urlEncodedReq = URLEncoder.encode(b64Request, StandardCharsets.UTF_8);
      String baseUrl = responderUrl.toString();
      String url = StringUtil.concat(baseUrl, (baseUrl.endsWith("/") ? "" : "/"), urlEncodedReq);

      URL newUrl = new URL(url);
      httpUrlConnection = openHttpConn(newUrl);
      httpUrlConnection.setRequestMethod("GET");
    } else {
      httpUrlConnection = openHttpConn(responderUrl);
      httpUrlConnection.setDoOutput(true);
      httpUrlConnection.setUseCaches(false);

      httpUrlConnection.setRequestMethod("POST");
      httpUrlConnection.setRequestProperty("Content-Type", requestContentType);
      httpUrlConnection.setRequestProperty("Content-Length", Integer.toString(size));
      OutputStream outputstream = httpUrlConnection.getOutputStream();
      outputstream.write(request);
      outputstream.flush();
    }

    InputStream inputstream = httpUrlConnection.getInputStream();
    if (httpUrlConnection.getResponseCode() != HttpURLConnection.HTTP_OK) {
      inputstream.close();
      throw new IOException("bad response: "
          + httpUrlConnection.getResponseCode() + "    "
          + httpUrlConnection.getResponseMessage());
    }

    String contentType = httpUrlConnection.getContentType();
    boolean isValidContentType = false;
    if (contentType != null) {
      if (contentType.equalsIgnoreCase(responseContentType)) {
        isValidContentType = true;
      }
    }

    if (!isValidContentType) {
      inputstream.close();
      throw new IOException("bad response: mime type " + contentType + " not supported!");
    }

    return IoUtil.readAllBytesAndClose(inputstream);
  } // method send

  private static HttpURLConnection openHttpConn(URL url) throws IOException {
    HttpURLConnection conn = IoUtil.openHttpConn(url);
    // before the connection is established, e.g. by getOutputStream()
    conn.setConnectTimeout(Curl.DEFAULT_CONNECT_TIMEOUT_MS);
    conn.setReadTimeout(Curl.DEFAULT_READ_TIMEOUT_MS);
    return conn;
  }

  public String confFile() {
    return confFile;
  }

  public void setConfFile(String confFile) {
    this.confFile = confFile;
  }

  public void init() {
    if (this.initFinished.get()) {
      return;
    }

    initSucc.set(false);

    try {
      LOG.info("initializing ...");

      if (securityFactory() == null) {
        LOG.error("securityFactory is not set");
      } else if (confFile == null) {
        LOG.info("confFile is not set, no signer will be created");
        initSucc.set(true);
      } else {
        doInit();
        initSucc.set(true);
        LOG.info("initialized");
      }
    } catch (Exception e) {
      LOG.error("Initializing failed", e);
    } finally {
      initFinished.set(true);
    }
  }

  private void doInit() throws Exception {
    File configFile = new File(IoUtil.expandFilepath(confFile));
    if (!configFile.exists()) {
      LOG.info("confFile {} does not exist, no signer will be created", configFile);
      return;
    }

    OcspRequestorConf conf = parse(configFile);
    String signerType = conf.signerType();
    String signerConf = conf.signerConf();
    FileOrBinary signerCert = conf.signerCert();

    if (StringUtil.isBlank(signerType)) {
      throw new OcspRequestorException("signerType is not configured");
    }

    if (StringUtil.isBlank(signerConf)) {
      throw new OcspRequestorException("signerConf is not configured");
    }

    CertVariant cert = null;
    if (signerCert != null) {
      try {
        cert = CertUtil.parseCert(signerCert.readContent());
      } catch (CertificateException ex) {
        throw new OcspRequestorException("could not parse certificate: " + ex.getMessage());
      }
    }

    try {
      signer = securityFactory().createSigner(signerType, new SignerConf(signerConf), cert);
    } catch (Exception ex) {
      throw new OcspRequestorException("could not create signer: " + ex.getMessage());
    }
  }

  public void close() {
  }

  ConcurrentSigner signer() throws OcspRequestorException {
    if (signer != null) {
      return signer;
    }

    if (!initFinished.get()) {
      throw new OcspRequestorException("Please initialize the OcspRequestor first");
    }

    if (!initSucc.get()) {
      throw new OcspRequestorException("Initialization of OcspRequestor failed");
    }

    throw new OcspRequestorException("No signer is configured");
  }

  private static OcspRequestorConf parse(File configFile) throws OcspRequestorException {
    OcspRequestorConf conf;
    try {
      JsonMap root = JsonParser.parseMap(configFile.toPath(), true);
      conf = OcspRequestorConf.parse(root);
    } catch (RuntimeException | CodecException ex) {
      throw new OcspRequestorException("parsing profile failed, message: " + ex.getMessage(), ex);
    }

    return conf;
  }

  byte[] nextNonce(int nonceLen) {
    byte[] nonce = new byte[nonceLen];
    random.nextBytes(nonce);
    return nonce;
  }

  public SecurityFactory securityFactory() {
    return securityFactory;
  }

  public void setSecurityFactory(SecurityFactory securityFactory) {
    this.securityFactory = securityFactory;
  }

}
