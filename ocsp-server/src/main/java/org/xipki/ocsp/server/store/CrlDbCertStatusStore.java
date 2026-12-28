// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Hex;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.StreamCborDecoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.Validity;
import org.xipki.util.http.Curl;
import org.xipki.util.http.DefaultCurl;
import org.xipki.util.http.SslContextConf;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Crl DB Cert Status Store definition.
 *
 * @author Lijun Liao (xipki)
 */
public class CrlDbCertStatusStore extends DbCertStatusStore {

  private class CrlUpdateService implements Runnable {

    @Override
    public void run() {
      try {
        updateStore();
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "error while calling initializeStore() for store " + name);
      }
    }

  } // class CrlUpdateService

  private static class CompositeOutputStream extends OutputStream {

    private final MessageDigest digest;

    private byte[] hashValue;

    private final OutputStream outputStream;

    public CompositeOutputStream(HashAlgo hashAlgo, OutputStream outputStream) {
      this.digest = hashAlgo == null ? null : hashAlgo.createDigest();
      this.outputStream = outputStream;
    }

    @Override
    public void write(byte[] b) throws IOException {
      if (digest != null) {
        digest.update(b, 0, b.length);
      }
      outputStream.write(b);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      if (digest != null) {
        digest.update(b, off, len);
      }
      outputStream.write(b, off, len);
    }

    @Override
    public void flush() throws IOException {
      outputStream.flush();
    }

    @Override
    public void close() throws IOException {
      outputStream.close();
    }

    @Override
    public void write(int i) throws IOException {
      if (digest != null) {
        digest.update((byte) i);
      }
      outputStream.write(i);
    }

    public byte[] hashValue() {
      if (digest == null) {
        return null;
      }
      if (hashValue == null) {
        this.hashValue = digest.digest();
      }
      return hashValue;
    }
  }

  private static final Logger LOG = LoggerFactory.getLogger(CrlDbCertStatusStore.class);

  private static final String CT_PKIX_CRL = "application/pkix-crl";

  private static final String CT_C509_CRL = "application/c509-crl+cbor";

  private final CrlUpdateService storeUpdateService = new CrlUpdateService();

  private final Object lock = new Object();

  private final AtomicBoolean crlUpdateInProcess = new AtomicBoolean(false);

  private final ConcurrentHashMap<String, Curl> curls = new ConcurrentHashMap<>();

  private final ConcurrentHashMap<String, Long> curlsConfLastModified = new ConcurrentHashMap<>();

  private String dir;

  private int sqlBatchCommit;

  private boolean ignoreExpiredCrls;

  private boolean crlUpdated;

  private boolean firstTime = true;

  private JsonMap sourceConf;

  /**
   * Initialize the store.
   *
   * @param sourceConf
   * the store source configuration. It contains following key-value pairs:
   * <ul>
   * <li>dir: required
   *   <p>
   *   Directory of the CRL resources.</li>
   * <li>sqlBatchCommit:
   *   <p>
   *   Number of SQL queries before next commit, default to be 1000.</li>
   * <li>ignoreExpiredCrls:
   *   <p>
   *   Whether expired CRLs are ignored, default to true.</li>
   * </ul>
   * @param datasource DataSource.
   */
  @Override
  public void init(JsonMap sourceConf, DataSourceWrapper datasource) throws OcspStoreException {
    try {
      init0(sourceConf, datasource);
    } catch (CodecException e) {
      throw new OcspStoreException(e);
    }
  }

  private void init0(JsonMap sourceConf, DataSourceWrapper datasource)
      throws OcspStoreException, CodecException {
    this.sourceConf = Args.notNull(sourceConf, "sourceConf");

    // check the dir
    this.dir = IoUtil.resolvePath(basedir, sourceConf.getNnString("dir"));
    File dirObj = new File(this.dir);
    if (!dirObj.exists()) {
      throw new OcspStoreException("the dir " + this.dir + " does not exist");
    }

    if (!dirObj.isDirectory()) {
      throw new OcspStoreException(this.dir + " is not a directory");
    }

    File[] subDirs = new File(dir).listFiles();
    boolean foundCrlDir = false;
    if (subDirs != null) {
      for (File subDir : subDirs) {
        if (!subDir.isDirectory()) {
          continue;
        }

        String dirName = subDir.getName();
        if (dirName.startsWith("crl-")) {
          foundCrlDir = true;
          break;
        }
      }
    }

    if (!foundCrlDir) {
      LOG.warn("Found no sub-directory starting with 'crl-' in {}", dir);
    }

    this.sqlBatchCommit = sourceConf.getInt("sqlBatchCommit", 1000);

    this.ignoreExpiredCrls = sourceConf.getBool("ignoreExpiredCrls", true);

    super.datasource = datasource;

    int startupDelaySeconds = sourceConf.getInt("startupDelay", 5);
    // so that the ocsp service (tomcat) can start without blocking.
    Runnable runnable = this :: updateStore;
    ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1);
    executor.schedule(runnable, startupDelaySeconds, TimeUnit.SECONDS);
    executor.shutdown();
  } // method init

  @Override
  protected boolean isIgnoreExpiredCrls() {
    return ignoreExpiredCrls;
  }

  @Override
  protected List<Runnable> scheduledServices() {
    return Collections.singletonList(storeUpdateService);
  }

  @Override
  protected boolean isInitialized() {
    return crlUpdated && super.isInitialized();
  }

  private void updateStore() {
    if (crlUpdateInProcess.get()) {
      return;
    }

    synchronized (lock) {
      crlUpdateInProcess.set(true);
      try {
        File[] subDirs = new File(dir).listFiles();
        boolean withValidSubDirs = false;
        if (subDirs != null) {
          for (File subDir : subDirs) {
            if (subDir.isDirectory() && subDir.getName().startsWith("crl-")) {
              IoUtil.mkdirs(new File(subDir, ".generated"));
              withValidSubDirs = true;
            }
          }
        }

        if (!withValidSubDirs) {
          return;
        }

        // Download CRL
        List<File> downloadDirs = new ArrayList<>();
        for (File subDir : subDirs) {
          if (!(subDir.isDirectory() && subDir.getName().startsWith("crl-"))) {
            continue;
          }

          // CRL will not be downloaded by OCSP responder.
          if (!new File(subDir, "crl.download").exists()) {
            continue;
          }

          downloadDirs.add(subDir);
          try {
            downloadCrl(subDir);
          } catch (Exception ex) {
            LogUtil.error(LOG, ex, "error downloading CRL for path " + subDir.getPath());
          }
        }

        boolean updateMe = false;
        for (File subDir : subDirs) {
          if (!(subDir.isDirectory() && subDir.getName().startsWith("crl-"))) {
            continue;
          }

          boolean isDownloadDir = downloadDirs.contains(subDir);
          File dir = isDownloadDir ? new File(subDir, ".generated") : subDir;
          if (new File(dir, "UPDATEME").exists()) {
            updateMe = true;
            break;
          }
        }

        if (updateMe) {
          ImportCrl importCrl = new ImportCrl(datasource, dir, sqlBatchCommit, ignoreExpiredCrls);

          if (importCrl.importCrlToOcspDb()) {
            LOG.info("updated CertStore {} successfully", name);
          } else {
            LOG.error("updating CertStore {} failed", name);
          }
        } else {
          LOG.info("CertStore {} not changed", name);
        }

        if (firstTime) {
          super.init(sourceConf, datasource);
          firstTime = false;
        } else {
          if (updateMe) {
            super.updateIssuerStore(true);
          }
        }
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "error while executing updateStore()");
      } finally {
        crlUpdated = true;
        crlUpdateInProcess.set(false);
      }
    } // end lock
  } // method updateStore

  // Download CRL
  private void downloadCrl(File subDir) throws Exception {
    if (new File(subDir, "REMOVEME").exists()) {
      // CA is removed, no download will be processed.
      return;
    }

    Properties revocationProps = loadProperties(new File(subDir, "REVOCATION"));
    if (null != revocationProps.getProperty("ca.revocation.time")) {
      // CA is revoked, no download will be processed.
      return;
    }

    File generatedDir = new File(subDir, ".generated");

    File updatemeFile = new File(generatedDir, "UPDATEME");
    if (updatemeFile.exists()) {
      // the last CRL is waiting for the processing
      return;
    }

    File crlInfoFile = new File(generatedDir, "ca.crl.info");
    Instant nextUpdate;
    BigInteger crlNumber = null;

    File crlDownloadFile = new File(subDir, "crl.download");
    File updateMeNowFile = new File(subDir, "UPDATEME_NOW");

    boolean downloadCrl = false;
    String hashAlgo = null;
    byte[] hashValue = null;
    if (!crlInfoFile.exists()) {
      // no CRL is available
      downloadCrl = true;
    } else if (updateMeNowFile.exists()) {
      // force download
      downloadCrl = true;
    } else {
      // Check if there exists fresher CRL
      Properties props = loadProperties(crlInfoFile);
      nextUpdate = DateUtil.parseUtcTimeyyyyMMddhhmmss(props.getProperty("nextupdate"));
      crlNumber = new BigInteger(props.getProperty("crlnumber"));
      String hash = props.getProperty("hash");
      if (hash != null && !hash.isEmpty()) {
        String[] tokens = hash.split(" ");
        hashAlgo = tokens[0];
        hashValue = Hex.decode(tokens[1]);
      }

      props = loadProperties(crlDownloadFile);
      Validity validity = Validity.getInstance(props.getProperty("download.before.nextupdate"));
      if (validity.validity() < 1) {
        LOG.error("invalid download.before.nextupdate {}", validity);
      } else {
        if (validity.add(Instant.now()).isAfter(nextUpdate)) {
          downloadCrl = true;
        }
      }
    }

    if (!downloadCrl) {
      return;
    }

    Properties props = loadProperties(crlDownloadFile);
    String downloadUrl = props.getProperty("download.url");
    if (downloadUrl == null) {
      downloadUrl = props.getProperty("crldp");
    }

    if (StringUtil.isBlank(downloadUrl)) {
      LOG.error("Neither download.url nor crldp in {} is specified, skip it",
          crlDownloadFile.getPath());
      return;
    }

    String str = props.getProperty("download.fp.url");

    String hashUrl = null;
    if (str != null) {
      String[] tokens = str.split(" ");
      if (hashValue != null && !hashAlgo.equalsIgnoreCase(tokens[0])) {
        // ignore the stored hash value
        hashValue = null;
      }
      hashAlgo = tokens[0];
      hashUrl = tokens[1];
    }

    String subDirPath = subDir.getPath();
    Curl curl = curls.get(subDirPath);

    File trustanchorFile = new File(subDir, "tls-trustanchor.pem");
    if (trustanchorFile.exists()) {
      if (curl != null) {
        long lastModified = curlsConfLastModified.get(subDirPath);
        if (trustanchorFile.lastModified() != lastModified) {
          curl = null;
          curlsConfLastModified.remove(subDirPath);
          curls.remove(subDirPath);
        }
      }

      if (curl == null) {
        SslContextConf sslContextConf = new SslContextConf(
            new FileOrBinary[]{FileOrBinary.ofFile(trustanchorFile.getPath())}, null);
        curl = new DefaultCurl();
        ((DefaultCurl) curl).setSslContextConf(sslContextConf);
        curls.put(subDirPath, curl);
        curlsConfLastModified.put(subDirPath, trustanchorFile.lastModified());
      }
    } else {
      if (curl == null) {
        curl = new DefaultCurl();
        curls.put(subDirPath, curl);
        curlsConfLastModified.put(subDirPath, 0L);
      }
    }

    // download the fingerprint if download.fp.url is specified
    if (hashUrl != null) {
      Curl.CurlResult downResult = curl.curlGet(hashUrl, false, null, null);
      if (downResult.contentLength() > 0 && Arrays.equals(hashValue, downResult.content())) {
        LOG.info("Fingerprint of the CRL has not changed, skip downloading CRL");
        return;
      }
    }

    File tmpCrlFile = new File(generatedDir, "tmp-ca.crl");

    CompositeOutputStream crlStream = new CompositeOutputStream(
        hashAlgo == null ? null : HashAlgo.getInstance(hashAlgo),
        Files.newOutputStream(tmpCrlFile.toPath()));

    Curl.CurlResult downResult;
    try {
      downResult = curl.curlGet(downloadUrl, crlStream, false, null, null);
    } finally {
      crlStream.close();
    }
    String contentType = downResult.contentType();

    CertFormat certFormat = getCertFormat(datasource);
    String expectedContentType = certFormat == CertFormat.C509 ? CT_C509_CRL : CT_PKIX_CRL;
    if (!expectedContentType.equals(contentType)) {
      LOG.error("Downloading CRL failed, expected content type {}, but received {}",
          expectedContentType, contentType);
      return;
    }

    if (downResult.contentLength() < 10) {
      byte[] errorContent = downResult.errorContent();
      if (errorContent == null) {
        LOG.error("Downloading CRL failed, CRL too short (len={}): ", downResult.contentLength());
      } else {
        LOG.error("Downloading CRL failed with error: {}", new String(errorContent));
      }
      return;
    }

    // Extract CRLNumber from the CRL
    /**
     * C509CertificateList = [
     *   TBSCertList,
     *   signatureValue : any,
     * ]
     *
     * TBSCertList = (
     *   CRLInfoData,
     *   revokedCertsList       : [+ PerIssuerRevokedCerts] / null
     * )
     *
     * C509CRLInfo = [ CRLInfoData ]
     *
     * CRLInfoData = (
     *   crlType                : 0, ; int16
     *   signatureAlgorithm     : IntAlgorithmIdentifier,
     *   authoritySubject       : Name / #6.121(bytes),
     *   authorityKeyIdentifier : bytes,
     *   crlNumber              : CRLNumber,
     *   thisUpdate             : ~time,
     *   nextUpdate             : uint63,
     *   baseCrlNumber          : CRLNumber / null,
     *   crlExtensions          : IntExtensions,
     * )
     */
    BigInteger newCrlNumber;
    if (certFormat == CertFormat.X509) {
      newCrlNumber = new CrlStreamParser(tmpCrlFile).crlNumber();
      if (newCrlNumber == null) {
        LOG.error("Downloading CRL failed, the CRL has no crlNumber");
        return;
      }
    } else {
      try (CborDecoder decoder = new StreamCborDecoder(new FileInputStream(tmpCrlFile))) {
        // C509CertificateList = [ CRLInfoData..., revokedCertsList, signatureValue ]
        decoder.readArrayLength();
        // crlNumber is the fifth element
        decoder.readInt(); // crlType
        decoder.readInt(); // signatureAlgorithm
        decoder.readNext(); // authoritySubject
        decoder.readByteString(); // authorityKeyIdentifier
        newCrlNumber = BigInteger.valueOf(decoder.readLong());
      }
    }

    boolean useNewCrl = crlNumber == null || newCrlNumber.compareTo(crlNumber) > 0;

    if (useNewCrl) {
      if (hashAlgo != null) {
        byte[] crlHashValue = crlStream.hashValue();
        if (crlHashValue == null) {
          throw new IllegalStateException("should not reach here, crlHashValue is null");
        }
        String hashProp = hashAlgo + " " + Hex.encode(crlHashValue);
        IoUtil.save(new File(generatedDir, "new-ca.crl.fp"), StringUtil.toUtf8Bytes(hashProp));
      }
      IoUtil.renameTo(tmpCrlFile, new File(generatedDir, "new-ca.crl"));
      LOG.info(crlNumber == null ? "Downloaded CRL at first time"
          : "Downloaded CRL is newer than existing one");
      // notify the change
      updatemeFile.createNewFile();
    } else {
      IoUtil.deleteFile0(tmpCrlFile);
      LOG.info("Downloaded CRL is not newer than existing one");
    }

    IoUtil.deleteFile0(updateMeNowFile);
  }

  static Properties loadProperties(File file) throws IOException {
    Properties props = new Properties();
    if (file.exists() && file.isFile()) {
      try (InputStream is = Files.newInputStream(file.toPath())) {
        props.load(is);
      }
    }
    return props;
  }

}
