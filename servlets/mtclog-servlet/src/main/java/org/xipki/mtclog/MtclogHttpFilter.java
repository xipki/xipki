// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtclog;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceConf;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.TlogTiles;
import org.xipki.pkix.mtc.TlogTiles.TileName;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpFilter;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;
import org.xipki.util.misc.LogUtil;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPOutputStream;

/**
 * Serves the issuance logs of Merkle Tree CAs, read-only and without authentication: C2SP
 * tlog-tiles with the profile mtc-tlog, see {@link TlogTiles}. The path is
 * {@code /<CA ID>/<log number>/<resource>}.
 * <p>
 * Only the logs of the CAs whose certificates are configured are served. The certificates
 * provide the CA IDs and the keys to verify the checkpoints; no private key is needed.
 *
 * @author Lijun Liao (xipki)
 */
public class MtclogHttpFilter implements XiHttpFilter {

  private static final Logger LOG = LoggerFactory.getLogger(MtclogHttpFilter.class);

  private static final String CONF_FILE = "etc/mtclog/mtclog.json";

  private static final String CT_TEXT = "text/plain;charset=utf-8";

  private static final String CT_BINARY = "application/octet-stream";

  private static final String CACHE_CONTROL = "Cache-Control";

  private static final String IMMUTABLE = "public,max-age=31536000,immutable";

  /** The log number has at most 16 bits. */
  private static final Pattern PATH_PATTERN =
      Pattern.compile("/([0-9.]{1,200})/([1-9][0-9]{0,4})/([a-zA-Z0-9/.]{1,100})");

  /** {@code null} if there is no CA. */
  private final LogStore store;

  private final Map<String, CosignerKey> caKeys;

  /** The existing logs. Requests for others do not add an entry. */
  private final Map<String, IssuanceLog> logs = new ConcurrentHashMap<>();

  MtclogHttpFilter(LogStore store, Map<String, CosignerKey> caKeys) {
    this.store = store;
    this.caKeys = caKeys;
  }

  static MtclogHttpFilter ofConfFile(String basedir) throws Exception {
    JsonMap json = JsonParser.parseMap(Paths.get(basedir, CONF_FILE), true);
    List<String> files = json.getStringList("caCerts");
    Map<String, CosignerKey> caKeys = readCaKeys(files == null ? List.of() : files, basedir);
    if (caKeys.isEmpty()) {
      LOG.warn("no CA certificate is configured in {}, no log is served", CONF_FILE);
      return new MtclogHttpFilter(null, caKeys);
    }

    DataSourceConf conf = DataSourceConf.parse(json.getNnMap("datasource"));
    LogStore store = new LogStore(
        new DataSourceFactory().createDataSource(conf.name(), conf.conf(), basedir));
    LOG.info("serve the issuance logs of the CAs {}", caKeys.keySet());
    return new MtclogHttpFilter(store, caKeys);
  }

  static Map<String, CosignerKey> readCaKeys(List<String> files, String basedir)
      throws InvalidConfException {
    Map<String, CosignerKey> ret = new HashMap<>();
    for (String file : files) {
      CosignerKey key;
      try {
        key = MtcCaCert.of(CertUtil.parseCert(
            FileOrBinary.ofFile(file).readContent(basedir))).cosignerKey();
      } catch (Exception e) {
        throw new InvalidConfException(file + " is not a certificate of a Merkle Tree CA: "
            + e.getMessage(), e);
      }

      String caId = key.id().text();
      if (ret.put(caId, key) != null) {
        throw new InvalidConfException("more than one certificate of the CA " + caId);
      }
      if (key.type() != TlogWitness.TYPE_MLDSA44) {
        LOG.warn("the key of the CA {} is not an ML-DSA-44 key as required by the profile "
            + "mtc-tlog: only XiPKI can verify the signature of its checkpoints", caId);
      }
    }
    return ret;
  }

  @Override
  public void destroy() {
    if (store != null) {
      store.close();
    }
  }

  @Override
  public void doFilter(XiHttpRequest req, XiHttpResponse resp) throws IOException {
    String method = req.getMethod();
    boolean head = "HEAD".equalsIgnoreCase(method);
    HttpResponse r;
    if (!head && !"GET".equalsIgnoreCase(method)) {
      r = error(HttpStatusCode.SC_METHOD_NOT_ALLOWED).putHeader("Allow", "GET, HEAD");
    } else {
      r = get(req.getServletPath(), acceptsGzip(req.getHeader("Accept-Encoding")));
    }

    if (!head || r.body() == null) {
      r.fillResponse(resp);
      return;
    }

    // same headers as for GET, without body
    int len = r.body().length;
    HttpResponse r2 = new HttpResponse(r.statusCode(), r.contentType(), null, null);
    r2.headers().putAll(r.headers());
    r2.fillResponse(resp);
    resp.setContentLength(len);
  }

  private static HttpResponse error(int statusCode) {
    // An entry which does not exist now may exist in a second: no proxy may keep the answer.
    return new HttpResponse(statusCode).putHeader(CACHE_CONTROL, "no-store");
  }

  HttpResponse get(String path, boolean gzip) {
    try {
      HttpResponse r = get0(path, gzip);
      return r != null ? r : error(HttpStatusCode.SC_NOT_FOUND);
    } catch (DataAccessException e) {
      LogUtil.error(LOG, e, "could not read " + path + " from the database");
      return error(HttpStatusCode.SC_SERVICE_UNAVAILABLE);
    } catch (Exception e) {
      LogUtil.error(LOG, e, "could not provide " + path);
      return error(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }
  }

  private HttpResponse get0(String path, boolean gzip) throws DataAccessException, IOException {
    Matcher m = path == null ? null : PATH_PATTERN.matcher(path);
    if (m == null || !m.matches() || !caKeys.containsKey(m.group(1))) {
      return null;
    }

    String resource = m.group(3);
    boolean checkpoint = TlogTiles.CHECKPOINT.equals(resource);
    boolean landmarks = TlogTiles.LANDMARKS.equals(resource);
    TileName tile = checkpoint || landmarks ? null : TileName.parse(resource);
    if (!checkpoint && !landmarks && tile == null) {
      return null;
    }

    IssuanceLog log = getLog(m.group(1), Integer.parseInt(m.group(2)));
    if (log == null) {
      return null;
    }

    if (tile == null) {
      byte[] body = checkpoint ? log.checkpoint() : log.landmarks();
      return body == null ? null : new HttpResponse(HttpStatusCode.SC_OK, CT_TEXT, null, body)
          .putHeader(CACHE_CONTROL, checkpoint ? "public,max-age=1" : "public,max-age=5");
    }

    byte[] body = log.tile(tile);
    if (body == null) {
      return null;
    }

    boolean compress = gzip && tile.isEntries();
    HttpResponse r = new HttpResponse(HttpStatusCode.SC_OK, CT_BINARY, null,
        compress ? gzip(body) : body).putHeader(CACHE_CONTROL, IMMUTABLE);
    if (tile.isEntries()) {
      r.putHeader("Vary", "Accept-Encoding");
    }
    return compress ? r.putHeader("Content-Encoding", "gzip") : r;
  }

  private IssuanceLog getLog(String caId, int logNumber) throws DataAccessException {
    String key = caId + "/" + logNumber;
    IssuanceLog log = logs.get(key);
    if (log != null) {
      return log;
    }

    LogStore.LogRow row = store.getLog(caId, logNumber);
    return row == null ? null : logs.computeIfAbsent(key,
        k -> new IssuanceLog(store, caKeys.get(caId), logNumber, row.id));
  }

  private static byte[] gzip(byte[] data) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(data.length / 2 + 64);
    try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
      gz.write(data);
    }
    return out.toByteArray();
  }

  static boolean acceptsGzip(String acceptEncoding) {
    if (acceptEncoding == null) {
      return false;
    }

    for (String coding : acceptEncoding.toLowerCase(Locale.ROOT).split(",")) {
      List<String> parts = new ArrayList<>();
      for (String part : coding.split(";")) {
        parts.add(part.trim());
      }
      if ("gzip".equals(parts.get(0))) {
        // not acceptable: q=0, q=0.0, ...
        return parts.size() == 1 || !parts.get(1).matches("q=0(\\.0*)?");
      }
    }
    return false;
  }

}
