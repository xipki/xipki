// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.mirror;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TlogMirror;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpFilter;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.zip.GZIPInputStream;

/**
 * Simulated mirror {@code mirror1} (cosigner ID 32473.903) of the C2SP tlog-mirror protocol:
 * {@code POST /mirror/mirror1/add-checkpoint}, {@code POST /mirror/mirror1/add-entries} (also
 * gzip-compressed) and {@code POST /mirror/mirror1/sign-subtree}.
 * <p>
 * The CA certificates of the trusted logs are read from {@code etc/mtc/cas}, the mirrored logs
 * are kept in {@code data/mirror/mirror1}, both relative to the base directory.
 *
 * @author Lijun Liao (xipki)
 */
public class MirrorHttpFilter implements XiHttpFilter {

  private static final Logger LOG = LoggerFactory.getLogger(MirrorHttpFilter.class);

  public static final String NAME = "mirror1";

  public static final TrustAnchorId ID = TrustAnchorId.ofText("32473.903");

  /** Maximal size of the body of add-checkpoint and sign-subtree. */
  private static final int MAX_TEXT_SIZE = 64 * 1024;

  /** Maximal size of the (uncompressed) body of add-entries. */
  private static final int MAX_ENTRIES_SIZE = 64 * 1024 * 1024;

  private final Mirror mirror;

  public MirrorHttpFilter(String basedir) throws Exception {
    Path caDir = Paths.get(basedir, "etc", "mtc", "cas");
    mirror = new Mirror(NAME, ID, caDir, Paths.get(basedir, "data", "mirror", NAME));
    LOG.info("started MirrorHttpFilter, trusted CAs in {}", caDir);
  }

  @Override
  public void destroy() {
  }

  @Override
  public void doFilter(XiHttpRequest req, XiHttpResponse resp) throws IOException {
    if (!"POST".equalsIgnoreCase(req.getMethod())) {
      resp.setStatus(HttpStatusCode.SC_METHOD_NOT_ALLOWED);
      return;
    }

    // /mirror/<name>/<operation>
    String[] tokens = req.getServletPath().split("/");
    if (tokens.length != 4 || !NAME.equals(tokens[2])) {
      LOG.warn("unknown servlet path {}", req.getServletPath());
      resp.sendError(HttpStatusCode.SC_NOT_FOUND);
      return;
    }

    String op = tokens[3];
    HttpResponse response;
    if (TlogMirror.ADD_ENTRIES.equals(op)) {
      String encoding = req.getHeader("Content-Encoding");
      byte[] body;
      if (encoding == null || "identity".equalsIgnoreCase(encoding)) {
        body = read(req.getInputStream(), MAX_ENTRIES_SIZE);
      } else if ("gzip".equalsIgnoreCase(encoding)) {
        try (InputStream in = new GZIPInputStream(req.getInputStream())) {
          body = read(in, MAX_ENTRIES_SIZE);
        } catch (IOException e) {
          LOG.warn("invalid gzip body: {}", e.getMessage());
          resp.sendError(HttpStatusCode.SC_BAD_REQUEST);
          return;
        }
      } else {
        resp.sendError(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE);
        return;
      }

      if (body == null) {
        resp.sendError(HttpStatusCode.SC_REQUEST_ENTITY_TOO_LARGE);
        return;
      }
      response = mirror.addEntries(body);
    } else {
      byte[] bytes = read(req.getInputStream(), MAX_TEXT_SIZE);
      if (bytes == null) {
        resp.sendError(HttpStatusCode.SC_REQUEST_ENTITY_TOO_LARGE);
        return;
      }

      String body = new String(bytes, StandardCharsets.UTF_8);
      if (TlogWitness.ADD_CHECKPOINT.equals(op)) {
        response = mirror.addCheckpoint(body);
      } else if (TlogWitness.SIGN_SUBTREE.equals(op)) {
        response = mirror.signSubtree(body);
      } else {
        response = new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
      }
    }
    response.fillResponse(resp);
  }

  /** Returns {@code null} if the body is too large. */
  private static byte[] read(InputStream in, int maxSize) throws IOException {
    byte[] bytes = in.readNBytes(maxSize + 1);
    return bytes.length > maxSize ? null : bytes;
  }

}
