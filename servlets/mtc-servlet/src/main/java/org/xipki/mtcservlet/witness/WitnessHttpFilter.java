// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.witness;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpFilter;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Simulated witnesses {@code witness1} (cosigner ID 32473.901) and {@code witness2}
 * (cosigner ID 32473.902) of the C2SP tlog-witness protocol:
 * {@code POST /witness/<name>/add-checkpoint} and {@code POST /witness/<name>/sign-subtree}.
 * <p>
 * The CA certificates of the trusted logs are read from {@code etc/mtc/cas}, the state is
 * kept in {@code data/witness/<name>}, both relative to the base directory.
 *
 * @author Lijun Liao (xipki)
 */
public class WitnessHttpFilter implements XiHttpFilter {

  private static final Logger LOG = LoggerFactory.getLogger(WitnessHttpFilter.class);

  /** Maximal size of a request body. */
  private static final int MAX_BODY_SIZE = 64 * 1024;

  private final Map<String, Witness> witnesses = new LinkedHashMap<>();

  public WitnessHttpFilter(String basedir) throws Exception {
    Path caDir = Paths.get(basedir, "etc", "mtc", "cas");
    Path dataDir = Paths.get(basedir, "data", "witness");
    for (int i = 1; i <= 2; i++) {
      String name = "witness" + i;
      witnesses.put(name, new Witness(name, TrustAnchorId.ofText("32473.90" + i), caDir,
          dataDir.resolve(name)));
    }
    LOG.info("started WitnessHttpFilter, trusted CAs in {}", caDir);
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

    // /witness/<name>/<operation>
    String[] tokens = req.getServletPath().split("/");
    Witness witness = tokens.length == 4 ? witnesses.get(tokens[2]) : null;
    if (witness == null) {
      LOG.warn("unknown servlet path {}", req.getServletPath());
      resp.sendError(HttpStatusCode.SC_NOT_FOUND);
      return;
    }

    byte[] bytes = req.getInputStream().readNBytes(MAX_BODY_SIZE + 1);
    if (bytes.length > MAX_BODY_SIZE) {
      resp.sendError(HttpStatusCode.SC_REQUEST_ENTITY_TOO_LARGE);
      return;
    }

    String body = new String(bytes, StandardCharsets.UTF_8);
    HttpResponse response;
    if (TlogWitness.ADD_CHECKPOINT.equals(tokens[3])) {
      response = witness.addCheckpoint(body);
    } else if (TlogWitness.SIGN_SUBTREE.equals(tokens[3])) {
      response = witness.signSubtree(body);
    } else {
      response = new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
    }
    response.fillResponse(resp);
  }

}
