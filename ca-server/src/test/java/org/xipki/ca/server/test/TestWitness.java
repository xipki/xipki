// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.xipki.pkix.mtc.CosignedSubtree;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Witness of the C2SP tlog-witness protocol v1.1.0 for the tests: cosigns with ML-DSA-44,
 * verifies the log signatures and the proofs, and can be switched off.
 *
 * @author Lijun Liao (xipki)
 */
final class TestWitness implements TestCosigner {

  private final HttpServer server;

  private final TrustAnchorId id;

  private final KeyPair keyPair;

  private final CosignerKey key;

  private final Map<TrustAnchorId, CosignerKey> cas = new HashMap<>();

  private final Map<TrustAnchorId, Checkpoint> latest = new HashMap<>();

  private boolean available = true;

  private volatile boolean stallBody;

  private final CountDownLatch closed = new CountDownLatch(1);

  private volatile CountDownLatch held;

  private volatile CountDownLatch heldRequest;

  private int conflicts;

  private int subtreeRequests;

  private String lastError;

  TestWitness(String id) throws Exception {
    this.id = TrustAnchorId.ofText(id);
    this.keyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    this.key = new CosignerKey(this.id, keyPair.getPublic(),
        SignAlgo.MLDSA44.algorithmIdentifier());
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/witness", this::serve);
    server.start();
  }

  public TrustAnchorId id() {
    return id;
  }

  public CosignerKey key() {
    return key;
  }

  String url() {
    return "http://127.0.0.1:" + server.getAddress().getPort() + "/witness";
  }

  /**
   * Returns the JSON entry of this witness in the cosigners file.
   */
  public String json() {
    return "{\"id\":\"" + id.text() + "\",\"url\":\"" + url() + "\",\"publicKey\":\""
        + Base64.encodeToString(keyPair.getPublic().getEncoded()) + "\"}";
  }

  public synchronized void trust(CosignerKey ca) {
    cas.put(ca.id(), ca);
  }

  synchronized void setAvailable(boolean available) {
    this.available = available;
  }

  /** Forgets the cosigned checkpoints: the next add-checkpoint gets 409. */
  synchronized void forget() {
    latest.clear();
  }

  synchronized int conflicts() {
    return conflicts;
  }

  synchronized int subtreeRequests() {
    return subtreeRequests;
  }

  synchronized String lastError() {
    return lastError;
  }

  /** Sends from now on only the headers of the responses. */
  void stallBody() {
    stallBody = true;
  }

  @Override
  public void close() {
    closed.countDown();
    server.stop(0);
  }

  /** Holds the following requests until {@link #release()}. */
  void hold() {
    held = new CountDownLatch(1);
    heldRequest = new CountDownLatch(1);
  }

  /** Waits until a request is held. */
  boolean awaitHeldRequest(long seconds) throws InterruptedException {
    return heldRequest.await(seconds, TimeUnit.SECONDS);
  }

  void release() {
    CountDownLatch h = held;
    held = null;
    if (h != null) {
      h.countDown();
    }
  }

  private void serve(HttpExchange exchange) throws IOException {
    try {
      CountDownLatch h = held;
      if (h != null) {
        heldRequest.countDown();
        try {
          h.await(30, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
          Thread.currentThread().interrupt();
        }
      }

      String path = exchange.getRequestURI().getPath();
      String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
      Object[] resp;
      synchronized (this) {
        if (!available) {
          resp = new Object[] {503, "unavailable\n"};
        } else if (path.endsWith("/" + TlogWitness.ADD_CHECKPOINT)) {
          resp = addCheckpoint(body);
        } else if (path.endsWith("/" + TlogWitness.SIGN_SUBTREE)) {
          subtreeRequests++;
          resp = signSubtree(body);
        } else {
          resp = new Object[] {404, "unknown path\n"};
        }

        int status = (Integer) resp[0];
        if (status != 200 && status != 409 && status != 503) {
          lastError = status + " " + resp[1];
        }
      }

      byte[] bytes = ((String) resp[1]).getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", resp.length > 2 ? (String) resp[2]
          : "text/plain;charset=utf-8");
      exchange.sendResponseHeaders((Integer) resp[0], bytes.length);
      if (stallBody) {
        exchange.getResponseBody().flush();
        closed.await(120, TimeUnit.SECONDS);
        return;
      }
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(bytes);
      }
    } catch (Exception ex) {
      synchronized (this) {
        lastError = "500 " + ex;
      }
      exchange.sendResponseHeaders(500, -1);
    } finally {
      exchange.close();
    }
  }

  private Object[] addCheckpoint(String body) throws Exception {
    AddCheckpointRequest req = AddCheckpointRequest.parse(body);
    Checkpoint cp = req.checkpoint().checkpoint();
    CosignerKey ca = caOf(cp.logId());
    if (ca == null) {
      return new Object[] {404, "unknown origin\n"};
    }

    NoteSignature caSig = req.checkpoint().signatureOf(ca);
    if (caSig == null || !ca.verifyCheckpoint(cp, caSig)) {
      return new Object[] {403, "no valid log signature\n"};
    }

    Checkpoint old = latest.get(cp.logId());
    long oldSize = old == null ? 0 : old.size();
    if (req.oldSize() != oldSize) {
      conflicts++;
      return new Object[] {409, oldSize + "\n", TlogWitness.MEDIA_TYPE_SIZE};
    }

    if (oldSize == 0) {
      if (!req.proof().isEmpty()) {
        return new Object[] {422, "proof for old size 0\n"};
      }
    } else if (oldSize == cp.size()) {
      if (!Arrays.equals(old.root(), cp.root())) {
        return new Object[] {422, "different root\n"};
      }
    } else if (!MerkleTree.verifySubtreeConsistency(0, oldSize, cp.size(), req.proof(),
        old.root(), cp.root())) {
      return new Object[] {422, "invalid consistency proof\n"};
    }

    latest.put(cp.logId(), cp);
    NoteSignature sig = cp.sign(key, this::sign, Instant.now().getEpochSecond());
    return new Object[] {200, sig.line()};
  }

  private Object[] signSubtree(String body) throws Exception {
    SignSubtreeRequest req = SignSubtreeRequest.parse(body);
    Checkpoint cp = req.checkpoint().checkpoint();
    if (caOf(cp.logId()) == null) {
      return new Object[] {404, "unknown origin\n"};
    }

    if (req.checkpoint().signatures().size() != 1
        || !key.verifyCheckpoint(cp, req.checkpoint().signatures().get(0))) {
      return new Object[] {403, "no own cosignature\n"};
    }

    if (!MerkleTree.verifySubtreeConsistency(req.start(), req.end(), cp.size(), req.proof(),
        req.hash(), cp.root())) {
      return new Object[] {422, "invalid subtree consistency proof\n"};
    }

    byte[] sig = sign(CosignedSubtree.encode(id, 0, cp.logId(), req.start(), req.end(),
        req.hash()));
    return new Object[] {200, TlogWitness.encodeSubtreeCosignature(sig)};
  }

  private CosignerKey caOf(TrustAnchorId logId) {
    long[] arcs = logId.arcs();
    return arcs.length < 3 ? null
        : cas.get(TrustAnchorId.ofArcs(Arrays.copyOf(arcs, arcs.length - 2)));
  }

  private byte[] sign(byte[] message) throws Exception {
    Signature sig = Signature.getInstance("ML-DSA-44");
    sig.initSign(keyPair.getPrivate());
    sig.update(message);
    return sig.sign();
  }

}
