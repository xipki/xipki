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
import org.xipki.pkix.mtc.TlogMirror;
import org.xipki.pkix.mtc.TlogMirror.AddEntriesRequest;
import org.xipki.pkix.mtc.TlogMirror.EntryPackage;
import org.xipki.pkix.mtc.TlogMirror.MirrorInfo;
import org.xipki.pkix.mtc.TlogMirror.PackageRange;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/**
 * Mirror of the C2SP tlog-mirror protocol v0.1.0 for the tests: keeps the entries in memory,
 * verifies the log signatures and the proofs of the packages, cosigns with ML-DSA-44, and can
 * be switched off.
 *
 * @author Lijun Liao (xipki)
 */
final class TestMirror implements TestCosigner {

  private static final class LogCopy {

    private final List<byte[]> entries = new ArrayList<>();

    private final List<byte[]> leaves = new ArrayList<>();

    private Checkpoint pending;

    private Checkpoint mirrored;

    private long mirroredSize() {
      return mirrored == null ? 0 : mirrored.size();
    }

  }

  private final HttpServer server;

  private final TrustAnchorId id;

  private final KeyPair keyPair;

  private final CosignerKey key;

  private final Map<TrustAnchorId, CosignerKey> cas = new HashMap<>();

  private final Map<TrustAnchorId, LogCopy> logs = new HashMap<>();

  private boolean available = true;

  /** Maximal number of packages processed per request, 0 for all. */
  private int maxPackages;

  private volatile long uploadDelayMs;

  private int uploadRequests;

  private long receivedEntries;

  private boolean gzipped = true;

  private String lastError;

  TestMirror(String id) throws Exception {
    this.id = TrustAnchorId.ofText(id);
    this.keyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    this.key = new CosignerKey(this.id, keyPair.getPublic(),
        SignAlgo.MLDSA44.algorithmIdentifier());
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/mirror", this::serve);
    server.start();
  }

  public TrustAnchorId id() {
    return id;
  }

  public CosignerKey key() {
    return key;
  }

  String url() {
    return "http://127.0.0.1:" + server.getAddress().getPort() + "/mirror";
  }

  /**
   * Returns the JSON entry of this mirror in the cosigners file.
   */
  public String json() {
    return "{\"id\":\"" + id.text() + "\",\"type\":\"mirror\",\"url\":\"" + url()
        + "\",\"publicKey\":\"" + Base64.encodeToString(keyPair.getPublic().getEncoded())
        + "\"}";
  }

  public synchronized void trust(CosignerKey ca) {
    cas.put(ca.id(), ca);
  }

  synchronized void setAvailable(boolean available) {
    this.available = available;
  }

  synchronized void setMaxPackages(int maxPackages) {
    this.maxPackages = maxPackages;
  }

  /** Delays the processing of each add-entries request. */
  void setUploadDelayMs(long uploadDelayMs) {
    this.uploadDelayMs = uploadDelayMs;
  }

  /** Loses all entries and checkpoints. */
  synchronized void forget() {
    logs.clear();
  }

  /** Number of add-entries requests. */
  synchronized int uploadRequests() {
    return uploadRequests;
  }

  /** Number of entries received, also the skipped ones. */
  synchronized long receivedEntries() {
    return receivedEntries;
  }

  /** Number of entries stored for the log. */
  synchronized int storedEntries(TrustAnchorId logId) {
    LogCopy log = logs.get(logId);
    return log == null ? 0 : log.entries.size();
  }

  /** The stored entry. */
  synchronized byte[] entry(TrustAnchorId logId, int index) {
    return logs.get(logId).entries.get(index);
  }

  /** Whether all add-entries requests were gzip-compressed. */
  synchronized boolean gzipped() {
    return gzipped;
  }

  synchronized String lastError() {
    return lastError;
  }

  @Override
  public void close() {
    server.stop(0);
  }

  private void serve(HttpExchange exchange) throws IOException {
    try {
      String path = exchange.getRequestURI().getPath();
      byte[] raw = exchange.getRequestBody().readAllBytes();
      Object[] resp;
      if (path.endsWith("/" + TlogMirror.ADD_ENTRIES)) {
        Thread.sleep(uploadDelayMs);
      }
      synchronized (this) {
        if (!available) {
          resp = new Object[] {503, "unavailable\n"};
        } else if (path.endsWith("/" + TlogWitness.ADD_CHECKPOINT)) {
          resp = addCheckpoint(new String(raw, StandardCharsets.UTF_8));
        } else if (path.endsWith("/" + TlogMirror.ADD_ENTRIES)) {
          boolean gzip = "gzip".equals(exchange.getRequestHeaders().getFirst("Content-Encoding"));
          gzipped &= gzip;
          byte[] body = raw;
          if (gzip) {
            try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(raw))) {
              body = in.readAllBytes();
            }
          }
          uploadRequests++;
          resp = addEntries(body);
        } else if (path.endsWith("/" + TlogWitness.SIGN_SUBTREE)) {
          resp = signSubtree(new String(raw, StandardCharsets.UTF_8));
        } else {
          resp = new Object[] {404, "unknown path\n"};
        }

        int status = (Integer) resp[0];
        if (status != 200 && status != 202 && status != 409 && status != 503) {
          lastError = status + " " + resp[1];
        }
      }

      byte[] bytes = ((String) resp[1]).getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().set("Content-Type", resp.length > 2 ? (String) resp[2]
          : "text/plain;charset=utf-8");
      exchange.sendResponseHeaders((Integer) resp[0], bytes.length == 0 ? -1 : bytes.length);
      if (bytes.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(bytes);
        }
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

  private LogCopy log(TrustAnchorId logId) {
    return logs.computeIfAbsent(logId, k -> new LogCopy());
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

    LogCopy log = log(cp.logId());
    Checkpoint latest = log.pending != null ? log.pending : log.mirrored;
    long latestSize = latest == null ? 0 : latest.size();
    if (req.oldSize() != latestSize) {
      return new Object[] {409, latestSize + "\n", TlogWitness.MEDIA_TYPE_SIZE};
    }

    if (latestSize != 0 && latestSize != cp.size() && !MerkleTree.verifySubtreeConsistency(0,
        latestSize, cp.size(), req.proof(), latest.root(), cp.root())) {
      return new Object[] {422, "invalid consistency proof\n"};
    }

    log.pending = cp;
    // a mirror does not sign in add-checkpoint
    return new Object[] {200, ""};
  }

  private Object[] addEntries(byte[] body) throws Exception {
    AddEntriesRequest req = AddEntriesRequest.parse(body);
    if (caOf(req.logId()) == null) {
      return new Object[] {404, "unknown origin\n"};
    }

    LogCopy log = log(req.logId());
    if (log.pending == null) {
      return new Object[] {422, "no pending checkpoint\n"};
    }

    long end = req.uploadEnd();
    long next = log.entries.size();
    if (end == log.mirroredSize() && log.mirrored != null) {
      return cosign(log.mirrored);
    }
    if (end != log.pending.size()) {
      return info(409, log.pending.size(), next);
    }
    if (req.uploadStart() > next) {
      return info(409, end, next);
    }

    int processed = 0;
    for (EntryPackage p : req.packages()) {
      if (maxPackages > 0 && processed == maxPackages) {
        break;
      }
      processed++;

      PackageRange r = p.range();
      receivedEntries += r.size();
      next = log.entries.size();
      if (r.end() <= next) {
        continue;
      }

      int skip = (int) (next - r.start());
      List<byte[]> subtreeLeaves = new ArrayList<>(
          log.leaves.subList((int) r.subtreeStart(), (int) next));
      List<byte[]> newEntries = p.entries().subList(skip, p.entries().size());
      for (byte[] e : newEntries) {
        subtreeLeaves.add(MerkleTree.leafHash(e));
      }

      if (!MerkleTree.verifySubtreeConsistency(r.subtreeStart(), r.end(), end, p.proof(),
          MerkleTree.hash(subtreeLeaves, 0, subtreeLeaves.size()), log.pending.root())) {
        return new Object[] {422, "invalid proof of package " + r + "\n"};
      }
      log.entries.addAll(newEntries);
      log.leaves.addAll(subtreeLeaves.subList(subtreeLeaves.size() - newEntries.size(),
          subtreeLeaves.size()));
    }

    if (log.entries.size() == end) {
      if (!Arrays.equals(MerkleTree.hash(log.leaves, 0, (int) end), log.pending.root())) {
        return new Object[] {422, "root differs\n"};
      }
      log.mirrored = log.pending;
      return cosign(log.mirrored);
    }
    return info(202, end, log.entries.size());
  }

  private Object[] info(int status, long treeSize, long next) {
    return new Object[] {status, new MirrorInfo(treeSize, next, null).encode(),
        TlogMirror.MEDIA_TYPE_MIRROR_INFO};
  }

  private Object[] cosign(Checkpoint cp) throws Exception {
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
