// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mtc;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.Cosignature;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MerkleTree.HashSource;
import org.xipki.pkix.mtc.MerkleTree.Subtree;
import org.xipki.pkix.mtc.TlogMirror;
import org.xipki.pkix.mtc.TlogMirror.AddEntriesRequest;
import org.xipki.pkix.mtc.TlogMirror.MirrorInfo;
import org.xipki.pkix.mtc.TlogMirror.PackageRange;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.util.misc.LogUtil;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.zip.GZIPOutputStream;

/**
 * Collects the subtree cosignatures of external cosigners for a new checkpoint
 * (draft-ietf-plants-merkle-tree-certs, section 6.3, step 4):
 * <ul>
 *   <li>witnesses (C2SP tlog-witness v1.1.0): add-checkpoint, then sign-subtree for each
 *   covering subtree;</li>
 *   <li>mirrors (C2SP tlog-mirror v0.1.0): add-checkpoint (not signed by the mirror), then
 *   add-entries with the entries the mirror does not have yet, whose response contains the
 *   checkpoint cosignature of the mirror, then sign-subtree for each covering subtree.</li>
 * </ul>
 * <p>
 * Configuration file (JSON):
 * <pre>
 * {
 *   "timeout": "10s",
 *   "cosigners": [
 *     {"id": "32473.901", "url": "http://localhost:8088/mtc/witness/witness1",
 *      "publicKey": "&lt;base64 SubjectPublicKeyInfo of the ML-DSA-44 key&gt;"},
 *     {"id": "32473.903", "type": "mirror", "url": "http://localhost:8088/mtc/mirror/mirror1",
 *      "publicKey": "..."}
 *   ]
 * }
 * </pre>
 * The type is {@code witness} (default) or {@code mirror}. The url is the submission prefix,
 * the requests go to {@code <url>/add-checkpoint}, {@code <url>/add-entries} and
 * {@code <url>/sign-subtree}.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcCosigners implements AutoCloseable {

  private static final Logger LOG = LoggerFactory.getLogger(MtcCosigners.class);

  /**
   * Size of an ML-DSA-44 signature (FIPS 204).
   */
  public static final int MLDSA44_SIGNATURE_SIZE = 2420;

  public static final String TYPE_WITNESS = "witness";

  public static final String TYPE_MIRROR = "mirror";

  private static final String CT_TEXT = "text/plain;charset=utf-8";

  private static final String CT_OCTETS = "application/octet-stream";

  /** Entries per add-entries request. */
  private static final int ENTRIES_PER_REQUEST = TlogMirror.MAX_PACKAGES * TlogMirror.PACKAGE_SIZE;

  /** Time to process the last response after the deadline of the requests. */
  private static final Duration COLLECT_MARGIN = Duration.ofSeconds(1);

  /** Time for the other cosigners after the required number of cosignatures is reached. */
  private static final Duration COLLECT_GRACE = Duration.ofSeconds(1);

  /**
   * Source of the encoded entries of the log.
   */
  public interface EntrySource {

    /**
     * Reads the encoded entries [start, end).
     * @param start the first entry.
     * @param end the end (exclusive).
     * @return exactly end - start entries, in order.
     * @throws Exception if the entries could not be read.
     */
    List<byte[]> readEntries(long start, long end) throws Exception;

  }

  /**
   * An external cosigner.
   */
  public static final class Cosigner {

    private final CosignerKey key;

    private final String url;

    private final boolean mirror;

    /** Latest tree size cosigned (by mirrors: mirrored) by this cosigner, per log. */
    private final Map<TrustAnchorId, Long> cosignedSizes = new ConcurrentHashMap<>();

    /** Next entry expected by this mirror during an upload which is not completed, per log. */
    private final Map<TrustAnchorId, Long> uploadedSizes = new ConcurrentHashMap<>();

    /** Submitted tasks which are not finished, e.g. a mirror which is still catching up. */
    private final AtomicInteger openTasks = new AtomicInteger();

    /** One thread: the tasks of a cosigner run one after the other. */
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
      Thread t = new Thread(r, "mtc-cosigners");
      t.setDaemon(true);
      return t;
    });

    Cosigner(CosignerKey key, String url, boolean mirror) {
      this.key = key;
      this.url = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
      this.mirror = mirror;
    }

    public TrustAnchorId id() {
      return key.id();
    }

    public String url() {
      return url;
    }

    /**
     * Whether this cosigner is a mirror.
     * @return true for a mirror, false for a witness.
     */
    public boolean mirror() {
      return mirror;
    }

    public String type() {
      return mirror ? TYPE_MIRROR : TYPE_WITNESS;
    }

    /**
     * Returns the latest tree size cosigned by this cosigner.
     * @param logId the log ID.
     * @return the size, {@code null} if unknown.
     */
    public Long cosignedSize(TrustAnchorId logId) {
      return cosignedSizes.get(logId);
    }

    /** Returns the number of entries stored by this mirror, {@code null} if unknown. */
    private Long storedSize(TrustAnchorId logId) {
      Long uploaded = uploadedSizes.get(logId);
      return uploaded != null ? uploaded : cosignedSizes.get(logId);
    }

  }

  private final CosignerKey caKey;

  private final List<Cosigner> cosigners;

  private final int min;

  private final int mirrorsMin;

  private final Duration timeout;

  private final HttpClient client;

  private volatile boolean closed;

  private MtcCosigners(CosignerKey caKey, List<Cosigner> cosigners, int min, int mirrorsMin,
                       Duration timeout) {
    this.caKey = caKey;
    this.cosigners = Collections.unmodifiableList(cosigners);
    this.min = min;
    this.mirrorsMin = mirrorsMin;
    this.timeout = timeout;
    // own executor of the client: the cosign tasks block in send(), which needs a free thread.
    this.client = HttpClient.newBuilder().connectTimeout(timeout).build();
  }

  /**
   * Reads the configuration of the external cosigners.
   * @param control the MTC control.
   * @param basedir the base directory, against which the file is resolved.
   * @param caKey the key of the CA, which signs the checkpoints.
   * @return the cosigners, {@code null} if none is configured.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public static MtcCosigners of(MtcControl control, String basedir, CosignerKey caKey)
      throws InvalidConfException {
    if (control.cosigners() == null) {
      return null;
    }

    String file = IoUtil.resolvePath(basedir, control.cosigners());
    try {
      JsonMap conf = JsonParser.parseMap(Paths.get(file), true);
      String str = conf.getString("timeout");
      Duration timeout = str == null ? Duration.ofSeconds(10) : MtcControl.parseDuration(str);

      JsonList list = conf.getList("cosigners");
      List<Cosigner> cosigners = new ArrayList<>();
      int mirrors = 0;
      if (list != null) {
        for (JsonMap m : list.toMapList()) {
          TrustAnchorId id = TrustAnchorId.ofText(m.getNnString("id"));
          String type = m.getString("type");
          boolean mirror;
          if (type == null || TYPE_WITNESS.equals(type)) {
            mirror = false;
          } else if (TYPE_MIRROR.equals(type)) {
            mirror = true;
            mirrors++;
          } else {
            throw new InvalidConfException("cosigner " + id.text() + " has the unknown type "
                + type);
          }

          PublicKey publicKey = CryptoApiFactory.get().getPublicKey(
              SubjectPublicKeyInfo.fromEncoded(Base64.decode(m.getNnString("publicKey"))));
          CosignerKey key = new CosignerKey(id, publicKey, SignAlgo.MLDSA44.algorithmIdentifier());
          if (key.type() != TlogWitness.TYPE_MLDSA44) {
            throw new InvalidConfException("cosigner " + id.text() + " has no ML-DSA-44 key");
          }
          if (id.equals(caKey.id())) {
            throw new InvalidConfException("cosigner " + id.text() + " is the CA");
          }
          for (Cosigner c : cosigners) {
            if (c.id().equals(id)) {
              throw new InvalidConfException("duplicate cosigner " + id.text());
            }
          }
          cosigners.add(new Cosigner(key, m.getNnString("url"), mirror));
        }
      }

      if (cosigners.isEmpty()) {
        throw new InvalidConfException("no cosigner is configured in " + file);
      }

      int min = control.cosignersMin() == null ? cosigners.size() : control.cosignersMin();
      if (min > cosigners.size()) {
        throw new InvalidConfException(MtcControl.KEY_COSIGNERS_MIN + " " + min
            + " > number of cosigners " + cosigners.size());
      }

      int mirrorsMin = control.cosignersMirrorsMin();
      if (mirrorsMin > mirrors) {
        throw new InvalidConfException(MtcControl.KEY_COSIGNERS_MIRRORS_MIN + " " + mirrorsMin
            + " > number of mirrors " + mirrors);
      }
      if (mirrorsMin > min) {
        throw new InvalidConfException(MtcControl.KEY_COSIGNERS_MIRRORS_MIN + " " + mirrorsMin
            + " > " + MtcControl.KEY_COSIGNERS_MIN + " " + min);
      }
      return new MtcCosigners(caKey, cosigners, min, mirrorsMin, timeout);
    } catch (InvalidConfException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new InvalidConfException("invalid cosigners file " + file + ": " + ex.getMessage(),
          ex);
    }
  }

  public List<Cosigner> cosigners() {
    return cosigners;
  }

  public int min() {
    return min;
  }

  public int mirrorsMin() {
    return mirrorsMin;
  }

  /**
   * Collects the cosignatures of the subtrees of a new checkpoint. The cosigners are asked in
   * parallel. If the required number of cosignatures is reached, the other cosigners have
   * {@link #COLLECT_GRACE} to answer; then they continue in the background, e.g. a mirror which
   * is catching up, and are not asked again before they are finished.
   * @param checkpoint the new checkpoint.
   * @param cpTime timestamp of the CA cosignature of the checkpoint, in seconds.
   * @param cpSig the CA cosignature of the checkpoint.
   * @param tree source of the subtree hashes of the tree of the checkpoint. It is used by other
   *        threads, also after this method has returned.
   * @param entries source of the entries of the tree of the checkpoint, for the mirrors. As
   *        for tree.
   * @param subtrees the covering subtrees.
   * @return the external cosignatures of each subtree.
   * @throws IllegalStateException if a subtree has less than {@link #min()} cosignatures, or
   *         less than {@link #mirrorsMin()} from mirrors.
   */
  public Map<Subtree, List<Cosignature>> collect(Checkpoint checkpoint, long cpTime,
      byte[] cpSig, HashSource tree, EntrySource entries, List<Subtree> subtrees) {
    NoteSignature caSignature = NoteSignature.ofCheckpointSignature(caKey, cpTime, cpSig);
    TrustAnchorId logId = checkpoint.logId();
    long start = System.nanoTime();
    long end = start + requiredTime(logId, checkpoint.size(), subtrees.size())
        .plus(COLLECT_MARGIN).toNanos();

    Map<Cosigner, CompletableFuture<Map<Subtree, Cosignature>>> open = new LinkedHashMap<>();
    BlockingQueue<Cosigner> finished = new LinkedBlockingQueue<>();
    for (Cosigner c : cosignersToAsk()) {
      // no request is sent or waited for after the deadline
      long deadline = start
          + cosignerTime(c, logId, checkpoint.size(), subtrees.size()).toNanos();
      CompletableFuture<Map<Subtree, Cosignature>> f = submit(c,
          () -> cosign(c, checkpoint, caSignature, tree, entries, subtrees, deadline));
      open.put(c, f);
      f.whenComplete((sigs, ex) -> finished.add(c));
    }

    Map<Subtree, List<Cosignature>> ret = new LinkedHashMap<>();
    Map<Subtree, Integer> mirrorCounts = new HashMap<>();
    for (Subtree st : subtrees) {
      ret.put(st, new ArrayList<>(cosigners.size()));
      mirrorCounts.put(st, 0);
    }

    // also with min = 0 the cosigners have some time to answer
    boolean enough = missing(logId, ret, mirrorCounts) == null;
    if (enough) {
      end = Math.min(end, start + COLLECT_GRACE.toNanos());
    }

    while (!open.isEmpty()) {
      Cosigner c;
      try {
        c = finished.poll(Math.max(0, end - System.nanoTime()), TimeUnit.NANOSECONDS);
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException("interrupted while collecting the cosignatures", ex);
      }
      if (c == null) {
        break;
      }

      CompletableFuture<Map<Subtree, Cosignature>> f = open.remove(c);
      Map<Subtree, Cosignature> sigs = f.isCompletedExceptionally() ? Collections.emptyMap()
          : f.join();
      for (Map.Entry<Subtree, Cosignature> e : sigs.entrySet()) {
        ret.get(e.getKey()).add(e.getValue());
        if (c.mirror()) {
          mirrorCounts.merge(e.getKey(), 1, Integer::sum);
        }
      }

      if (!enough && missing(logId, ret, mirrorCounts) == null) {
        enough = true;
        end = Math.min(end, System.nanoTime() + COLLECT_GRACE.toNanos());
      }
    }

    for (Cosigner c : open.keySet()) {
      if (enough) {
        LOG.info("MTC log {}: {} {} is not needed for checkpoint {} and continues in the "
            + "background", logId.text(), c.type(), c.id().text(), checkpoint.size());
      } else {
        LOG.warn("MTC log {}: {} {} did not answer in time", logId.text(), c.type(),
            c.id().text());
        // not executed if it has not been started
        open.get(c).cancel(true);
      }
    }

    String missing = missing(logId, ret, mirrorCounts);
    if (missing != null) {
      throw new IllegalStateException(missing);
    }
    return ret;
  }

  /** Returns a description of the missing cosignatures, {@code null} if there are enough. */
  private String missing(TrustAnchorId logId, Map<Subtree, List<Cosignature>> cosignatures,
                         Map<Subtree, Integer> mirrorCounts) {
    for (Map.Entry<Subtree, List<Cosignature>> e : cosignatures.entrySet()) {
      int count = e.getValue().size();
      int mirrorCount = mirrorCounts.get(e.getKey());
      if (count < min || mirrorCount < mirrorsMin) {
        return "subtree " + e.getKey() + " of " + logId.text() + " has " + count
            + " external cosignatures (" + mirrorCount + " of mirrors), " + min + " ("
            + mirrorsMin + " of mirrors) required";
      }
    }
    return null;
  }

  /**
   * Returns the cosigners without the ones which are still busy with a previous checkpoint;
   * all cosigners if the others are not enough.
   */
  private List<Cosigner> cosignersToAsk() {
    List<Cosigner> idle = new ArrayList<>(cosigners.size());
    int mirrors = 0;
    for (Cosigner c : cosigners) {
      if (c.openTasks.get() == 0) {
        idle.add(c);
        mirrors += c.mirror() ? 1 : 0;
      }
    }
    return idle.size() >= min && mirrors >= mirrorsMin ? idle : cosigners;
  }

  private static <T> CompletableFuture<T> submit(Cosigner c, Supplier<T> task) {
    CompletableFuture<T> future = new CompletableFuture<>();
    c.openTasks.incrementAndGet();
    try {
      c.executor.execute(() -> {
        T result = null;
        Throwable error = null;
        try {
          if (!future.isDone()) {
            result = task.get();
          }
        } catch (Throwable th) {
          error = th;
        } finally {
          // before the completion: then the cosigner is idle for the next batch
          c.openTasks.decrementAndGet();
        }

        if (error == null) {
          future.complete(result);
        } else {
          LogUtil.error(LOG, error, "unexpected error of the cosigner " + c.id().text());
          future.completeExceptionally(error);
        }
      });
    } catch (RejectedExecutionException ex) {
      c.openTasks.decrementAndGet();
      throw new IllegalStateException("the cosigners are closed", ex);
    }
    return future;
  }

  /**
   * Returns the maximal duration of {@link #collect} for a checkpoint of the given size.
   * @param logId the log ID.
   * @param size the tree size.
   * @return the maximal duration.
   */
  Duration maxCollectTime(TrustAnchorId logId, long size) {
    // at most two covering subtrees
    return requiredTime(logId, size, 2).plus(COLLECT_MARGIN);
  }

  /**
   * Returns the maximal time for the required cosignatures. The witnesses may be enough: then
   * the time for the uploads to the mirrors does not count.
   */
  private Duration requiredTime(TrustAnchorId logId, long size, int subtrees) {
    int witnesses = 0;
    for (Cosigner c : cosigners) {
      witnesses += c.mirror() ? 0 : 1;
    }
    boolean mirrorsNeeded = mirrorsMin > 0 || witnesses < min;

    Duration ret = timeout.multipliedBy(2L + subtrees);
    for (Cosigner c : cosigners) {
      if (mirrorsNeeded || !c.mirror()) {
        Duration d = cosignerTime(c, logId, size, subtrees);
        ret = d.compareTo(ret) > 0 ? d : ret;
      }
    }
    return ret;
  }

  /** Returns the maximal time of the requests to the cosigner. */
  private Duration cosignerTime(Cosigner c, TrustAnchorId logId, long size, int subtrees) {
    // add-checkpoint (twice after 409) and one sign-subtree per subtree
    long requests = 2L + subtrees;
    if (c.mirror()) {
      Long known = c.storedSize(logId);
      long from = known == null || known > size ? 0 : known;
      // add-entries, with the probe and the retries after 202/409
      requests += 2 + (size - from + ENTRIES_PER_REQUEST - 1) / ENTRIES_PER_REQUEST;
    }
    return timeout.multipliedBy(requests);
  }

  /**
   * Requests the cosignatures of one cosigner. Errors are logged, the cosigner then contributes
   * no cosignature.
   */
  private Map<Subtree, Cosignature> cosign(Cosigner c, Checkpoint checkpoint,
      NoteSignature caSignature, HashSource tree, EntrySource entries, List<Subtree> subtrees,
      long deadline) {
    TrustAnchorId logId = checkpoint.logId();
    long size = checkpoint.size();
    try {
      SignedCheckpoint caNote = new SignedCheckpoint(checkpoint,
          Collections.singletonList(caSignature));

      Long known = c.cosignedSizes.get(logId);
      long oldSize = known == null || known > size ? 0 : known;
      HttpResponse<String> resp = addCheckpoint(c, oldSize, tree, caNote, deadline);
      if (resp.statusCode() == 409) {
        // the latest size cosigned by the cosigner
        long cosigned = parseSize(resp.body());
        if (cosigned > size) {
          throw new IOException("cosigner has cosigned the larger tree size " + cosigned);
        }
        if (known != null && cosigned < known) {
          // the cosigner has lost its state: the next batch gets the time for the upload
          c.cosignedSizes.put(logId, cosigned);
          c.uploadedSizes.remove(logId);
        }
        resp = addCheckpoint(c, cosigned, tree, caNote, deadline);
      }

      if (resp.statusCode() != 200) {
        throw new IOException("add-checkpoint: HTTP " + resp.statusCode() + " " + resp.body());
      }

      NoteSignature cosignerSig;
      if (c.mirror()) {
        // the mirror signs after it has stored the entries
        cosignerSig = addEntries(c, checkpoint, tree, entries, c.storedSize(logId), deadline);
      } else {
        cosignerSig = null;
        for (NoteSignature sig : TlogWitness.parseSignatureLines(resp.body())) {
          if (c.key.verifyCheckpoint(checkpoint, sig)) {
            cosignerSig = sig;
            break;
          }
        }
        if (cosignerSig == null) {
          throw new IOException("add-checkpoint: no valid cosignature of the cosigner");
        }
      }
      c.cosignedSizes.put(logId, size);
      c.uploadedSizes.remove(logId);

      SignedCheckpoint cosignerNote = new SignedCheckpoint(checkpoint,
          Collections.singletonList(cosignerSig));
      Map<Subtree, Cosignature> ret = new HashMap<>();
      for (Subtree st : subtrees) {
        byte[] hash = tree.subtreeHash(st.start(), st.end());
        List<byte[]> proof = MerkleTree.subtreeConsistencyProof(tree, st.start(), st.end(),
            size);
        String body = new SignSubtreeRequest(st.start(), st.end(), hash, proof, cosignerNote)
            .encode();
        HttpResponse<String> sresp = post(c.url + "/" + TlogWitness.SIGN_SUBTREE, body, deadline);
        if (sresp.statusCode() != 200) {
          throw new IOException("sign-subtree " + st + ": HTTP " + sresp.statusCode() + " "
              + sresp.body());
        }

        byte[] sig = TlogWitness.parseSubtreeCosignature(sresp.body());
        if (!c.key.verifySubtree(logId, st.start(), st.end(), hash, sig)) {
          throw new IOException("sign-subtree " + st + ": invalid cosignature");
        }
        ret.put(st, new Cosignature(c.id(), sig));
      }

      LOG.debug("MTC log {}: {} {} cosigned checkpoint {}", logId.text(), c.type(),
          c.id().text(), size);
      return ret;
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      LOG.warn("MTC log {}: interrupted while waiting for {} {}", logId.text(), c.type(),
          c.id().text());
    } catch (Exception ex) {
      LogUtil.warn(LOG, ex, "MTC log " + logId.text() + ": " + c.type() + " " + c.id().text()
          + " (" + c.url + ") did not cosign checkpoint " + size);
    }
    return Collections.emptyMap();
  }

  /**
   * Uploads the entries the mirror does not have, up to the checkpoint size (tlog-mirror
   * add-entries).
   * @param known the number of entries stored by the mirror as known by the CA, {@code null} if
   *        unknown.
   * @return the checkpoint cosignature of the mirror.
   */
  private NoteSignature addEntries(Cosigner c, Checkpoint checkpoint, HashSource tree,
      EntrySource entries, Long known, long deadline) throws Exception {
    long size = checkpoint.size();
    // unknown: an upload without entries, the mirror answers with its next entry
    long uploadStart = known == null || known > size ? size : known;
    byte[] ticket = new byte[0];

    long maxRounds = 3 + (size + ENTRIES_PER_REQUEST - 1) / ENTRIES_PER_REQUEST;
    for (long round = 0; round < maxRounds; round++) {
      List<PackageRange> ranges = TlogMirror.packageRanges(uploadStart, size);
      if (ranges.size() > TlogMirror.MAX_PACKAGES) {
        ranges = ranges.subList(0, TlogMirror.MAX_PACKAGES);
      }

      List<byte[]> pkgEntries;
      if (ranges.isEmpty()) {
        pkgEntries = Collections.emptyList();
      } else {
        long s = ranges.get(0).start();
        long e = ranges.get(ranges.size() - 1).end();
        ensureOpen();
        pkgEntries = entries.readEntries(s, e);
        if (pkgEntries.size() != e - s) {
          throw new IOException("read " + pkgEntries.size() + " entries of [" + s + ", " + e
              + ")");
        }
      }

      byte[] body = new AddEntriesRequest(checkpoint.logId(), uploadStart, size, ticket,
          TlogMirror.buildPackages(tree, ranges, size, pkgEntries)).encode();
      HttpResponse<String> resp = postGzip(c.url + "/" + TlogMirror.ADD_ENTRIES, body,
          deadline);
      int status = resp.statusCode();
      if (status == 200) {
        for (NoteSignature sig : TlogWitness.parseSignatureLines(resp.body())) {
          if (c.key.verifyCheckpoint(checkpoint, sig)) {
            return sig;
          }
        }
        throw new IOException("add-entries: no valid cosignature of the mirror");
      }

      if (status != 202 && status != 409) {
        throw new IOException("add-entries: HTTP " + status + " " + resp.body());
      }

      MirrorInfo info = MirrorInfo.parse(resp.body());
      if (info.treeSize() != size) {
        throw new IOException("add-entries: mirror expects the tree size " + info.treeSize()
            + " instead of " + size);
      }
      if (info.nextEntry() > size) {
        throw new IOException("add-entries: invalid next entry " + info.nextEntry());
      }
      if (status == 202 && info.nextEntry() <= uploadStart) {
        throw new IOException("add-entries: no progress at entry " + uploadStart);
      }
      uploadStart = info.nextEntry();
      // the next batch continues here if the upload is not completed in time
      c.uploadedSizes.put(checkpoint.logId(), uploadStart);
      // smaller if the mirror has lost entries
      c.cosignedSizes.computeIfPresent(checkpoint.logId(),
          (id, cosigned) -> Math.min(cosigned, info.nextEntry()));
      ticket = info.ticket();
    }

    throw new IOException("add-entries: not completed after " + maxRounds + " requests");
  }

  private HttpResponse<String> addCheckpoint(Cosigner c, long oldSize, HashSource tree,
      SignedCheckpoint note, long deadline) throws IOException, InterruptedException {
    long size = note.checkpoint().size();
    List<byte[]> proof = oldSize == 0 || oldSize == size ? Collections.emptyList()
        : MerkleTree.subtreeConsistencyProof(tree, 0, oldSize, size);
    return post(c.url + "/" + TlogWitness.ADD_CHECKPOINT,
        new AddCheckpointRequest(oldSize, proof, note).encode(), deadline);
  }

  private HttpResponse<String> post(String url, String body, long deadline)
      throws IOException, InterruptedException {
    HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(timeout)
        .header("Content-Type", CT_TEXT)
        .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
    return send(req, deadline);
  }

  /**
   * Sends the request. The timeout of the {@link HttpRequest} ends with the response headers,
   * here it covers also the response body.
   */
  private HttpResponse<String> send(HttpRequest req, long deadline)
      throws IOException, InterruptedException {
    ensureOpen();
    long nanos = Math.min(timeout.toNanos(), deadline - System.nanoTime());
    if (nanos <= 0) {
      throw new IOException("no time left for the request " + req.uri());
    }

    TextSubscriber body = new TextSubscriber();
    CompletableFuture<HttpResponse<String>> future = client.sendAsync(req, info -> body);
    try {
      return future.get(nanos, TimeUnit.NANOSECONDS);
    } catch (TimeoutException ex) {
      throw new IOException("no complete response in time from " + req.uri(), ex);
    } catch (ExecutionException ex) {
      throw new IOException("request " + req.uri() + " failed: " + ex.getCause().getMessage(),
          ex.getCause());
    } finally {
      // aborts the exchange if it is not completed. Before Java 16 the cancellation of the
      // future is not enough, the connection of a stalled body would remain open.
      if (!future.isDone()) {
        future.cancel(true);
        body.abort();
      }
    }
  }

  private void ensureOpen() throws IOException {
    if (closed) {
      throw new IOException("the cosigners are closed");
    }
  }

  /** Body as text, whose reception can be aborted. */
  private static final class TextSubscriber implements HttpResponse.BodySubscriber<String> {

    private final HttpResponse.BodySubscriber<String> delegate =
        HttpResponse.BodySubscribers.ofString(StandardCharsets.UTF_8);

    private final AtomicBoolean aborted = new AtomicBoolean();

    private volatile Flow.Subscription subscription;

    void abort() {
      aborted.set(true);
      Flow.Subscription s = subscription;
      if (s != null) {
        s.cancel();
      }
    }

    @Override
    public CompletionStage<String> getBody() {
      return delegate.getBody();
    }

    @Override
    public void onSubscribe(Flow.Subscription s) {
      subscription = s;
      if (aborted.get()) {
        s.cancel();
      } else {
        delegate.onSubscribe(s);
      }
    }

    @Override
    public void onNext(List<ByteBuffer> item) {
      delegate.onNext(item);
    }

    @Override
    public void onError(Throwable throwable) {
      delegate.onError(throwable);
    }

    @Override
    public void onComplete() {
      delegate.onComplete();
    }

  }

  private HttpResponse<String> postGzip(String url, byte[] body, long deadline)
      throws IOException, InterruptedException {
    ByteArrayOutputStream bout = new ByteArrayOutputStream(body.length / 2 + 64);
    try (GZIPOutputStream gz = new GZIPOutputStream(bout)) {
      gz.write(body);
    }

    HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(timeout)
        .header("Content-Type", CT_OCTETS).header("Content-Encoding", "gzip")
        .POST(HttpRequest.BodyPublishers.ofByteArray(bout.toByteArray())).build();
    return send(req, deadline);
  }

  private static long parseSize(String body) throws CodecException {
    String s = body.endsWith("\n") ? body.substring(0, body.length() - 1) : body;
    try {
      return Long.parseLong(s);
    } catch (NumberFormatException e) {
      throw new CodecException("invalid tree size " + s);
    }
  }

  @Override
  public void close() {
    // the threads are not interrupted, they may read from the database. They end after the
    // current request.
    closed = true;
    for (Cosigner c : cosigners) {
      c.executor.shutdown();
    }
  }

}
