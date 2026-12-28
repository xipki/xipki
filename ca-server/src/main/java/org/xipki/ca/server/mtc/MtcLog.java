// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mtc;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.Cosignature;
import org.xipki.pkix.mtc.CosignedSubtree;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.server.mtc.MtcStore.EntryRow;
import org.xipki.ca.server.mtc.MtcStore.Landmark;
import org.xipki.ca.server.mtc.MtcStore.LogInfo;
import org.xipki.ca.server.mtc.MtcStore.SubtreeRow;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.datasource.DataAccessException;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MerkleTree.Subtree;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.util.misc.LogUtil;

import java.io.Closeable;
import java.lang.management.ManagementFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Issuance log of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs, sections 5 and 6).
 * <p>
 * Certificates are issued in batches: the index of an entry is reserved before the
 * TBSCertificate is built (the serial number contains the index), the entry is submitted,
 * and every batch interval the submitted entries are appended to the log, the covering
 * subtrees are cosigned (timestamp 0) and a new checkpoint is cosigned.
 * <p>
 * Every few minutes / hours (landmark interval) a new landmark is allocated.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcLog implements Closeable {

  /**
   * A subtree signed by the CA cosigner with timestamp 0.
   */
  public static final class SignedSubtree {

    private final long start;

    private final long end;

    private final byte[] hash;

    private final byte[] signature;

    private final List<Cosignature> cosignatures;

    SignedSubtree(long start, long end, byte[] hash, byte[] signature,
                  List<Cosignature> cosignatures) {
      this.start = start;
      this.end = end;
      this.hash = hash;
      this.signature = signature;
      this.cosignatures = cosignatures == null ? Collections.emptyList()
          : Collections.unmodifiableList(cosignatures);
    }

    /**
     * Returns the cosignatures of the external cosigners (timestamp 0).
     * @return the external cosignatures, may be empty.
     */
    public List<Cosignature> cosignatures() {
      return cosignatures;
    }

    public long start() {
      return start;
    }

    public long end() {
      return end;
    }

    public byte[] hash() {
      return hash.clone();
    }

    public byte[] signature() {
      return signature.clone();
    }

    public boolean contains(long index) {
      return index >= start && index < end;
    }

  }

  /**
   * Inclusion proof of an entry in a landmark subtree.
   */
  public static final class LandmarkProof {

    private final int logNumber;

    private final long landmarkNumber;

    private final Subtree subtree;

    private final List<byte[]> inclusionProof;

    LandmarkProof(int logNumber, long landmarkNumber, Subtree subtree,
                  List<byte[]> inclusionProof) {
      this.logNumber = logNumber;
      this.landmarkNumber = landmarkNumber;
      this.subtree = subtree;
      this.inclusionProof = inclusionProof;
    }

    public int logNumber() {
      return logNumber;
    }

    public long landmarkNumber() {
      return landmarkNumber;
    }

    public Subtree subtree() {
      return subtree;
    }

    public List<byte[]> inclusionProof() {
      return inclusionProof;
    }

  }

  /**
   * Result of a submitted entry: the signed subtree containing the entry, and the inclusion
   * proof of the entry in it. The proof is computed with the tree of the batch.
   */
  public static final class Inclusion {

    private final SignedSubtree subtree;

    private final List<byte[]> proof;

    Inclusion(SignedSubtree subtree, List<byte[]> proof) {
      this.subtree = subtree;
      this.proof = proof;
    }

    public SignedSubtree subtree() {
      return subtree;
    }

    public List<byte[]> proof() {
      return proof;
    }

  }

  /**
   * Data stored with a certificate entry, which is not in the log: with it the certificate can
   * be rebuilt if the CA has no record of it (see {@link Reconciler}).
   */
  public static final class EntryMeta {

    private final byte[] spki;

    private final Integer profileId;

    private final Integer requestorId;

    private final String transactionId;

    public EntryMeta(byte[] spki, Integer profileId, Integer requestorId,
                     String transactionId) {
      this.spki = Args.notNull(spki, "spki");
      this.profileId = profileId;
      this.requestorId = requestorId;
      // the column TID has at most 43 characters (base64 of 256 bits).
      this.transactionId = transactionId == null || transactionId.length() > 43
          ? null : transactionId;
    }

    /**
     * Returns the public key of the certificate.
     * @return the DER encoded SubjectPublicKeyInfo, or the CBOR encoded C509SubjectPublicKeyInfo
     *         if the entry is one of a C509 certificate.
     */
    public byte[] spki() {
      return spki;
    }

    public Integer profileId() {
      return profileId;
    }

    public Integer requestorId() {
      return requestorId;
    }

    public String transactionId() {
      return transactionId;
    }

  }

  /**
   * Records the certificates of logged entries the CA has no record of, e.g. after a crash
   * between the storage of the entry and the storage of the certificate.
   */
  public interface Reconciler {

    /**
     * Records the certificate of a logged entry, if the CA has no record of it.
     * @param serialNumber the serial number.
     * @param entry the log entry.
     * @param meta the data stored with the entry.
     * @param inclusion the inclusion of the entry in a signed subtree, or {@code null} if no
     *        signed subtree covers it.
     * @return whether the certificate has been recorded now.
     * @throws Exception if the certificate could not be recorded.
     */
    boolean reconcile(long serialNumber, MtcLogEntry entry, EntryMeta meta,
                      Inclusion inclusion) throws Exception;

  }

  /**
   * The entry is not and will not be in the log.
   */
  public static final class NotLoggedException extends IllegalStateException {

    NotLoggedException(String message) {
      super(message);
    }

    NotLoggedException(String message, Throwable cause) {
      super(message, cause);
    }

  }

  /**
   * Inconsistency between the log in memory and the database.
   */
  private static final class InconsistencyException extends Exception {

    InconsistencyException(String message) {
      super(message);
    }

  }

  /**
   * The lease is held by another CA instance.
   */
  private static final class LeaseLostException extends Exception {

    LeaseLostException(TrustAnchorId logId) {
      super("MTC log " + logId + ": the lease has been taken over by another CA instance; "
          + "only one CA instance may write the log");
    }

  }

  private static final Logger LOG = LoggerFactory.getLogger(MtcLog.class);

  private static final long MAX_INDEX = (1L << 48) - 1;

  /** Leaf hashes read per step when the tiles are rebuilt or checked. */
  private static final int REBUILD_CHUNK = 1 << 16;

  /**
   * Reservations that are neither submitted nor cancelled after this time are filled with
   * null_entry.
   */
  private static final long RESERVATION_TIMEOUT_MS = 60_000;

  /**
   * Failing batches (database or signer errors) are retried during this time, after that the
   * log is marked as failed.
   */
  private static final long MAX_RETRY_MS = 60_000;

  private static final int HASH_SIZE = 32;

  /**
   * Duration of the lease (see {@link #acquireLease()}), it is renewed every
   * {@link #LEASE_RENEW_MS}. The clocks of the CA instances must be synchronized.
   */
  private static final long LEASE_MS = 30_000;

  private static final long LEASE_RENEW_MS = 10_000;

  /**
   * No batch is written if the lease expires within this time.
   */
  private static final long LEASE_MARGIN_MS = 5_000;

  /**
   * Certificates which have not been recorded by the CA this time after the maximal waiting
   * time ({@link #maxWaitTime()}) are reconciled.
   */
  private static final Duration STALE_MARGIN = Duration.ofMinutes(5);

  private static final long STALE_CHECK_MS = 60_000;

  private final String leaseOwner = newLeaseOwner();

  private long leaseWaitMs = LEASE_MS + LEASE_MARGIN_MS;

  private volatile long leaseUntil;

  private final TrustAnchorId caId;

  private final MtcControl control;

  private final MtcStore store;

  private final AtomicContentSigner cosigner;

  /**
   * External cosigners, or {@code null}.
   */
  private final MtcCosigners cosigners;

  /**
   * Upper bound of the size of the CA signatures, 0 if unknown. Used by the size estimation
   * until the first signature of the log is known.
   */
  private final int maxSignatureSize;

  private final Object lock = new Object();

  /** Held for a whole batch, to run one batch after the other; taken before {@link #lock}. */
  private final Object batchLock = new Object();

  private final Map<Long, MtcLogEntry> submitted = new HashMap<>();

  private final Map<Long, Long> reservedAt = new HashMap<>();

  private final Map<Long, CompletableFuture<Inclusion>> waiters = new HashMap<>();

  private final Map<Long, EntryMeta> submittedMeta = new HashMap<>();

  /**
   * Certificate entries in the tree whose certificate is not (yet) recorded by the CA: index
   * and time (epoch milliseconds) at which the entry has been appended.
   */
  private final TreeMap<Long, Long> unrecorded = new TreeMap<>();

  private volatile Reconciler reconciler;

  /**
   * Certificates recorded by the CA before their entries have been appended to the tree.
   */
  private final Set<Long> recordedEarly = new HashSet<>();

  /**
   * Stored entries whose certificates are recorded by the CA: their pending rows are deleted
   * with the next batch.
   */
  private final List<Long> recordedStored = new ArrayList<>();

  /**
   * notAfter (epoch seconds) of the certificate entries not covered by a landmark yet: the
   * expiry of the next landmark is not before any of them (section 6.4.1).
   */
  private final TreeMap<Long, Long> notAfterSinceLandmark = new TreeMap<>();

  /**
   * notBefore of the first certificate entry not covered by a landmark at the time of loading,
   * {@code null} if there is none.
   */
  private Instant uncoveredSince;

  private LogInfo logInfo;

  private TrustAnchorId logId;

  private MerkleLog tree;

  private long checkpointSize;

  private long nextIndex;

  private List<Landmark> landmarks;

  /** Whether the storage of a landmark failed and the landmarks must be read again. */
  private boolean landmarksUncertain;

  /**
   * Entries whose storage failed: the commit may have succeeded nevertheless.
   */
  private List<EntryRow> pendingRows;

  /**
   * Start of the current series of failing batches, 0 if the last batch was successful.
   */
  private long failingSince;

  private int signatureLength;

  private volatile boolean failed;

  private volatile String failureMessage;

  private volatile boolean closed;

  private volatile ScheduledExecutorService executor;

  /** Renews the lease on its own thread, also while a batch waits for the external cosigners. */
  private volatile ScheduledExecutorService leaseExecutor;

  private ScheduledFuture<?> landmarkFuture;

  public MtcLog(TrustAnchorId caId, MtcControl control, MtcStore store,
                AtomicContentSigner cosigner) {
    this(caId, control, store, cosigner, null, 0);
  }

  /**
   * Constructor.
   * @param caId the CA ID.
   * @param control the MTC control.
   * @param store the MTC database.
   * @param cosigner the signer of the CA.
   * @param cosigners the external cosigners, may be {@code null}. Closed with this log.
   * @param maxSignatureSize upper bound of the size of the CA signatures, see
   *        {@link org.xipki.ca.server.CertSizeEstimator#maxSignatureSize}; 0 if unknown.
   */
  public MtcLog(TrustAnchorId caId, MtcControl control, MtcStore store,
                AtomicContentSigner cosigner, MtcCosigners cosigners, int maxSignatureSize) {
    this.caId = Args.notNull(caId, "caId");
    this.control = Args.notNull(control, "control");
    this.store = Args.notNull(store, "store");
    this.cosigner = Args.notNull(cosigner, "cosigner");
    this.cosigners = cosigners;
    this.maxSignatureSize = Math.max(0, maxSignatureSize);
  }

  /**
   * Returns the external cosigners.
   * @return the external cosigners, {@code null} if none is configured.
   */
  public MtcCosigners cosigners() {
    return cosigners;
  }

  /**
   * Loads the active log from the database, verifies the latest checkpoint, cosigns the stored
   * entries not covered by it, records the certificates of logged entries the CA has no record
   * of, and starts the batch and landmark tasks.
   * @param reconciler records the certificates of logged entries the CA has no record of.
   * @throws DataAccessException if database error occurs.
   * @throws IllegalStateException if the log is not consistent with the latest checkpoint.
   */
  public void init(Reconciler reconciler) throws DataAccessException {
    Args.notNull(reconciler, "reconciler");
    acquireLease();

    // before the first batch: it may wait for the external cosigners longer than the lease.
    ScheduledExecutorService leaseEx = newExecutor("mtc-lease-");
    leaseExecutor = leaseEx;
    leaseEx.scheduleAtFixedRate(this::renewLease, LEASE_RENEW_MS, LEASE_RENEW_MS,
        TimeUnit.MILLISECONDS);

    long landmarkDelayMs;
    synchronized (lock) {
      loadLog(store.getOrCreateActiveLog(caId.text()));

      if (tree.size() > checkpointSize) {
        // stored entries of the previous run, cosigned now so that their certificates can
        // be rebuilt with a valid proof.
        try {
          runBatch0();
        } catch (LeaseLostException ex) {
          throw new IllegalStateException(ex.getMessage(), ex);
        } catch (Exception ex) {
          LogUtil.warn(LOG, ex, "MTC log " + logId + ": could not cosign the stored entries");
        }
      }

      reconcile(reconciler);
      landmarkDelayMs = firstLandmarkDelayMs();
    }
    this.reconciler = reconciler;

    ScheduledExecutorService ex = newExecutor("mtc-");
    executor = ex;

    long batchMs = Math.max(10, control.batchInterval().toMillis());
    ex.scheduleWithFixedDelay(this::runBatch, 0, batchMs, TimeUnit.MILLISECONDS);

    long landmarkMs = control.landmarkInterval().toMillis();
    landmarkFuture = ex.scheduleAtFixedRate(this::runLandmark,
        landmarkDelayMs, landmarkMs, TimeUnit.MILLISECONDS);

    ex.scheduleWithFixedDelay(() -> reconcileStale(maxWaitTime().plus(STALE_MARGIN)),
        STALE_CHECK_MS, STALE_CHECK_MS, TimeUnit.MILLISECONDS);
  }

  /**
   * Returns the delay of the first landmark after the start: otherwise a CA which is restarted
   * more often than the landmark interval would never allocate one. The time of the last
   * landmark is not stored. It is estimated by the issuance of the first certificate after it
   * and by its expiry (allocation time plus max.cert.lifetime, if not extended).
   */
  private long firstLandmarkDelayMs() {
    long intervalMs = control.landmarkInterval().toMillis();
    if (uncoveredSince == null) {
      return intervalMs;
    }

    long now = System.currentTimeMillis();
    long last = uncoveredSince.getEpochSecond() * 1000;
    if (!landmarks.isEmpty()) {
      // notBefore may be earlier than the issuance
      long allocatedAt = landmarks.get(landmarks.size() - 1).expiry * 1000
          - control.maxCertLifetime().toMillis();
      if (allocatedAt <= now) {
        last = Math.max(last, allocatedAt);
      }
    }

    // notBefore may be in the future
    return Math.min(intervalMs, Math.max(0, last + intervalMs - now));
  }

  private ScheduledExecutorService newExecutor(String threadNamePrefix) {
    return Executors.newSingleThreadScheduledExecutor(r -> {
      Thread t = new Thread(r, threadNamePrefix + caId.text());
      t.setDaemon(true);
      return t;
    });
  }

  private static String newLeaseOwner() {
    return ManagementFactory.getRuntimeMXBean().getName() + "/"
        + UUID.randomUUID().toString().substring(0, 8);
  }

  /**
   * Sets the maximal time {@link #init()} waits for the lease held by another CA instance,
   * e.g. by a CA instance that terminated without releasing it. Default: the lease duration.
   * @param leaseWait the maximal waiting time.
   */
  public void setLeaseWait(Duration leaseWait) {
    this.leaseWaitMs = Args.notNull(leaseWait, "leaseWait").toMillis();
  }

  /**
   * Only one CA instance may write the issuance logs of a CA: the instance holds a lease in
   * the MTC database, which it renews periodically.
   */
  private void acquireLease() throws DataAccessException {
    long deadline = System.currentTimeMillis() + leaseWaitMs;
    while (true) {
      long now = System.currentTimeMillis();
      String holder = store.acquireLease(caId.text(), leaseOwner, now, now + LEASE_MS);
      if (holder == null) {
        leaseUntil = now + LEASE_MS;
        LOG.info("MTC CA {}: acquired the lease as {}", caId, leaseOwner);
        return;
      }

      if (now >= deadline) {
        throw leaseHeld(caId.text(), holder);
      }

      LOG.info("MTC CA {}: waiting for the lease held by {}", caId, holder);
      try {
        Thread.sleep(Math.min(1000, Math.max(1, deadline - now)));
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException("interrupted while waiting for the MTC lease");
      }
    }
  }

  private static IllegalStateException leaseHeld(String caId, String holder) {
    return new IllegalStateException("the issuance log of the Merkle Tree CA " + caId
        + " is written by another CA instance: " + holder);
  }

  /**
   * Renews the lease now; it is renewed every 10 seconds anyway. If another CA instance has
   * taken over the lease, the log fails.
   */
  public void renewLease() {
    if (closed || failed) {
      return;
    }

    long now = System.currentTimeMillis();
    try {
      if (store.renewLease(caId.text(), leaseOwner, now + LEASE_MS)) {
        leaseUntil = now + LEASE_MS;
      } else {
        synchronized (lock) {
          if (!failed && !closed) {
            fail(new LeaseLostException(logId).getMessage(), null);
          }
        }
      }
    } catch (Throwable th) {
      // the lease expires if it cannot be renewed, then the batches are suspended.
      LogUtil.error(LOG, th, "MTC log " + logId + ": could not renew the lease");
    }
  }

  private void loadLog(LogInfo info) throws DataAccessException {
    final int dbLogId = info.id;
    TrustAnchorId id = caId.logId(info.logNumber);
    long count = store.getEntryCount(dbLogId);
    if (info.treeSize > count) {
      throw new IllegalStateException("MTC log " + id
          + ": checkpoint tree size " + info.treeSize + " > number of entries " + count);
    }

    MerkleLog newTree = openTree(id, dbLogId, count);
    if (info.treeSize > 0) {
      byte[] root = newTree.subtreeHash(0, info.treeSize);
      if (!Arrays.equals(root, info.checkpointHash)) {
        // the tiles may be wrong: the decision is made with the leaf hashes.
        LOG.warn("MTC log {}: the stored tiles are not consistent with the latest checkpoint, "
            + "rebuild them from the leaf hashes", id);
        newTree = rebuildTree(dbLogId, count);
        root = newTree.subtreeHash(0, info.treeSize);
      }

      if (!Arrays.equals(root, info.checkpointHash)) {
        throw new IllegalStateException("MTC log " + caId.logId(info.logNumber)
            + ": entries are not consistent with the latest checkpoint (PKI incident, "
            + "draft-ietf-plants-merkle-tree-certs section 12.2.1); start a new log");
      }
    }

    this.logInfo = info;
    this.logId = caId.logId(info.logNumber);
    this.tree = newTree;
    this.checkpointSize = info.treeSize;
    this.nextIndex = count;
    this.landmarks = new ArrayList<>(store.getLandmarks(dbLogId));
    this.landmarksUncertain = false;
    this.notAfterSinceLandmark.clear();
    this.uncoveredSince = null;
    long landmarkSize = landmarks.isEmpty() ? 0 : landmarks.get(landmarks.size() - 1).treeSize;
    store.readEntries(dbLogId, landmarkSize, count, (index, encoded) -> {
      Long notAfter = notAfterOf(encoded);
      if (notAfter != null) {
        notAfterSinceLandmark.put(index, notAfter);
        if (uncoveredSince == null) {
          uncoveredSince = notBeforeOf(encoded);
        }
      }
    });
    this.submitted.clear();
    this.submittedMeta.clear();
    this.reservedAt.clear();
    this.unrecorded.clear();
    this.recordedEarly.clear();
    this.recordedStored.clear();
    this.pendingRows = null;
    this.failingSince = 0;
    this.signatureLength = info.signatureLength;
    this.failed = false;
    this.failureMessage = null;

    LOG.info("loaded MTC log {}: {} entries, checkpoint size {}, {} landmarks",
        logId, count, checkpointSize, landmarks.size());
  }

  /**
   * Records the certificates of the pending entries, which the CA may have no record of.
   * Called with the lock held, before any certificate is issued.
   */
  private void reconcile(Reconciler reconciler) throws DataAccessException {
    // all pending entries of the active log are left by previous runs. One whose certificate
    // cannot be recorded (e.g. its profile was removed) must not prevent the start of the CA:
    // the certificate has not been delivered. It is retried by reconcileStale.
    Set<Long> failedIndexes = new HashSet<>();
    reconcileEntries(reconciler, logInfo, tree, checkpointSize, 0, tree.size(), failedIndexes);
    long now = System.currentTimeMillis();
    for (Long index : failedIndexes) {
      unrecorded.put(index, now);
    }

    // the certificates in the cosigned part of the previous logs remain valid.
    List<LogInfo> inactiveLogs;
    try {
      inactiveLogs = store.getInactiveLogsWithPendingEntries(caId.text());
    } catch (DataAccessException ex) {
      LogUtil.error(LOG, ex, "MTC CA " + caId + ": could not read the inactive logs");
      return;
    }

    for (LogInfo info : inactiveLogs) {
      TrustAnchorId id = caId.logId(info.logNumber);
      try {
        MerkleLog oldTree = loadTree(info.id, info.treeSize);
        if (oldTree == null) {
          LOG.warn("MTC log {}: fewer entries than the checkpoint size {}, the certificates "
              + "are recorded with placeholder proofs", id, info.treeSize);
        }
        // entries beyond the checkpoint are recorded with placeholder proofs.
        reconcileEntries(reconciler, info, oldTree, info.treeSize, 0, Long.MAX_VALUE,
            new HashSet<>());
      } catch (DataAccessException ex) {
        // retried at the next start
        LogUtil.error(LOG, ex, "MTC log " + id + ": could not reconcile the inactive log");
      }
    }
  }

  /**
   * Loads the leaf hashes of an inactive log.
   * @return the tree, or {@code null} if the log has less than {@code size} entries.
   */
  private MerkleLog loadTree(int dbLogId, long size) throws DataAccessException {
    if (store.getEntryCount(dbLogId) < size) {
      return null;
    }

    return openTree(null, dbLogId, size);
  }

  private MerkleLog.LeafSource leafSource(int dbLogId) {
    return (start, end) -> {
      try {
        return store.readLeafHashes(dbLogId, start, end);
      } catch (DataAccessException e) {
        throw new IllegalStateException("could not read leaf hashes", e);
      }
    };
  }

  private MerkleLog.TileSource tileSource(int dbLogId) {
    return (level, index) -> {
      try {
        return store.readTile(dbLogId, level, index);
      } catch (DataAccessException e) {
        throw new IllegalStateException("could not read tile", e);
      }
    };
  }

  /**
   * Opens the tree of the stored entries [0, size) from the right edge of the stored tiles;
   * rebuilds the tiles from the leaf hashes if a tile of the right edge is missing.
   * @param id the log ID for the log messages, {@code null} for an inactive log.
   */
  private MerkleLog openTree(TrustAnchorId id, int dbLogId, long size)
      throws DataAccessException {
    MerkleLog t;
    try {
      t = MerkleLog.restore(size, leafSource(dbLogId), tileSource(dbLogId));
    } catch (IllegalStateException e) {
      if (e.getCause() instanceof DataAccessException) {
        throw (DataAccessException) e.getCause();
      }
      throw e;
    }

    if (t == null) {
      LOG.warn("MTC log {}: the stored tiles are incomplete, rebuild them from the leaf hashes",
          id == null ? "(database ID " + dbLogId + ")" : id);
      t = rebuildTree(dbLogId, size);
    }
    return t;
  }

  /**
   * Builds the tree of the stored entries [0, size) from the leaf hashes, and stores its tiles.
   */
  private MerkleLog rebuildTree(int dbLogId, long size) throws DataAccessException {
    MerkleLog t = new MerkleLog(leafSource(dbLogId), tileSource(dbLogId));
    for (long start = 0; start < size; start += REBUILD_CHUNK) {
      List<byte[]> hashes = store.readLeafHashes(dbLogId, start,
          Math.min(size, start + REBUILD_CHUNK));
      store.saveTiles(dbLogId, t.tilesAfter(hashes));
      for (byte[] h : hashes) {
        t.append(h);
      }
    }
    return t;
  }

  /**
   * Records the certificates of the pending entries [from, end) which the CA has no record of,
   * and deletes their pending rows. If a certificate cannot be recorded, the error is logged and
   * the entry is skipped; it remains pending.
   * @param failedIndexes the indexes of the skipped entries are added to this set.
   * @return the indexes whose certificates are recorded now or were recorded before.
   */
  private Set<Long> reconcileEntries(Reconciler reconciler, LogInfo info, MerkleLog t,
                                     long cpSize, long from, long end, Set<Long> failedIndexes)
      throws DataAccessException {
    TrustAnchorId id = caId.logId(info.logNumber);
    final int chunk = 1000;
    Set<Long> done = new HashSet<>();
    int recordedNow = 0;
    int found = 0;
    long start = from;
    while (start < end) {
      List<MtcStore.PendingEntry> page = store.getPendingEntries(info.id, start, end, chunk);
      if (page.isEmpty()) {
        break;
      }
      found += page.size();
      start = page.get(page.size() - 1).index + 1;

      List<Long> pageDone = new ArrayList<>(page.size());
      for (MtcStore.PendingEntry e : page) {
        long serial = ((long) info.logNumber << 48) | e.index;
        try {
          MtcLogEntry entry = MtcLogEntry.decode(e.entry);
          Inclusion inclusion = storedInclusion(info.id, t, cpSize, e.index);
          if (reconciler.reconcile(serial, entry, e.meta, inclusion)) {
            recordedNow++;
          }
          pageDone.add(e.index);
        } catch (DataAccessException ex) {
          store.deletePendingEntries(info.id, pageDone);
          throw ex;
        } catch (Exception ex) {
          String msg = "MTC log " + id + ": could not record the certificate of the entry "
              + e.index + " (serial " + Long.toHexString(serial) + "): " + ex.getMessage();
          failedIndexes.add(e.index);
          LogUtil.error(LOG, ex, msg + "; it remains pending and is retried later");
        }
      }

      store.deletePendingEntries(info.id, pageDone);
      done.addAll(pageDone);
    }

    if (recordedNow > 0) {
      LOG.warn("MTC log {}: recorded {} certificates, which are in the log but were unknown to"
          + " the CA, as revoked", id, recordedNow);
    }
    if (found > 0) {
      LOG.info("MTC log {}: reconciled {} of {} pending certificate entries", id, done.size(),
          found);
    }
    return done;
  }

  /**
   * Returns the inclusion of a stored entry in its stored signed subtree.
   * @return the inclusion, or {@code null} if no signed subtree covers the entry, or if the
   *         subtree does not match the entries (inconsistent log).
   */
  private Inclusion storedInclusion(int dbLogId, MerkleLog t, long cpSize, long index)
      throws DataAccessException {
    if (t == null || index >= cpSize) {
      return null;
    }

    SubtreeRow row = store.getSignedSubtree(dbLogId, index);
    if (row == null || row.end > t.size()
        || !Arrays.equals(row.hash, t.subtreeHash(row.start, row.end))) {
      return null;
    }

    List<Cosignature> cosigs;
    try {
      cosigs = row.cosignatures == null ? null : Cosignature.decodeList(row.cosignatures);
    } catch (CodecException ex) {
      LOG.warn("MTC log {}: invalid external cosignatures of subtree [{}, {}): {}",
          logId, row.start, row.end, ex.getMessage());
      return null;
    }
    SignedSubtree st = new SignedSubtree(row.start, row.end, row.hash, row.signature, cosigs);
    return new Inclusion(st, MerkleTree.inclusionProof(t, index, st.start(), st.end()));
  }

  /**
   * Records the certificates of entries which have been in the tree for longer than
   * {@code minAge} and whose certificates have not been recorded by the CA, e.g. because the
   * storage of the certificate failed. Called periodically.
   * @param minAge the minimal age.
   * @return the number of entries whose certificates have been checked.
   */
  public int reconcileStale(Duration minAge) {
    Reconciler r = reconciler;
    if (r == null) {
      return 0;
    }

    synchronized (lock) {
      if (closed || unrecorded.isEmpty()) {
        return 0;
      }

      long limit = System.currentTimeMillis() - minAge.toMillis();
      List<Long> stale = new ArrayList<>();
      for (Map.Entry<Long, Long> e : unrecorded.entrySet()) {
        if (e.getValue() <= limit) {
          stale.add(e.getKey());
        }
      }

      int n = 0;
      for (Long index : stale) {
        try {
          // the certificate may have been recorded in the meantime.
          if (!unrecorded.containsKey(index)) {
            continue;
          }
          n++;
          Set<Long> done = reconcileEntries(r, logInfo, tree, checkpointSize, index, index + 1,
              new HashSet<>());
          if (done.contains(index)) {
            unrecorded.remove(index);
          } else {
            // not again with each check
            unrecorded.put(index, System.currentTimeMillis());
          }
        } catch (Exception ex) {
          LogUtil.error(LOG, ex, "MTC log " + logId + ": could not reconcile entry " + index);
          break;
        }
      }
      return n;
    }
  }

  /**
   * Notifies that the CA has recorded the certificate of the entry (issued or revoked). Its
   * pending row is deleted with the next batch; a pending row of an entry whose certificate is
   * recorded is harmless, the reconciliation finds the record and deletes the row.
   * @param logNumber the log number.
   * @param index the index.
   */
  public void recorded(int logNumber, long index) {
    synchronized (lock) {
      if (logInfo == null || logNumber != logInfo.logNumber) {
        return;
      }

      if (index < tree.size()) {
        unrecorded.remove(index);
        recordedStored.add(index);
      } else {
        recordedEarly.add(index);
      }
    }
  }

  /**
   * Deletes the pending rows of the stored entries whose certificates are recorded by the CA.
   * Called with the lock held.
   */
  private void deleteRecordedPendingRows() {
    if (recordedStored.isEmpty()) {
      return;
    }

    try {
      store.deletePendingEntries(logInfo.id, recordedStored);
      recordedStored.clear();
    } catch (DataAccessException ex) {
      // retried with the next batch
      LogUtil.warn(LOG, ex, "MTC log " + logId + ": could not delete the pending rows");
    }
  }

  public TrustAnchorId caId() {
    return caId;
  }

  public int logNumber() {
    synchronized (lock) {
      return logInfo.logNumber;
    }
  }

  public boolean isHealthy() {
    return !failed;
  }

  /**
   * Starts a new log (incident recovery, section 12.2.1). All pending requests fail.
   * @return the new log number.
   * @throws DataAccessException if database error occurs.
   * @throws IllegalStateException if the log is closed or written by another CA instance.
   */
  public int startNewLog() throws DataAccessException {
    synchronized (lock) {
      if (closed) {
        throw new IllegalStateException("MTC log " + logId + " is closed");
      }

      // the lease of a failed log is not renewed: another CA instance may write the log now.
      long now = System.currentTimeMillis();
      String holder = store.acquireLease(caId.text(), leaseOwner, now, now + LEASE_MS);
      if (holder != null) {
        throw leaseHeld(caId.text(), holder);
      }
      leaseUntil = now + LEASE_MS;

      // the old log will never be extended: no pending entry will be cosigned.
      failAll("a new MTC log has been started", null, true);
      // the remaining pending rows of the old log are reconciled at the next start.
      deleteRecordedPendingRows();
      loadLog(createNextLog(caId.text(), store, leaseOwner));
      return logInfo.logNumber;
    }
  }

  private static LogInfo createNextLog(String caId, MtcStore store, String leaseOwner)
      throws DataAccessException {
    LogInfo info = store.createNextLog(caId, leaseOwner, System.currentTimeMillis() + LEASE_MS);
    if (info == null) {
      throw leaseHeld(caId, "the lease has just been taken over");
    }
    return info;
  }

  /**
   * Starts a new log of a CA which is not running, see {@link #startNewLog()}.
   * @param caId the CA ID.
   * @param store the MTC database.
   * @return the new log number.
   * @throws DataAccessException if database error occurs.
   * @throws IllegalStateException if the log is written by another CA instance.
   */
  public static int createNextLog(String caId, MtcStore store) throws DataAccessException {
    String owner = newLeaseOwner();
    long now = System.currentTimeMillis();
    String holder = store.acquireLease(caId, owner, now, now + LEASE_MS);
    if (holder != null) {
      throw leaseHeld(caId, holder);
    }

    try {
      return createNextLog(caId, store, owner).logNumber;
    } finally {
      try {
        store.releaseLease(caId, owner);
      } catch (DataAccessException ex) {
        // it expires
        LogUtil.error(LOG, ex, "MTC CA " + caId + ": could not release the lease");
      }
    }
  }

  /**
   * Returns the maximal time between {@link #submit(int, long, MtcLogEntry)} and the
   * completion of its future: a stalled earlier reservation, two batches, the retries, and the
   * external cosigners.
   * @return the maximal waiting time.
   */
  public Duration maxWaitTime() {
    Duration ret = Duration.ofMillis(RESERVATION_TIMEOUT_MS + MAX_RETRY_MS)
        .plus(control.batchInterval().multipliedBy(2)).plusSeconds(30);
    if (cosigners == null) {
      return ret;
    }

    // the running batch, the first failing batch (the time of the retries starts at its end)
    // and the last retry, which may start just before the end of the retries.
    synchronized (lock) {
      return ret.plus(cosigners.maxCollectTime(logId, nextIndex).multipliedBy(3));
    }
  }

  /**
   * Returns an upper estimation of the size of the MTCProof of the entry at the given index in
   * a standalone certificate.
   * @param index the index.
   * @return the estimated size.
   */
  public int estimatedProofSize(long index) {
    int sigLen;
    long size;
    synchronized (lock) {
      // a new log has no signature yet: then the upper bound of the key
      sigLen = Math.max(signatureLength, maxSignatureSize);
      size = Math.max(nextIndex, index + 1);
    }

    // the subtree containing the entry is at most twice as large as the tree is now.
    int depth = 64 - Long.numberOfLeadingZeros(size) + 1;
    int caIdLen = caId.binary().length;
    // extensions<0..2^16-1>, uint48 start, uint48 end, inclusion_proof<0..2^16-1>,
    // signatures<0..2^24-1> (cosigner_id<1..2^8-1>, signature<0..2^16-1>)
    int size0 = 2 + 6 + 6 + 2 + depth * HASH_SIZE + 3 + 1 + caIdLen + 2 + sigLen;
    if (cosigners != null) {
      for (MtcCosigners.Cosigner c : cosigners.cosigners()) {
        size0 += 1 + c.id().binary().length + 2 + MtcCosigners.MLDSA44_SIGNATURE_SIZE;
      }
    }
    return size0;
  }

  /**
   * Reserves the next index.
   * @return the reserved index and the log number, as serial number
   *         {@code (log_number << 48) | index}.
   */
  public long[] reserve() {
    synchronized (lock) {
      if (closed) {
        throw new IllegalStateException("MTC log " + logId + " is closed");
      }

      if (failed) {
        throw new IllegalStateException(failureMessage);
      }

      if (nextIndex > MAX_INDEX) {
        throw new IllegalStateException("MTC log " + logId + " is full");
      }

      long index = nextIndex++;
      reservedAt.put(index, System.currentTimeMillis());
      return new long[] {logInfo.logNumber, index};
    }
  }

  /**
   * Submits the entry of a reserved index.
   * @param logNumber the log number returned by {@link #reserve()}.
   * @param index the reserved index.
   * @param entry the entry.
   * @return future of the inclusion of the entry. It fails with {@link NotLoggedException} if
   *         the entry is not and will not be in the log.
   */
  public CompletableFuture<Inclusion> submit(int logNumber, long index, MtcLogEntry entry,
                                             EntryMeta meta) {
    Args.notNull(entry, "entry");
    if (!entry.isNullEntry()) {
      Args.notNull(meta, "meta");
    }

    CompletableFuture<Inclusion> future = new CompletableFuture<>();
    synchronized (lock) {
      if (closed || failed) {
        reservedAt.remove(index);
        future.completeExceptionally(new NotLoggedException(
            closed ? "MTC log " + logId + " is closed" : failureMessage));
        return future;
      }

      if (logNumber != logInfo.logNumber || !reservedAt.containsKey(index)) {
        future.completeExceptionally(new NotLoggedException("index " + index
            + " of log " + logNumber + " is not reserved"));
        return future;
      }

      reservedAt.remove(index);
      submitted.put(index, entry);
      if (meta != null) {
        submittedMeta.put(index, meta);
      }
      waiters.put(index, future);
    }

    ScheduledExecutorService ex = executor;
    if (ex != null && control.batchInterval().isZero()) {
      try {
        ex.execute(this::runBatch);
      } catch (RejectedExecutionException e) {
        // closed in the meantime, the future has been completed by close().
      }
    }
    return future;
  }

  /**
   * Cancels a reservation, the index will be filled with null_entry.
   * @param logNumber the log number returned by {@link #reserve()}.
   * @param index the reserved index.
   */
  public void cancel(int logNumber, long index) {
    synchronized (lock) {
      if (logNumber == logInfo.logNumber && reservedAt.remove(index) != null) {
        submitted.put(index, MtcLogEntry.ofNullEntry());
      }
    }
  }

  /**
   * Completes all waiting futures exceptionally.
   * @param message the message.
   * @param cause the cause, may be {@code null}.
   * @param noneLogged whether none of the entries will be in the log. Otherwise, entries which
   *        are (or may be) stored are reported with an {@link IllegalStateException}, the
   *        others with {@link NotLoggedException}.
   */
  private void failAll(String message, Throwable cause, boolean noneLogged) {
    long storedSize = tree == null ? 0 : tree.size();
    long pendingEnd = storedSize + (pendingRows == null ? 0 : pendingRows.size());

    for (Map.Entry<Long, CompletableFuture<Inclusion>> e : waiters.entrySet()) {
      boolean mayBeLogged = !noneLogged && e.getKey() < pendingEnd;
      e.getValue().completeExceptionally(mayBeLogged
          ? new IllegalStateException(message, cause) : new NotLoggedException(message, cause));
    }
    waiters.clear();
  }

  /**
   * Runs a batch. The external cosigners are called without the lock, so that certificates
   * can be reserved and submitted meanwhile; the batches themselves run one after the other.
   */
  void runBatch() {
    synchronized (batchLock) {
      PreparedBatch batch;
      synchronized (lock) {
        if (failed || closed) {
          return;
        }

        try {
          batch = prepareBatch();
        } catch (Throwable th) {
          batchFailed(th);
          return;
        }

        if (batch == null) {
          batchSucceeded();
          return;
        }
      }

      Map<Subtree, List<Cosignature>> external;
      try {
        external = collectCosignatures(batch, batch.tree, lock);
      } catch (Throwable th) {
        synchronized (lock) {
          if (!(failed || closed)) {
            batchFailed(th);
          }
        }
        return;
      }

      synchronized (lock) {
        // closed, failed or a new log started in the meantime: nothing is saved, the entries
        // of this batch are cosigned after the restart or reconciled.
        if (failed || closed || tree != batch.tree) {
          return;
        }

        try {
          completeBatch(batch, external);
          batchSucceeded();
        } catch (Throwable th) {
          batchFailed(th);
        }
      }
    }
  }

  /** Called with the lock held. */
  private void batchSucceeded() {
    if (failingSince != 0) {
      LOG.info("MTC log {}: batch successful again", logId);
      failingSince = 0;
    }
  }

  /** Called with the lock held. */
  private void batchFailed(Throwable th) {
    if (th instanceof InconsistencyException) {
      fail("MTC log " + logId + " is not consistent with the database: " + th.getMessage()
          + " (PKI incident, draft-ietf-plants-merkle-tree-certs section 12.2.1); "
          + "start a new log", th);
      return;
    }

    if (th instanceof LeaseLostException) {
      fail(th.getMessage(), null);
      return;
    }

    long now = System.currentTimeMillis();
    if (failingSince == 0) {
      failingSince = now;
    }

    if (now - failingSince > MAX_RETRY_MS) {
      fail("MTC log " + logId + " failed: " + th.getMessage()
          + "; restart the CA after the cause has been fixed", th);
    } else {
      LogUtil.error(LOG, th, "MTC log " + logId + ": batch failed, will be retried");
    }
  }

  private void fail(String message, Throwable cause) {
    failed = true;
    failureMessage = message;
    if (cause == null) {
      LOG.error(message);
    } else {
      LogUtil.error(LOG, cause, message);
    }
    failAll(message, cause, false);
  }

  /**
   * Runs a batch with the lock held all the time, also while the external cosigners are
   * called. Used at the start only.
   */
  private void runBatch0() throws Exception {
    PreparedBatch batch = prepareBatch();
    if (batch != null) {
      // the lock is held by this thread: the cosigner threads read a tree of their own, all
      // its entries are stored. They may still read it while the next batch changes the tree.
      MerkleLog copy = cosigners == null ? null : openTree(logId, logInfo.id, batch.size);
      completeBatch(batch, collectCosignatures(batch, copy, new Object()));
    }
  }

  /** A batch whose entries are stored and whose subtrees and checkpoint are signed by the CA. */
  private static final class PreparedBatch {

    private final MerkleLog tree;

    private final TrustAnchorId logId;

    /** ID of the log in the database. */
    private final int dbLogId;

    private final long size;

    private final List<Subtree> subtrees;

    private final List<byte[]> hashes;

    private final List<byte[]> sigs;

    private final long cpTime;

    private final byte[] root;

    private final byte[] cpSig;

    private PreparedBatch(MerkleLog tree, TrustAnchorId logId, int dbLogId, long size,
                          List<Subtree> subtrees, List<byte[]> hashes, List<byte[]> sigs,
                          long cpTime, byte[] root, byte[] cpSig) {
      this.tree = tree;
      this.logId = logId;
      this.dbLogId = dbLogId;
      this.size = size;
      this.subtrees = subtrees;
      this.hashes = hashes;
      this.sigs = sigs;
      this.cpTime = cpTime;
      this.root = root;
      this.cpSig = cpSig;
    }

  }

  /**
   * Called without the lock (except at the start). The tree is not thread-safe (even reading
   * changes its cache) and is read by the cosigner threads with treeLock held. A cosigner which
   * is not needed may continue after the batch, while the next batches extend the tree: this
   * does not change the hashes of the subtrees of the checkpoint.
   * @param t the tree of the batch, at the start a separate instance with the same content.
   * @param treeLock the lock of t: {@link #lock}, or at the start a lock of its own.
   */
  private Map<Subtree, List<Cosignature>> collectCosignatures(
      PreparedBatch batch, MerkleLog t, Object treeLock) {
    if (cosigners == null) {
      return Collections.emptyMap();
    }

    MerkleTree.HashSource lockedTree = (start, end) -> {
      synchronized (treeLock) {
        return t.subtreeHash(start, end);
      }
    };

    // for the mirrors: the stored entries
    MtcCosigners.EntrySource entries = (start, end) -> {
      List<byte[]> ret = new ArrayList<>((int) (end - start));
      store.readEntries(batch.dbLogId, start, end, (idx, entry) -> ret.add(entry));
      return ret;
    };

    // the certificates are issued only with enough external cosignatures (section 6.3, step 4)
    return cosigners.collect(new Checkpoint(batch.logId, batch.size, batch.root), batch.cpTime,
        batch.cpSig, lockedTree, entries, batch.subtrees);
  }

  /**
   * Called with the lock held: stores the new entries and signs the subtrees and the
   * checkpoint.
   * @return the batch, {@code null} if there is no new entry.
   */
  private PreparedBatch prepareBatch() throws Exception {
    if (System.currentTimeMillis() > leaseUntil - LEASE_MARGIN_MS) {
      // retried, the log fails if the lease cannot be renewed within the retry time.
      throw new IllegalStateException("the lease is not renewed");
    }

    storeEntries();
    deleteRecordedPendingRows();

    long n = tree.size();
    if (n == checkpointSize) {
      return null;
    }

    // the subtrees and the checkpoint are signed again if a previous attempt failed.
    List<Subtree> subtrees = MerkleTree.coveringSubtrees(checkpointSize, n);
    List<byte[]> hashes = new ArrayList<>(subtrees.size());
    List<byte[]> sigs = new ArrayList<>(subtrees.size());
    for (Subtree st : subtrees) {
      byte[] hash = tree.subtreeHash(st.start(), st.end());
      byte[] sig = cosigner.atomicX509Sign(
          CosignedSubtree.encode(caId, 0, logId, st.start(), st.end(), hash));
      hashes.add(hash);
      sigs.add(sig);
      signatureLength = Math.max(signatureLength, sig.length);
    }

    long cpTime = Instant.now().getEpochSecond();
    byte[] root = tree.subtreeHash(0, n);
    byte[] cpSig = cosigner.atomicX509Sign(
        CosignedSubtree.encode(caId, cpTime, logId, 0, n, root));
    signatureLength = Math.max(signatureLength, cpSig.length);
    return new PreparedBatch(tree, logId, logInfo.id, n, subtrees, hashes, sigs, cpTime, root,
        cpSig);
  }

  /**
   * Called with the lock held: saves the checkpoint and completes the waiting futures. The
   * checkpoint is saved only if this instance still holds the lease: it may have been lost
   * while the external cosigners were called.
   */
  private void completeBatch(PreparedBatch batch, Map<Subtree, List<Cosignature>> external)
      throws DataAccessException, LeaseLostException {
    long n = batch.size;
    List<Subtree> subtrees = batch.subtrees;
    List<byte[]> hashes = batch.hashes;
    List<byte[]> sigs = batch.sigs;

    List<SignedSubtree> signed = new ArrayList<>(subtrees.size());
    List<SubtreeRow> subtreeRows = new ArrayList<>(subtrees.size());
    for (int i = 0; i < subtrees.size(); i++) {
      Subtree st = subtrees.get(i);
      List<Cosignature> cosigs = external.get(st);
      byte[] encodedCosigs = cosigs == null || cosigs.isEmpty() ? null
          : Cosignature.encodeList(cosigs);
      signed.add(new SignedSubtree(st.start(), st.end(), hashes.get(i), sigs.get(i), cosigs));
      subtreeRows.add(new SubtreeRow(st.start(), st.end(), hashes.get(i), sigs.get(i),
          encodedCosigs));
    }

    long leaseExpiry = System.currentTimeMillis() + LEASE_MS;
    if (!store.saveCheckpoint(caId.text(), leaseOwner, leaseExpiry, logInfo.id, n,
        batch.cpTime, batch.root, batch.cpSig, subtreeRows)) {
      throw new LeaseLostException(logId);
    }
    leaseUntil = leaseExpiry;

    LOG.info("MTC log {}: checkpoint {} -> {}", logId, checkpointSize, n);
    checkpointSize = n;

    Iterator<Map.Entry<Long, CompletableFuture<Inclusion>>> it = waiters.entrySet().iterator();
    while (it.hasNext()) {
      Map.Entry<Long, CompletableFuture<Inclusion>> e = it.next();
      long index = e.getKey();
      if (index >= n) {
        continue;
      }

      it.remove();
      SignedSubtree st = null;
      for (SignedSubtree s : signed) {
        if (s.contains(index)) {
          st = s;
          break;
        }
      }

      if (st == null) {
        e.getValue().completeExceptionally(new IllegalStateException(
            "found no signed subtree containing index " + index));
      } else {
        try {
          e.getValue().complete(new Inclusion(st,
              MerkleTree.inclusionProof(tree, index, st.start(), st.end())));
        } catch (RuntimeException ex) {
          e.getValue().completeExceptionally(ex);
        }
      }
    }
  }

  /**
   * Stores the submitted entries following the stored ones, and appends them to the tree.
   * The entries are stored before anything covering them is signed.
   */
  private void storeEntries()
      throws DataAccessException, InconsistencyException, LeaseLostException {
    long size = tree.size();
    List<EntryRow> rows;
    boolean retry = pendingRows != null;

    if (retry) {
      rows = pendingRows;
    } else {
      long now = System.currentTimeMillis();
      rows = new ArrayList<>();
      for (long idx = size; idx < nextIndex; idx++) {
        MtcLogEntry entry = submitted.get(idx);
        if (entry == null) {
          Long time = reservedAt.get(idx);
          if (time == null || now - time <= RESERVATION_TIMEOUT_MS) {
            break;
          }

          LOG.warn("MTC log {}: reservation of index {} timed out, use null_entry", logId, idx);
          reservedAt.remove(idx);
          entry = MtcLogEntry.ofNullEntry();
          submitted.put(idx, entry);
        }

        byte[] encoded = entry.encoded();
        rows.add(new EntryRow(idx, entry.type(), MerkleTree.leafHash(encoded), encoded,
            entry.isNullEntry() ? null : submittedMeta.get(idx)));
      }

      if (rows.isEmpty()) {
        return;
      }
    }

    // kept until the entries are known to be stored.
    pendingRows = rows;

    boolean stored = false;
    if (retry) {
      // entries of another CA instance are not an inconsistency of the log.
      long leaseExpiry = System.currentTimeMillis() + LEASE_MS;
      if (!store.renewLease(caId.text(), leaseOwner, leaseExpiry)) {
        throw new LeaseLostException(logId);
      }
      leaseUntil = leaseExpiry;

      // the previous commit may have succeeded.
      long count = store.getEntryCount(logInfo.id);
      if (count == size + rows.size()) {
        List<byte[]> hashes = store.readLeafHashes(logInfo.id, size, count);
        for (int i = 0; i < rows.size(); i++) {
          if (!Arrays.equals(hashes.get(i), rows.get(i).leafHash)) {
            throw new InconsistencyException("stored entry " + rows.get(i).index
                + " differs from the submitted one");
          }
        }
        stored = true;
      } else if (count != size) {
        throw new InconsistencyException("expected " + size + " or " + (size + rows.size())
            + " entries in the database, but found " + count);
      }
    }

    if (!stored) {
      List<byte[]> leafHashes = new ArrayList<>(rows.size());
      for (EntryRow row : rows) {
        leafHashes.add(row.leafHash);
      }
      // the tiles are stored in the same transaction as the entries.
      long leaseExpiry = System.currentTimeMillis() + LEASE_MS;
      if (!store.addEntries(caId.text(), leaseOwner, leaseExpiry, logInfo.id, rows,
          tree.tilesAfter(leafHashes))) {
        // the entries are certainly not in the log
        pendingRows = null;
        throw new LeaseLostException(logId);
      }
      leaseUntil = leaseExpiry;
    }

    long appendedAt = System.currentTimeMillis();
    for (EntryRow row : rows) {
      tree.append(row.leafHash);
      submitted.remove(row.index);
      submittedMeta.remove(row.index);
      if (row.meta != null) {
        Long notAfter = notAfterOf(row.entry);
        if (notAfter != null) {
          notAfterSinceLandmark.put(row.index, notAfter);
        }

        if (recordedEarly.remove(row.index)) {
          recordedStored.add(row.index);
        } else {
          unrecorded.put(row.index, appendedAt);
        }
      }
    }
    pendingRows = null;
  }

  void runLandmark() {
    synchronized (lock) {
      if (failed) {
        return;
      }

      try {
        addLandmark0();
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "MTC log " + logId + ": could not allocate landmark");
      }
    }
  }

  /**
   * Allocates a new landmark now if the tree size has grown (section 6.4.2).
   * @return whether a new landmark has been allocated.
   * @throws DataAccessException if database error occurs.
   */
  public boolean allocateLandmark() throws DataAccessException {
    synchronized (lock) {
      return addLandmark0();
    }
  }

  /**
   * Reads the landmarks again: the commit of a landmark whose storage failed may have
   * succeeded nevertheless.
   */
  private void reloadLandmarks() throws DataAccessException {
    landmarks = new ArrayList<>(store.getLandmarks(logInfo.id));
    landmarksUncertain = false;
    if (!landmarks.isEmpty()) {
      notAfterSinceLandmark.headMap(landmarks.get(landmarks.size() - 1).treeSize).clear();
    }
  }

  private boolean addLandmark0() throws DataAccessException {
    if (landmarksUncertain) {
      reloadLandmarks();
    }

    long lastNumber = 0;
    long lastSize = 0;
    long lastExpiry = 0;
    if (!landmarks.isEmpty()) {
      Landmark last = landmarks.get(landmarks.size() - 1);
      lastNumber = last.number;
      lastSize = last.treeSize;
      lastExpiry = last.expiry;
    }

    if (checkpointSize <= lastSize) {
      return false;
    }

    // section 6.4.1: the expiry is not before that of the previous landmark (e.g. if the
    // clock has been set back) and not before the notAfter of the covered entries (e.g. if
    // max.cert.lifetime has been decreased).
    long expiry = Instant.now().plus(control.maxCertLifetime()).getEpochSecond();
    long proposed = expiry;
    expiry = Math.max(expiry, lastExpiry);
    SortedMap<Long, Long> covered = notAfterSinceLandmark.headMap(checkpointSize);
    for (Long notAfter : covered.values()) {
      expiry = Math.max(expiry, notAfter);
    }

    Landmark lm = new Landmark(lastNumber + 1, checkpointSize, expiry);
    try {
      store.addLandmark(logInfo.id, lm);
      landmarks.add(lm);
      covered.clear();
    } catch (DataAccessException ex) {
      landmarksUncertain = true;
      reloadLandmarks();
      if (landmarks.isEmpty() || landmarks.get(landmarks.size() - 1).number != lm.number) {
        throw ex;
      }
      // it has been stored
    }
    if (expiry != proposed) {
      LOG.warn("MTC log {}: expiry of landmark {} extended from {} to {}", logId, lm.number,
          Instant.ofEpochSecond(proposed), Instant.ofEpochSecond(expiry));
    }
    LOG.info("MTC log {}: allocated landmark {} with tree size {}", logId, lm.number, lm.treeSize);
    return true;
  }

  /**
   * Returns the notAfter of a certificate entry.
   * @return the notAfter in epoch seconds, or {@code null} for null_entry.
   */
  private Long notAfterOf(byte[] encodedEntry) {
    try {
      MtcLogEntry entry = MtcLogEntry.decode(encodedEntry);
      if (entry.isNullEntry()) {
        return null;
      }

      if (entry.type() == MtcLogEntry.TYPE_C509_TBS_CERT_ENTRY) {
        Instant notAfter =
            C509TBSCertificateLogEntry.parse(entry.tbsCertEntryData()).notAfter();
        return (notAfter == null ? C509TBSCertificate.NO_EXPIRY : notAfter).getEpochSecond();
      }
      return TBSCertificateLogEntry.fromContentOctets(entry.tbsCertEntryData())
          .getValidity().notAfter().getEpochSecond();
    } catch (Exception ex) {
      // notAfter is not after the issuance time plus max.cert.lifetime
      LogUtil.warn(LOG, ex, "MTC log " + logId + ": could not read notAfter of an entry");
      return null;
    }
  }

  /**
   * Returns the notBefore of a certificate entry.
   * @return the notBefore, or {@code null} if it could not be read.
   */
  private Instant notBeforeOf(byte[] encodedEntry) {
    try {
      MtcLogEntry entry = MtcLogEntry.decode(encodedEntry);
      return entry.type() == MtcLogEntry.TYPE_C509_TBS_CERT_ENTRY
          ? C509TBSCertificateLogEntry.parse(entry.tbsCertEntryData()).notBefore()
          : TBSCertificateLogEntry.fromContentOctets(entry.tbsCertEntryData())
              .getValidity().notBefore();
    } catch (Exception ex) {
      LogUtil.warn(LOG, ex, "MTC log " + logId + ": could not read notBefore of an entry");
      return null;
    }
  }

  /**
   * Returns the inclusion proof of the entry in its landmark subtree (section 6.4.4).
   * @param logNumber the log number.
   * @param index index of the entry.
   * @return the proof, or {@code null} if no landmark covers the entry yet.
   */
  public LandmarkProof getLandmarkProof(int logNumber, long index) {
    synchronized (lock) {
      if (logNumber != logInfo.logNumber) {
        return null;
      }

      long prevSize = 0;
      for (Landmark lm : landmarks) {
        if (lm.treeSize > index) {
          for (Subtree st : MerkleTree.coveringSubtrees(prevSize, lm.treeSize)) {
            if (st.contains(index)) {
              List<byte[]> proof = MerkleTree.inclusionProof(tree, index, st.start(), st.end());
              return new LandmarkProof(logNumber, lm.number, st, proof);
            }
          }
          return null;
        }
        prevSize = lm.treeSize;
      }
      return null;
    }
  }

  public List<Landmark> landmarks() {
    synchronized (lock) {
      return new ArrayList<>(landmarks);
    }
  }

  /**
   * Returns the seconds until the next landmark is allocated.
   * @return the seconds until the next landmark.
   */
  public long secondsToNextLandmark() {
    ScheduledFuture<?> f = landmarkFuture;
    long secs = f == null ? control.landmarkInterval().getSeconds()
        : f.getDelay(TimeUnit.SECONDS);
    return Math.max(1, secs + 1);
  }

  private static final class CheckState {

    long badEntries;

    long firstBadEntry = -1;

    int checkedTiles;

    final List<String> badTileNames = new ArrayList<>();

    final List<MerkleLog.Tile> badTiles = new ArrayList<>();

    void badTile(MerkleLog.Tile tile, String reason) {
      if (badTileNames.size() < 10) {
        badTileNames.add(tile.level() + "/" + tile.index() + " " + reason);
      }
      badTiles.add(tile);
    }

  }

  /**
   * Checks the active log completely: the stored leaf hashes against the entries, the latest
   * checkpoint and the stored tiles against the leaf hashes, and the tree in memory. Runs
   * without the lock (the entries are append-only), except for the start and the repair.
   * @param repair whether the stored tiles which differ are replaced, if the leaf hashes are
   *        consistent with the entries and the latest checkpoint.
   * @return the result: the first line starts with OK if the log is consistent.
   * @throws DataAccessException if database error occurs.
   */
  public String check(boolean repair) throws DataAccessException {
    // the checkpoint first: it does not cover more entries than the tree has afterwards.
    LogInfo cp = store.getActiveLog(caId.text());
    final int dbLogId;
    final TrustAnchorId id;
    final long n;
    final byte[] liveRoot;
    synchronized (lock) {
      dbLogId = logInfo.id;
      id = logId;
      n = tree.size();
      liveRoot = tree.rootHash();
    }

    if (cp == null || cp.id != dbLogId) {
      return "CHANGED: the active log of the Merkle Tree CA " + caId + " has changed, check again";
    }

    CheckState st = new CheckState();
    // tiles are not read, the root hashes are computed from the right edge.
    MerkleLog checker = new MerkleLog(leafSource(dbLogId), (level, index) -> null);
    String cpResult = cp.treeSize == 0 ? "none" : null;
    for (long start = 0; start < n; start += REBUILD_CHUNK) {
      long end = Math.min(n, start + REBUILD_CHUNK);
      List<byte[]> hashes = new ArrayList<>((int) (end - start));
      store.readEntriesWithLeafHashes(dbLogId, start, end, (idx, leafHash, entry) -> {
        if (!Arrays.equals(leafHash, MerkleTree.leafHash(entry))) {
          if (st.badEntries++ == 0) {
            st.firstBadEntry = idx;
          }
        }
        hashes.add(leafHash);
      });

      int split = cp.treeSize > start && cp.treeSize < end ? (int) (cp.treeSize - start)
          : hashes.size();
      checkTiles(dbLogId, checker, hashes.subList(0, split), st);
      if (checker.size() == cp.treeSize && cpResult == null) {
        cpResult = Arrays.equals(checker.rootHash(), cp.checkpointHash)
            ? "tree size " + cp.treeSize + ", OK"
            : "tree size " + cp.treeSize + ", NOT consistent with the leaf hashes";
      }
      checkTiles(dbLogId, checker, hashes.subList(split, hashes.size()), st);
    }

    // the right edge: the stored tiles may be ahead of n.
    for (MerkleLog.Tile tile : checker.edgeTiles()) {
      st.checkedTiles++;
      List<byte[]> stored = store.readTile(dbLogId, tile.level(), tile.index());
      if (stored == null) {
        st.badTile(tile, unreadableReason(dbLogId, tile));
      } else if (stored.size() < tile.hashes().size()) {
        st.badTile(tile, "too short");
      } else if (!equals(tile.hashes(), stored.subList(0, tile.hashes().size()))) {
        st.badTile(tile, "different");
      }
    }

    boolean memoryOk = Arrays.equals(liveRoot, checker.rootHash());
    boolean leavesOk = st.badEntries == 0
        && (cp.treeSize == 0 || cpResult != null && cpResult.endsWith("OK"));

    String repairResult = null;
    if (repair && !st.badTiles.isEmpty()) {
      if (!leavesOk) {
        repairResult = "not done, the leaf hashes are not consistent";
      } else {
        synchronized (lock) {
          List<MerkleLog.Tile> tiles = new ArrayList<>();
          for (MerkleLog.Tile t : st.badTiles) {
            // the right edge only if the tree has not grown meanwhile
            if (t.isComplete() || tree.size() == n) {
              tiles.add(t);
            }
          }
          store.saveTiles(dbLogId, tiles);
          tree.clearCache();
          repairResult = tiles.size() + " of " + st.badTiles.size() + " tiles replaced";
        }
        LOG.warn("MTC log {}: {}", id, repairResult);
      }
    }

    boolean tilesOk = st.badTiles.isEmpty() || repairResult != null
        && repairResult.startsWith(st.badTiles.size() + " of ");
    boolean ok = leavesOk && tilesOk && memoryOk;

    StringBuilder sb = new StringBuilder();
    sb.append(ok ? "OK" : "INCONSISTENT").append(": MTC log ").append(id).append('\n');
    sb.append("entries:        ").append(n).append(" checked");
    if (st.badEntries > 0) {
      sb.append(", ").append(st.badEntries).append(" with a leaf hash not matching the entry ")
          .append("(first index ").append(st.firstBadEntry).append(")");
    }
    sb.append("\ncheckpoint:     ").append(cpResult == null ? "not reached" : cpResult);
    sb.append("\ntiles:          ").append(st.checkedTiles).append(" checked");
    if (!st.badTiles.isEmpty()) {
      sb.append(", ").append(st.badTiles.size()).append(" missing, invalid or different: ")
          .append(String.join(", ", st.badTileNames));
      if (st.badTiles.size() > st.badTileNames.size()) {
        sb.append(", ...");
      }
    }
    sb.append("\ntree in memory: ").append(memoryOk ? "OK"
        : "differs from the leaf hashes, restart the CA");
    if (repairResult != null) {
      sb.append("\nrepair:         ").append(repairResult);
    }
    return sb.toString();
  }

  private String unreadableReason(int dbLogId, MerkleLog.Tile tile) throws DataAccessException {
    return store.existsTile(dbLogId, tile.level(), tile.index()) ? "invalid" : "missing";
  }

  private void checkTiles(int dbLogId, MerkleLog checker, List<byte[]> hashes, CheckState st)
      throws DataAccessException {
    if (hashes.isEmpty()) {
      return;
    }

    for (MerkleLog.Tile tile : checker.tilesAfter(hashes)) {
      if (!tile.isComplete()) {
        continue;
      }

      st.checkedTiles++;
      List<byte[]> stored = store.readTile(dbLogId, tile.level(), tile.index());
      if (stored == null) {
        st.badTile(tile, unreadableReason(dbLogId, tile));
      } else if (!equals(tile.hashes(), stored)) {
        st.badTile(tile, "different");
      }
    }

    for (byte[] h : hashes) {
      checker.append(h);
    }
  }

  private static boolean equals(List<byte[]> a, List<byte[]> b) {
    if (a.size() != b.size()) {
      return false;
    }
    for (int i = 0; i < a.size(); i++) {
      if (!Arrays.equals(a.get(i), b.get(i))) {
        return false;
      }
    }
    return true;
  }

  /**
   * Returns a summary of the log.
   * @return the summary.
   */
  public String info() {
    synchronized (lock) {
      StringBuilder sb = new StringBuilder();
      sb.append("CA ID:           ").append(caId).append('\n');
      sb.append("log number:      ").append(logInfo.logNumber).append('\n');
      sb.append("log ID:          ").append(logId).append('\n');
      sb.append("entries:         ").append(tree.size()).append('\n');
      sb.append("checkpoint size: ").append(checkpointSize).append('\n');
      sb.append("healthy:         ").append(!failed).append('\n');
      sb.append("landmarks:       ").append(landmarks.size());
      for (Landmark lm : landmarks) {
        sb.append("\n  ").append(lm.number).append(": tree size ").append(lm.treeSize)
            .append(", expiry ").append(Instant.ofEpochSecond(lm.expiry));
      }

      if (cosigners != null) {
        sb.append("\ncosigners:       ").append(cosigners.cosigners().size())
            .append(", at least ").append(cosigners.min());
        if (cosigners.mirrorsMin() > 0) {
          sb.append(", at least ").append(cosigners.mirrorsMin()).append(" mirrors");
        }
        for (MtcCosigners.Cosigner c : cosigners.cosigners()) {
          Long size = c.cosignedSize(logId);
          sb.append("\n  ").append(c.id().text()).append(" (").append(c.type()).append("): ")
              .append(c.url())
              .append(c.mirror() ? ", mirrored tree size " : ", cosigned tree size ")
              .append(size == null ? "unknown" : size);
        }
      }
      return sb.toString();
    }
  }

  @Override
  public void close() {
    closed = true;
    ScheduledExecutorService ex = executor;
    executor = null;
    if (ex != null) {
      ex.shutdownNow();
    }

    ex = leaseExecutor;
    leaseExecutor = null;
    if (ex != null) {
      ex.shutdownNow();
    }

    synchronized (lock) {
      // stored entries will be cosigned after the restart of the CA.
      failAll("MTC log " + logId + " closed", null, false);
      if (logInfo != null && leaseUntil != 0) {
        deleteRecordedPendingRows();
      }
    }

    // another CA instance may take over the log at once.
    if (leaseUntil != 0) {
      leaseUntil = 0;
      try {
        store.releaseLease(caId.text(), leaseOwner);
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "MTC CA " + caId + ": could not release the lease");
      }
    }

    if (cosigners != null) {
      cosigners.close();
    }
  }

}
