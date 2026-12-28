// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtclog;

import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.datasource.DataAccessException;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogTiles;
import org.xipki.pkix.mtc.TlogTiles.Landmarks;
import org.xipki.pkix.mtc.TlogTiles.TileName;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;

/**
 * Resources of one issuance log.
 * <p>
 * The CA stores entries and tiles before it signs the checkpoint which covers them. Until then
 * they are not part of the log, so nothing beyond the latest checkpoint is returned.
 *
 * @author Lijun Liao (xipki)
 */
class IssuanceLog {

  /** The checkpoint and the landmarks are read from the database at most once in this time. */
  private static final long MAX_AGE_NANOS = 1_000_000_000L;

  /**
   * The latest checkpoint and the landmarks at the time of loading.
   */
  private static final class State {

    private final LogStore.LogRow row;

    private final byte[] checkpoint;

    private final LogStore.LandmarkRows landmarks;

    private final long loadedAt;

    private State(LogStore.LogRow row, byte[] checkpoint, LogStore.LandmarkRows landmarks,
                  long loadedAt) {
      this.row = row;
      this.checkpoint = checkpoint;
      this.landmarks = landmarks;
      this.loadedAt = loadedAt;
    }

  }

  private final LogStore store;

  private final CosignerKey caKey;

  private final int logNumber;

  /** Database ID of the log. */
  private final int id;

  private volatile State state;

  IssuanceLog(LogStore store, CosignerKey caKey, int logNumber, int id) {
    this.store = store;
    this.caKey = caKey;
    this.logNumber = logNumber;
    this.id = id;
  }

  /**
   * Returns the signed checkpoint.
   * @return the checkpoint, {@code null} if the log has none.
   */
  byte[] checkpoint() throws DataAccessException {
    return currentState().checkpoint;
  }

  /**
   * Returns the landmarks document.
   * @return the document, {@code null} if the log has no checkpoint.
   */
  byte[] landmarks() throws DataAccessException {
    State s = currentState();
    return s.checkpoint == null ? null
        : Landmarks.of(s.landmarks.latest, s.landmarks.list, now()).encode()
            .getBytes(StandardCharsets.US_ASCII);
  }

  /**
   * Returns a tile or an entry bundle.
   * @return the content, {@code null} if the tile does not exist in the checkpoint.
   */
  byte[] tile(TileName name) throws DataAccessException {
    // Tiles never change: one covered by an older checkpoint does not need the latest one.
    State s = state;
    if (s == null || !name.existsIn(size(s))) {
      if (!name.existsIn(size(currentState()))) {
        return null;
      }
    }

    long end = name.start() + name.width();
    if (name.isEntries()) {
      return TlogTiles.encodeEntries(store.readEntries(id, name.start(), end));
    }

    if (name.level() == 0) {
      return TlogTiles.encodeHashes(store.readLeafHashes(id, name.start(), end));
    }

    // The stored tile may be ahead of the requested one, or even of the checkpoint.
    byte[] hashes = store.readTile(id, name.level(), name.index());
    int len = name.width() * MerkleTree.HASH_SIZE;
    if (hashes == null || hashes.length < len
        || hashes.length > MerkleLog.TILE_SIZE * MerkleTree.HASH_SIZE) {
      throw new IllegalStateException("stored tile is missing or has an invalid length");
    }
    return Arrays.copyOf(hashes, len);
  }

  private static long size(State state) {
    return state.checkpoint == null ? 0 : state.row.treeSize;
  }

  private static long now() {
    return Instant.now().getEpochSecond();
  }

  private static boolean isCurrent(State state) {
    return state != null && System.nanoTime() - state.loadedAt < MAX_AGE_NANOS;
  }

  private State currentState() throws DataAccessException {
    State s = state;
    if (isCurrent(s)) {
      return s;
    }

    synchronized (this) {
      s = state;
      if (!isCurrent(s)) {
        s = load(s);
        state = s;
      }
      return s;
    }
  }

  private State load(State old) throws DataAccessException {
    long loadedAt = System.nanoTime();
    // The landmarks first: then none of them is beyond the checkpoint.
    LogStore.LandmarkRows landmarks = store.readLandmarks(id, now());
    LogStore.LogRow row = store.getLog(caKey.id().text(), logNumber);
    if (row == null) {
      throw new IllegalStateException("the log has been deleted");
    }

    if (row.root == null || row.signature == null) {
      return new State(row, null, landmarks, loadedAt);
    }

    if (old != null && old.checkpoint != null) {
      if (row.treeSize < old.row.treeSize) {
        // e.g. an old backup of the database: never publish two versions of the log
        throw new IllegalStateException("the tree size has decreased from " + old.row.treeSize
            + " to " + row.treeSize);
      }
      if (row.time == old.row.time && row.treeSize == old.row.treeSize
          && Arrays.equals(row.signature, old.row.signature)) {
        return new State(row, old.checkpoint, landmarks, loadedAt);
      }
    }

    TrustAnchorId logId = caKey.id().logId(logNumber);
    Checkpoint cp = new Checkpoint(logId, row.treeSize, row.root);
    NoteSignature sig = NoteSignature.ofCheckpointSignature(caKey, row.time, row.signature);
    if (!caKey.verifyCheckpoint(cp, sig)) {
      throw new IllegalStateException("the signature of the checkpoint with tree size "
          + row.treeSize + " cannot be verified with the configured CA certificate");
    }

    byte[] encoded = new SignedCheckpoint(cp, Collections.singletonList(sig)).encode()
        .getBytes(StandardCharsets.UTF_8);
    return new State(row, encoded, landmarks, loadedAt);
  }

}
