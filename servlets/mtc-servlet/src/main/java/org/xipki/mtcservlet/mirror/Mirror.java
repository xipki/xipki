// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.mirror;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.mtcservlet.SimulatedCosigner;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogMirror;
import org.xipki.pkix.mtc.TlogMirror.AddEntriesRequest;
import org.xipki.pkix.mtc.TlogMirror.EntryPackage;
import org.xipki.pkix.mtc.TlogMirror.MirrorInfo;
import org.xipki.pkix.mtc.TlogMirror.PackageRange;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Simulated mirror of the C2SP tlog-mirror protocol v0.1.0 (write side), for the issuance logs
 * of Merkle Tree CAs: add-checkpoint (verified, not signed), add-entries (the entries are
 * authenticated with the subtree consistency proofs of the packages against the pending
 * checkpoint, stored, and the checkpoint is cosigned once all entries are stored) and
 * sign-subtree with the mirror key (ML-DSA-44).
 * <p>
 * State of each log in {@code <statedir>/<hex SHA-256(origin)>}: the leaf hashes and the
 * entries (append-only), the pending checkpoint (with the signature of the log) and the
 * mirrored checkpoint. The mirrored log is not served (no monitoring prefix), the minimum index
 * is 0 and the ticket is always empty.
 * <p>
 * This is a simulation for tests, its key is fixed.
 *
 * @author Lijun Liao (xipki)
 */
public class Mirror extends SimulatedCosigner {

  private static final Logger LOG = LoggerFactory.getLogger(Mirror.class);

  private static final String FILE_LEAVES = "leaves";

  private static final String FILE_ENTRIES = "entries";

  private static final String FILE_PENDING = "pending";

  private static final String FILE_MIRRORED = "checkpoint";

  /** The mirrored copy of a log. */
  private static final class LogCopy {

    private final Path dir;

    private final List<byte[]> leaves = new ArrayList<>();

    private final MerkleLog tree;

    /** Pending checkpoint with the signature of the log, {@code null} if none. */
    private SignedCheckpoint pending;

    /** Mirrored checkpoint, {@code null} for the empty tree. */
    private Checkpoint mirrored;

    private LogCopy(Path dir) {
      this.dir = dir;
      this.tree = new MerkleLog((start, end) ->
          new ArrayList<>(leaves.subList((int) start, (int) end)));
    }

    private long next() {
      return leaves.size();
    }

    private long mirroredSize() {
      return mirrored == null ? 0 : mirrored.size();
    }

  }

  private final Path stateDir;

  private final Map<TrustAnchorId, LogCopy> logs = new HashMap<>();

  /**
   * Constructor.
   * @param name name of the mirror.
   * @param id the cosigner ID.
   * @param caDir directory of the certificates of the trusted CAs.
   * @param stateDir directory of the state.
   * @throws Exception if the key could not be loaded.
   */
  public Mirror(String name, TrustAnchorId id, Path caDir, Path stateDir) throws Exception {
    super("mirror", name, id, MirrorKeys.MIRROR1_PRIVATE, MirrorKeys.MIRROR1_PUBLIC, caDir);
    this.stateDir = stateDir;
    Files.createDirectories(stateDir);
  }

  /**
   * Returns the public key of the mirror.
   * @return the public key (base64 SubjectPublicKeyInfo).
   */
  public static String publicKeyText() {
    return MirrorKeys.MIRROR1_PUBLIC;
  }

  /**
   * add-checkpoint: as for a witness, but the mirror does not sign. The checkpoint becomes the
   * pending checkpoint.
   * @param body the request body.
   * @return the response.
   */
  public synchronized HttpResponse addCheckpoint(String body) {
    AddCheckpointRequest req;
    try {
      req = AddCheckpointRequest.parse(body);
    } catch (CodecException | RuntimeException e) {
      return invalidRequest(e);
    }

    SignedCheckpoint note = req.checkpoint();
    Checkpoint cp = note.checkpoint();
    if (caOf(cp.logId()) == null) {
      return error(HttpStatusCode.SC_NOT_FOUND, "unknown origin " + cp.logId().originName());
    }

    NoteSignature caSig = logSignature(note);
    if (caSig == null) {
      return error(HttpStatusCode.SC_FORBIDDEN, "no valid signature of the log");
    }

    if (req.oldSize() > cp.size()) {
      return error(HttpStatusCode.SC_BAD_REQUEST, "old size > checkpoint size");
    }

    LogCopy log;
    try {
      log = log(cp.logId());
    } catch (IOException | CodecException e) {
      return internalError("could not read the state", e);
    }

    // the latest checkpoint known to the mirror
    Checkpoint latest = log.pending != null ? log.pending.checkpoint() : log.mirrored;
    long latestSize = latest == null ? 0 : latest.size();
    if (req.oldSize() != latestSize) {
      return new HttpResponse(HttpStatusCode.SC_CONFLICT, TlogWitness.MEDIA_TYPE_SIZE, null,
          (latestSize + "\n").getBytes(StandardCharsets.US_ASCII));
    }

    byte[] root = cp.root();
    if (cp.size() == 0 && !Arrays.equals(root, MerkleTree.emptyHash())) {
      return error(422, "empty tree with a non-empty root hash");
    }

    if (req.oldSize() == 0) {
      if (!req.proof().isEmpty()) {
        return error(422, "proof is not empty for old size 0");
      }
    } else if (req.oldSize() == cp.size()) {
      if (!Arrays.equals(latest.root(), root)) {
        return error(422, "root hash differs from the known one of the same size");
      }
    } else if (!MerkleTree.verifySubtreeConsistency(0, req.oldSize(), cp.size(), req.proof(),
        latest.root(), root)) {
      return error(422, "consistency proof does not verify");
    }

    try {
      // keep the signature of the log in the pending checkpoint
      log.pending = new SignedCheckpoint(cp, List.of(caSig));
      writeFile(log.dir.resolve(FILE_PENDING), log.pending.encode());
    } catch (IOException e) {
      return internalError("could not save the pending checkpoint", e);
    }

    LOG.info("mirror {}: pending checkpoint {} of {}", name(), cp.size(),
        cp.logId().originName());
    return new HttpResponse(HttpStatusCode.SC_OK, CT_TEXT, null, new byte[0]);
  }

  /**
   * add-entries.
   * @param body the request body, not compressed.
   * @return the response.
   */
  public synchronized HttpResponse addEntries(byte[] body) {
    AddEntriesRequest req;
    try {
      req = AddEntriesRequest.parse(body);
    } catch (CodecException | RuntimeException e) {
      return invalidRequest(e);
    }

    TrustAnchorId logId = req.logId();
    if (caOf(logId) == null) {
      return error(HttpStatusCode.SC_NOT_FOUND, "unknown origin " + logId.originName());
    }

    LogCopy log;
    try {
      log = log(logId);
    } catch (IOException | CodecException e) {
      return internalError("could not read the state", e);
    }

    if (log.pending == null) {
      return error(422, "no pending checkpoint");
    }

    long pendingSize = log.pending.checkpoint().size();
    long uploadEnd = req.uploadEnd();
    if (uploadEnd < log.mirroredSize()
        || (uploadEnd != pendingSize && uploadEnd != log.mirroredSize())) {
      return mirrorInfo(HttpStatusCode.SC_CONFLICT, log, pendingSize);
    }

    if (uploadEnd == log.mirroredSize() && log.mirrored != null) {
      // already mirrored
      return cosign(log.mirrored);
    }

    if (req.uploadStart() > log.next()) {
      return mirrorInfo(HttpStatusCode.SC_CONFLICT, log, uploadEnd);
    }

    byte[] root = log.pending.checkpoint().root();
    boolean saved = false;
    for (EntryPackage p : req.packages()) {
      PackageRange r = p.range();
      if (r.end() <= log.next()) {
        // known entries, skipped
        continue;
      }

      // leaves of the subtree [subtreeStart, end): known ones and the new ones
      int skip = (int) Math.max(0, log.next() - r.start());
      List<byte[]> subtreeLeaves = new ArrayList<>(
          log.leaves.subList((int) r.subtreeStart(), (int) log.next()));
      List<byte[]> newEntries = p.entries().subList(skip, p.entries().size());
      for (byte[] e : newEntries) {
        subtreeLeaves.add(MerkleTree.leafHash(e));
      }

      byte[] hash = MerkleTree.hash(subtreeLeaves, 0, subtreeLeaves.size());
      if (!MerkleTree.verifySubtreeConsistency(r.subtreeStart(), r.end(), uploadEnd, p.proof(),
          hash, root)) {
        return error(422, "proof of the package " + r + " does not verify");
      }

      try {
        append(log, newEntries, subtreeLeaves.subList(
            subtreeLeaves.size() - newEntries.size(), subtreeLeaves.size()));
      } catch (IOException e) {
        // the files may contain a part of the entries: read and repair them again
        logs.remove(logId);
        return internalError("could not store the entries", e);
      }
      saved = true;
    }

    if (log.next() == uploadEnd) {
      if (!Arrays.equals(uploadEnd == 0 ? MerkleTree.emptyHash()
          : log.tree.subtreeHash(0, uploadEnd), root)) {
        return error(422, "root hash of the stored entries differs from the checkpoint");
      }

      try {
        log.mirrored = log.pending.checkpoint();
        writeFile(log.dir.resolve(FILE_MIRRORED), log.mirrored.body());
      } catch (IOException e) {
        return internalError("could not save the checkpoint", e);
      }
      LOG.info("mirror {}: mirrored checkpoint {} of {}", name(), uploadEnd,
          logId.originName());
      return cosign(log.mirrored);
    }

    if (saved) {
      return mirrorInfo(HttpStatusCode.SC_ACCEPTED, log, uploadEnd);
    }

    return error(HttpStatusCode.SC_BAD_REQUEST, "no package has been received");
  }

  private HttpResponse cosign(Checkpoint cp) {
    try {
      NoteSignature sig = cp.sign(key(), this::sign, Instant.now().getEpochSecond());
      return new HttpResponse(HttpStatusCode.SC_OK, CT_TEXT, null,
          sig.line().getBytes(StandardCharsets.UTF_8));
    } catch (Exception e) {
      return internalError("could not cosign the checkpoint", e);
    }
  }

  private HttpResponse mirrorInfo(int status, LogCopy log, long treeSize) {
    LOG.info("mirror {}: {}, next entry {}", name(), status, log.next());
    return new HttpResponse(status, TlogMirror.MEDIA_TYPE_MIRROR_INFO, null,
        new MirrorInfo(treeSize, log.next(), null).encode().getBytes(StandardCharsets.US_ASCII));
  }

  private HttpResponse internalError(String message, Exception e) {
    LOG.error("mirror " + name() + ": " + message, e);
    return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
  }

  private static void append(LogCopy log, List<byte[]> entries, List<byte[]> leafHashes)
      throws IOException {
    ByteArrayOutputStream entryBytes = new ByteArrayOutputStream();
    ByteArrayOutputStream leafBytes = new ByteArrayOutputStream();
    for (int i = 0; i < entries.size(); i++) {
      byte[] e = entries.get(i);
      entryBytes.write(e.length >> 8);
      entryBytes.write(e.length);
      entryBytes.writeBytes(e);
      leafBytes.writeBytes(leafHashes.get(i));
    }

    // entries first: the leaf hashes define the number of stored entries
    Files.write(log.dir.resolve(FILE_ENTRIES), entryBytes.toByteArray(),
        StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
    Files.write(log.dir.resolve(FILE_LEAVES), leafBytes.toByteArray(),
        StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
    for (byte[] h : leafHashes) {
      log.leaves.add(h);
      log.tree.append(h);
    }
  }

  private LogCopy log(TrustAnchorId logId) throws IOException, CodecException {
    LogCopy log = logs.get(logId);
    // the state of a log may be deleted while the mirror is running
    if (log != null && Files.isDirectory(log.dir)) {
      return log;
    }

    Path dir = stateDir.resolve(Hex.encode(HashAlgo.SHA256.hash(
        logId.originName().getBytes(StandardCharsets.UTF_8))));
    Files.createDirectories(dir);
    log = new LogCopy(dir);

    dropIncompleteEntries(dir);

    Path leaves = dir.resolve(FILE_LEAVES);
    if (Files.exists(leaves)) {
      byte[] bytes = Files.readAllBytes(leaves);
      int n = bytes.length / MerkleTree.HASH_SIZE;
      for (int i = 0; i < n; i++) {
        byte[] h = Arrays.copyOfRange(bytes, i * MerkleTree.HASH_SIZE,
            (i + 1) * MerkleTree.HASH_SIZE);
        log.leaves.add(h);
        log.tree.append(h);
      }
    }

    Path pending = dir.resolve(FILE_PENDING);
    if (Files.exists(pending)) {
      log.pending = SignedCheckpoint.parse(Files.readString(pending, StandardCharsets.UTF_8));
    }

    Path mirrored = dir.resolve(FILE_MIRRORED);
    if (Files.exists(mirrored)) {
      log.mirrored = Checkpoint.parseBody(Files.readString(mirrored, StandardCharsets.UTF_8));
    }

    logs.put(logId, log);
    LOG.info("mirror {}: {} has {} entries, mirrored size {}", name(), logId.originName(),
        log.next(), log.mirroredSize());
    return log;
  }

  /**
   * Removes the rest of an interrupted {@link #append}, e.g. because the disk was full. Otherwise
   * the next entries would be appended after it, and could not be read any more.
   */
  private static void dropIncompleteEntries(Path dir) throws IOException {
    Path leavesFile = dir.resolve(FILE_LEAVES);
    Path entriesFile = dir.resolve(FILE_ENTRIES);
    long numLeaves = Files.exists(leavesFile)
        ? Files.size(leavesFile) / MerkleTree.HASH_SIZE : 0;

    long num = 0;
    if (Files.exists(entriesFile)) {
      try (RandomAccessFile entries = new RandomAccessFile(entriesFile.toFile(), "rw")) {
        long size = entries.length();
        long end = 0;
        while (num < numLeaves && end + 2 <= size) {
          entries.seek(end);
          long next = end + 2 + entries.readUnsignedShort();
          if (next > size) {
            break;
          }
          end = next;
          num++;
        }

        if (end < size) {
          LOG.warn("remove {} bytes after the {} complete entries in {}", size - end, num,
              entriesFile);
          entries.setLength(end);
        }
      }
    }

    long leavesSize = num * MerkleTree.HASH_SIZE;
    if (Files.exists(leavesFile) && leavesSize < Files.size(leavesFile)) {
      LOG.warn("remove the bytes after the {} complete leaf hashes in {}", num, leavesFile);
      try (RandomAccessFile leaves = new RandomAccessFile(leavesFile.toFile(), "rw")) {
        leaves.setLength(leavesSize);
      }
    }
  }

  private static void writeFile(Path file, String text) throws IOException {
    Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
    Files.writeString(tmp, text, StandardCharsets.UTF_8);
    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
  }

}
