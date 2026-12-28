// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.witness;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.mtcservlet.SimulatedCosigner;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.Arrays;

/**
 * Simulated witness (cosigner) of the C2SP tlog-witness protocol v1.1.0, for the issuance logs
 * of Merkle Tree CAs (draft-ietf-plants-merkle-tree-certs). It cosigns checkpoints
 * (add-checkpoint) and subtrees (sign-subtree) with ML-DSA-44.
 * <p>
 * The latest cosigned checkpoint of each log is kept in a file in {@code statedir}.
 * <p>
 * This is a simulation for tests, its keys are fixed.
 *
 * @author Lijun Liao (xipki)
 */
public class Witness extends SimulatedCosigner {

  private static final Logger LOG = LoggerFactory.getLogger(Witness.class);

  private final Path stateDir;

  /**
   * Constructor.
   * @param name name of the witness, also the name of its key.
   * @param id the cosigner ID.
   * @param caDir directory of the certificates of the trusted CAs.
   * @param stateDir directory of the state files.
   * @throws Exception if the key could not be loaded.
   */
  public Witness(String name, TrustAnchorId id, Path caDir, Path stateDir) throws Exception {
    super("witness", name, id, WitnessKeys.privateKey(name), WitnessKeys.publicKey(name),
        caDir);
    this.stateDir = stateDir;
    Files.createDirectories(stateDir);
  }

  /**
   * add-checkpoint.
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

    if (logSignature(note) == null) {
      return error(HttpStatusCode.SC_FORBIDDEN, "no valid signature of the log");
    }

    if (req.oldSize() > cp.size()) {
      return error(HttpStatusCode.SC_BAD_REQUEST, "old size > checkpoint size");
    }

    Checkpoint latest;
    try {
      latest = readState(cp.logId());
    } catch (IOException | CodecException e) {
      LOG.error("witness " + name() + ": could not read the state", e);
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }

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
        return error(422, "root hash differs from the cosigned one of the same size");
      }
    } else if (!MerkleTree.verifySubtreeConsistency(0, req.oldSize(), cp.size(), req.proof(),
        latest.root(), root)) {
      return error(422, "consistency proof does not verify");
    }

    try {
      writeState(cp);
      NoteSignature sig = cp.sign(key(), this::sign, Instant.now().getEpochSecond());
      LOG.info("witness {}: cosigned checkpoint {} of {}", name(), cp.size(),
          cp.logId().originName());
      return new HttpResponse(HttpStatusCode.SC_OK, CT_TEXT, null,
          sig.line().getBytes(StandardCharsets.UTF_8));
    } catch (Exception e) {
      LOG.error("witness " + name() + ": could not cosign the checkpoint", e);
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }
  }

  private Path stateFile(TrustAnchorId logId) {
    return stateDir.resolve(Hex.encode(HashAlgo.SHA256.hash(
        logId.originName().getBytes(StandardCharsets.UTF_8))));
  }

  private Checkpoint readState(TrustAnchorId logId) throws IOException, CodecException {
    Path file = stateFile(logId);
    if (!Files.exists(file)) {
      return null;
    }
    return Checkpoint.parseBody(Files.readString(file, StandardCharsets.UTF_8));
  }

  private void writeState(Checkpoint cp) throws IOException {
    Path file = stateFile(cp.logId());
    Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
    Files.writeString(tmp, cp.body(), StandardCharsets.UTF_8);
    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
  }

}
