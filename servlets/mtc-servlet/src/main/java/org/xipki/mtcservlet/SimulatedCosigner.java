// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.pkix.mtc.CosignedSubtree;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * Base of the simulated cosigners (witnesses and mirrors) of the issuance logs of Merkle Tree
 * CAs: fixed ML-DSA-44 key, trusted CAs and sign-subtree (C2SP tlog-witness v1.1.0, also used
 * by tlog-mirror v0.1.0).
 * <p>
 * The logs are trusted via the certificates of their CAs in the directory {@code caDir}: a CA
 * with the trust anchor ID {@code <caId>} authenticates the checkpoints of its logs
 * {@code <caId>.0.<n>}. The directory is read again if a request names an unknown log, or if a
 * checkpoint is not signed with the known key of the CA. If a CA is created again with the same
 * ID, the states of its previous logs must be deleted, otherwise the new logs are rejected as
 * inconsistent.
 * <p>
 * This is a simulation for tests, its keys are fixed.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class SimulatedCosigner {

  private static final Logger LOG = LoggerFactory.getLogger(SimulatedCosigner.class);

  protected static final String CT_TEXT = "text/plain;charset=utf-8";

  private final String kind;

  private final String name;

  private final CosignerKey key;

  private final PrivateKey privateKey;

  private final Path caDir;

  private final Map<TrustAnchorId, CosignerKey> cas = new HashMap<>();

  /**
   * Constructor.
   * @param kind "witness" or "mirror", for the log messages.
   * @param name name of the cosigner.
   * @param id the cosigner ID.
   * @param privateKey the private key (base64 PKCS#8).
   * @param publicKey the public key (base64 SubjectPublicKeyInfo).
   * @param caDir directory of the certificates of the trusted CAs.
   * @throws Exception if the key could not be loaded.
   */
  protected SimulatedCosigner(String kind, String name, TrustAnchorId id, String privateKey,
                              String publicKey, Path caDir) throws Exception {
    this.kind = kind;
    this.name = name;
    this.caDir = caDir;
    this.privateKey = CryptoApiFactory.get().getPrivateKey(
        PrivateKeyInfo.fromEncoded(Base64.decode(privateKey)));
    this.key = new CosignerKey(id, decodePublicKey(publicKey),
        SignAlgo.MLDSA44.algorithmIdentifier());
    LOG.info("{} {}: cosigner ID {}, key ID {}", kind, name, id.text(),
        Integer.toHexString(key.keyId()));
  }

  public static PublicKey decodePublicKey(String publicKey) throws Exception {
    return CryptoApiFactory.get().getPublicKey(
        SubjectPublicKeyInfo.fromEncoded(Base64.decode(publicKey)));
  }

  public String name() {
    return name;
  }

  public CosignerKey key() {
    return key;
  }

  /**
   * Trusts the logs of the given CA, for tests.
   * @param ca the key of the CA cosigner.
   */
  public synchronized void trust(CosignerKey ca) {
    cas.put(ca.id(), ca);
  }

  /**
   * sign-subtree: the reference checkpoint must have exactly one signature, a valid one of this
   * cosigner. A mirror signs a checkpoint only after it has stored its entries.
   * @param body the request body.
   * @return the response.
   */
  public HttpResponse signSubtree(String body) {
    SignSubtreeRequest req;
    try {
      req = SignSubtreeRequest.parse(body);
    } catch (CodecException | RuntimeException e) {
      return invalidRequest(e);
    }

    SignedCheckpoint note = req.checkpoint();
    Checkpoint cp = note.checkpoint();
    if (!MerkleTree.isValidSubtree(req.start(), req.end(), cp.size())) {
      return error(HttpStatusCode.SC_BAD_REQUEST, "invalid subtree [" + req.start() + ", "
          + req.end() + ") of a tree of size " + cp.size());
    }

    if (caOf(cp.logId()) == null) {
      return error(HttpStatusCode.SC_NOT_FOUND, "unknown origin " + cp.logId().originName());
    }

    if (note.signatures().size() != 1 || !key.verifyCheckpoint(cp, note.signatures().get(0))) {
      return error(HttpStatusCode.SC_FORBIDDEN,
          "the checkpoint has no single valid cosignature of this " + kind);
    }

    if (!MerkleTree.verifySubtreeConsistency(req.start(), req.end(), cp.size(), req.proof(),
        req.hash(), cp.root())) {
      return error(422, "subtree consistency proof does not verify");
    }

    try {
      byte[] sig = sign(CosignedSubtree.encode(key.id(), 0, cp.logId(), req.start(), req.end(),
          req.hash()));
      LOG.info("{} {}: cosigned subtree [{}, {}) of {}", kind, name, req.start(), req.end(),
          cp.logId().originName());
      return new HttpResponse(HttpStatusCode.SC_OK, CT_TEXT, null,
          TlogWitness.encodeSubtreeCosignature(sig).getBytes(StandardCharsets.US_ASCII));
    } catch (Exception e) {
      LOG.error(kind + " " + name + ": could not cosign the subtree", e);
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }
  }

  protected byte[] sign(byte[] message) throws Exception {
    Signature sig = SignAlgo.MLDSA44.newSignature();
    sig.initSign(privateKey);
    sig.update(message);
    return sig.sign();
  }

  /**
   * Response to a request which could not be parsed: 404 for an origin which cannot be the one
   * of a known log (C2SP tlog-witness and tlog-mirror), else 400.
   */
  protected HttpResponse invalidRequest(Exception e) {
    return e instanceof TlogWitness.UnknownOriginException
        ? error(HttpStatusCode.SC_NOT_FOUND, e.getMessage())
        : error(HttpStatusCode.SC_BAD_REQUEST, "invalid request: " + e.getMessage());
  }

  protected HttpResponse error(int status, String message) {
    LOG.warn("{} {}: {} {}", kind, name, status, message);
    return new HttpResponse(status, CT_TEXT, null,
        (message + "\n").getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Returns the key of the CA of the log: the log ID is {@code <caId>.0.<logNumber>}.
   * @param logId the log ID.
   * @return the key of the CA, {@code null} if the CA is not trusted.
   */
  protected synchronized CosignerKey caOf(TrustAnchorId logId) {
    CosignerKey ca = findCa(logId);
    if (ca == null) {
      loadCas();
      ca = findCa(logId);
    }
    return ca;
  }

  /**
   * Returns the valid signature of the log in the checkpoint. If the known key of the CA does
   * not verify any, the directory of the CA certificates is read again: the CA may have been
   * created again with the same ID and a new key.
   * @param note the signed checkpoint.
   * @return the signature, {@code null} if there is no valid one of a trusted CA.
   */
  protected synchronized NoteSignature logSignature(SignedCheckpoint note) {
    TrustAnchorId logId = note.checkpoint().logId();
    CosignerKey known = caOf(logId);
    if (known == null) {
      return null;
    }

    NoteSignature sig = validSignature(note, known);
    if (sig != null) {
      return sig;
    }

    for (Map.Entry<Path, CosignerKey> e : readCas().entrySet()) {
      CosignerKey ca = e.getValue();
      sig = ca.id().equals(known.id()) ? validSignature(note, ca) : null;
      if (sig != null) {
        cas.put(ca.id(), ca);
        LOG.info("{} {}: new key of the CA {} ({})", kind, name, ca.id().text(), e.getKey());
        return sig;
      }
    }
    return null;
  }

  private static NoteSignature validSignature(SignedCheckpoint note, CosignerKey ca) {
    NoteSignature sig = note.signatureOf(ca);
    return sig != null && ca.verifyCheckpoint(note.checkpoint(), sig) ? sig : null;
  }

  private CosignerKey findCa(TrustAnchorId logId) {
    String[] arcs = logId.text().split("\\.");
    if (arcs.length < 3 || !"0".equals(arcs[arcs.length - 2])) {
      return null;
    }
    return cas.get(TrustAnchorId.ofText(
        String.join(".", Arrays.copyOf(arcs, arcs.length - 2))));
  }

  private void loadCas() {
    for (Map.Entry<Path, CosignerKey> e : readCas().entrySet()) {
      CosignerKey ca = e.getValue();
      if (cas.putIfAbsent(ca.id(), ca) == null) {
        LOG.info("{} {}: trusts the logs of the CA {} ({})", kind, name, ca.id().text(),
            e.getKey());
      }
    }
  }

  /** Reads the keys of the CAs from their certificates in the directory. */
  private Map<Path, CosignerKey> readCas() {
    Map<Path, CosignerKey> keys = new TreeMap<>();
    if (!Files.isDirectory(caDir)) {
      return keys;
    }

    try (Stream<Path> files = Files.list(caDir)) {
      files.filter(Files::isRegularFile).forEach(f -> {
        try {
          // X.509 or C509
          keys.put(f, MtcCaCert.of(CertUtil.parseCert(f.toFile())).cosignerKey());
        } catch (Exception e) {
          LOG.warn("{} {}: ignore {}: {}", kind, name, f, e.getMessage());
        }
      });
    } catch (IOException e) {
      LOG.warn("{} {}: could not read {}: {}", kind, name, caDir, e.getMessage());
    }
    return keys;
  }

}
