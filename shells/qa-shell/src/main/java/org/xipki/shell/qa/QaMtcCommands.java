// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.qa;

import org.xipki.pkix.mtc.Cosignature;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.Base64;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.pkix.mtc.TlogTiles;
import org.xipki.pkix.mtc.TlogTiles.Landmarks;
import org.xipki.pkix.mtc.TlogTiles.TileName;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.pkix.util.CertUtil;
import org.xipki.shell.Completion;
import org.xipki.shell.ShellUtil;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.security.XiShellBaseCommand;
import org.xipki.util.http.HttpRespContent;
import org.xipki.util.http.XiHttpClient;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * QA commands for Merkle Tree Certificates.
 *
 * @author Lijun Liao (xipki)
 */
class QaMtcCommands {

  @Command(name = "mtc-verify", description = "verify a standalone Merkle Tree Certificate "
      + "with the CA and the external cosigners", mixinStandardHelpOptions = true)
  static class MtcVerifyCommand extends XiShellBaseCommand {

    @Option(names = "--cert", required = true, description = "certificate file")
    @Completion(FilePathCompleter.class)
    private String certFile;

    @Option(names = "--ca-cert", required = true, description = "certificate file of the CA")
    @Completion(FilePathCompleter.class)
    private String caCertFile;

    @Option(names = "--cosigners", description = "cosigners file of the CA (JSON, MTC control "
        + "cosigners): the external cosigners trusted in addition to the CA")
    @Completion(FilePathCompleter.class)
    private String cosignersFile;

    @Option(names = "--min", description = "minimal number of valid cosignatures, "
        + "default: CA and all external cosigners")
    private Integer min;

    @Override
    public void run() {
      try {
        MtcVerifier verifier = MtcCaCert.of(CertUtil.parseCert(
            new File(ShellUtil.expandFilepath(caCertFile)))).newVerifier();

        int count = 1;
        if (cosignersFile != null) {
          JsonMap conf = JsonParser.parseMap(
              Paths.get(ShellUtil.expandFilepath(cosignersFile)), true);
          JsonList list = conf.getList("cosigners");
          if (list != null) {
            for (JsonMap m : list.toMapList()) {
              PublicKey key = CryptoApiFactory.get().getPublicKey(
                  SubjectPublicKeyInfo.fromEncoded(Base64.decode(m.getNnString("publicKey"))));
              verifier.addCosigner(TrustAnchorId.ofText(m.getNnString("id")),
                  new MtcVerifier.Cosigner(key, SignAlgo.MLDSA44.algorithmIdentifier()));
              count++;
            }
          }
        }

        int required = min == null ? count : min;
        verifier.setRequiredCosignatures(required);

        MtcVerifier.Info info = verifier.verify(
            CertUtil.parseCert(new File(ShellUtil.expandFilepath(certFile))));

        StringBuilder sb = new StringBuilder();
        sb.append("log number: ").append(info.logNumber())
            .append(", index: ").append(info.index())
            .append(", subtree: [").append(info.proof().start()).append(", ")
            .append(info.proof().end()).append(")\ncosignatures (")
            .append(info.proof().signatures().size()).append(", at least ").append(required)
            .append(" valid required):");
        for (Cosignature c : info.proof().signatures()) {
          sb.append("\n  ").append(c.cosignerId().text());
        }
        println(sb.toString());
      } catch (Exception e) {
        throw new RuntimeException("MTC verification failed: " + e.getMessage(), e);
      }
    }

  }

  @Command(name = "mtc-log-verify", description = "download and verify a published issuance log "
      + "(C2SP tlog-tiles, profile mtc-tlog)", mixinStandardHelpOptions = true)
  static class MtcLogVerifyCommand extends XiShellBaseCommand {

    @Option(names = "--url", required = true, description = "CA prefix URL: the URL of the log "
        + "without the log number")
    private String url;

    @Option(names = "--ca-cert", required = true, description = "certificate file of the CA")
    @Completion(FilePathCompleter.class)
    private String caCertFile;

    @Option(names = "--log", description = "log number")
    private int logNumber = 1;

    @Option(names = "--cert", description = "certificate file (standalone or landmark-relative). "
        + "It must be in the log")
    @Completion(FilePathCompleter.class)
    private String certFile;

    private final XiHttpClient client = new XiHttpClient();

    @Override
    public void run() {
      try {
        MtcCaCert caCert = MtcCaCert.of(CertUtil.parseCert(
            new File(ShellUtil.expandFilepath(caCertFile))));
        CosignerKey caKey = caCert.cosignerKey();

        // The landmarks first: then none of them may be beyond the checkpoint.
        Landmarks landmarks = Landmarks.parse(
            new String(get(TlogTiles.LANDMARKS), StandardCharsets.UTF_8),
            Instant.now().getEpochSecond());

        SignedCheckpoint signed = SignedCheckpoint.parse(
            new String(get(TlogTiles.CHECKPOINT), StandardCharsets.UTF_8));
        Checkpoint cp = signed.checkpoint();
        check(cp.logId().equals(caKey.id().logId(logNumber)),
            "the checkpoint is of the log " + cp.logId());
        NoteSignature sig = signed.signatureOf(caKey);
        check(sig != null && caKey.verifyCheckpoint(cp, sig),
            "the checkpoint has no valid signature of the CA");
        check(landmarks.list().get(0).treeSize() <= cp.size(),
            "the latest landmark is beyond the checkpoint");

        List<byte[]> leaves = downloadEntries(cp.size());
        int tiles = verifyTiles(leaves);
        check(Arrays.equals(cp.root(), MerkleTree.hash(leaves, 0, leaves.size())),
            "the root hash of the entries is not the one of the checkpoint");

        StringBuilder sb = new StringBuilder()
            .append("log: ").append(cp.logId()).append(", tree size: ").append(cp.size())
            .append(", tiles: ").append(tiles).append(", latest landmark: ")
            .append(landmarks.latest());
        if (certFile != null) {
          MtcVerifier.Info info = verifyCert(caCert, landmarks, leaves);
          sb.append("\ncertificate is in the log, index: ").append(info.index());
        }
        println(sb.toString());
      } catch (Exception e) {
        throw new RuntimeException("verification of the MTC log failed: " + e.getMessage(), e);
      }
    }

    private static void check(boolean condition, String message) {
      if (!condition) {
        throw new IllegalStateException(message);
      }
    }

    private byte[] get(String resource) throws IOException {
      HttpRespContent resp = client.httpGet(url + "/" + logNumber + "/" + resource);
      if (!resp.isOK()) {
        throw new IOException("HTTP status " + resp.statusCode() + " for " + resource);
      }
      return resp.content();
    }

    /** Returns the leaf hashes of all entries. */
    private List<byte[]> downloadEntries(long size) throws Exception {
      List<byte[]> leaves = new ArrayList<>();
      for (long i = 0; leaves.size() < size; i++) {
        TileName bundle = TileName.ofEntries(i, size);
        for (byte[] entry : TlogTiles.decodeEntries(get(bundle.path()), bundle.width())) {
          // the entry must be a valid MTCLogEntry
          MtcLogEntry.decode(entry);
          leaves.add(MerkleTree.leafHash(entry));
        }
      }
      return leaves;
    }

    /** Compares all tiles with the ones computed from the leaf hashes, returns their number. */
    private int verifyTiles(List<byte[]> leaves) throws IOException {
      int count = 0;
      List<byte[]> hashes = leaves;
      for (int level = 0; !hashes.isEmpty(); level++) {
        List<byte[]> parents = new ArrayList<>();
        TileName tile;
        for (long i = 0; (tile = TileName.ofTile(level, i, leaves.size())) != null; i++) {
          List<byte[]> expected =
              hashes.subList((int) tile.start(), (int) tile.start() + tile.width());
          check(Arrays.equals(get(tile.path()), TlogTiles.encodeHashes(expected)),
              "invalid hashes in " + tile);
          if (tile.width() == MerkleLog.TILE_SIZE) {
            parents.add(MerkleTree.hash(expected, 0, expected.size()));
          }
          count++;
        }
        hashes = parents;
      }
      return count;
    }

    private MtcVerifier.Info verifyCert(MtcCaCert caCert, Landmarks landmarks,
                                        List<byte[]> leaves) throws Exception {
      MtcVerifier verifier = caCert.newVerifier();
      // the trusted subtrees of the landmark-relative certificates
      for (int i = 0; i < landmarks.list().size() - 1; i++) {
        for (MerkleTree.Subtree st : MerkleTree.coveringSubtrees(
            landmarks.list().get(i + 1).treeSize(), landmarks.list().get(i).treeSize())) {
          verifier.addTrustedSubtree(logNumber, st.start(), st.end(),
              MerkleTree.hash(leaves, (int) st.start(), (int) st.end()));
        }
      }

      MtcVerifier.Info info = verifier.verify(
          CertUtil.parseCert(new File(ShellUtil.expandFilepath(certFile))));
      check(info.logNumber() == logNumber,
          "the certificate is in the log " + info.logNumber());
      check(info.index() < leaves.size()
          && Arrays.equals(info.entryHash(), leaves.get((int) info.index())),
          "the entry of the certificate is not in the log");
      return info;
    }

  }

}
