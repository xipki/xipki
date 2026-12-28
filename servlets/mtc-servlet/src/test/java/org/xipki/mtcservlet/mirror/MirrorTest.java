// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.mirror;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.mtcservlet.MtcCaCerts;
import org.xipki.pkix.mtc.CosignedSubtree;
import org.xipki.pkix.mtc.TrustAnchorId;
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
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.util.http.HttpResponse;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;

/**
 * Tests of the simulated {@link Mirror}.
 *
 * @author Lijun Liao (xipki)
 */
public class MirrorTest {

  private static final TrustAnchorId CA_ID = TrustAnchorId.ofText("32473.1");

  private static final TrustAnchorId LOG_ID = CA_ID.logId(1);

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  private KeyPair caKeyPair;

  private CosignerKey caKey;

  private Path dir;

  private Mirror mirror;

  private final List<byte[]> entries = new ArrayList<>();

  private final List<byte[]> leaves = new ArrayList<>();

  private final MerkleTree.HashSource source =
      (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);

  @Before
  public void init() throws Exception {
    caKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    caKey = new CosignerKey(CA_ID, caKeyPair.getPublic(), SignAlgo.MLDSA44.algorithmIdentifier());
    dir = tmp.newFolder().toPath();
    mirror = newMirror();
    for (int i = 0; i < 1000; i++) {
      byte[] e = new byte[1 + i % 5];
      Arrays.fill(e, (byte) i);
      entries.add(e);
      leaves.add(MerkleTree.leafHash(e));
    }
  }

  private Mirror newMirror() throws Exception {
    Mirror m = new Mirror(MirrorHttpFilter.NAME, MirrorHttpFilter.ID, dir.resolve("cas"),
        dir.resolve("state"));
    m.trust(caKey);
    return m;
  }

  private byte[] caSign(byte[] msg) throws Exception {
    Signature sig = Signature.getInstance("ML-DSA-44");
    sig.initSign(caKeyPair.getPrivate());
    sig.update(msg);
    return sig.sign();
  }

  private Checkpoint checkpoint(int size) {
    return new Checkpoint(LOG_ID, size, MerkleTree.hash(leaves, 0, size));
  }

  private HttpResponse addCheckpoint(long old, int size) throws Exception {
    Checkpoint cp = checkpoint(size);
    SignedCheckpoint note = new SignedCheckpoint(cp,
        Collections.singletonList(cp.sign(caKey, this::caSign, 1)));
    List<byte[]> proof = old == 0 || old >= size ? Collections.emptyList()
        : MerkleTree.subtreeConsistencyProof(source, 0, old, size);
    return mirror.addCheckpoint(new AddCheckpointRequest(old, proof, note).encode());
  }

  /** The packages [start, end) of the canonical sequence, at most maxPackages. */
  private byte[] upload(long start, int end, int maxPackages) {
    List<PackageRange> ranges = TlogMirror.packageRanges(start, end);
    ranges = ranges.subList(0, Math.min(maxPackages, ranges.size()));
    List<byte[]> pkgEntries = ranges.isEmpty() ? List.of() : entries.subList(
        (int) ranges.get(0).start(), (int) ranges.get(ranges.size() - 1).end());
    List<EntryPackage> packages = TlogMirror.buildPackages(source, ranges, end, pkgEntries);
    return new AddEntriesRequest(LOG_ID, start, end, null, packages).encode();
  }

  private static String body(HttpResponse resp) {
    return new String(resp.body(), StandardCharsets.UTF_8);
  }

  private NoteSignature assertCosigned(HttpResponse resp, int size) throws Exception {
    Assert.assertEquals(body(resp), 200, resp.statusCode());
    List<NoteSignature> sigs = TlogWitness.parseSignatureLines(body(resp));
    Assert.assertEquals(1, sigs.size());
    Assert.assertTrue(mirror.key().verifyCheckpoint(checkpoint(size), sigs.get(0)));
    return sigs.get(0);
  }

  private static MirrorInfo assertInfo(HttpResponse resp, int status) throws Exception {
    Assert.assertEquals(body(resp), status, resp.statusCode());
    Assert.assertEquals(TlogMirror.MEDIA_TYPE_MIRROR_INFO, resp.contentType());
    return MirrorInfo.parse(body(resp));
  }

  @Test
  public void mirrorAndSignSubtree() throws Exception {
    // the mirror does not sign in add-checkpoint
    HttpResponse resp = addCheckpoint(0, 700);
    Assert.assertEquals(200, resp.statusCode());
    Assert.assertEquals(0, resp.body().length);

    NoteSignature sig = assertCosigned(mirror.addEntries(upload(0, 700, 32)), 700);

    // sign-subtree with the checkpoint signed by the mirror
    SignedCheckpoint mirrorNote = new SignedCheckpoint(checkpoint(700), List.of(sig));
    byte[] hash = source.subtreeHash(512, 700);
    resp = mirror.signSubtree(new SignSubtreeRequest(512, 700, hash,
        MerkleTree.subtreeConsistencyProof(source, 512, 700, 700), mirrorNote).encode());
    Assert.assertEquals(body(resp), 200, resp.statusCode());
    byte[] subtreeSig = TlogWitness.parseSubtreeCosignature(body(resp));
    Assert.assertTrue(mirror.key().verify(
        CosignedSubtree.encode(MirrorHttpFilter.ID, 0, LOG_ID, 512, 700, hash), subtreeSig));

    // not with the checkpoint signed only by the CA
    Checkpoint cp = checkpoint(700);
    SignedCheckpoint caNote = new SignedCheckpoint(cp, List.of(cp.sign(caKey, this::caSign, 1)));
    resp = mirror.signSubtree(new SignSubtreeRequest(512, 700, hash,
        MerkleTree.subtreeConsistencyProof(source, 512, 700, 700), caNote).encode());
    Assert.assertEquals(403, resp.statusCode());

    // again: already mirrored, cosigned again
    assertCosigned(mirror.addEntries(upload(700, 700, 32)), 700);
  }

  @Test
  public void uploadInSeveralRequests() throws Exception {
    addCheckpoint(0, 700);
    // a prefix of the packages: 202 with the next entry
    MirrorInfo info = assertInfo(mirror.addEntries(upload(0, 700, 1)), 202);
    Assert.assertEquals(700, info.treeSize());
    Assert.assertEquals(256, info.nextEntry());

    // truncated body: the complete packages are kept
    byte[] body = upload(256, 700, 32);
    info = assertInfo(mirror.addEntries(Arrays.copyOf(body, body.length - 5)), 202);
    Assert.assertEquals(512, info.nextEntry());

    // overlapping upload: the known entries are skipped
    assertCosigned(mirror.addEntries(upload(300, 700, 32)), 700);

    // the next checkpoint, unaligned start
    Assert.assertEquals(200, addCheckpoint(700, 1000).statusCode());
    assertCosigned(mirror.addEntries(upload(700, 1000, 32)), 1000);
  }

  @Test
  public void conflicts() throws Exception {
    // add-checkpoint with a wrong old size
    addCheckpoint(0, 300);
    HttpResponse resp = addCheckpoint(0, 700);
    Assert.assertEquals(409, resp.statusCode());
    Assert.assertEquals("300\n", body(resp));

    // start after the next entry: 409 with the next entry
    MirrorInfo info = assertInfo(mirror.addEntries(upload(256, 300, 32)), 409);
    Assert.assertEquals(300, info.treeSize());
    Assert.assertEquals(0, info.nextEntry());

    // unknown tree size
    info = assertInfo(mirror.addEntries(upload(0, 299, 32)), 409);
    Assert.assertEquals(300, info.treeSize());

    // an upload without entries as probe
    info = assertInfo(mirror.addEntries(upload(300, 300, 32)), 409);
    Assert.assertEquals(0, info.nextEntry());
  }

  @Test
  public void invalidUploadsAreRejected() throws Exception {
    // no pending checkpoint
    Assert.assertEquals(422, mirror.addEntries(upload(0, 300, 32)).statusCode());

    addCheckpoint(0, 300);
    // an entry differs: the proof of its package does not verify
    entries.set(260, new byte[] {9, 9});
    HttpResponse resp = mirror.addEntries(upload(0, 300, 32));
    Assert.assertEquals(422, resp.statusCode());
    // the first package was valid and is kept
    leaves.set(260, MerkleTree.leafHash(new byte[] {9, 9}));

    // unknown origin
    TrustAnchorId otherLog = TrustAnchorId.ofText("32473.2.0.1");
    byte[] other = new AddEntriesRequest(otherLog, 0, 0, null, List.of()).encode();
    Assert.assertEquals(404, mirror.addEntries(other).statusCode());

    // malformed
    Assert.assertEquals(400, mirror.addEntries(new byte[] {1, 2, 3}).statusCode());

    // an origin which cannot be one of a Merkle Tree CA log: unknown log, 404 (not 400),
    // as in the conformance suite of cloudflare/azul
    byte[] o = "conformance.example/unknown-log".getBytes(StandardCharsets.UTF_8);
    byte[] foreign = java.nio.ByteBuffer.allocate(1 + o.length + 18).put((byte) o.length).put(o)
        .putLong(0).putLong(0).putShort((short) 0).array();
    Assert.assertEquals(404, mirror.addEntries(foreign).statusCode());
    // truncated ticket with a foreign origin: 400
    foreign[foreign.length - 1] = 8;
    Assert.assertEquals(400, mirror.addEntries(foreign).statusCode());

    Checkpoint cp = checkpoint(300);
    String note = new SignedCheckpoint(cp, List.of(cp.sign(caKey, this::caSign, 1))).encode();
    String req = new AddCheckpointRequest(0, List.of(), SignedCheckpoint.parse(note)).encode();
    Assert.assertEquals(404, mirror.addCheckpoint(
        req.replace(LOG_ID.originName() + "\n", "example.com/log\n")).statusCode());
  }

  @Test
  public void stateIsKeptOverARestart() throws Exception {
    addCheckpoint(0, 700);
    assertInfo(mirror.addEntries(upload(0, 700, 2)), 202);

    mirror = newMirror();
    // the pending checkpoint and the stored entries are known again
    Assert.assertEquals("700\n", body(addCheckpoint(0, 800)));
    MirrorInfo info = assertInfo(mirror.addEntries(upload(700, 700, 32)), 409);
    Assert.assertEquals(512, info.nextEntry());
    assertCosigned(mirror.addEntries(upload(512, 700, 32)), 700);

    mirror = newMirror();
    Assert.assertEquals(200, addCheckpoint(700, 1000).statusCode());
    assertCosigned(mirror.addEntries(upload(700, 1000, 32)), 1000);
  }

  /** The rest of an interrupted write of the entries is removed, then the upload continues. */
  @Test
  public void incompleteEntriesAreDropped() throws Exception {
    addCheckpoint(0, 700);
    assertInfo(mirror.addEntries(upload(0, 700, 2)), 202);

    // only entries, no leaf hashes
    append("entries", new byte[] {0, 1, 7, 0, 9, 1});
    assertContinued(512);
    // a part of a leaf hash
    append("entries", new byte[] {0, 1, 7});
    append("leaves", new byte[20]);
    assertContinued(512);
    // a leaf hash without entry
    append("leaves", new byte[MerkleTree.HASH_SIZE + 1]);
    assertContinued(512);

    assertCosigned(mirror.addEntries(upload(512, 700, 32)), 700);
    // the entries are readable
    mirror = newMirror();
    Assert.assertEquals(200, addCheckpoint(700, 1000).statusCode());
    assertCosigned(mirror.addEntries(upload(700, 1000, 32)), 1000);
    assertStoredEntries(1000);
  }

  /** The leaf hashes can't be written: the upload is repeated without restart. */
  @Test
  public void failedWriteIsRepeated() throws Exception {
    addCheckpoint(0, 700);
    assertInfo(mirror.addEntries(upload(0, 700, 1)), 202);

    Path file = logDir().resolve("leaves");
    Assume.assumeTrue("read-only file",
        file.toFile().setWritable(false) && !Files.isWritable(file));
    try {
      Assert.assertEquals(500, mirror.addEntries(upload(256, 700, 32)).statusCode());
    } finally {
      file.toFile().setWritable(true);
    }

    assertCosigned(mirror.addEntries(upload(256, 700, 32)), 700);
    assertStoredEntries(700);
  }

  /** The CA is created again with the same ID and a new key while the mirror is running. */
  @Test
  public void caWithNewKey() throws Exception {
    MtcCaCerts.write(dir.resolve("cas/ca1.crt"), CA_ID, caKeyPair.getPublic());
    Assert.assertEquals(200, addCheckpoint(0, 300).statusCode());
    assertCosigned(mirror.addEntries(upload(0, 300, 32)), 300);

    caKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    caKey = new CosignerKey(CA_ID, caKeyPair.getPublic(), SignAlgo.MLDSA44.algorithmIdentifier());
    Assert.assertEquals(403, addCheckpoint(300, 700).statusCode());
    MtcCaCerts.write(dir.resolve("cas/ca1.crt"), CA_ID, caKeyPair.getPublic());
    Assert.assertEquals(200, addCheckpoint(300, 700).statusCode());

    // the state of the previous log is deleted: also in the running mirror
    Path logDir = logDir();
    try (Stream<Path> files = Files.list(logDir)) {
      for (Path f : (Iterable<Path>) files::iterator) {
        Files.delete(f);
      }
    }
    Files.delete(logDir);
    Assert.assertEquals(200, addCheckpoint(0, 300).statusCode());
    assertCosigned(mirror.addEntries(upload(0, 300, 32)), 300);
  }

  private Path logDir() throws Exception {
    try (Stream<Path> files = Files.list(dir.resolve("state"))) {
      return files.findFirst().orElseThrow();
    }
  }

  private void append(String file, byte[] bytes) throws Exception {
    Files.write(logDir().resolve(file), bytes, StandardOpenOption.APPEND);
  }

  /** Restarts the mirror, and checks the number of its entries. */
  private void assertContinued(int nextEntry) throws Exception {
    mirror = newMirror();
    MirrorInfo info = assertInfo(mirror.addEntries(upload(700, 700, 32)), 409);
    Assert.assertEquals(nextEntry, info.nextEntry());
    assertStoredEntries(nextEntry);
  }

  private void assertStoredEntries(int num) throws Exception {
    ByteArrayOutputStream expected = new ByteArrayOutputStream();
    for (byte[] e : entries.subList(0, num)) {
      expected.write(e.length >> 8);
      expected.write(e.length);
      expected.writeBytes(e);
    }
    Assert.assertArrayEquals(expected.toByteArray(),
        Files.readAllBytes(logDir().resolve("entries")));
    Assert.assertEquals((long) num * MerkleTree.HASH_SIZE,
        Files.size(logDir().resolve("leaves")));
  }

}
