// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtcservlet.witness;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.mtcservlet.MtcCaCerts;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogWitness;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.util.http.HttpResponse;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Tests of the simulated {@link Witness}.
 *
 * @author Lijun Liao (xipki)
 */
public class WitnessTest {

  private static final TrustAnchorId CA_ID = TrustAnchorId.ofText("32473.1");

  private static final TrustAnchorId LOG_ID = CA_ID.logId(1);

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  private KeyPair caKeyPair;

  private CosignerKey caKey;

  private Witness witness;

  private final List<byte[]> leaves = new ArrayList<>();

  private final MerkleTree.HashSource source =
      (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);

  @Before
  public void init() throws Exception {
    caKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    caKey = new CosignerKey(CA_ID, caKeyPair.getPublic(), SignAlgo.MLDSA44.algorithmIdentifier());
    Path dir = tmp.newFolder().toPath();
    witness = new Witness("witness1", TrustAnchorId.ofText("32473.901"),
        dir.resolve("cas"), dir.resolve("state"));
    witness.trust(caKey);
    for (int i = 0; i < 14; i++) {
      leaves.add(MerkleTree.leafHash(new byte[] {(byte) i}));
    }
  }

  private byte[] caSign(byte[] msg) throws Exception {
    Signature sig = Signature.getInstance("ML-DSA-44");
    sig.initSign(caKeyPair.getPrivate());
    sig.update(msg);
    return sig.sign();
  }

  private SignedCheckpoint caCheckpoint(TrustAnchorId logId, int size) throws Exception {
    Checkpoint cp = new Checkpoint(logId, size, MerkleTree.hash(leaves, 0, size));
    return new SignedCheckpoint(cp, Collections.singletonList(cp.sign(caKey, this::caSign, 1)));
  }

  private static String body(HttpResponse resp) {
    return new String(resp.body(), StandardCharsets.UTF_8);
  }

  private HttpResponse add(long old, int size) throws Exception {
    List<byte[]> proof = old == 0 || old > size ? Collections.emptyList()
        : MerkleTree.subtreeConsistencyProof(source, 0, old, size);
    return witness.addCheckpoint(
        new AddCheckpointRequest(old, proof, caCheckpoint(LOG_ID, size)).encode());
  }

  @Test
  public void addCheckpoint() throws Exception {
    HttpResponse resp = add(0, 9);
    Assert.assertEquals(200, resp.statusCode());
    NoteSignature sig = TlogWitness.parseSignatureLines(body(resp)).get(0);
    Checkpoint cp9 = new Checkpoint(LOG_ID, 9, MerkleTree.hash(leaves, 0, 9));
    Assert.assertTrue(witness.key().verifyCheckpoint(cp9, sig));

    // wrong old size: 409 with the cosigned size
    resp = add(0, 14);
    Assert.assertEquals(409, resp.statusCode());
    Assert.assertEquals(TlogWitness.MEDIA_TYPE_SIZE, resp.contentType());
    Assert.assertEquals("9\n", body(resp));

    // consistent
    Assert.assertEquals(200, add(9, 14).statusCode());

    // same size again
    Assert.assertEquals(200, add(14, 14).statusCode());

    // old size > size
    Assert.assertEquals(400, add(14, 12).statusCode());
  }

  @Test
  public void inconsistentCheckpointIsRejected() throws Exception {
    Assert.assertEquals(200, add(0, 9).statusCode());

    // a proof of another size does not verify
    List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, 0, 8, 14);
    HttpResponse resp = witness.addCheckpoint(
        new AddCheckpointRequest(9, proof, caCheckpoint(LOG_ID, 14)).encode());
    Assert.assertEquals(422, resp.statusCode());

    // the log rewrote the entries
    leaves.set(3, MerkleTree.leafHash(new byte[] {99}));
    Assert.assertEquals(422, add(9, 14).statusCode());
  }

  @Test
  public void untrustedLogIsRejected() throws Exception {
    // unknown CA
    HttpResponse resp = witness.addCheckpoint(new AddCheckpointRequest(0, Collections.emptyList(),
        caCheckpoint(TrustAnchorId.ofText("32473.2.0.1"), 9)).encode());
    Assert.assertEquals(404, resp.statusCode());

    // signed by another key
    KeyPair orig = caKeyPair;
    KeyPair other = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    caKeyPair = other;
    Assert.assertEquals(403, add(0, 9).statusCode());

    // invalid request
    Assert.assertEquals(400, witness.addCheckpoint("old x\n\n").statusCode());

    // an origin which cannot be one of a Merkle Tree CA log: unknown log, 404 (not 400)
    caKeyPair = orig;
    String req = new AddCheckpointRequest(0, Collections.emptyList(),
        caCheckpoint(LOG_ID, 9)).encode();
    String foreign = req.replace(LOG_ID.originName() + "\n", "example.com/log\n");
    Assert.assertEquals(404, witness.addCheckpoint(foreign).statusCode());
    // but malformed with a foreign origin: 400
    Assert.assertEquals(400, witness.addCheckpoint(foreign.replace("\n9\n", "\nx\n"))
        .statusCode());
  }

  /** The CA is created again with the same ID and a new key while the witness is running. */
  @Test
  public void caWithNewKey() throws Exception {
    Path dir = tmp.newFolder().toPath();
    Path caCert = dir.resolve("cas/ca1.crt");
    witness = new Witness("witness1", TrustAnchorId.ofText("32473.901"), dir.resolve("cas"),
        dir.resolve("state"));
    // no certificate yet
    Assert.assertEquals(404, add(0, 9).statusCode());
    MtcCaCerts.write(caCert, CA_ID, caKeyPair.getPublic());
    Assert.assertEquals(200, add(0, 9).statusCode());

    KeyPair oldKeyPair = caKeyPair;
    CosignerKey oldKey = caKey;
    caKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    caKey = new CosignerKey(CA_ID, caKeyPair.getPublic(), SignAlgo.MLDSA44.algorithmIdentifier());
    // the certificate is not replaced yet
    Assert.assertEquals(403, add(9, 14).statusCode());
    MtcCaCerts.write(caCert, CA_ID, caKeyPair.getPublic());
    Assert.assertEquals(200, add(9, 14).statusCode());

    // the old key is not trusted any more
    caKeyPair = oldKeyPair;
    caKey = oldKey;
    Assert.assertEquals(403, add(14, 14).statusCode());
  }

  @Test
  public void signSubtree() throws Exception {
    Assert.assertEquals(200, add(0, 14).statusCode());
    Checkpoint cp = new Checkpoint(LOG_ID, 14, MerkleTree.hash(leaves, 0, 14));
    NoteSignature wsig = TlogWitness.parseSignatureLines(body(add(14, 14))).get(0);
    SignedCheckpoint note = new SignedCheckpoint(cp, Collections.singletonList(wsig));

    byte[] hash = MerkleTree.hash(leaves, 8, 13);
    List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, 8, 13, 14);
    HttpResponse resp = witness.signSubtree(
        new SignSubtreeRequest(8, 13, hash, proof, note).encode());
    Assert.assertEquals(200, resp.statusCode());
    byte[] sig = TlogWitness.parseSubtreeCosignature(body(resp));
    Assert.assertTrue(witness.key().verifySubtree(LOG_ID, 8, 13, hash, sig));

    // invalid subtree
    Assert.assertEquals(400, witness.signSubtree(
        new SignSubtreeRequest(7, 13, hash, proof, note).encode()).statusCode());

    // wrong hash
    Assert.assertEquals(422, witness.signSubtree(new SignSubtreeRequest(8, 13,
        MerkleTree.hash(leaves, 8, 12), proof, note).encode()).statusCode());

    // checkpoint signed by the CA only, not by the witness
    Assert.assertEquals(403, witness.signSubtree(new SignSubtreeRequest(8, 13, hash, proof,
        caCheckpoint(LOG_ID, 14)).encode()).statusCode());
  }

}
