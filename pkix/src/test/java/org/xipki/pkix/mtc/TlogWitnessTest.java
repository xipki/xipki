// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.pkix.mtc.TlogWitness.AddCheckpointRequest;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.MessageSigner;
import org.xipki.pkix.mtc.TlogWitness.NoteSignature;
import org.xipki.pkix.mtc.TlogWitness.SignSubtreeRequest;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Tests of {@link TlogWitness}.
 *
 * @author Lijun Liao (xipki)
 */
public class TlogWitnessTest {

  private static final TrustAnchorId LOG_ID = TrustAnchorId.ofText("32473.1.0.1");

  private static final TrustAnchorId CA_ID = TrustAnchorId.ofText("32473.1");

  private static final TrustAnchorId WITNESS_ID = TrustAnchorId.ofText("32473.901");

  private static KeyPair caKey;

  private static KeyPair witnessKey;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("ML-DSA-44");
    caKey = gen.generateKeyPair();
    witnessKey = gen.generateKeyPair();
  }

  private static MessageSigner signer(KeyPair kp) {
    return msg -> {
      Signature sig = Signature.getInstance("ML-DSA-44");
      sig.initSign(kp.getPrivate());
      sig.update(msg);
      return sig.sign();
    };
  }

  private static CosignerKey key(TrustAnchorId id, KeyPair kp) throws CodecException {
    return new CosignerKey(id, kp.getPublic(), new AlgorithmIdentifier(AlgorithmOIDs.id_ml_dsa_44));
  }

  private static List<byte[]> leaves(int n) {
    List<byte[]> ret = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      ret.add(MerkleTree.leafHash(new byte[] {(byte) i}));
    }
    return ret;
  }

  @Test
  public void checkpointRoundTrip() throws Exception {
    List<byte[]> leaves = leaves(14);
    Checkpoint cp = new Checkpoint(LOG_ID, 14, MerkleTree.hash(leaves, 0, 14));
    Assert.assertTrue(cp.body().startsWith("oid/1.3.6.1.4.1.32473.1.0.1\n14\n"));

    CosignerKey ca = key(CA_ID, caKey);
    Assert.assertEquals(TlogWitness.TYPE_MLDSA44, ca.type());
    NoteSignature caSig = cp.sign(ca, signer(caKey), 1798398287L);
    SignedCheckpoint note = new SignedCheckpoint(cp, Collections.singletonList(caSig));

    SignedCheckpoint parsed = SignedCheckpoint.parse(note.encode());
    Assert.assertEquals(note.encode(), parsed.encode());
    NoteSignature sig = parsed.signatureOf(ca);
    Assert.assertNotNull(sig);
    Assert.assertTrue(ca.verifyCheckpoint(parsed.checkpoint(), sig));

    // the witness key does not verify the CA signature
    Assert.assertNull(parsed.signatureOf(key(WITNESS_ID, witnessKey)));
    Assert.assertFalse(key(CA_ID, witnessKey).verifyCheckpoint(parsed.checkpoint(), sig));

    // another tree size
    Checkpoint cp2 = new Checkpoint(LOG_ID, 13, MerkleTree.hash(leaves, 0, 13));
    Assert.assertFalse(ca.verifyCheckpoint(cp2, sig));
  }

  @Test
  public void addCheckpointRequestRoundTrip() throws Exception {
    List<byte[]> leaves = leaves(14);
    MerkleTree.HashSource source = (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);
    Checkpoint cp = new Checkpoint(LOG_ID, 14, MerkleTree.hash(leaves, 0, 14));
    SignedCheckpoint note = new SignedCheckpoint(cp,
        Collections.singletonList(cp.sign(key(CA_ID, caKey), signer(caKey), 1)));

    List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, 0, 9, 14);
    String text = new AddCheckpointRequest(9, proof, note).encode();
    Assert.assertTrue(text.startsWith("old 9\n"));

    AddCheckpointRequest req = AddCheckpointRequest.parse(text);
    Assert.assertEquals(9, req.oldSize());
    Assert.assertEquals(proof.size(), req.proof().size());
    Assert.assertTrue(MerkleTree.verifySubtreeConsistency(0, 9, 14, req.proof(),
        MerkleTree.hash(leaves, 0, 9), req.checkpoint().checkpoint().root()));
    Assert.assertEquals(text, req.encode());

    // old 0 without proof
    String text0 = new AddCheckpointRequest(0, Collections.emptyList(), note).encode();
    Assert.assertTrue(text0.startsWith("old 0\n\noid/"));
    Assert.assertEquals(0, AddCheckpointRequest.parse(text0).oldSize());

    // invalid: leading zero
    Assert.assertThrows(CodecException.class,
        () -> AddCheckpointRequest.parse(text0.replace("old 0\n", "old 00\n")));
  }

  @Test
  public void signSubtreeRequestRoundTrip() throws Exception {
    List<byte[]> leaves = leaves(14);
    MerkleTree.HashSource source = (s, e) -> MerkleTree.hash(leaves, (int) s, (int) e);
    Checkpoint cp = new Checkpoint(LOG_ID, 14, MerkleTree.hash(leaves, 0, 14));

    CosignerKey witness = key(WITNESS_ID, witnessKey);
    SignedCheckpoint note = new SignedCheckpoint(cp,
        Collections.singletonList(cp.sign(witness, signer(witnessKey), 2)));

    byte[] hash = MerkleTree.hash(leaves, 8, 13);
    List<byte[]> proof = MerkleTree.subtreeConsistencyProof(source, 8, 13, 14);
    String text = new SignSubtreeRequest(8, 13, hash, proof, note).encode();
    Assert.assertTrue(text.startsWith("subtree 8 13\n"));

    SignSubtreeRequest req = SignSubtreeRequest.parse(text);
    Assert.assertEquals(8, req.start());
    Assert.assertEquals(13, req.end());
    Assert.assertArrayEquals(hash, req.hash());
    Assert.assertEquals(text, req.encode());
    Assert.assertTrue(witness.verifyCheckpoint(req.checkpoint().checkpoint(),
        req.checkpoint().signatures().get(0)));

    byte[] sig = signer(witnessKey).sign(
        CosignedSubtree.encode(WITNESS_ID, 0, LOG_ID, 8, 13, hash));
    byte[] parsed = TlogWitness.parseSubtreeCosignature(TlogWitness.encodeSubtreeCosignature(sig));
    Assert.assertTrue(witness.verifySubtree(LOG_ID, 8, 13, hash, parsed));
    Assert.assertFalse(witness.verifySubtree(LOG_ID, 8, 12, hash, parsed));
  }

  @Test
  public void keyIdOfNonMldsaKey() throws Exception {
    KeyPair ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
    CosignerKey key = new CosignerKey(CA_ID, ec.getPublic(),
        new AlgorithmIdentifier(AlgorithmOIDs.ecdsa_with_SHA256));
    Assert.assertEquals(TlogWitness.TYPE_OTHER, key.type());
  }

}
