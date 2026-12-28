// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.Base64;
import org.xipki.codec.crypto.ContentVerifier;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.pkix.util.KeyUtil;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Wire format of the C2SP tlog-witness protocol v1.1.0 (add-checkpoint and sign-subtree), with
 * checkpoints (c2sp.org/tlog-checkpoint) as signed notes (c2sp.org/signed-note) and
 * timestamped ML-DSA-44 cosignatures (c2sp.org/tlog-cosignature v1.1.0, signature type 0x06)
 * over the CosignedSubtree of draft-ietf-plants-merkle-tree-certs, section 5.3.1.
 * <p>
 * Log origins and cosigner names are {@code oid/1.3.6.1.4.1.<trust anchor ID>}.
 * <p>
 * XiPKI-specific: a cosigner (e.g. the CA cosigner) whose key is not an ML-DSA-44 key signs
 * the same message with its signature algorithm; its note signature has the type 0xff and its
 * key ID is computed over the DER-encoded SubjectPublicKeyInfo.
 *
 * @author Lijun Liao (xipki)
 */
public final class TlogWitness {

  /** Signature type of timestamped ML-DSA-44 checkpoint cosignatures. */
  public static final byte TYPE_MLDSA44 = 0x06;

  /** XiPKI-specific signature type of cosignatures with other algorithms. */
  public static final byte TYPE_OTHER = (byte) 0xff;

  /** Media type of the 409 response of add-checkpoint. */
  public static final String MEDIA_TYPE_SIZE = "text/x.tlog.size";

  public static final String ADD_CHECKPOINT = "add-checkpoint";

  public static final String SIGN_SUBTREE = "sign-subtree";

  /** Maximal number of hashes in a proof. */
  public static final int MAX_PROOF_SIZE = 63;

  private static final String SIG_PREFIX = "\u2014 ";

  private TlogWitness() {
  }

  /**
   * Public key of a cosigner (or of the log) with its note key ID.
   */
  public static final class CosignerKey {

    private final TrustAnchorId id;

    private final String name;

    private final byte type;

    private final int keyId;

    private final PublicKey publicKey;

    private final AlgorithmIdentifier sigAlg;

    public CosignerKey(TrustAnchorId id, PublicKey publicKey, AlgorithmIdentifier sigAlg)
        throws CodecException {
      this.id = Args.notNull(id, "id");
      this.name = id.originName();
      this.publicKey = Args.notNull(publicKey, "publicKey");
      this.sigAlg = Args.notNull(sigAlg, "sigAlg");

      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(publicKey);
      if (AlgorithmOIDs.id_ml_dsa_44.equals(spki.getAlgorithm().getAlgorithm())) {
        this.type = TYPE_MLDSA44;
        this.keyId = TlogWitness.keyId(name, type, spki.subjectPublicKey());
      } else {
        this.type = TYPE_OTHER;
        this.keyId = TlogWitness.keyId(name, type, publicKey.getEncoded());
      }
    }

    public TrustAnchorId id() {
      return id;
    }

    public String name() {
      return name;
    }

    public int keyId() {
      return keyId;
    }

    public byte type() {
      return type;
    }

    public PublicKey publicKey() {
      return publicKey;
    }

    public AlgorithmIdentifier sigAlg() {
      return sigAlg;
    }

    /**
     * Verifies a signature of this cosigner over the given message.
     * @param message the message.
     * @param signature the signature.
     * @return whether the signature is valid.
     */
    public boolean verify(byte[] message, byte[] signature) {
      try {
        ContentVerifier verifier = KeyUtil.getContentVerifierFactory(publicKey).get(sigAlg);
        return verifier.atomicX509Verify(message, signature);
      } catch (Exception e) {
        return false;
      }
    }

    /**
     * Verifies the subtree cosignature (timestamp 0) of this cosigner.
     * @param logId the log ID.
     * @param start start of the subtree.
     * @param end end of the subtree.
     * @param hash hash of the subtree.
     * @param signature the signature.
     * @return whether the signature is valid.
     */
    public boolean verifySubtree(TrustAnchorId logId, long start, long end, byte[] hash,
                                 byte[] signature) {
      return verify(CosignedSubtree.encode(id, 0, logId, start, end, hash), signature);
    }

    /**
     * Verifies the checkpoint cosignature of this cosigner in the given note signature.
     * @param cp the checkpoint.
     * @param sig the note signature.
     * @return whether the note signature is from this cosigner and valid.
     */
    public boolean verifyCheckpoint(Checkpoint cp, NoteSignature sig) {
      if (!name.equals(sig.name()) || keyId != sig.keyId()) {
        return false;
      }
      byte[] value = sig.value();
      if (value.length <= 8) {
        return false;
      }
      long timestamp = ByteBuffer.wrap(value, 0, 8).getLong();
      byte[] rawSig = Arrays.copyOfRange(value, 8, value.length);
      return verify(cp.message(id, timestamp), rawSig);
    }

  }

  /**
   * Signer of the cosigner messages.
   */
  public interface MessageSigner {

    byte[] sign(byte[] message) throws Exception;

  }

  /**
   * A checkpoint: origin, tree size and root hash.
   */
  public static final class Checkpoint {

    private final TrustAnchorId logId;

    private final long size;

    private final byte[] root;

    public Checkpoint(TrustAnchorId logId, long size, byte[] root) {
      this.logId = Args.notNull(logId, "logId");
      this.size = Args.notNegative(size, "size");
      this.root = Args.notNull(root, "root").clone();
      if (root.length != MerkleTree.HASH_SIZE) {
        throw new IllegalArgumentException("invalid length of root");
      }
    }

    public TrustAnchorId logId() {
      return logId;
    }

    public long size() {
      return size;
    }

    public byte[] root() {
      return root.clone();
    }

    /**
     * Returns the note text (origin, size and root hash, each terminated by a newline).
     * @return the note text.
     */
    public String body() {
      return logId.originName() + "\n" + size + "\n" + Base64.encodeToString(root) + "\n";
    }

    /**
     * Returns the message signed by a checkpoint cosignature of the given cosigner.
     * @param cosignerId the cosigner ID.
     * @param timestamp the timestamp in seconds.
     * @return the message.
     */
    public byte[] message(TrustAnchorId cosignerId, long timestamp) {
      return CosignedSubtree.encode(cosignerId, timestamp, logId, 0, size, root);
    }

    /**
     * Signs this checkpoint with the given key.
     * @param key the key of the signer.
     * @param signer the signer.
     * @param timestamp the timestamp in seconds.
     * @return the note signature.
     * @throws Exception if signing failed.
     */
    public NoteSignature sign(CosignerKey key, MessageSigner signer, long timestamp)
        throws Exception {
      byte[] sig = signer.sign(message(key.id(), timestamp));
      return NoteSignature.ofCheckpointSignature(key, timestamp, sig);
    }

    /**
     * Parses the note text of a checkpoint.
     * @param body the note text.
     * @return the checkpoint.
     * @throws CodecException if the text is invalid.
     */
    public static Checkpoint parseBody(String body) throws CodecException {
      if (!body.endsWith("\n")) {
        throw new CodecException("checkpoint does not end with a newline");
      }
      String[] lines = body.substring(0, body.length() - 1).split("\n", -1);
      if (lines.length < 3) {
        throw new CodecException("checkpoint has less than three lines");
      }

      // the origin last: an unknown origin is reported only for an otherwise valid checkpoint
      long size = parseDecimal(lines[1]);
      byte[] root = parseHash(lines[2]);
      TrustAnchorId logId = parseOrigin(lines[0]);
      return new Checkpoint(logId, size, root);
    }

  }

  /**
   * A note signature line {@code — <name> base64(key ID || value)}.
   */
  public static final class NoteSignature {

    private final String name;

    private final int keyId;

    private final byte[] value;

    public NoteSignature(String name, int keyId, byte[] value) {
      this.name = Args.notBlank(name, "name");
      this.keyId = keyId;
      this.value = Args.notNull(value, "value").clone();
    }

    /**
     * Returns the note signature of a checkpoint cosignature.
     * @param key the key of the cosigner.
     * @param timestamp the timestamp of the cosignature, in seconds.
     * @param sig the signature over {@link Checkpoint#message(TrustAnchorId, long)}.
     * @return the note signature.
     */
    public static NoteSignature ofCheckpointSignature(CosignerKey key, long timestamp,
                                                      byte[] sig) {
      byte[] value = ByteBuffer.allocate(8 + sig.length).putLong(timestamp).put(sig).array();
      return new NoteSignature(key.name(), key.keyId(), value);
    }

    public String name() {
      return name;
    }

    public int keyId() {
      return keyId;
    }

    public byte[] value() {
      return value.clone();
    }

    public String line() {
      byte[] bytes = ByteBuffer.allocate(4 + value.length).putInt(keyId).put(value).array();
      return SIG_PREFIX + name + " " + Base64.encodeToString(bytes) + "\n";
    }

    public static NoteSignature parseLine(String line) throws CodecException {
      if (!line.startsWith(SIG_PREFIX)) {
        throw new CodecException("signature line does not start with an em dash");
      }
      String rest = line.substring(SIG_PREFIX.length());
      int idx = rest.lastIndexOf(' ');
      if (idx < 1) {
        throw new CodecException("invalid signature line");
      }

      byte[] bytes = decodeBase64(rest.substring(idx + 1));
      if (bytes.length < 5) {
        throw new CodecException("signature too short");
      }
      int keyId = ByteBuffer.wrap(bytes, 0, 4).getInt();
      return new NoteSignature(rest.substring(0, idx), keyId,
          Arrays.copyOfRange(bytes, 4, bytes.length));
    }

  }

  /**
   * A signed checkpoint note: checkpoint and its signatures.
   */
  public static final class SignedCheckpoint {

    private final Checkpoint checkpoint;

    private final List<NoteSignature> signatures;

    public SignedCheckpoint(Checkpoint checkpoint, List<NoteSignature> signatures) {
      this.checkpoint = Args.notNull(checkpoint, "checkpoint");
      this.signatures = List.copyOf(Args.notNull(signatures, "signatures"));
    }

    public Checkpoint checkpoint() {
      return checkpoint;
    }

    public List<NoteSignature> signatures() {
      return signatures;
    }

    /**
     * Returns the first signature of the given key, or {@code null}.
     * @param key the key.
     * @return the signature.
     */
    public NoteSignature signatureOf(CosignerKey key) {
      for (NoteSignature sig : signatures) {
        if (sig.name().equals(key.name()) && sig.keyId() == key.keyId()) {
          return sig;
        }
      }
      return null;
    }

    public String encode() {
      StringBuilder sb = new StringBuilder(checkpoint.body()).append("\n");
      for (NoteSignature sig : signatures) {
        sb.append(sig.line());
      }
      return sb.toString();
    }

    public static SignedCheckpoint parse(String note) throws CodecException {
      int idx = note.indexOf("\n\n");
      if (idx < 0) {
        throw new CodecException("note has no signatures");
      }

      // the signatures first: an unknown origin is reported only for an otherwise valid note
      List<NoteSignature> sigs = parseSignatureLines(note.substring(idx + 2));
      if (sigs.isEmpty()) {
        throw new CodecException("note has no signatures");
      }
      Checkpoint cp = Checkpoint.parseBody(note.substring(0, idx + 1));
      return new SignedCheckpoint(cp, sigs);
    }

  }

  /**
   * Request of add-checkpoint.
   */
  public static final class AddCheckpointRequest {

    private final long oldSize;

    private final List<byte[]> proof;

    private final SignedCheckpoint checkpoint;

    public AddCheckpointRequest(long oldSize, List<byte[]> proof, SignedCheckpoint checkpoint) {
      this.oldSize = Args.notNegative(oldSize, "oldSize");
      this.proof = List.copyOf(Args.notNull(proof, "proof"));
      this.checkpoint = Args.notNull(checkpoint, "checkpoint");
    }

    public long oldSize() {
      return oldSize;
    }

    public List<byte[]> proof() {
      return proof;
    }

    public SignedCheckpoint checkpoint() {
      return checkpoint;
    }

    public String encode() {
      StringBuilder sb = new StringBuilder("old ").append(oldSize).append("\n");
      appendProof(sb, proof);
      return sb.append("\n").append(checkpoint.encode()).toString();
    }

    public static AddCheckpointRequest parse(String text) throws CodecException {
      String[] parts = splitHeader(text);
      String[] lines = parts[0].split("\n", -1);
      String[] tokens = lines[0].split(" ", -1);
      if (tokens.length != 2 || !"old".equals(tokens[0])) {
        throw new CodecException("invalid old size line");
      }
      long oldSize = parseDecimal(tokens[1]);
      List<byte[]> proof = parseProof(lines, 1);
      return new AddCheckpointRequest(oldSize, proof, SignedCheckpoint.parse(parts[1]));
    }

  }

  /**
   * Request of sign-subtree.
   */
  public static final class SignSubtreeRequest {

    private final long start;

    private final long end;

    private final byte[] hash;

    private final List<byte[]> proof;

    private final SignedCheckpoint checkpoint;

    public SignSubtreeRequest(long start, long end, byte[] hash, List<byte[]> proof,
                              SignedCheckpoint checkpoint) {
      this.start = Args.notNegative(start, "start");
      this.end = Args.notNegative(end, "end");
      this.hash = Args.notNull(hash, "hash").clone();
      this.proof = List.copyOf(Args.notNull(proof, "proof"));
      this.checkpoint = Args.notNull(checkpoint, "checkpoint");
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

    public List<byte[]> proof() {
      return proof;
    }

    public SignedCheckpoint checkpoint() {
      return checkpoint;
    }

    public String encode() {
      StringBuilder sb = new StringBuilder("subtree ").append(start).append(" ").append(end)
          .append("\n").append(Base64.encodeToString(hash)).append("\n");
      appendProof(sb, proof);
      return sb.append("\n").append(checkpoint.encode()).toString();
    }

    public static SignSubtreeRequest parse(String text) throws CodecException {
      String[] parts = splitHeader(text);
      String[] lines = parts[0].split("\n", -1);
      String[] tokens = lines[0].split(" ", -1);
      if (tokens.length != 3 || !"subtree".equals(tokens[0])) {
        throw new CodecException("invalid subtree line");
      }
      if (lines.length < 2) {
        throw new CodecException("subtree hash is missing");
      }

      long start = parseDecimal(tokens[1]);
      long end = parseDecimal(tokens[2]);
      byte[] hash = parseHash(lines[1]);
      List<byte[]> proof = parseProof(lines, 2);
      return new SignSubtreeRequest(start, end, hash, proof, SignedCheckpoint.parse(parts[1]));
    }

  }

  /**
   * Computes the note key ID: the first four bytes of
   * SHA-256(name || 0x0A || type || public key), big-endian.
   * @param name the key name.
   * @param type the signature type.
   * @param publicKey the public key.
   * @return the key ID.
   */
  public static int keyId(String name, byte type, byte[] publicKey) {
    MessageDigest md = MerkleTree.newDigest();
    md.update(name.getBytes(StandardCharsets.UTF_8));
    md.update((byte) 0x0A);
    md.update(type);
    md.update(publicKey);
    return ByteBuffer.wrap(md.digest(), 0, 4).getInt();
  }

  /**
   * Parses note signature lines, e.g. the response of add-checkpoint.
   * @param text the lines, each terminated by a newline.
   * @return the signatures.
   * @throws CodecException if a line is invalid.
   */
  public static List<NoteSignature> parseSignatureLines(String text) throws CodecException {
    if (text.isEmpty()) {
      return Collections.emptyList();
    }
    if (!text.endsWith("\n")) {
      throw new CodecException("signature lines do not end with a newline");
    }

    List<NoteSignature> ret = new ArrayList<>(2);
    for (String line : text.substring(0, text.length() - 1).split("\n", -1)) {
      ret.add(NoteSignature.parseLine(line));
    }
    return ret;
  }

  /**
   * Parses the response of sign-subtree: a base64 subtree cosignature followed by a newline.
   * @param text the response.
   * @return the cosignature.
   * @throws CodecException if the response is invalid.
   */
  public static byte[] parseSubtreeCosignature(String text) throws CodecException {
    if (!text.endsWith("\n")) {
      throw new CodecException("response does not end with a newline");
    }
    return decodeBase64(text.substring(0, text.length() - 1));
  }

  public static String encodeSubtreeCosignature(byte[] signature) {
    return Base64.encodeToString(signature) + "\n";
  }

  private static String[] splitHeader(String text) throws CodecException {
    int idx = text.indexOf("\n\n");
    if (idx < 0) {
      throw new CodecException("no empty line before the checkpoint");
    }
    return new String[] {text.substring(0, idx), text.substring(idx + 2)};
  }

  private static void appendProof(StringBuilder sb, List<byte[]> proof) {
    for (byte[] p : proof) {
      sb.append(Base64.encodeToString(p)).append("\n");
    }
  }

  private static List<byte[]> parseProof(String[] lines, int from) throws CodecException {
    if (lines.length - from > MAX_PROOF_SIZE) {
      throw new CodecException("proof has more than " + MAX_PROOF_SIZE + " hashes");
    }

    List<byte[]> proof = new ArrayList<>(lines.length - from);
    for (int i = from; i < lines.length; i++) {
      proof.add(parseHash(lines[i]));
    }
    return proof;
  }

  /**
   * The origin is not the one of a Merkle Tree CA log ({@code oid/1.3.6.1.4.1.<log ID>},
   * canonical): it cannot be a known log, a witness or mirror answers 404 (not 400) to it.
   */
  public static final class UnknownOriginException extends CodecException {

    private final String origin;

    public UnknownOriginException(String origin) {
      super("unknown origin " + origin);
      this.origin = origin;
    }

    public String origin() {
      return origin;
    }

  }

  static TrustAnchorId parseOrigin(String origin) throws UnknownOriginException {
    String prefix = TrustAnchorId.ofText("1").originName();
    prefix = prefix.substring(0, prefix.length() - 1);
    if (!origin.startsWith(prefix)) {
      throw new UnknownOriginException(origin);
    }
    TrustAnchorId id;
    try {
      id = TrustAnchorId.ofText(origin.substring(prefix.length()));
    } catch (RuntimeException e) {
      throw new UnknownOriginException(origin);
    }
    if (!id.originName().equals(origin)) {
      throw new UnknownOriginException(origin);
    }
    return id;
  }

  static long parseDecimal(String text) throws CodecException {
    if (text.isEmpty() || text.length() > 19 || (text.length() > 1 && text.charAt(0) == '0')) {
      throw new CodecException("invalid decimal " + text);
    }
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c < '0' || c > '9') {
        throw new CodecException("invalid decimal " + text);
      }
    }
    try {
      return Long.parseLong(text);
    } catch (NumberFormatException e) {
      throw new CodecException("invalid decimal " + text);
    }
  }

  private static byte[] parseHash(String text) throws CodecException {
    byte[] hash = decodeBase64(text);
    if (hash.length != MerkleTree.HASH_SIZE) {
      throw new CodecException("invalid hash length " + hash.length);
    }
    return hash;
  }

  static byte[] decodeBase64(String text) throws CodecException {
    byte[] bytes;
    try {
      bytes = Base64.decode(text);
    } catch (RuntimeException e) {
      throw new CodecException("invalid base64");
    }
    // canonical encoding only
    if (bytes == null || !Base64.encodeToString(bytes).equals(text)) {
      throw new CodecException("invalid base64");
    }
    return bytes;
  }

}
