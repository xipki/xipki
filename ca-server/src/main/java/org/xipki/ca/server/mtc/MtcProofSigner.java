// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mtc;

import org.xipki.pkix.mtc.Cosignature;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.MtcProof;
import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.cert.C509TBSCertificate;
import org.xipki.c509.mtc.C509TBSCertificateLogEntry;
import org.xipki.ca.server.mtc.MtcLog.Inclusion;
import org.xipki.ca.server.mtc.MtcLog.SignedSubtree;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.c509.SignatureValue;
import org.xipki.codec.crypto.AtomicContentSigner;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.MtcOIDs;
import org.xipki.codec.util.Args;

import java.security.SignatureException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * "Signer" of a standalone Merkle Tree Certificate. The signature value is the MTCProof
 * (draft-ietf-plants-merkle-tree-certs, section 6.1): the TBSCertificate is appended to the
 * issuance log at the reserved index, and the proof is returned after the next batch has
 * been cosigned.
 * <p>
 * One instance is used for one certificate.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcProofSigner implements AtomicContentSigner {

  private static final AlgorithmIdentifier ALG_ID =
      new AlgorithmIdentifier(MtcOIDs.id_alg_mtcProof);

  private final MtcLog log;

  private final int logNumber;

  private final long index;

  private final Duration timeout;

  private final Integer profileId;

  private final Integer requestorId;

  private final String transactionId;

  private boolean used;

  private boolean submitted;

  /**
   * Constructor.
   * @param log the issuance log.
   * @param logNumber the log number of the reserved index.
   * @param index the reserved index.
   * @param timeout maximal time to wait for the batch.
   * @param profileId ID of the certificate profile, stored with the entry.
   * @param requestorId ID of the requestor, stored with the entry.
   * @param transactionId the transaction ID, stored with the entry. May be {@code null}.
   */
  public MtcProofSigner(MtcLog log, int logNumber, long index, Duration timeout,
                        Integer profileId, Integer requestorId, String transactionId) {
    this.log = Args.notNull(log, "log");
    this.logNumber = logNumber;
    this.index = index;
    this.timeout = Args.notNull(timeout, "timeout");
    this.profileId = profileId;
    this.requestorId = requestorId;
    this.transactionId = transactionId;
  }

  /**
   * Returns a signer of an invalid MTCProof (no inclusion proof, no signature) for the given
   * index. The TBSCertificate is the same as the one built with an MtcProofSigner, it is used
   * to record certificates whose entry is in the log but which have not been delivered.
   * @param index the index.
   * @return the signer.
   */
  public static AtomicContentSigner placeholder(long index) {
    final byte[] proof = new MtcProof(Collections.emptyList(), index, index + 1,
        Collections.emptyList(), Collections.emptyList()).encode();

    return new AtomicContentSigner() {
      @Override
      public AlgorithmIdentifier x509Algorithm() {
        return ALG_ID;
      }

      @Override
      public int c509Algorithm() {
        return ConstSignatureAlgorithm.mtcProof;
      }

      @Override
      public byte[] atomicX509Sign(byte[] dataToSign) {
        return proof.clone();
      }

      @Override
      public SignatureValue atomicC509Sign(byte[] dataToSign) {
        return new BytesSignatureValue(proof.clone());
      }
    };
  }

  public int logNumber() {
    return logNumber;
  }

  public long index() {
    return index;
  }

  /**
   * Fills the reserved index with null_entry if no TBSCertificate has been signed.
   */
  public synchronized void cancelIfUnused() {
    if (!used) {
      used = true;
      log.cancel(logNumber, index);
    }
  }

  @Override
  public AlgorithmIdentifier x509Algorithm() {
    return ALG_ID;
  }

  @Override
  public int c509Algorithm() {
    return ConstSignatureAlgorithm.mtcProof;
  }

  @Override
  public byte[] atomicX509Sign(byte[] dataToSign) throws SignatureException {
    return sign(dataToSign, false);
  }

  /**
   * The signature value is the byte string with the MTCProof
   * (draft-liao-cose-c509-additions).
   */
  @Override
  public SignatureValue atomicC509Sign(byte[] dataToSign) throws SignatureException {
    return new BytesSignatureValue(sign(dataToSign, true));
  }

  private byte[] sign(byte[] dataToSign, boolean c509) throws SignatureException {
    synchronized (this) {
      if (used) {
        throw new SignatureException("MtcProofSigner can be used only once");
      }
      used = true;
    }

    MtcLogEntry entry;
    MtcLog.EntryMeta meta;
    try {
      byte[] spki;
      if (c509) {
        C509TBSCertificate tbs = C509Cbor.parse(dataToSign, C509TBSCertificate::read);
        entry = MtcLogEntry.ofC509TbsCertEntry(Collections.emptyList(),
            C509TBSCertificateLogEntry.ofTbsCertificate(dataToSign).getEncoded());
        spki = tbs.subjectPublicKey().getEncoded();
      } else {
        X509TBSCertificate tbs = X509TBSCertificate.fromAsn1(Asn1Sequence.fromEncoded(dataToSign));
        entry = MtcLogEntry.ofTbsCertEntry(Collections.emptyList(),
            TBSCertificateLogEntry.of(tbs));
        spki = tbs.getSubjectPublicKeyInfo().getEncoded();
      }
      meta = new MtcLog.EntryMeta(spki, profileId, requestorId, transactionId);
    } catch (Exception ex) {
      log.cancel(logNumber, index);
      throw new SignatureException("invalid TBSCertificate: " + ex.getMessage(), ex);
    }

    Inclusion inclusion;
    synchronized (this) {
      // from now on the entry may be in the log, unless the log reports the contrary.
      submitted = true;
    }

    try {
      inclusion = log.submit(logNumber, index, entry, meta)
          .get(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      throw new SignatureException("interrupted while waiting for the MTC batch", ex);
    } catch (ExecutionException ex) {
      Throwable cause = ex.getCause();
      if (cause instanceof MtcLog.NotLoggedException) {
        synchronized (this) {
          submitted = false;
        }
      }
      throw new SignatureException("MTC batch failed: " + cause.getMessage(), cause);
    } catch (TimeoutException ex) {
      throw new SignatureException("timeout while waiting for the MTC batch", ex);
    }

    return toProof(log.caId(), inclusion).encode();
  }

  /**
   * Returns the MTCProof of an inclusion: the CA cosignature and the external cosignatures
   * (sorted by the cosigner ID in {@link MtcProof}).
   * @param caId the CA ID.
   * @param inclusion the inclusion.
   * @return the MTCProof.
   */
  public static MtcProof toProof(TrustAnchorId caId, Inclusion inclusion) {
    SignedSubtree st = inclusion.subtree();
    List<Cosignature> cosigs = new ArrayList<>(1 + st.cosignatures().size());
    cosigs.add(new Cosignature(caId, st.signature()));
    cosigs.addAll(st.cosignatures());
    return new MtcProof(Collections.emptyList(), st.start(), st.end(), inclusion.proof(), cosigs);
  }

  /**
   * Returns whether the entry has been submitted to the log and may be (or will be) in the
   * log: the certificate must then be recorded by the CA, even if it is not delivered.
   * @return whether the entry may be in the log.
   */
  public synchronized boolean mayBeLogged() {
    return submitted;
  }

}
