// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.CollectionUtil;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;

/**
 * Pending certificate pool.
 *
 * @author Lijun Liao (xipki)
 */
class PendingCertificatePool {

  private static class MyEntry {

    private final BigInteger certReqId;

    private final long waitForConfirmTill;

    private final ExtendedCertInfo certInfo;

    MyEntry(BigInteger certReqId, long waitForConfirmTill, ExtendedCertInfo certInfo) {
      this.certReqId = Args.notNull(certReqId, "certReqId");
      this.certInfo = Args.notNull(certInfo, "certInfo");
      this.waitForConfirmTill = waitForConfirmTill;
    } // constructor

    /**
     * Checks whether the given certHash matches the certificate.
     * @param certHash the certHash in the certConf message.
     * @param hashAlgo the hash algorithm specified in the hashAlg field of the CertStatus,
     *                 may be null.
     * @return true if matched, false otherwise.
     */
    boolean matchCertHash(byte[] certHash, HashAlgo hashAlgo) {
      CertVariant cert = certInfo.cert().cert();
      // RFC 9810, section 5.3.18: if hashAlg is absent, the hash algorithm is the one used
      // to create and verify the certificate signature.
      if (hashAlgo == null) {
        hashAlgo = getCertHashAlgo(cert);
        if (hashAlgo == null) {
          return false;
        }
      }

      return Arrays.equals(certHash, hashAlgo.hash(cert.getEncoded()));
    } // method matchCertHash

    @Override
    public int hashCode() {
      return 31 * certReqId.hashCode() + certInfo.hashCode();
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      } else if (!(obj instanceof PendingCertificatePool.MyEntry)) {
        return false;
      }

      PendingCertificatePool.MyEntry another = (PendingCertificatePool.MyEntry) obj;
      return certReqId.equals(another.certReqId) && certInfo.equals(another.certInfo);
    } // method equals

  } // class MyEntry

  /**
   * Result of {@link #removeCertificate(String, BigInteger, byte[], HashAlgo)}.
   */
  static final class RemoveResult {

    static final RemoveResult NOT_FOUND = new RemoveResult(null);

    static final RemoveResult HASH_MISMATCH = new RemoveResult(null);

    private final ExtendedCertInfo certInfo;

    private RemoveResult(ExtendedCertInfo certInfo) {
      this.certInfo = certInfo;
    }

    /**
     * @return the removed certificate, or null if not removed.
     */
    ExtendedCertInfo certInfo() {
      return certInfo;
    }

  } // class RemoveResult

  private final Map<String, Set<PendingCertificatePool.MyEntry>> map = new HashMap<>();

  PendingCertificatePool() {
  }

  void addCertificate(String transactionId, BigInteger certReqId,
                      ExtendedCertInfo certInfo, long waitForConfirmTill) {
    Args.notNull(transactionId, "transactionId");
    if (Args.notNull(certInfo, "certInfo").isAlreadyIssued()) {
      return;
    }

    PendingCertificatePool.MyEntry myEntry = new MyEntry(certReqId, waitForConfirmTill, certInfo);
    synchronized (map) {
      Set<PendingCertificatePool.MyEntry> entries =
          map.computeIfAbsent(transactionId, k -> new HashSet<>());
      entries.add(myEntry);
    }
  } // method addCertificate

  /**
   * Removes the certificate from the pool if the certHash matches.
   * @param transactionId the transaction id.
   * @param certReqId the certReqId.
   * @param certHash the certHash in the certConf message.
   * @param hashAlgo the hash algorithm specified in the hashAlg field of the CertStatus,
   *                 may be null.
   * @return the result containing the removed certificate,
   *         {@link RemoveResult#NOT_FOUND} if no certificate is found for the given
   *         transactionId and certReqId, or {@link RemoveResult#HASH_MISMATCH} if the
   *         certHash does not match. In the latter case the certificate remains in the pool.
   */
  RemoveResult removeCertificate(String transactionId, BigInteger certReqId,
                                 byte[] certHash, HashAlgo hashAlgo) {
    Args.notBlank(transactionId, "transactionId");
    Args.notNull(certReqId, "certReqId");
    Args.notNull(certHash, "certHash");

    PendingCertificatePool.MyEntry retEntry = null;

    synchronized (map) {
      Set<PendingCertificatePool.MyEntry> entries = map.get(transactionId);
      if (entries == null) {
        return RemoveResult.NOT_FOUND;
      }

      for (PendingCertificatePool.MyEntry entry : entries) {
        if (certReqId.equals(entry.certReqId)) {
          retEntry = entry;
          break;
        }
      }

      if (retEntry == null) {
        return RemoveResult.NOT_FOUND;
      } else if (!retEntry.matchCertHash(certHash, hashAlgo)) {
        return RemoveResult.HASH_MISMATCH;
      }

      entries.remove(retEntry);
      if (CollectionUtil.isEmpty(entries)) {
        map.remove(transactionId);
      }
    }

    return new RemoveResult(retEntry.certInfo);
  } // method removeCertificate

  /**
   * Returns the hash algorithm to compute the certHash of a certificate if no hashAlg is
   * specified, see RFC 9810, section 5.3.18, and RFC 9481, section 3.3: the hash algorithm
   * used to create and verify the certificate signature, SHA-512 for Ed25519 and SHAKE256
   * for Ed448.
   * @return the hash algorithm, or null if none is defined (ML-DSA, composite ML-DSA).
   */
  static HashAlgo getCertHashAlgo(CertVariant cert) {
    SignAlgo signAlgo;
    try {
      signAlgo = cert.hasX509()
          ? SignAlgo.ofAlgorithmIdentifier(cert.x509().getCert().getSignatureAlgorithm())
          : SignAlgo.ofC509AlgorithmIdentifier(cert.c509().getCert().signatureAlgorithm());
    } catch (NoSuchAlgorithmException | RuntimeException ex) {
      return null;
    }

    if (signAlgo == null) {
      return null;
    }

    switch (signAlgo) {
      case ED25519:
        return HashAlgo.SHA512;
      case ED448:
        return HashAlgo.SHAKE256;
      default:
        return signAlgo.hashAlgo();
    }
  } // method getCertHashAlgo

  Set<ExtendedCertInfo> removeCertificates(String transactionId) {
    Args.notNull(transactionId, "transactionId");

    Set<PendingCertificatePool.MyEntry> entries;
    synchronized  (map) {
      entries = map.remove(transactionId);
    }

    if (entries == null) {
      return null;
    }

    Set<ExtendedCertInfo> ret = new HashSet<>();
    for (PendingCertificatePool.MyEntry myEntry :entries) {
      ret.add(myEntry.certInfo);
    }
    return ret;
  } // method removeCertificates

  Set<ExtendedCertInfo> removeConfirmTimeoutedCertificates() {
    synchronized (map) {
      if (CollectionUtil.isEmpty(map)) {
        return null;
      }

      long now = Clock.systemUTC().millis();

      Set<ExtendedCertInfo> ret = new HashSet<>();

      for (Iterator<Entry<String, Set<MyEntry>>> mapIt = map.entrySet().iterator();
          mapIt.hasNext();) {
        Entry<String, Set<MyEntry>> entry0 = mapIt.next();
        Set<PendingCertificatePool.MyEntry> entries = entry0.getValue();
        for (Iterator<MyEntry> entryIt = entries.iterator(); entryIt.hasNext();) {
          PendingCertificatePool.MyEntry entry = entryIt.next();
          if (entry.waitForConfirmTill < now) {
            ret.add(entry.certInfo);
            entryIt.remove();
          }
        }

        if (entries.isEmpty()) {
          mapIt.remove();
        }
      }
      return ret;
    }
  } // method removeConfirmTimeoutedCertificates

} // class PendingCertificatePool
