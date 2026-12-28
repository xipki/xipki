// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.c509.sign.C509ExtendedSigner;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.ocsp.server.type.ResponderID;
import org.xipki.ocsp.server.type.TaggedCertSequence;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.util.X509Util;

import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;

/**
 * Response signer.
 *
 * @author Lijun Liao (xipki)
 */
class ResponseSigner {

  private static final Logger LOG = LoggerFactory.getLogger(ResponseSigner.class);

  private final Map<SignAlgo, ConcurrentSigner> algoSignerMap;

  private final List<ConcurrentSigner> signers;

  private final TaggedCertSequence sequenceOfCert;

  private final X509Cert cert;

  private final TaggedCertSequence sequenceOfCertChain;

  private final X509Cert[] certChain;

  private final ResponderID responderIdByName;

  private final ResponderID responderIdByKey;

  private final boolean macSigner;

  /** The signers for C509 responses, empty if not supported. */
  private final Map<SignAlgo, C509ExtendedSigner> c509AlgoSignerMap = new LinkedHashMap<>();

  ResponseSigner(List<ConcurrentSigner> signers) throws CertificateException, CodecException {
    this.signers = Args.notEmpty(signers, "signers");
    ConcurrentSigner firstSigner = signers.get(0);
    this.macSigner = firstSigner.isMac();

    CertVariant signerCert = firstSigner.cert();
    boolean withC509Cert = !macSigner && signerCert != null && signerCert.hasC509();

    if (this.macSigner || withC509Cert) {
      this.responderIdByName = null;
      this.cert = null;
      this.certChain = null;
      this.sequenceOfCert = null;
      this.sequenceOfCertChain = null;

      this.responderIdByKey = withC509Cert ? null
          : new ResponderID(firstSigner.sha1OfMacKey());
    } else {
      X509Cert[] tmpCertChain = X509Util.extractCerts(firstSigner.certChain(),
          "firstSigner.certChain()");
      if (tmpCertChain == null || tmpCertChain.length == 0) {
        throw new CertificateException("no certificate is bound with the signer");
      }
      int len = tmpCertChain.length;
      if (len > 1) {
        X509Cert cert = tmpCertChain[len - 1];
        if (cert.issuer().equals(cert.subject())) {
          len--;
        }
      }
      this.certChain = new X509Cert[len];
      System.arraycopy(tmpCertChain, 0, this.certChain, 0, len);

      this.cert = certChain[0];

      byte[] encodedCert = this.cert.getEncoded();
      this.sequenceOfCert = new TaggedCertSequence(encodedCert);

      byte[][] encodedCertChain = new byte[this.certChain.length][];
      encodedCertChain[0] = encodedCert;
      for (int i = 1; i < certChain.length; i++) {
        encodedCertChain[i] = this.certChain[i].getEncoded();
      }
      this.sequenceOfCertChain = new TaggedCertSequence(encodedCertChain);

      X509Certificate bcCertificate = X509Certificate.fromEncoded(encodedCert);
      this.responderIdByName = new ResponderID(bcCertificate.getSubject());
      byte[] keySha1 = HashAlgo.SHA1.hash(
                          bcCertificate.getSubjectPublicKeyInfo().subjectPublicKey());
      this.responderIdByKey = new ResponderID(keySha1);
    }

    algoSignerMap = new HashMap<>();
    for (ConcurrentSigner signer : signers) {
      SignAlgo algo = signer.algorithm();
      algoSignerMap.put(algo, signer);

      // A C509 response contains the certificate of the signer
      C509ExtendedSigner c509Signer = signer.asC509Signer();
      if (c509Signer.certChain() != null) {
        try {
          c509AlgoSignerMap.putIfAbsent(
              SignAlgo.ofC509AlgorithmIdentifier(c509Signer.c509Algorithm()), c509Signer);
        } catch (RuntimeException | NoSuchAlgorithmException ex) {
          LOG.info("signature algorithm {} is not supported in C509 responses", algo);
        }
      }
    }
  } // constructor

  public boolean isMacSigner() {
    return macSigner;
  }

  /** Whether X.509 responses can be signed. */
  public boolean supportsX509() {
    return responderIdByKey != null;
  }

  /** Whether C509 responses can be signed. */
  public boolean supportsC509() {
    return !c509AlgoSignerMap.isEmpty();
  }

  public C509ExtendedSigner getFirstC509Signer() {
    return c509AlgoSignerMap.values().iterator().next();
  }

  public C509ExtendedSigner getC509SignerForPreferredSigAlgs(List<Integer> prefSigAlgs) {
    if (prefSigAlgs == null) {
      return getFirstC509Signer();
    }

    for (int sigAlgId : prefSigAlgs) {
      try {
        C509ExtendedSigner signer =
            c509AlgoSignerMap.get(SignAlgo.ofC509AlgorithmIdentifier(sigAlgId));
        if (signer != null) {
          return signer;
        }
      } catch (NoSuchAlgorithmException ex) {
        // try the next one
      }
    }

    return null;
  }

  public ConcurrentSigner getFirstSigner() {
    return signers.get(0);
  }

  public ConcurrentSigner getSignerForPreferredSigAlgs(List<AlgorithmIdentifier> prefSigAlgs) {
    if (prefSigAlgs == null) {
      return signers.get(0);
    }

    for (AlgorithmIdentifier sigAlgId : prefSigAlgs) {
      if (sigAlgId.getAlgorithm().equals(AlgorithmOIDs.id_RSASSA_PSS)) {
        // return any RSAPSS with MGF1 algorithms
        Asn1Primitive params = sigAlgId.getParameters();
        if (params == null) {
          for (Entry<SignAlgo, ConcurrentSigner> entry : algoSignerMap.entrySet()) {
            SignAlgo m = entry.getKey();
            if (m.isRSAPSSMGF1SigAlgo()) {
              return entry.getValue();
            }
          }
        }
      }

      SignAlgo algo;
      try {
        algo = SignAlgo.ofAlgorithmIdentifier(sigAlgId);
      } catch (NoSuchAlgorithmException ex) {
        continue;
      }

      if (algoSignerMap.containsKey(algo)) {
        return algoSignerMap.get(algo);
      }
    }

    return null;
  }

  public ResponderID getResponderId(boolean byName) {
    return byName ? responderIdByName :  responderIdByKey;
  }

  public X509Cert cert() {
    return cert;
  }

  public X509Cert[] certChain() {
    return certChain;
  }

  public TaggedCertSequence sequenceOfCert() {
    return sequenceOfCert;
  }

  public TaggedCertSequence sequenceOfCertChain() {
    return sequenceOfCertChain;
  }

  public boolean isHealthy() {
    for (ConcurrentSigner signer : signers) {
      if (!signer.isHealthy()) {
        return false;
      }
    }

    return true;
  }

}
