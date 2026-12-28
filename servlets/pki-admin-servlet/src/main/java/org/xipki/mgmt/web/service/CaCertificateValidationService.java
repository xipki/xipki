// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.cert.CertVariant;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

/**
 * Fingerprints of CA certificates and the lookup of known revocations in the CA. The PKI Admin does
 * not verify certificate chains; the CA does.
 *
 * @author palos.chen@trustasia.com
 */
public class CaCertificateValidationService {

  private CaCertificateValidationService() {}

  /** The certificate followed by its certificate chain, as given. */
  public static List<CertVariant> chain(CertVariant cert, List<CertVariant> certchain) {
    var chain = new ArrayList<CertVariant>();
    chain.add(cert);
    if (certchain != null) {
      chain.addAll(certchain);
    }
    return chain;
  }

  /** The certificate in the chain whose subject is the issuer of the given certificate. */
  public static CertVariant parent(CertVariant cert, List<CertVariant> certchain) {
    if (cert == null || certchain == null || selfSigned(cert)) {
      return null;
    }
    return certchain.stream().filter(c -> c.subject().equals(cert.issuer())).findFirst()
        .orElse(null);
  }

  public static String fingerprint(CertVariant cert) {
    return cert == null ? null : HashAlgo.SHA256.hexHash(cert.getEncoded());
  }

  public static boolean requireNotKnownRevoked(CaManager manager, List<CertVariant> chain)
      throws CaMgmtException {
    boolean allKnown = true;
    var local = new HashMap<String, CaEntry>();
    for (String name : manager.getCaNames()) {
      var ca = manager.getCa(name);
      if (ca != null && ca.cert() != null) {
        local.put(fingerprint(ca.cert()), ca);
      }
    }
    for (int i = 0; i < chain.size(); i++) {
      var certificate = chain.get(i);
      var managed = local.get(fingerprint(certificate));
      if (managed != null && managed.base().revocationInfo() != null) {
        throw new IllegalArgumentException("Certificate chain contains a known revoked CA");
      }
      if (i + 1 < chain.size()) {
        var issuer = local.get(fingerprint(chain.get(i + 1)));
        var record =
            issuer == null ? null
                : manager.getCert(issuer.ident().name(), certificate.serialNumber());
        if (record != null && record.isRevoked()) {
          throw new IllegalArgumentException(
              "Certificate chain contains a known revoked certificate");
        }
        if (record == null) {
          allKnown = false;
        }
      } else if (!selfSigned(certificate)) {
        boolean found = false;
        for (var issuer : local.values()) {
          if (!certificate.issuer().equals(issuer.cert().subject())) {
            continue;
          }
          var record = manager.getCert(issuer.ident().name(), certificate.serialNumber());
          if (record != null && record.isRevoked()) {
            throw new IllegalArgumentException(
                "Certificate chain contains a known revoked certificate");
          }
          found |= record != null;
        }
        allKnown &= found;
      }
    }
    return allKnown;
  }

  /** Whether subject and issuer are equal; the signature is not verified. */
  public static boolean selfSigned(CertVariant cert) {
    return cert != null && cert.subject().equals(cert.issuer());
  }

  /** SHA-256 fingerprint of the encoded SubjectPublicKeyInfo (X.509 or C509). */
  public static String keyFingerprint(CertVariant cert) {
    return cert == null ? null
        : HashAlgo.SHA256.hexHash(cert.subjectPublicKeyInfo().getEncoded());
  }
}
