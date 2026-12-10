// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.pkix.cert.CertVariant;

import java.security.MessageDigest;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.xipki.mgmt.web.service.CertificateMaterial.issuer;
import static org.xipki.mgmt.web.service.CertificateMaterial.subject;
import static org.xipki.mgmt.web.service.CertificateMaterial.toJceCert;

/**
 * Validates CA certificate material without network fetches or secret material.
 *
 * @author palos.chen@trustasia.com
 */
public class CaCertificateValidationService {
  public enum ValidationPurpose {
    IMPORT,
    SUB_CA,
    ACTIVATE
  }

  public record CertificateValidationResult(
      boolean valid, String diagnostic, List<CertVariant> chain, String issuer, boolean selfSigned,
      int pathLength, String certificateFingerprint, String subjectKeyFingerprint,
      boolean notYetValid, boolean expired) {
    public static CertificateValidationResult invalid(String diagnostic, CertVariant leaf) {
      return new CertificateValidationResult(
          false, diagnostic,
          leaf == null ? List.of() : List.of(leaf),
          leaf == null ? null : CertificateMaterial.issuer(leaf).toString(),
          CaCertificateValidationService.selfSigned(leaf),
          leaf == null ? -1 : leaf.basicConstraints(),
          fingerprint(leaf), null,
          false, false);
    }
  }

  public CaCertificateValidationService() {}

  public CertificateValidationResult validate(
      CertVariant leaf, List<CertVariant> suppliedChain, Optional<CertVariant> expectedParent,
      Instant at, ValidationPurpose purpose) {
    if (leaf == null) {
      return CertificateValidationResult.invalid("Certificate is required", null);
    }
    Instant time = at == null ? Instant.now() : at;
    boolean future = time.isBefore(leaf.notBefore());
    boolean expired = time.isAfter(leaf.notAfter());
    if (expired || (future && purpose != ValidationPurpose.IMPORT)) {
      return result(false,
          future ? "Certificate validity starts in the future" : "Certificate validity has expired",
          leaf, List.of(), future, expired);
    }
    int pathLen = leaf.basicConstraints();
    if (pathLen < 0) {
      return result(false, "Certificate is not a CA certificate", leaf, List.of(), false, false);
    }
    if (purpose == ValidationPurpose.SUB_CA && selfSigned(leaf)) {
      return result(false,
          "SubCA certificate must be issued by a parent; path length is not applicable to a root",
          leaf, List.of(), false, false);
    }
    boolean[] usage = toJceCert(leaf).getKeyUsage();
    if (usage == null || usage.length <= 5 || !usage[5]) {
      return result(
          false, "CA certificate does not allow keyCertSign", leaf, List.of(), false, false);
    }

    List<CertVariant> candidates = suppliedChain == null ? List.of() : suppliedChain;
    if (new HashSet<>(candidates.stream().map(CaCertificateValidationService::fingerprint).toList())
            .size()
        != candidates.size()) {
      return result(false, "Certificate chain contains duplicate certificates",
          leaf, List.of(), future, expired);
    }
    if (candidates.size() > 32) {
      return result(
          false, "Certificate chain exceeds 32 issuers", leaf, List.of(), future, expired);
    }
    List<CertVariant> chain = new ArrayList<>();
    chain.add(leaf);
    Set<String> seen = new HashSet<>();
    seen.add(fingerprint(leaf));
    try {
      CertVariant current = leaf;
      while (!selfSigned(current)) {
        List<CertVariant> matches = new ArrayList<>();
        for (CertVariant candidate : candidates) {
          if (!issuer(current).equals(subject(candidate))) {
            continue;
          }
          try {
            toJceCert(current).verify(toJceCert(candidate).getPublicKey());
            matches.add(candidate);
          } catch (Exception ignored) {
            /* Candidate names alone do not establish an issuer. */
          }
        }
        if (matches.size() != 1) {
          return result(
              false, "Certificate chain is incomplete or ambiguous", leaf, chain, future, expired);
        }
        current = matches.get(0);
        if (!seen.add(fingerprint(current))) {
          return result(false, "Certificate chain contains a cycle", leaf, chain, future, expired);
        }
        chain.add(current);
      }
      if (chain.size() != candidates.size() + 1) {
        return result(false, "Certificate chain contains unrelated certificates",
            leaf, chain, future, expired);
      }
      if (expectedParent.isPresent()
          && (chain.size() < 2
              || !fingerprint(expectedParent.get()).equals(fingerprint(chain.get(1))))) {
        return result(false, "Certificate chain does not match the expected parent",
            leaf, chain, future, expired);
      }
      Instant validationTime = time;
      for (int i = 0; i < chain.size(); i++) {
        var cert = chain.get(i);
        boolean[] issuerUsage = toJceCert(cert).getKeyUsage();
        if (cert.basicConstraints() < 0
            || issuerUsage == null
            || issuerUsage.length <= 5
            || !issuerUsage[5]) {
          return result(false, "Certificate chain issuer requires CA and keyCertSign",
              leaf, chain, future, expired);
        }
        if (time.isAfter(cert.notAfter())) {
          return result(
              false, "Certificate chain issuer validity has expired", leaf, chain, future, true);
        }
        if (time.isBefore(cert.notBefore())) {
          future = true;
          if (purpose != ValidationPurpose.IMPORT) {
            return result(false, "Certificate chain issuer validity starts in the future",
                leaf, chain, true, false);
          }
          if (cert.notBefore().isAfter(validationTime)) {
            validationTime = cert.notBefore();
          }
        }
        long below =
            chain.subList(0, i).stream().filter(c -> !issuer(c).equals(subject(c))).count();
        if (below > cert.basicConstraints()) {
          return result(
              false, "Certificate chain exceeds CA path length", leaf, chain, future, false);
        }
      }
      var top = toJceCert(chain.getLast());
      top.checkValidity(Date.from(validationTime));
      {
        // Include the self-signature-verified root in the validated path as well
        // as the anchor so its critical extensions and NameConstraints are checked.
        var path =
            CertificateFactory.getInstance("X.509")
                .generateCertPath(chain.stream().map(CertificateMaterial::toJceCert).toList());
        var params = new PKIXParameters(Set.of(new TrustAnchor(top, null)));
        params.setRevocationEnabled(
            false); // No network queries; callers report revocation as unknown unless separately
        // confirmed.
        params.setDate(Date.from(validationTime));
        CertPathValidator.getInstance("PKIX").validate(path, params);
      }
    } catch (Exception ex) {
      return result(false, "Certificate chain validation failed", leaf, chain, future, expired);
    }
    return result(true, null, leaf, List.copyOf(chain), future, false);
  }

  private static CertificateValidationResult result(
      boolean valid, String diagnostic, CertVariant leaf, List<CertVariant> chain, boolean future,
      boolean expired) {
    return new CertificateValidationResult(
        valid, diagnostic,
        chain, issuer(leaf).toString(),
        selfSigned(leaf), leaf.basicConstraints(),
        fingerprint(leaf), keyFingerprint(leaf),
        future, expired);
  }

  public static String fingerprint(CertVariant cert) {
    return cert == null ? null : hex(digest(cert.getEncoded()));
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
          if (!issuer(certificate).equals(subject(issuer.cert()))) {
            continue;
          }
          try {
            toJceCert(certificate).verify(toJceCert(issuer.cert()).getPublicKey());
          } catch (Exception ignored) {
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

  public static boolean selfSigned(CertVariant cert) {
    if (cert == null || !subject(cert).equals(issuer(cert))) {
      return false;
    }
    try {
      var x509 = toJceCert(cert);
      x509.verify(x509.getPublicKey());
      return true;
    } catch (Exception ex) {
      return false;
    }
  }

  public static String keyFingerprint(CertVariant cert) {
    if (cert == null || !cert.hasX509()) {
      return null;
    }
    try {
      return hex(digest(cert.publicKey().getEncoded()));
    } catch (IllegalStateException ex) {
      // The JDK can preserve an unrecognized key's encoding without a KeyFactory for its OID.
      try {
        return hex(digest(toJceCert(cert).getPublicKey().getEncoded()));
      } catch (IllegalArgumentException invalidCert) {
        return null;
      }
    }
  }

  private static byte[] digest(byte[] value) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(value);
    } catch (Exception ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static String hex(byte[] bytes) {
    return HexFormat.of().formatHex(bytes);
  }
}
