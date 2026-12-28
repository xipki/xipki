// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.codec.Base64;
import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.core.AccessDeniedException;
import org.xipki.mgmt.web.core.Jdbc.DuplicateKeyException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Certificate;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Prepare;
import org.xipki.mgmt.web.dto.CaKeyRequest;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.AccountService;
import org.xipki.mgmt.web.security.EnrollmentKeyStore;
import org.xipki.mgmt.web.security.RecentAuthentication;
import org.xipki.mgmt.web.service.CaKeyMaterialService.Material;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.util.misc.NameId;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

import static org.xipki.mgmt.web.core.Routes.Request.strip;
import static org.xipki.mgmt.web.service.CaEnrollmentRepository.Data;
import static org.xipki.mgmt.web.service.CaEnrollmentRepository.Operation;
import static org.xipki.mgmt.web.service.CaEnrollmentRepository.Status;
import static org.xipki.mgmt.web.service.CaEnrollmentRepository.conflict;

/**
 * Durable, explicitly resumed CA enrollment; no automatic replay of remote writes.
 *
 * @author palos.chen@trustasia.com
 */
public class CaEnrollmentService {
  private final CaEnrollmentRepository repository;
  private final EnrollmentKeyStore keys;
  private final CaManagementService engine;
  private final AccessControl access;
  private final CaConfigurationService configuration;
  private final CaKeyMaterialService materials;

  public CaEnrollmentService(
      CaEnrollmentRepository repository, EnrollmentKeyStore keys, CaManagementService engine,
      AccessControl access, CaConfigurationService configuration, CaKeyMaterialService materials) {
    this.repository = repository;
    this.keys = keys;
    this.engine = engine;
    this.access = access;
    this.configuration = configuration;
    this.materials = materials;
  }

  public static void requireState(Status actual, Status... allowed) {
    if (!Arrays.asList(allowed).contains(actual)) {
      throw conflict();
    }
  }

  private void authorize(Operation op, boolean mutation) throws CaMgmtException {
    if (op.ownerId() != AccountService.principal().id() || op.purpose().equals("REGISTER_CA")) {
      if (!access.has("CA_IMPORT")
          || !AccountService.principal().bindings().stream()
              .anyMatch(
                  b ->
                      b.scope().equals("PLATFORM")
                          && b.definition().active()
                          && b.definition().permissions().contains("CA_IMPORT"))) {
        throw new AccessDeniedException("Enrollment management is not permitted");
      }
      if (mutation) {
        access.requireGlobal("CA_IMPORT");
      }
    }
    var data = op.data();
    if (data.getParentCa() != null) {
      // Recovery consumes an existing certificate; parent runtime/profile availability
      // is a precondition for new issuance, not a substitute for scoped authorization.
      var identity = access.require("CA_ISSUE_SUBCA", data.getParentCa(), data.getProfile());
      if (!identity.fingerprint().equals(data.getParentFingerprint())) {
        throw new AccessDeniedException("Parent CA changed");
      }
    }
    if (mutation) {
      RecentAuthentication.require();
    }
  }

  public Operation get(String id) throws CaMgmtException {
    var op = repository.get(id);
    authorize(op, false);
    return op;
  }

  public List<Operation> list() throws CaMgmtException {
    boolean all = access.has("CA_IMPORT");
    // Do not disclose operations whose parent scope the caller has since lost.
    var result = new ArrayList<Operation>();
    for (var op : repository.list(AccountService.principal().id(), all)) {
      try {
        authorize(op, false);
        result.add(op);
      } catch (AccessDeniedException ignored) {
      }
    }
    return result;
  }

  private Operation action(String id, Long version) throws CaMgmtException {
    var op = repository.get(id);
    authorize(op, true);
    if (version == null || version != op.version()) {
      throw conflict();
    }
    return op;
  }

  public Operation prepare(Prepare r) throws Exception {
    if (r.getIdempotencyKey() == null || !r.getIdempotencyKey().matches("[a-zA-Z0-9_.-]{8,128}")) {
      throw new IllegalArgumentException("Idempotency key required");
    }
    String purpose = strip(r.getPurpose()), mode = strip(r.getMode());
    if (!("SIGN_ONLY".equals(purpose) || "REGISTER_CA".equals(purpose))
        || !("ONLINE".equals(mode) || "EXTERNAL".equals(mode))) {
      throw new IllegalArgumentException("Invalid enrollment purpose or mode");
    }
    RecentAuthentication.require();
    if (purpose.equals("REGISTER_CA")) {
      access.requireGlobal("CA_IMPORT");
    }
    if (purpose.equals("SIGN_ONLY")
        && (!mode.equals("ONLINE")
            || r.getCsr() == null
            || r.getKey() != null
            || r.getConfig() != null
            || r.getName() != null)) {
      throw new IllegalArgumentException("Sign-only requires an external CSR and a local parent");
    }
    var d = new Data();
    d.setMode(mode);
    d.setStage("PREPARE");
    if (mode.equals("ONLINE")) {
      var grant = access.requireSubCaIssue(strip(r.getParentCa()), strip(r.getProfile()));
      d.setParentCa(grant.ca().name());
      d.setParentFingerprint(grant.ca().fingerprint());
      d.setProfile(grant.profile());
      d.setProfileHash(profileHash(d.getProfile()));
      parent(d);
    } else if (r.getParentCa() != null || r.getProfile() != null) {
      throw new IllegalArgumentException("External enrollment has no local issuing parent");
    }
    if (purpose.equals("REGISTER_CA")) {
      d.setName(CaConfigurationMapper.name(strip(r.getName())));
      if (engine.getCaManager().getCaNames().contains(d.getName())) {
        throw conflict();
      }
      d.setConfig(r.getConfig());
      if (d.getConfig() != null && d.getConfig().getStatus() != null
          && !d.getConfig().getStatus().strip().equals("inactive")) {
        throw new IllegalArgumentException("New CA must be inactive");
      }
      // Reject secret/pass-through configuration before storing metadata.
      new CaConfigurationMapper().create("PKCS12", d.getConfig(), null);
    }
    d.setNotBefore(strip(r.getNotBefore()));
    d.setNotAfter(strip(r.getNotAfter()));
    CaConfigurationService.dates(
        CaConfigurationService.instant(d.getNotBefore()),
        CaConfigurationService.instant(d.getNotAfter()));
    // Existing idempotency hashes depend on the original field values, including whitespace.
    String hash = AccessControl.fingerprint(Json.bytes(r));
    long owner = AccountService.principal().id();
    var existing = repository.idempotent(owner, r.getIdempotencyKey(), hash);
    if (existing != null) {
      authorize(existing, false);
      return existing;
    }
    String id = UUID.randomUUID().toString();
    Material material = null;
    if (purpose.equals("REGISTER_CA")) {
      if (r.getKey() == null || !"pkcs11".equals(strip(r.getKey().getMode()))) {
        keys.requireAvailable();
      }
      material = materials.prepare(r.getKey());
      d.setKeyType(material.type());
      if (material.type().equals("PKCS11")) {
        d.setModule(strip(r.getKey().getModule()));
        d.setSlotIndex(r.getKey().getSlotIndex());
        d.setKeyId(strip(r.getKey().getKeyId()));
        d.setKeyLabel(r.getKey().getKeyLabel());
        d.setSignatureAlgorithm(strip(r.getKey().getSignatureAlgorithm()));
      }
    }
    // The CSR is created outside the PKI Admin; the CA verifies it when issuing the certificate.
    if (r.getCsr() == null) {
      throw new IllegalArgumentException("CSR required");
    }
    var request = csr(r.getCsr());
    d.setCsr(Base64.encodeToString(request.getEncoded()));
    d.setCsrFingerprint(AccessControl.fingerprint(request.getEncoded()));
    d.setSubjectKeyFingerprint(AccessControl.fingerprint(EnrollmentKeys.publicKeyInfo(request)));
    if (material != null && material.type().equals("PKCS12")) {
      keys.put(id, material.conf());
    }
    try {
      return repository.create(
          id, owner, r.getIdempotencyKey(), hash, purpose,
          mode.equals("ONLINE") ? Status.PREPARED : Status.AWAITING_CERTIFICATE, d);
    } catch (DuplicateKeyException ex) {
      // Concurrent duplicate preparation may leave an encrypted orphan; never overwrite another
      // operation's key.
      existing = repository.idempotent(owner, r.getIdempotencyKey(), hash);
      if (existing != null) {
        return existing;
      }
      throw ex;
    }
  }

  private static CsrVariant csr(String text) {
    return EnrollmentKeys.parseCsr(CaKeyMaterialService.decode(text));
  }

  private String profileHash(String profile) throws CaMgmtException {
    var entry = engine.getCaManager().getCertprofile(profile);
    if (entry == null) {
      throw new IllegalArgumentException("Profile unavailable");
    }
    return AccessControl.fingerprint(
        (entry.type() + "\n" + entry.conf()).getBytes(StandardCharsets.UTF_8));
  }

  private CaEntry parent(Data d) throws CaMgmtException {
    var entry = configuration.required(d.getParentCa());
    if (!d.getParentFingerprint().equals(CaCertificateValidationService.fingerprint(entry.cert()))
        || entry.base().status() != CaStatus.active
        || entry.base().revocationInfo() != null
        || !engine.getCaManager().getSuccessfulCaNames().contains(d.getParentCa())) {
      throw new IllegalArgumentException("Parent CA is unavailable or changed");
    }
    var capability = new ProfileCapabilitiesService(engine.getCaManager()).describe(d.getProfile());
    if (!capability.supportsSubCa()) {
      throw new IllegalArgumentException("The profile does not issue SubCA certificates");
    }
    configuration.requireNotKnownRevoked(
        CaCertificateValidationService.chain(entry.cert(), entry.certchain()));
    return entry;
  }

  public Operation issueOnline(String id, Long version) throws Exception {
    try (var guard = ProfileOperationLock.issuance()) {
      return issueOnlineLocked(id, version);
    }
  }

  private Operation issueOnlineLocked(String id, Long version) throws Exception {
    var op = action(id, version);
    requireState(op.status(), Status.PREPARED);
    var d = op.data();
    if (!d.getMode().equals("ONLINE")) {
      throw conflict();
    }
    access.requireSubCaIssue(d.getParentCa(), d.getProfile());
    var issuer = parent(d);
    if (!profileHash(d.getProfile()).equals(d.getProfileHash())) {
      throw conflict();
    }
    var request = csr(d.getCsr());
    d.setStage("ISSUE");
    d.setDiagnostic(null);
    CertVariant issued;
    Instant notBefore = CaConfigurationService.instant(d.getNotBefore()),
        notAfter = CaConfigurationService.instant(d.getNotAfter());
    if (notBefore == null || notBefore.isBefore(issuer.cert().notBefore())) {
      notBefore = Instant.now();
    }
    if (notAfter == null || notAfter.isAfter(issuer.cert().notAfter())) {
      notAfter = issuer.cert().notAfter();
    }
    if (!notBefore.isBefore(notAfter)) {
      throw new IllegalArgumentException("Requested validity is outside the parent CA validity");
    }
    op = repository.move(op, Status.ISSUING, d); // Persist before crossing the network.
    try {
      issued =
          engine
              .getCaManager()
              .generateCertificate(
                  d.getParentCa(), d.getProfile(), request.getEncoded(), notBefore, notAfter);
    } catch (Exception ex) {
      d.setDiagnostic("Issuance result unknown; reconcile with the parent CA before continuing");
      return repository.move(op, Status.RESULT_UNKNOWN, d);
    }
    try {
      var chain = new ArrayList<CertVariant>();
      chain.add(issuer.cert());
      if (issuer.certchain() != null) {
        chain.addAll(issuer.certchain());
      }
      accept(d, issued, chain);
      return repository.move(op, Status.CERTIFICATE_READY, d);
    } catch (Exception ex) {
      // A certificate exists even if validation fails. Preserve it; do not send the CSR again.
      d.setCertificate(Base64.encodeToString(issued.getEncoded()));
      d.setDiagnostic("Issued certificate requires reconciliation and chain validation");
      return repository.move(op, Status.RESULT_UNKNOWN, d);
    }
  }

  private void accept(Data d, CertVariant cert, List<CertVariant> chain) throws Exception {
    var request = csr(d.getCsr());
    // Only the public key: the CA may change the subject requested in the CSR.
    if (!Arrays.equals(EnrollmentKeys.publicKeyInfo(request), EnrollmentKeys.publicKeyInfo(cert))) {
      throw new IllegalArgumentException("Certificate does not match the public key of the CSR");
    }
    // The chain is not verified here but by the CA.
    configuration.requireNotKnownRevoked(CaCertificateValidationService.chain(cert, chain));
    d.setCertificate(Base64.encodeToString(cert.getEncoded()));
    d.setIssuedSubject(cert.subjectText());
    d.setIssuedIssuer(cert.issuerText());
    d.setIssuedNotBefore(cert.notBefore().toString());
    d.setIssuedNotAfter(cert.notAfter().toString());
    d.setIssuedPathLength(cert.basicConstraints());
    d.setCertificateChain(
        (chain == null ? List.<CertVariant>of() : chain).stream()
            .map(c -> Base64.encodeToString(c.getEncoded()))
            .collect(Collectors.toList()));
    d.setDiagnostic(null);
  }

  public Operation receiveCertificate(String id, Certificate r) throws Exception {
    var op = action(id, r.getVersion());
    requireState(op.status(), Status.AWAITING_CERTIFICATE, Status.RESULT_UNKNOWN);
    var d = op.data();
    if (!Boolean.TRUE.equals(r.getAcceptUnknownRevocation())) {
      throw new IllegalArgumentException(
          "Explicit acceptance of externally unverified revocation status is required");
    }
    accept(
        d, CaKeyMaterialService.certificate(r.getCertificate()),
        CaKeyMaterialService.certificates(r.getCertificateChain()));
    d.setAcceptUnknownRevocation(true);
    d.setStage("CERTIFICATE");
    return repository.move(op, Status.CERTIFICATE_READY, d);
  }

  public Operation register(String id, Long version) throws Exception {
    var op = action(id, version);
    if (!op.purpose().equals("REGISTER_CA")) {
      throw new AccessDeniedException("Sign-only operations cannot register a CA");
    }
    requireState(op.status(), Status.CERTIFICATE_READY, Status.FAILED);
    var d = op.data();
    if (d.getCertificate() == null) {
      throw conflict();
    }
    var cert = CaKeyMaterialService.certificate(d.getCertificate());
    var chain = CaKeyMaterialService.certificates(d.getCertificateChain());
    configuration.requireNotKnownRevoked(CaCertificateValidationService.chain(cert, chain));
    var material = material(op);
    var entry = new CaEntry(
        new CaConfigurationMapper().create(d.getKeyType(), d.getConfig(), null),
        new NameId(null, d.getName()), material);
    entry.setCert(cert);
    entry.setCertchain(chain);
    if (engine.getCaManager().getCaNames().contains(d.getName())) {
      throw conflict();
    }
    d.setStage("REGISTER");
    d.setDiagnostic(null);
    op = repository.move(op, Status.REGISTERING, d);
    try {
      engine.getCaManager().addCa(entry);
    } catch (Exception ex) {
      d.setDiagnostic("Registration result unknown; reconcile before retrying registration");
      return repository.move(op, Status.RESULT_UNKNOWN, d);
    }
    return confirmRegistration(op);
  }

  private Operation confirmRegistration(Operation op) throws Exception {
    var d = op.data();
    var current = configuration.required(d.getName());
    if (!Objects.equals(
            CaCertificateValidationService.fingerprint(current.cert()),
            CaCertificateValidationService.fingerprint(
                CaKeyMaterialService.certificate(d.getCertificate())))
        || !Objects.equals(current.base().signerType(), d.getKeyType())) {
      throw conflict();
    }
    if ("PKCS11".equals(d.getKeyType())) {
      var expected = new ConfPairs(material(op));
      var actual = new ConfPairs(current.signerConf());
      for (String field : List.of("module", "slot", "key-id", "key-label")) {
        if (!Objects.equals(expected.value(field), actual.value(field))) {
          throw conflict();
        }
      }
    }
    d.setDiagnostic(null);
    var registered = repository.move(op, Status.REGISTERED, d);
    if ("PKCS12".equals(d.getKeyType()) && !keys.remove(op.operationId())) {
      d.setDiagnostic("CA registered; encrypted temporary key cleanup is pending");
      registered = repository.move(registered, Status.REGISTERED, d);
    }
    return registered;
  }

  public Operation reconcile(String id, Long version, boolean confirmRegistrationNotCompleted,
                             boolean confirmIssuanceNotCompleted) throws Exception {
    var op = action(id, version);
    requireState(op.status(), Status.RESULT_UNKNOWN, Status.ISSUING, Status.REGISTERING);
    var d = op.data();
    if (d.getStage().equals("REGISTER")) {
      if (engine.getCaManager().getCaNames().contains(d.getName())) {
        var current = configuration.required(d.getName());
        if (!CaCertificateValidationService.fingerprint(current.cert())
            .equals(
                CaCertificateValidationService.fingerprint(
                    CaKeyMaterialService.certificate(d.getCertificate())))) {
          throw conflict();
        }
        return confirmRegistration(op);
      }
      if (confirmRegistrationNotCompleted && op.status() == Status.RESULT_UNKNOWN) {
        d.setDiagnostic(
            "Registration confirmed incomplete; retry uses the existing certificate and key");
        return repository.move(op, Status.FAILED, d);
      }
      // A read does not prove a timed-out write cannot still complete. Never enable a retry
      // automatically.
      d.setDiagnostic(
          "CA not found yet; verify the engine completed the request before retrying registration");
    } else {
      if (confirmIssuanceNotCompleted && op.status() == Status.RESULT_UNKNOWN) {
        if (d.getCertificate() != null) {
          throw conflict();
        }
        d.setDiagnostic("Issuance confirmed unsuccessful; cancel this enrollment");
        return repository.move(op, Status.FAILED, d);
      }
      d.setDiagnostic(
          "Upload the certificate located in the parent CA issuance records; do not resubmit this"
              + " CSR");
    }
    return repository.move(op, Status.RESULT_UNKNOWN, d);
  }

  public Operation cancel(String id, Long version) throws Exception {
    var op = action(id, version);
    requireState(op.status(), Status.PREPARED, Status.AWAITING_CERTIFICATE, Status.FAILED);
    if (op.data().getCertificate() != null) {
      throw conflict();
    }
    op.data().setDiagnostic(op.status() == Status.FAILED
        ? "Cancelled; no certificate was issued" : "Cancelled before issuance");
    var cancelled = repository.move(op, Status.CANCELLED, op.data());
    if ("PKCS12".equals(op.data().getKeyType()) && !keys.remove(op.operationId())) {
      op.data().setDiagnostic("Cancelled; encrypted temporary key cleanup is pending");
      cancelled = repository.move(cancelled, Status.CANCELLED, op.data());
    }
    return cancelled;
  }

  private String material(Operation op) {
    if (!"PKCS11".equals(op.data().getKeyType())) {
      return keys.get(op.operationId());
    }
    var d = op.data();
    var key = new CaKeyRequest();
    key.setMode("pkcs11");
    key.setModule(d.getModule());
    key.setSlotIndex(d.getSlotIndex());
    key.setKeyId(d.getKeyId());
    key.setKeyLabel(d.getKeyLabel());
    key.setSignatureAlgorithm(d.getSignatureAlgorithm());
    return materials.prepare(key).conf();
  }

  public List<Map<String, Object>> options() throws CaMgmtException {
    var result = new ArrayList<Map<String, Object>>();
    if (!access.has("CA_ISSUE_SUBCA")) {
      return result;
    }
    for (String name : engine.getCaManager().getCaNames()) {
      var identity = access.identity(name);
      var profiles = new ArrayList<Map<String, Object>>();
      for (var binding : engine.getCaManager().getCertprofilesForCa(name)) {
        var p = binding.profileName();
        var capability = new ProfileCapabilitiesService(engine.getCaManager()).describe(p);
        if (access.allows("CA_ISSUE_SUBCA", identity, p) && capability.supportsSubCa()) {
          var candidate = new Data();
          candidate.setParentCa(name);
          candidate.setParentFingerprint(identity.fingerprint());
          candidate.setProfile(p);
          try {
            parent(candidate);
          } catch (IllegalArgumentException unavailable) {
            continue;
          }
          var item = new LinkedHashMap<String, Object>();
          item.put("name", p);
          item.put("capabilities", capability);
          profiles.add(item);
        }
      }
      if (!profiles.isEmpty()) {
        result.add(
            Map.of("name", name, "fingerprint", identity.fingerprint(), "profiles", profiles));
      }
    }
    return result;
  }
}
