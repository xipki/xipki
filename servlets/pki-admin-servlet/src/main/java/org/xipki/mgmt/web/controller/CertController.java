// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.codec.Base64;
import org.xipki.mgmt.web.audit.AuditTargetCapture;
import org.xipki.mgmt.web.core.AccessDeniedException;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.core.Reply;
import org.xipki.mgmt.web.core.Routes;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.dto.CertDto;
import org.xipki.mgmt.web.dto.CertRequests.CertListQuery;
import org.xipki.mgmt.web.dto.CertRequests.EnrollmentTarget;
import org.xipki.mgmt.web.dto.CertRequests.Inspection;
import org.xipki.mgmt.web.dto.CertRequests.RequestedValidity;
import org.xipki.mgmt.web.dto.CertificateSummary;
import org.xipki.mgmt.web.dto.KeyCertDownloadRequest;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.AccessControl.CaIdentity;
import org.xipki.mgmt.web.security.CertificateOwnership;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.mgmt.web.service.ProfileOperationLock;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.KeyCertBytesPair;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Certificate management controller.
 *
 * @author palos.chen@trustasia.com
 */
public class CertController {

  private static final Logger LOG = LoggerFactory.getLogger(CertController.class);

  private final CaManagementService service;
  private final AccessControl access;
  private final CertificateOwnership ownership;

  public CertController(
      CaManagementService service, AccessControl access, CertificateOwnership ownership) {
    this.service = service;
    this.access = access;
    this.ownership = ownership;
  }

  public ApiResponse<CertificateSummary> inspectCertificate(Inspection request) {
    String base64 = request.certificate();
    if (base64 == null || base64.length() > 128 * 1024 || base64.isBlank()) {
      throw new IllegalArgumentException("A certificate of at most 96 KiB is required");
    }
    try {
      byte[] encoded = Base64.decode(base64, Base64.DecodeOption.BASE64_ONLY);
      CertVariant cert = CertificateMaterial.parseCertificate(encoded);
      return ApiResponse.ok(new CertificateSummary(cert));
    } catch (CertificateException | IllegalArgumentException ex) {
      throw new IllegalArgumentException("Invalid X.509 or C509 certificate", ex);
    }
  }

  public ApiResponse<List<CertDto>> listCerts(HttpServletResponse response, CertListQuery query)
      throws CaMgmtException {
    var identity = access.require("CERT_READ", query.ca(), null);
    String ca = identity.name();
    service.requireStarted(ca);
    String subjectGlob = subjectGlob(query.subject());
    if (!access.allows("CERT_READ_ALL", identity, null)) {
      if (!query.paged() && query.cursor() != null) {
        throw new IllegalArgumentException("Cursor requires paged search");
      }
      List<String> serials;
      if (query.paged()) {
        // not more than the limit: the entries cut off below would be on no page
        var page = ownership.page(identity, query.cursor(), query.limit());
        if (page.nextCursor() != null) {
          response.setHeader("X-Next-Cursor", page.nextCursor());
        }
        serials = page.serials();
      } else {
        serials = ownership.serials(identity, 1001);
        if (serials.size() > 1000) {
          throw new ApiException(
              409, "Certificate history exceeds the legacy query limit; use paged=true");
        }
      }
      var own = new ArrayList<CertDto>();
      for (String serial : serials) {
        var info = service.getCaManager().getCert(ca, CertificateMaterial.serial(serial));
        if (info == null) {
          continue;
        }
        var cert = info.cert().cert();
        if (subjectGlob != null && !matchesSubject(subjectGlob, cert.subject().nameText())) {
          continue;
        }
        // Match XiPKI's listCertificates predicates, including its second-level bounds.
        if (query.validFrom() != null
            && cert.notBefore().getEpochSecond() >= query.validFrom().getEpochSecond() - 1) {
          continue;
        }
        if (query.validTo() != null
            && cert.notAfter().getEpochSecond() <= query.validTo().getEpochSecond()) {
          continue;
        }
        own.add(CertDto.fromCertWithRevocation(info));
      }
      Comparator<CertDto> order;
      switch (query.order()) {
        case NOT_BEFORE:
          order = Comparator.comparing(CertDto::getNotBefore);
          break;
        case NOT_BEFORE_DESC:
          order = Comparator.comparing(CertDto::getNotBefore).reversed();
          break;
        case NOT_AFTER:
          order = Comparator.comparing(CertDto::getNotAfter);
          break;
        case NOT_AFTER_DESC:
          order = Comparator.comparing(CertDto::getNotAfter).reversed();
          break;
        case SUBJECT:
          order = Comparator.comparing(CertDto::getSubject);
          break;
        case SUBJECT_DESC:
          order = Comparator.comparing(CertDto::getSubject).reversed();
          break;
        default:
          throw new IllegalStateException("unexpected order: " + query.order());
      }
      own.sort(order);
      return ApiResponse.ok(own.stream().limit(query.limit()).collect(Collectors.toList()));
    }
    if (query.cursor() != null) {
      throw new IllegalArgumentException("Cursor is only valid for personal certificates");
    }

    List<CertListInfo> certs = service.getCaManager().listCertificates(
        ca, query.subject(), query.validFrom(), query.validTo(),
        query.order(), query.limit());
    List<CertDto> result =
        certs.stream().map(CertDto::fromCertListInfo).collect(Collectors.toList());
    return ApiResponse.ok(result);
  }

  /**
   * The subject pattern as glob over the subject text, as the CA matches it: the texts of its
   * RDNs, in the certificate format of the CA, joined by '*'.
   */
  private String subjectGlob(String pattern) throws CaMgmtException {
    if (pattern == null) {
      return null;
    }
    String glob = String.join("*", service.subject(pattern).rdnTexts()).toLowerCase(Locale.ROOT);
    if (glob.indexOf('%') >= 0) {
      throw new IllegalArgumentException("Invalid subject pattern");
    }
    return glob;
  }

  private static boolean matchesSubject(String glob, String subject) {
    String pattern = "*" + glob + "*";
    String value = subject.toLowerCase(Locale.ROOT);
    int p = 0, s = 0, star = -1, retry = 0;
    while (s < value.length()) {
      if (p < pattern.length()
          && (pattern.charAt(p) == '_' || pattern.charAt(p) == value.charAt(s))) {
        p++;
        s++;
      } else if (p < pattern.length() && pattern.charAt(p) == '*') {
        star = p++;
        retry = s;
      } else if (star >= 0) {
        p = star + 1;
        s = ++retry;
      } else {
        return false;
      }
    }
    while (p < pattern.length() && pattern.charAt(p) == '*') {
      p++;
    }
    return p == pattern.length();
  }

  public ApiResponse<CertDto> getCert(String ca, String serial) throws CaMgmtException {
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    ca = requireRead(ca, serialNumber);
    CertWithRevocationInfo info = service.getCaManager().getCert(ca, serialNumber);
    if (info == null) {
      throw new ApiException(404, "Resource not found");
    }
    return ApiResponse.ok(CertDto.fromCertWithRevocation(info));
  }

  private static final class Validity implements Json.Data {
    private final Instant notBefore;
    private final Instant notAfter;

    private Validity(Instant notBefore, Instant notAfter) {
      this.notBefore = notBefore;
      this.notAfter = notAfter;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public Instant notAfter() {
      return notAfter;
    }

    private static Validity parse(RequestedValidity requested) {
      Instant from = CertificateMaterial.time(requested.notBefore());
      Instant to = CertificateMaterial.time(requested.notAfter());
      CertificateMaterial.range(from, to);
      return new Validity(from, to);
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Validity)) {
        return false;
      }
      Validity other = (Validity) obj;
      return Objects.equals(notBefore, other.notBefore) && Objects.equals(notAfter, other.notAfter);
    }

    @Override
    public int hashCode() {
      return Objects.hash(notBefore, notAfter);
    }

    @Override
    public String toString() {
      return "Validity[notBefore=" + notBefore + ", notAfter=" + notAfter + "]";
    }
  }

  public ApiResponse<CertDto> enrollCert(
      HttpServletRequest request, EnrollmentTarget target, Upload csrFile,
      RequestedValidity requestedValidity) throws Exception {

    CertificateMaterial.checkRequestSize(request.getContentLengthLong());
    try (var guard = ProfileOperationLock.issuance()) {
      byte[] csrBytes = CertificateMaterial.csr(csrFile);
      var validity = Validity.parse(requestedValidity);
      var grant = access.requireIssue("CERT_ISSUE", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertVariant cert = service.getCaManager().generateCertificate(
          ca, profile, csrBytes, validity.notBefore(), validity.notAfter());
      AuditTargetCapture.identify(request, "serial", cert.serialNumber().toString(16));
      recordOwner(grant.ca(), cert.serialNumber(), profile);

      return ApiResponse.ok(publicCertificate(cert));
    }
  }

  /**
   * Saves the owner of a new certificate. If this fails, the certificate is revoked: the caller
   * does not get it, and could not find it in the own certificates.
   */
  private void recordOwner(CaIdentity ca, BigInteger serialNumber, String profile) {
    String serial = serialNumber.toString(16);
    try {
      ownership.record(ca, serial, profile);
    } catch (RuntimeException ex) {
      String message = "The owner of the certificate " + serial + " could not be saved; ";
      try {
        service.getCaManager().revokeCertificate(
            ca.name(), serialNumber, CrlReason.CESSATION_OF_OPERATION, null);
        message += "the certificate has been revoked";
      } catch (Exception revocationEx) {
        ex.addSuppressed(revocationEx);
        message += "the certificate could not be revoked and is still valid";
      }
      LOG.error("CA {}: {}", ca.name(), message, ex);
      throw new ApiException(500, message, ex);
    }
  }

  public ApiResponse<CertDto> enrollCross(
      HttpServletRequest request, EnrollmentTarget target, Upload csr, Upload targetCert,
      RequestedValidity requestedValidity) throws Exception {
    try (var guard = ProfileOperationLock.issuance()) {
      CertificateMaterial.checkRequestSize(request.getContentLengthLong());
      byte[] csrDer = CertificateMaterial.csr(csr);
      byte[] targetDer = CertificateMaterial.certificate(targetCert);
      var validity = Validity.parse(requestedValidity);
      var grant = access.requireIssue("CERT_CROSS", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertVariant cert = service.getCaManager().generateCrossCertificate(
          ca, profile, csrDer, targetDer, validity.notBefore(), validity.notAfter());
      AuditTargetCapture.identify(request, "serial", cert.serialNumber().toString(16));
      recordOwner(grant.ca(), cert.serialNumber(), profile);
      return ApiResponse.ok(publicCertificate(cert));
    }
  }

  private CertDto publicCertificate(CertVariant cert) throws Exception {
    CertDto dto = new CertDto();
    dto.setSubject(cert.subjectText());
    dto.setIssuer(cert.issuerText());
    dto.setSerialNumber(cert.serialNumber().toString(16));
    dto.setNotBefore(cert.notBefore().toString());
    dto.setNotAfter(cert.notAfter().toString());
    dto.setCertPem(new String(cert.pemEncode(), StandardCharsets.UTF_8));
    return dto;
  }

  public Reply<byte[]> downloadKeyCert(HttpServletRequest request, KeyCertDownloadRequest body)
      throws Exception {
    try (var guard = ProfileOperationLock.issuance()) {
      CertificateMaterial.checkRequestSize(request.getContentLengthLong());
      String ca = CertificateMaterial.required(body.getCa()).strip();
      String profile = CertificateMaterial.required(body.getProfile()).strip();
      service.subject(CertificateMaterial.required(body.getSubject()));
      if (body.getDownloadPassword() == null || body.getDownloadPassword().length() < 12) {
        throw new IllegalArgumentException("Download password must contain at least 12 characters");
      }
      Instant nb = CertificateMaterial.time(body.getNotBefore());
      Instant na = CertificateMaterial.time(body.getNotAfter());
      CertificateMaterial.range(nb, na);
      var grant = access.requireIssue("CERT_KEYGEN", ca, profile);
      var manager = service.getCaManager();
      CertificateMaterial.requireKeypairGenerator(manager, grant.ca().name());
      var chain = manager.getCaCerts(grant.ca().name());
      var pair =
          manager.generateKeyCert(grant.ca().name(), grant.profile(), body.getSubject(), nb, na);
      BigInteger serialNumber = CertificateMaterial.parseCertificate(pair.cert()).serialNumber();
      String serial = serialNumber.toString(16);
      AuditTargetCapture.identify(request, "serial", serial);
      recordOwner(grant.ca(), serialNumber, grant.profile());
      char[] password = body.getDownloadPassword().toCharArray();
      body.setDownloadPassword(null);
      byte[] pkcs12 = CertificateMaterial.pkcs12(pair, chain, password);
      return Reply.ok()
          .contentType("application/x-pkcs12")
          .header("Cache-Control", "no-store")
          .header("X-Certificate-Serial", serial)
          .header("Content-Disposition", "attachment; filename=\"key-certificate.p12\"")
          .body(pkcs12);
    }
  }

  public ApiResponse<Map<String, String>> enrollKeyCert(
      HttpServletRequest request, HttpServletResponse response, EnrollmentTarget target,
      String subject, RequestedValidity requestedValidity) throws Exception {

    try (var guard = ProfileOperationLock.issuance()) {
      response.setHeader("Cache-Control", "no-store");
      service.subject(CertificateMaterial.required(subject));
      var validity = Validity.parse(requestedValidity);
      var grant = access.requireIssue("CERT_KEYGEN", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertificateMaterial.requireKeypairGenerator(service.getCaManager(), ca);
      KeyCertBytesPair pair = service.getCaManager().generateKeyCert(
          ca, profile, subject, validity.notBefore(), validity.notAfter());
      BigInteger serialNumber = CertificateMaterial.parseCertificate(pair.cert()).serialNumber();
      AuditTargetCapture.identify(request, "serial", serialNumber.toString(16));
      recordOwner(grant.ca(), serialNumber, profile);

      Map<String, String> result = new LinkedHashMap<>();
      result.put("cert", Base64.encodeToString(pair.cert()));
      result.put("key", Base64.encodeToString(pair.key()));
      return ApiResponse.ok(result);
    }
  }

  public ApiResponse<Void> revokeCert(String ca, String serial, Map<String, String> request)
      throws CaMgmtException {
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    if (!Set.of("reason", "invalidityTime").containsAll(request.keySet())) {
      throw new IllegalArgumentException("Unsupported revoke field");
    }
    String reasonStr = Routes.Request.strip(request.getOrDefault("reason", "unspecified"));
    CrlReason reason = CrlReason.forNameOrText(reasonStr);
    ca =
        access
            .require(
                reason == CrlReason.CERTIFICATE_HOLD ? "CERT_SUSPEND" : "CERT_REVOKE", ca, null)
            .name();
    service.requireStarted(ca);
    if (reason == CrlReason.REMOVE_FROM_CRL) {
      throw new IllegalArgumentException("Use unsuspend for held certificates");
    }
    Instant invalidityTime = CertificateMaterial.time(request.get("invalidityTime"));
    if (invalidityTime != null && invalidityTime.isAfter(Instant.now())) {
      throw new IllegalArgumentException("Future invalidity time");
    }

    service.getCaManager().revokeCertificate(ca, serialNumber, reason, invalidityTime);
    return ApiResponse.ok();
  }

  public ApiResponse<Void> unsuspendCert(String ca, String serial) throws CaMgmtException {
    ca = access.require("CERT_UNSUSPEND", ca, null).name();
    service.requireStarted(ca);
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    service.getCaManager().unsuspendCertificate(ca, serialNumber);
    return ApiResponse.ok();
  }

  public ApiResponse<Void> removeCert(String ca, String serial) throws CaMgmtException {
    ca = access.require("CERT_DELETE", ca, null).name();
    service.requireStarted(ca);
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    service.getCaManager().removeCertificate(ca, serialNumber);
    return ApiResponse.ok();
  }

  public Reply<byte[]> downloadCert(String ca, String serial, String format) throws Exception {
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    if (!Set.of("pem", "der").contains(format.toLowerCase(Locale.ROOT))) {
      throw new IllegalArgumentException("Invalid certificate format");
    }
    ca = requireRead(ca, serialNumber);
    CertWithRevocationInfo info = service.getCaManager().getCert(ca, serialNumber);
    if (info == null) {
      return Reply.status(404).build();
    }

    var certificate = info.cert().cert();
    byte[] encoded = certificate.getEncoded();
    String filename = "cert-" + serial;
    String mediaType;

    if ("pem".equalsIgnoreCase(format)) {
      encoded = certificate.pemEncode();
      filename += ".pem";
      mediaType = "text/plain";
    } else {
      // binary: DER for X.509, CBOR for C509
      filename += certificate.hasC509() ? ".c509" : ".der";
      mediaType = "application/octet-stream";
    }

    return Reply.ok()
        .contentType(mediaType)
        .header("Content-Disposition", "attachment; filename=\"" + filename + "\"")
        .body(encoded);
  }

  private String requireRead(String ca, BigInteger serial) throws CaMgmtException {
    var identity = access.require("CERT_READ", ca, null);
    if (!access.allows("CERT_READ_ALL", identity, null)
        && !ownership.owns(identity, serial.toString(16))) {
      throw new AccessDeniedException("Permission denied");
    }
    service.requireStarted(identity.name());
    return identity.name();
  }
}
