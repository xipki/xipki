// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.xipki.asn1.x500.X500Name;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.codec.exception.CodecException;
import org.xipki.mgmt.web.audit.AuditTargetCapture;
import org.xipki.mgmt.web.core.AccessDeniedException;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Reply;
import org.xipki.mgmt.web.core.Routes;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.dto.CertDto;
import org.xipki.mgmt.web.dto.KeyCertDownloadRequest;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.CertificateOwnership;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.mgmt.web.service.ProfileOperationLock;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.misc.PemEncoder.PemLabel;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Certificate management controller.
 *
 * @author palos.chen@trustasia.com
 */
public class CertController {

  private final CaManagementService service;
  private final AccessControl access;
  private final CertificateOwnership ownership;

  public CertController(
      CaManagementService service, AccessControl access, CertificateOwnership ownership) {
    this.service = service;
    this.access = access;
    this.ownership = ownership;
  }

  /** Filters and pagination for a certificate list request. */
  public static final class CertListQuery {
    private final String ca;
    private final X500Principal subject;
    private final String subjectGlob;
    private final Instant validFrom;
    private final Instant validTo;
    private final String orderBy;
    private final CertListOrderBy order;
    private final int limit;
    private final boolean paged;
    private final String cursor;

    public CertListQuery(Routes.Request request) {
      ca = request.required("ca");
      String subjectDn = request.param("subject");
      String from = request.param("validFrom");
      String to = request.param("validTo");
      orderBy = request.param("orderBy", "notBefore");
      limit = request.integer("limit", 20);
      paged = request.bool("paged", false);
      cursor = request.param("cursor");

      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("Invalid query limit");
      }
      subject = subjectDn == null || subjectDn.isEmpty() ? null : new X500Principal(subjectDn);
      subjectGlob = subject == null ? null : subjectGlob(subject);
      if (subjectGlob != null && subjectGlob.indexOf('%') >= 0) {
        throw new IllegalArgumentException("Invalid subject pattern");
      }
      validFrom = CertificateMaterial.time(from);
      validTo = CertificateMaterial.time(to);
      CertificateMaterial.range(validFrom, validTo);
      order = CertListOrderBy.forValue(orderBy);
      if (order == null) {
        throw new IllegalArgumentException("Invalid query order");
      }
    }
  }

  public ApiResponse<List<CertDto>> listCerts(HttpServletResponse response, CertListQuery query)
      throws CaMgmtException {
    var identity = access.require("CERT_READ", query.ca, null);
    String ca = identity.name();
    service.requireStarted(ca);
    if (!access.allows("CERT_READ_ALL", identity, null)) {
      if (!query.paged && query.cursor != null) {
        throw new IllegalArgumentException("Cursor requires paged search");
      }
      List<String> serials;
      if (query.paged) {
        var page = ownership.page(identity, query.cursor);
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
        if (query.subjectGlob != null
            && !matchesSubject(query.subjectGlob, CertificateMaterial.subject(cert).getName())) {
          continue;
        }
        // Match XiPKI's listCertificates predicates, including its second-level bounds.
        if (query.validFrom != null
            && cert.notBefore().getEpochSecond() >= query.validFrom.getEpochSecond() - 1) {
          continue;
        }
        if (query.validTo != null
            && cert.notAfter().getEpochSecond() <= query.validTo.getEpochSecond()) {
          continue;
        }
        own.add(CertDto.fromCertWithRevocation(info));
      }
      Comparator<CertDto> comparator =
          query.orderBy.startsWith("subject")
              ? Comparator.comparing(CertDto::getSubject)
              : query.orderBy.startsWith("notAfter")
                  ? Comparator.comparing(CertDto::getNotAfter)
                  : Comparator.comparing(CertDto::getNotBefore);
      own.sort(query.orderBy.endsWith("-desc") ? comparator.reversed() : comparator);
      return ApiResponse.ok(own.stream().limit(query.limit).toList());
    }
    if (query.cursor != null) {
      throw new IllegalArgumentException("Cursor is only valid for personal certificates");
    }

    List<CertListInfo> certs = service.getCaManager().listCertificates(
        ca, subjectName(query.subject), query.validFrom, query.validTo, query.order, query.limit);
    List<CertDto> result =
        certs.stream().map(CertDto::fromCertListInfo).collect(Collectors.toList());
    return ApiResponse.ok(result);
  }

  private static NameVariant subjectName(X500Principal subject) throws CaMgmtException {
    // XiPKI uses the empty DN to list certificates without a subject filter.
    var principal = subject == null ? new X500Principal("") : subject;
    try {
      return NameVariant.ofX509(X500Name.fromEncoded(principal.getEncoded()));
    } catch (CodecException ex) {
      throw new CaMgmtException("Invalid subject name", ex);
    }
  }

  private static String subjectGlob(X500Principal principal) {
    try {
      var rdns = new ArrayList<>(new LdapName(principal.getName(X500Principal.RFC2253)).getRdns());
      Collections.reverse(rdns);
      return rdns.stream()
          .map(Object::toString)
          .collect(Collectors.joining("*"))
          .toLowerCase(Locale.ROOT);
    } catch (InvalidNameException ex) {
      throw new IllegalArgumentException("Invalid subject pattern", ex);
    }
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

  public record EnrollmentTarget(String ca, String profile) {
    public EnrollmentTarget {
      CertificateMaterial.required(ca);
      CertificateMaterial.required(profile);
    }

    public EnrollmentTarget(Routes.Request request) {
      this(request.required("ca"), request.required("profile"));
    }
  }

  public record RequestedValidity(String notBefore, String notAfter) {
    public RequestedValidity(Routes.Request request) {
      this(request.param("notBefore"), request.param("notAfter"));
    }

    private Validity parse() {
      Instant from = CertificateMaterial.time(notBefore);
      Instant to = CertificateMaterial.time(notAfter);
      CertificateMaterial.range(from, to);
      return new Validity(from, to);
    }
  }

  private record Validity(Instant notBefore, Instant notAfter) {}

  public ApiResponse<CertDto> enrollCert(
      HttpServletRequest request, EnrollmentTarget target, Upload csrFile,
      RequestedValidity requestedValidity) throws Exception {

    CertificateMaterial.checkRequestSize(request.getContentLengthLong());
    try (var guard = ProfileOperationLock.issuance()) {
      byte[] csrBytes = CertificateMaterial.csr(csrFile);
      var validity = requestedValidity.parse();
      var grant = access.requireIssue("CERT_ISSUE", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertVariant cert = service.getCaManager().generateCertificate(
          ca, profile, csrBytes, validity.notBefore(), validity.notAfter());
      AuditTargetCapture.identify(request, "serial", cert.serialNumber().toString(16));
      ownership.record(grant.ca(), cert.serialNumber().toString(16), profile);

      return ApiResponse.ok(publicCertificate(cert));
    }
  }

  public ApiResponse<CertDto> enrollCross(
      HttpServletRequest request, EnrollmentTarget target, Upload csr, Upload targetCert,
      RequestedValidity requestedValidity) throws Exception {
    try (var guard = ProfileOperationLock.issuance()) {
      CertificateMaterial.checkRequestSize(request.getContentLengthLong());
      byte[] csrDer = CertificateMaterial.csr(csr);
      byte[] targetDer = CertificateMaterial.certificate(targetCert, csrDer);
      var validity = requestedValidity.parse();
      var grant = access.requireIssue("CERT_CROSS", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertVariant cert = service.getCaManager().generateCrossCertificate(
          ca, profile, csrDer, targetDer, validity.notBefore(), validity.notAfter());
      AuditTargetCapture.identify(request, "serial", cert.serialNumber().toString(16));
      ownership.record(grant.ca(), cert.serialNumber().toString(16), profile);
      return ApiResponse.ok(publicCertificate(cert));
    }
  }

  private CertDto publicCertificate(CertVariant cert) throws Exception {
    CertDto dto = new CertDto();
    dto.setSubject(CertificateMaterial.subject(cert).getName());
    dto.setIssuer(CertificateMaterial.issuer(cert).getName());
    dto.setSerialNumber(cert.serialNumber().toString(16));
    dto.setNotBefore(cert.notBefore().toString());
    dto.setNotAfter(cert.notAfter().toString());
    dto.setCertPem(new String(
        PemEncoder.encode(cert.getEncoded(), PemLabel.CERTIFICATE), StandardCharsets.UTF_8));
    return dto;
  }

  public Reply<byte[]> downloadKeyCert(HttpServletRequest request, KeyCertDownloadRequest body)
      throws Exception {
    try (var guard = ProfileOperationLock.issuance()) {
      CertificateMaterial.checkRequestSize(request.getContentLengthLong());
      CertificateMaterial.required(body.getCa());
      CertificateMaterial.required(body.getProfile());
      new X500Principal(CertificateMaterial.required(body.getSubject()));
      if (body.getDownloadPassword() == null || body.getDownloadPassword().length() < 12) {
        throw new IllegalArgumentException("Download password must contain at least 12 characters");
      }
      Instant nb = CertificateMaterial.time(body.getNotBefore());
      Instant na = CertificateMaterial.time(body.getNotAfter());
      CertificateMaterial.range(nb, na);
      var grant = access.requireIssue("CERT_KEYGEN", body.getCa(), body.getProfile());
      var manager = service.getCaManager();
      CertificateMaterial.requireKeypairGenerator(manager, grant.ca().name());
      var chain = manager.getCaCerts(grant.ca().name());
      var pair =
          manager.generateKeyCert(grant.ca().name(), grant.profile(), body.getSubject(), nb, na);
      String serial = CertificateMaterial.parseCertificate(pair.cert()).serialNumber().toString(16);
      AuditTargetCapture.identify(request, "serial", serial);
      ownership.record(grant.ca(), serial, grant.profile());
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
      new X500Principal(CertificateMaterial.required(subject));
      var validity = requestedValidity.parse();
      var grant = access.requireIssue("CERT_KEYGEN", target.ca(), target.profile());
      String ca = grant.ca().name();
      String profile = grant.profile();
      CertificateMaterial.requireKeypairGenerator(service.getCaManager(), ca);
      KeyCertBytesPair pair = service.getCaManager().generateKeyCert(
          ca, profile, subject, validity.notBefore(), validity.notAfter());
      String serial = CertificateMaterial.parseCertificate(pair.cert()).serialNumber().toString(16);
      AuditTargetCapture.identify(request, "serial", serial);
      ownership.record(grant.ca(), serial, profile);

      Map<String, String> result = new LinkedHashMap<>();
      result.put("cert", Base64.getEncoder().encodeToString(pair.cert()));
      result.put("key", Base64.getEncoder().encodeToString(pair.key()));
      return ApiResponse.ok(result);
    }
  }

  public ApiResponse<Void> revokeCert(String ca, String serial, Map<String, String> request)
      throws CaMgmtException {
    BigInteger serialNumber = CertificateMaterial.serial(serial);
    if (!Set.of("reason", "invalidityTime").containsAll(request.keySet())) {
      throw new IllegalArgumentException("Unsupported revoke field");
    }
    String reasonStr = request.getOrDefault("reason", "unspecified");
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
    String invTimeStr = request.get("invalidityTime");
    Instant invalidityTime = CertificateMaterial.time(invTimeStr);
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
    CertificateMaterial.requireDownloadable(certificate);
    byte[] encoded = certificate.getEncoded();
    String filename = "cert-" + serial;
    String mediaType;

    if ("pem".equalsIgnoreCase(format)) {
      encoded = PemEncoder.encode(encoded, PemLabel.CERTIFICATE);
      filename += ".pem";
      mediaType = "text/plain";
    } else {
      filename += ".der";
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
