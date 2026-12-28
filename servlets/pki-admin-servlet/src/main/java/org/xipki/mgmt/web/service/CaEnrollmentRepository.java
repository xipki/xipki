// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Jdbc;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Stores public operation metadata only. CAS protects each remote mutation boundary.
 *
 * @author palos.chen@trustasia.com
 */
public class CaEnrollmentRepository {
  public enum Status {
    PREPARED,
    AWAITING_CERTIFICATE,
    ISSUING,
    CERTIFICATE_READY,
    REGISTERING,
    REGISTERED,
    RESULT_UNKNOWN,
    FAILED,
    CANCELLED
  }

  public static class Data implements Json.FieldMapped {
    private String name;
    private String mode;
    private String parentCa;
    private String parentFingerprint;
    private String profile;
    private String profileHash;
    private String csr;
    private String csrFingerprint;
    private String subjectKeyFingerprint;
    private String notBefore;
    private String notAfter;
    private String certificate;
    private String diagnostic;
    private String stage;
    private String keyType;
    private String module;
    private String keyId;
    private String keyLabel;
    private String signatureAlgorithm;
    private Integer slotIndex;
    private String issuedSubject;
    private String issuedIssuer;
    private String issuedNotBefore;
    private String issuedNotAfter;
    private Integer issuedPathLength;
    private List<String> certificateChain = List.of();
    private CaConfigurationRequest config;
    private boolean acceptUnknownRevocation;

    public String getName() {
      return name;
    }

    public void setName(String name) {
      this.name = name;
    }

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public String getParentCa() {
      return parentCa;
    }

    public void setParentCa(String parentCa) {
      this.parentCa = parentCa;
    }

    public String getParentFingerprint() {
      return parentFingerprint;
    }

    public void setParentFingerprint(String parentFingerprint) {
      this.parentFingerprint = parentFingerprint;
    }

    public String getProfile() {
      return profile;
    }

    public void setProfile(String profile) {
      this.profile = profile;
    }

    public String getProfileHash() {
      return profileHash;
    }

    public void setProfileHash(String profileHash) {
      this.profileHash = profileHash;
    }

    public String getCsr() {
      return csr;
    }

    public void setCsr(String csr) {
      this.csr = csr;
    }

    public String getCsrFingerprint() {
      return csrFingerprint;
    }

    public void setCsrFingerprint(String csrFingerprint) {
      this.csrFingerprint = csrFingerprint;
    }

    public String getSubjectKeyFingerprint() {
      return subjectKeyFingerprint;
    }

    public void setSubjectKeyFingerprint(String subjectKeyFingerprint) {
      this.subjectKeyFingerprint = subjectKeyFingerprint;
    }

    public String getNotBefore() {
      return notBefore;
    }

    public void setNotBefore(String notBefore) {
      this.notBefore = notBefore;
    }

    public String getNotAfter() {
      return notAfter;
    }

    public void setNotAfter(String notAfter) {
      this.notAfter = notAfter;
    }

    public String getCertificate() {
      return certificate;
    }

    public void setCertificate(String certificate) {
      this.certificate = certificate;
    }

    public String getDiagnostic() {
      return diagnostic;
    }

    public void setDiagnostic(String diagnostic) {
      this.diagnostic = diagnostic;
    }

    public String getStage() {
      return stage;
    }

    public void setStage(String stage) {
      this.stage = stage;
    }

    public String getKeyType() {
      return keyType;
    }

    public void setKeyType(String keyType) {
      this.keyType = keyType;
    }

    public String getModule() {
      return module;
    }

    public void setModule(String module) {
      this.module = module;
    }

    public String getKeyId() {
      return keyId;
    }

    public void setKeyId(String keyId) {
      this.keyId = keyId;
    }

    public String getKeyLabel() {
      return keyLabel;
    }

    public void setKeyLabel(String keyLabel) {
      this.keyLabel = keyLabel;
    }

    public String getSignatureAlgorithm() {
      return signatureAlgorithm;
    }

    public void setSignatureAlgorithm(String signatureAlgorithm) {
      this.signatureAlgorithm = signatureAlgorithm;
    }

    public Integer getSlotIndex() {
      return slotIndex;
    }

    public void setSlotIndex(Integer slotIndex) {
      this.slotIndex = slotIndex;
    }

    public String getIssuedSubject() {
      return issuedSubject;
    }

    public void setIssuedSubject(String issuedSubject) {
      this.issuedSubject = issuedSubject;
    }

    public String getIssuedIssuer() {
      return issuedIssuer;
    }

    public void setIssuedIssuer(String issuedIssuer) {
      this.issuedIssuer = issuedIssuer;
    }

    public String getIssuedNotBefore() {
      return issuedNotBefore;
    }

    public void setIssuedNotBefore(String issuedNotBefore) {
      this.issuedNotBefore = issuedNotBefore;
    }

    public String getIssuedNotAfter() {
      return issuedNotAfter;
    }

    public void setIssuedNotAfter(String issuedNotAfter) {
      this.issuedNotAfter = issuedNotAfter;
    }

    public Integer getIssuedPathLength() {
      return issuedPathLength;
    }

    public void setIssuedPathLength(Integer issuedPathLength) {
      this.issuedPathLength = issuedPathLength;
    }

    public List<String> getCertificateChain() {
      return certificateChain;
    }

    public void setCertificateChain(List<String> certificateChain) {
      this.certificateChain = certificateChain;
    }

    public CaConfigurationRequest getConfig() {
      return config;
    }

    public void setConfig(CaConfigurationRequest config) {
      this.config = config;
    }

    public boolean isAcceptUnknownRevocation() {
      return acceptUnknownRevocation;
    }

    public void setAcceptUnknownRevocation(boolean acceptUnknownRevocation) {
      this.acceptUnknownRevocation = acceptUnknownRevocation;
    }
  }

  public static final class Operation implements Json.Data {
    private final String operationId;
    private final long ownerId;
    private final String purpose;
    private final Status status;
    private final long version;
    private final Data data;

    public Operation(String operationId, long ownerId, String purpose,
                     Status status, long version, Data data) {
      this.operationId = operationId;
      this.ownerId = ownerId;
      this.purpose = purpose;
      this.status = status;
      this.version = version;
      this.data = data;
    }

    public String operationId() {
      return operationId;
    }

    public long ownerId() {
      return ownerId;
    }

    public String purpose() {
      return purpose;
    }

    public Status status() {
      return status;
    }

    public long version() {
      return version;
    }

    public Data data() {
      return data;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Operation)) {
        return false;
      }
      Operation other = (Operation) obj;
      return Objects.equals(operationId, other.operationId)
          && ownerId == other.ownerId
          && Objects.equals(purpose, other.purpose)
          && Objects.equals(status, other.status)
          && version == other.version
          && Objects.equals(data, other.data);
    }

    @Override
    public int hashCode() {
      return Objects.hash(operationId, ownerId, purpose, status, version, data);
    }

    @Override
    public String toString() {
      return "Operation[operationId=" + operationId
          + ", ownerId=" + ownerId
          + ", purpose=" + purpose
          + ", status=" + status
          + ", version=" + version
          + ", data=" + data
          + "]";
    }
  }

  private final Jdbc jdbc;

  public CaEnrollmentRepository(Jdbc jdbc) {
    this.jdbc = jdbc;
  }

  private Operation row(ResultSet r, int n) throws SQLException {
    try {
      return new Operation(
          r.getString("operation_id"), r.getLong("owner_id"), r.getString("purpose"),
          Status.valueOf(r.getString("status")), r.getLong("version"),
          Json.read(r.getString("public_json"), Data.class));
    } catch (Exception ex) {
      throw new SQLException("Invalid enrollment metadata", ex);
    }
  }

  private String encode(Data data) {
    try {
      return Json.write(data);
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid enrollment metadata", ex);
    }
  }

  public Operation get(String id) {
    UUID.fromString(id);
    var results = jdbc.query("SELECT * FROM web_ca_enrollment WHERE operation_id=?", this::row, id);
    if (results.isEmpty()) {
      throw new ApiException(404, "Resource not found");
    }
    return results.get(0);
  }

  public Operation idempotent(long owner, String key, String hash) {
    var rows =
        jdbc.query(
            "SELECT * FROM web_ca_enrollment WHERE owner_id=? AND idempotency_key=?",
            this::row, owner, key);
    if (rows.isEmpty()) {
      return null;
    }
    String actual =
        jdbc.queryForObject(
            "SELECT request_hash FROM web_ca_enrollment WHERE operation_id=?",
            String.class, rows.get(0).operationId());
    if (!hash.equals(actual)) {
      throw conflict();
    }
    return rows.get(0);
  }

  public List<Operation> list(long owner, boolean all) {
    return all
        ? jdbc.query(jdbc.limit(
            "SELECT * FROM web_ca_enrollment ORDER BY created_at DESC", 100), this::row)
        : jdbc.query(jdbc.limit(
            "SELECT * FROM web_ca_enrollment WHERE owner_id=? ORDER BY created_at DESC", 100),
            this::row, owner);
  }

  public Operation create(
      String id, long owner, String key, String hash, String purpose, Status status, Data data) {
    jdbc.update(
        "INSERT INTO"
            + " web_ca_enrollment(operation_id,owner_id,idempotency_key,request_hash,"
            + "purpose,status,public_json)"
            + " VALUES (?,?,?,?,?,?,?)",
        id, owner, key, hash, purpose, status.name(), encode(data));
    return get(id);
  }

  public long pendingForParent(String fingerprint) {
    // The parent is read from the JSON metadata in Java: JSON functions are not portable.
    return jdbc.query(
            "SELECT * FROM web_ca_enrollment WHERE status NOT IN ('REGISTERED','CANCELLED')",
            this::row)
        .stream()
        .filter(op -> fingerprint.equals(op.data().getParentFingerprint()))
        .count();
  }

  public Operation move(Operation from, Status next, Data data) {
    if (jdbc.update(
            "UPDATE web_ca_enrollment SET"
                + " status=?,version=version+1,public_json=?,updated_at=? WHERE"
                + " operation_id=? AND version=? AND status=?",
            next.name(), encode(data), Instant.now(), from.operationId(), from.version(),
            from.status().name())
        != 1) {
      throw conflict();
    }
    return get(from.operationId());
  }

  public static ApiException conflict() {
    return new ApiException(
        409, "Enrollment state changed; reload the operation before continuing");
  }
}
