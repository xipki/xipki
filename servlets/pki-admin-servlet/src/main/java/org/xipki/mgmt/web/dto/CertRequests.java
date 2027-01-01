// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.service.CertificateMaterial;

import java.time.Instant;
import java.util.Objects;

/**
 * Certificate list and enrollment requests.
 *
 * @author palos.chen@trustasia.com
 */
public final class CertRequests {
  private CertRequests() {}

  public static final class Inspection implements Json.Data {
    private final String certificate;

    public Inspection(String certificate) {
      this.certificate = certificate;
    }

    public String certificate() {
      return certificate;
    }
  }

  public static final class EnrollmentTarget implements Json.Data {
    private final String ca;
    private final String profile;

    public EnrollmentTarget(String ca, String profile) {
      ca = CertificateMaterial.required(ca).strip();
      profile = CertificateMaterial.required(profile).strip();
      this.ca = ca;
      this.profile = profile;
    }

    public String ca() {
      return ca;
    }

    public String profile() {
      return profile;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof EnrollmentTarget)) {
        return false;
      }
      EnrollmentTarget other = (EnrollmentTarget) obj;
      return Objects.equals(ca, other.ca) && Objects.equals(profile, other.profile);
    }

    @Override
    public int hashCode() {
      return Objects.hash(ca, profile);
    }

    @Override
    public String toString() {
      return "EnrollmentTarget[ca=" + ca + ", profile=" + profile + "]";
    }
  }

  public static final class RequestedValidity implements Json.Data {
    private final String notBefore;
    private final String notAfter;

    public RequestedValidity(String notBefore, String notAfter) {
      this.notBefore = notBefore;
      this.notAfter = notAfter;
    }

    public String notBefore() {
      return notBefore;
    }

    public String notAfter() {
      return notAfter;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof RequestedValidity)) {
        return false;
      }
      RequestedValidity other = (RequestedValidity) obj;
      return Objects.equals(notBefore, other.notBefore) && Objects.equals(notAfter, other.notAfter);
    }

    @Override
    public int hashCode() {
      return Objects.hash(notBefore, notAfter);
    }

    @Override
    public String toString() {
      return "RequestedValidity[notBefore=" + notBefore + ", notAfter=" + notAfter + "]";
    }
  }

  public static final class ListOptions implements Json.Data {
    private final String orderBy;
    private final int limit;
    private final boolean paged;
    private final String cursor;

    public ListOptions(String orderBy, int limit, boolean paged, String cursor) {
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("Invalid query limit");
      }
      this.orderBy = orderBy;
      this.limit = limit;
      this.paged = paged;
      this.cursor = cursor;
    }

    public String orderBy() {
      return orderBy;
    }

    public int limit() {
      return limit;
    }

    public boolean paged() {
      return paged;
    }

    public String cursor() {
      return cursor;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof ListOptions)) {
        return false;
      }
      ListOptions other = (ListOptions) obj;
      return Objects.equals(orderBy, other.orderBy)
          && limit == other.limit
          && paged == other.paged
          && Objects.equals(cursor, other.cursor);
    }

    @Override
    public int hashCode() {
      return Objects.hash(orderBy, limit, paged, cursor);
    }

    @Override
    public String toString() {
      return "ListOptions[orderBy=" + orderBy
          + ", limit=" + limit
          + ", paged=" + paged
          + ", cursor=" + cursor
          + "]";
    }
  }

  public static final class CertListQuery {
    private final String ca;
    private final String subject;
    private final Instant validFrom;
    private final Instant validTo;
    private final CertListOrderBy order;
    private final int limit;
    private final boolean paged;
    private final String cursor;

    public CertListQuery(
        String ca, String subjectDn, String validFrom, String validTo, ListOptions options) {
      this.ca = CertificateMaterial.required(ca).strip();
      // A subject pattern, parsed in the certificate format of the CA (X.509 or C509).
      this.subject = subjectDn == null || subjectDn.isBlank() ? null : subjectDn.strip();
      this.validFrom = CertificateMaterial.time(validFrom);
      this.validTo = CertificateMaterial.time(validTo);
      CertificateMaterial.range(this.validFrom, this.validTo);
      String orderBy = options.orderBy();
      this.order = orderBy == null ? null : CertListOrderBy.forValue(orderBy.strip());
      if (order == null) {
        throw new IllegalArgumentException("Invalid query order");
      }
      this.limit = options.limit();
      this.paged = options.paged();
      this.cursor = options.cursor();
    }

    public String ca() {
      return ca;
    }

    public String subject() {
      return subject;
    }

    public Instant validFrom() {
      return validFrom;
    }

    public Instant validTo() {
      return validTo;
    }

    public CertListOrderBy order() {
      return order;
    }

    public int limit() {
      return limit;
    }

    public boolean paged() {
      return paged;
    }

    public String cursor() {
      return cursor;
    }

  }
}
