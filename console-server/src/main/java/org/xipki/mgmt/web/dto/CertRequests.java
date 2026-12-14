// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.mgmt.web.service.CertificateMaterial;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.security.auth.x500.X500Principal;
import java.time.Instant;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Certificate list and enrollment requests.
 *
 * @author palos.chen@trustasia.com
 */
public final class CertRequests {
  private CertRequests() {}

  public record Inspection(String certificate) {}

  public record EnrollmentTarget(String ca, String profile) {
    public EnrollmentTarget {
      ca = CertificateMaterial.required(ca).strip();
      profile = CertificateMaterial.required(profile).strip();
    }
  }

  public record RequestedValidity(String notBefore, String notAfter) {}

  public record ListOptions(String orderBy, int limit, boolean paged, String cursor) {
    public ListOptions {
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("Invalid query limit");
      }
    }
  }

  public static final class CertListQuery {
    private final String ca;
    private final X500Principal subject;
    private final String subjectGlob;
    private final Instant validFrom;
    private final Instant validTo;
    private final CertListOrderBy order;
    private final int limit;
    private final boolean paged;
    private final String cursor;

    public CertListQuery(
        String ca, String subjectDn, String validFrom, String validTo, ListOptions options) {
      this.ca = CertificateMaterial.required(ca).strip();
      this.subject = subjectDn == null || subjectDn.isEmpty() ? null : new X500Principal(subjectDn);
      this.subjectGlob = subject == null ? null : subjectGlob(subject);
      if (subjectGlob != null && subjectGlob.indexOf('%') >= 0) {
        throw new IllegalArgumentException("Invalid subject pattern");
      }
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

    public X500Principal subject() {
      return subject;
    }

    public String subjectGlob() {
      return subjectGlob;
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

    private static String subjectGlob(X500Principal principal) {
      try {
        var name = new LdapName(principal.getName(X500Principal.RFC2253));
        return name.getRdns().reversed().stream()
            .map(Object::toString)
            .collect(Collectors.joining("*"))
            .toLowerCase(Locale.ROOT);
      } catch (InvalidNameException ex) {
        throw new IllegalArgumentException("Invalid subject pattern", ex);
      }
    }
  }
}
