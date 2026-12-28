// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.RequestContext;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;
import org.xipki.mgmt.web.dto.CaEnrollmentDtos.Prepare;
import org.xipki.mgmt.web.dto.CreateRootCaRequest;
import org.xipki.mgmt.web.dto.ImportCaRequest;
import org.xipki.mgmt.web.dto.KeyCertDownloadRequest;
import org.xipki.mgmt.web.dto.NameTypeConfDto;
import org.xipki.mgmt.web.dto.QuickStartRequest;
import org.xipki.mgmt.web.dto.RepublishRequest;
import org.xipki.mgmt.web.security.CaFieldPermissions;
import org.xipki.pkix.cert.CrlReason;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import static org.xipki.mgmt.web.core.Routes.Request.strip;

/**
 * Explicit target allowlist; never captures CSRs, passwords, subjects or private keys.
 *
 * @author palos.chen@trustasia.com
 */
public final class AuditTargetCapture {
  private static final String ATTRIBUTE = AuditTargetCapture.class.getName();
  private final AuditService audit;

  public AuditTargetCapture(AuditService audit) {
    this.audit = audit;
  }

  @SuppressWarnings("unchecked")
  static Map<String, String> identifiers(HttpServletRequest req) {
    Object v = req.getAttribute(ATTRIBUTE);
    return v instanceof Map<?, ?> ? (Map<String, String>) v : Map.of();
  }

  public static void identify(HttpServletRequest req, String key, String value) {
    if (value == null) {
      return;
    }
    var values = new TreeMap<>(identifiers(req));
    values.put(key, value);
    req.setAttribute(ATTRIBUTE, values);
  }

  public void captureParameters(HttpServletRequest request) {
    if (!RequestContext.path(request).startsWith("/api/cert")
        && !RequestContext.path(request).startsWith("/api/crl")) {
      return;
    }
    for (String key : Set.of("ca", "profile")) {
      identify(request, key, strip(request.getParameter(key)));
    }
    if (!Set.of("GET", "HEAD", "OPTIONS").contains(request.getMethod())
        && !identifiers(request).isEmpty()) {
      recordIntent(request);
    }
  }

  public Object captureBody(HttpServletRequest req, Object body) {
    if (body instanceof Prepare) {
      Prepare e = (Prepare) body;
      captureEnrollment(req, null, e.getPurpose(), e.getParentCa(), e.getProfile(), e.getName());
      return body;
    }
    if (body instanceof CaConfigurationRequest) {
      CaConfigurationRequest config = (CaConfigurationRequest) body;
      req.setAttribute("web.permissionCodes", CaFieldPermissions.actions(config));
    } else if (body instanceof NameTypeConfDto) {
      NameTypeConfDto e = (NameTypeConfDto) body;
      identify(req, "name", e.requestName());
    } else if (body instanceof CreateRootCaRequest) {
      CreateRootCaRequest e = (CreateRootCaRequest) body;
      identify(req, "name", strip(e.getName()));
      identify(req, "profile", strip(e.getProfile()));
    } else if (body instanceof QuickStartRequest) {
      QuickStartRequest e = (QuickStartRequest) body;
      identify(req, "name", strip(e.getCaName()));
    } else if (body instanceof ImportCaRequest) {
      ImportCaRequest e = (ImportCaRequest) body;
      identify(req, "name", strip(e.name()));
    } else if (body instanceof KeyCertDownloadRequest) {
      KeyCertDownloadRequest e = (KeyCertDownloadRequest) body;
      identify(req, "ca", strip(e.getCa()));
      identify(req, "profile", strip(e.getProfile()));
    } else if (body instanceof RepublishRequest) {
      RepublishRequest e = (RepublishRequest) body;
      identify(req, "caName", strip(e.getCaName()));
    } else if (body instanceof Map<?, ?>) {
      Map<?, ?> values = (Map<?, ?>) body;
      if (RequestContext.path(req).matches("/api/cert/[^/]+/[^/]+/revoke")) {
        try {
          var reason = CrlReason.forNameOrText(
              values.get("reason") instanceof String
                  ? ((String) values.get("reason")).strip() : "unspecified");
          req.setAttribute(
              "web.permissionCodes",
              Set.of(reason == CrlReason.CERTIFICATE_HOLD ? "CERT_SUSPEND" : "CERT_REVOKE"));
        } catch (IllegalArgumentException ignored) {
        }
      } else if (RequestContext.path(req).equals("/api/ca/aliases")) {
        for (String field : List.of("alias", "caName")) {
          if (values.get(field) instanceof String) {
            String value = (String) values.get(field);
            identify(req, field, value.strip());
          }
        }
      } else if (RequestContext.path(req).equals("/api/dbschema")
          && values.get("name") instanceof String) {
        identify(req, "name", strip((String) values.get("name")));
      }
    }
    if (!Set.of("GET", "HEAD", "OPTIONS").contains(req.getMethod())
        && (!identifiers(req).isEmpty() || req.getAttribute("web.permissionCodes") != null)) {
      recordIntent(req);
    }
    return body;
  }

  public void captureEnrollment(
      HttpServletRequest req, String id, String purpose, String ca, String profile, String name) {
    identify(req, "operation", id);
    identify(req, "ca", strip(ca));
    identify(req, "profile", strip(profile));
    identify(req, "name", strip(name));
    var permissions = new TreeSet<String>();
    if ("REGISTER_CA".equals(strip(purpose))) {
      permissions.add("CA_IMPORT");
    }
    if (ca != null) {
      permissions.add("CA_ISSUE_SUBCA");
    }
    req.setAttribute("web.permissionCodes", permissions);
    recordIntent(req);
  }

  private void recordIntent(HttpServletRequest request) {
    try {
      audit.record(
          AuditFilter.event(request, AuditFilter.actor(), "ATTEMPT", null, System.nanoTime()));
    } catch (RuntimeException ex) {
      throw new ApiException(503, "Audit storage temporarily unavailable", ex);
    }
  }
}
