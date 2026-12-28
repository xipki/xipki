// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import jakarta.servlet.http.HttpServletRequest;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.core.RequestContext;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Explicit entry-point allowlist; object/profile/field checks remain at the business boundary.
 *
 * @author palos.chen@trustasia.com
 */
public final class ManagementApiPolicy {
  public static final class Rule implements Json.Data {
    private final String method;
    private final String path;
    private final List<String> anyPermission;
    private final boolean publicEntry;
    private final boolean self;

    public Rule(String method, String path, List<String> anyPermission,
                boolean publicEntry, boolean self) {
      this.method = method;
      this.path = path;
      this.anyPermission = anyPermission;
      this.publicEntry = publicEntry;
      this.self = self;
    }

    public String method() {
      return method;
    }

    public String path() {
      return path;
    }

    public List<String> anyPermission() {
      return anyPermission;
    }

    public boolean publicEntry() {
      return publicEntry;
    }

    public boolean self() {
      return self;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Rule)) {
        return false;
      }
      Rule other = (Rule) obj;
      return Objects.equals(method, other.method)
          && Objects.equals(path, other.path)
          && Objects.equals(anyPermission, other.anyPermission)
          && publicEntry == other.publicEntry
          && self == other.self;
    }

    @Override
    public int hashCode() {
      return Objects.hash(method, path, anyPermission, publicEntry, self);
    }

    @Override
    public String toString() {
      return "Rule[method=" + method
          + ", path=" + path
          + ", anyPermission=" + anyPermission
          + ", publicEntry=" + publicEntry
          + ", self=" + self
          + "]";
    }
  }

  private static final List<Rule> RULES;

  static {
    var r = new ArrayList<Rule>();
    r.add(new Rule("POST", "/api/auth/login", List.of(), true, false));
    r.add(new Rule("POST", "/api/auth/certificate", List.of(), true, false));
    r.add(new Rule("GET", "/api/auth/methods", List.of(), true, false));
    r.add(new Rule("GET", "/api/auth/csrf", List.of(), true, false));
    r.add(new Rule("GET", "/health/live", List.of(), true, false));
    r.add(new Rule("GET", "/health/ready", List.of(), true, false));
    for (String path : List.of("password", "reauth", "logout")) {
      r.add(new Rule("POST", "/api/auth/" + path, List.of(), false, true));
    }
    r.add(new Rule("GET", "/api/auth/me", List.of(), false, true));
    // shown in the navigation of every signed-in user
    r.add(new Rule("GET", "/api/system/cert-format", List.of(), false, true));
    r.add(new Rule("PUT", "/api/auth/profile", List.of(), false, true));
    for (String resource : List.of("signer", "requestor", "publisher", "profile", "keypairgen")) {
      String prefix = resource.toUpperCase(Locale.ROOT);
      rule(r, "GET", "/api/" + resource, prefix + "_READ");
      rule(r, "GET", "/api/" + resource + "/{name}", prefix + "_READ");
      rule(r, "POST", "/api/" + resource, prefix + "_CREATE");
      rule(r, "PUT", "/api/" + resource + "/{name}", prefix + "_UPDATE");
      rule(r, "DELETE", "/api/" + resource + "/{name}", prefix + "_DELETE");
    }
    String declarations =
        "GET /api/audit AUDIT_READ\n"
            + "GET /api/audit/export AUDIT_EXPORT\n"
            + "GET /api/audit/context AUDIT_CONTEXT_READ\n"
            + "GET /api/dashboard CA_READ\n"
            + "GET /api/quick-start CA_CREATE_ROOT\n"
            + "POST /api/quick-start CA_CREATE_ROOT\n"
            + "GET /api/users USER_READ\n"
            + "GET /api/users/{id} USER_READ\n"
            + "POST /api/users USER_CREATE\n"
            + "PUT /api/users/{id} USER_UPDATE\n"
            + "POST /api/users/{id}/status USER_STATUS_UPDATE\n"
            + "POST /api/users/{id}/reset-password USER_PASSWORD_RESET\n"
            + "POST /api/users/{id}/sessions/revoke USER_SESSION_REVOKE\n"
            + "GET /api/access-options USER_ROLE_ASSIGN\n"
            + "PUT /api/users/{id}/role-bindings USER_ROLE_ASSIGN\n"
            + "GET /api/roles ROLE_READ\n"
            + "GET /api/permissions ROLE_READ\n"
            + "POST /api/roles ROLE_MANAGE\n"
            + "PUT /api/roles/{name} ROLE_MANAGE\n"
            + "DELETE /api/roles/{name} ROLE_MANAGE\n"
            + "GET /api/dbschema DBSCHEMA_READ\n"
            + "POST /api/dbschema DBSCHEMA_CREATE\n"
            + "PUT /api/dbschema/{name} DBSCHEMA_UPDATE\n"
            + "DELETE /api/dbschema/{name} DBSCHEMA_DELETE\n"
            + "GET /api/system/status SYSTEM_READ\n"
            + "POST /api/system/restart SYSTEM_RESTART\n"
            + "POST /api/system/unlock SYSTEM_UNLOCK\n"
            + "POST /api/system/notify-change SYSTEM_NOTIFY_CHANGE\n"
            + "GET /api/system/token-info TOKEN_READ\n"
            + "GET /api/system/export CONFIG_EXPORT\n"
            + "POST /api/system/import CONFIG_IMPORT\n"
            + "POST /api/system/republish CERT_REPUBLISH\n"
            + "GET /api/system/supported-types SIGNER_READ,SIGNER_CREATE,SIGNER_UPDATE,"
            + "PROFILE_READ,PROFILE_CREATE,PROFILE_UPDATE,PUBLISHER_READ,PUBLISHER_CREATE,"
            + "PUBLISHER_UPDATE\n"
            + "GET /api/ca CA_READ\n"
            + "GET /api/ca-enrollments CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "GET /api/ca-enrollments/options CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "POST /api/ca-enrollments CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "GET /api/ca-enrollments/{id} CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "GET /api/ca-enrollments/{id}/csr CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "POST /api/ca-enrollments/{id}/issue CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "POST /api/ca-enrollments/{id}/certificate CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "POST /api/ca-enrollments/{id}/register CA_IMPORT\n"
            + "POST /api/ca-enrollments/{id}/reconcile CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "POST /api/ca-enrollments/{id}/cancel CA_IMPORT,CA_ISSUE_SUBCA\n"
            + "GET /api/ca/{name} CA_READ\n"
            + "POST /api/ca CA_IMPORT\n"
            + "POST /api/ca/preflight CA_IMPORT\n"
            + "POST /api/ca/root CA_CREATE_ROOT\n"
            + "GET /api/ca/{name}/config CA_CONFIG_READ\n"
            + "PUT /api/ca/{name}/config CA_CONFIG_UPDATE,CA_STATUS_UPDATE,CA_KEY_REPLACE,"
            + "CA_CERT_REPLACE,CA_CRYPTO_CONFIG_UPDATE,CA_ENGINE_PERMISSIONS_UPDATE\n"
            + "GET /api/ca/{name}/certificates CA_READ\n"
            + "DELETE /api/ca/{name} CA_DELETE\n"
            + "GET /api/ca/{name}/delete-impact CA_DELETE\n"
            + "POST /api/ca/{name}/revoke CA_REVOKE\n"
            + "POST /api/ca/{name}/unrevoke CA_UNREVOKE\n"
            + "POST /api/ca/{name}/restart CA_RESTART\n"
            + "GET /api/ca/aliases CA_READ\n"
            + "POST /api/ca/aliases CA_ALIAS_CREATE\n"
            + "DELETE /api/ca/aliases/{alias} CA_ALIAS_DELETE\n"
            + "GET /api/ca-options CA_CREATE_ROOT,CA_IMPORT,CA_CONFIG_READ,"
            + "CA_CRYPTO_CONFIG_UPDATE\n"
            + "GET /api/ca/{name}/association-options CA_PROFILE_BIND,CA_PUBLISHER_BIND,"
            + "CA_REQUESTOR_BIND,CA_REQUESTOR_ACCESS_UPDATE\n"
            + "GET /api/ca/{name}/crypto-options CA_CRYPTO_CONFIG_UPDATE\n"
            + "GET /api/profile/ca/{ca} CA_READ\n"
            + "GET /api/profile/ca/{ca}/associations CA_PROFILE_READ\n"
            + "POST /api/profile/{name}/ca/{ca} CA_PROFILE_BIND\n"
            + "DELETE /api/profile/{name}/ca/{ca} CA_PROFILE_UNBIND\n"
            + "GET /api/publisher/ca/{ca} CA_PUBLISHER_READ\n"
            + "POST /api/publisher/{name}/ca/{ca} CA_PUBLISHER_BIND\n"
            + "DELETE /api/publisher/{name}/ca/{ca} CA_PUBLISHER_UNBIND\n"
            + "GET /api/requestor/ca/{ca} CA_REQUESTOR_READ\n"
            + "POST /api/requestor/{name}/ca/{ca} CA_REQUESTOR_BIND\n"
            + "PUT /api/requestor/{name}/ca/{ca} CA_REQUESTOR_ACCESS_UPDATE\n"
            + "DELETE /api/requestor/{name}/ca/{ca} CA_REQUESTOR_UNBIND\n"
            + "GET /api/cert CERT_READ\n"
            + "GET /api/cert/{ca}/{serial} CERT_READ\n"
            + "GET /api/cert/{ca}/{serial}/download CERT_READ\n"
            + "POST /api/cert/enroll CERT_ISSUE\n"
            + "POST /api/cert/enroll-cross CERT_CROSS\n"
            + "POST /api/cert/enroll-key CERT_KEYGEN\n"
            + "POST /api/cert/enroll-key/download CERT_KEYGEN\n"
            + "POST /api/cert/{ca}/{serial}/revoke CERT_REVOKE,CERT_SUSPEND\n"
            + "POST /api/cert/{ca}/{serial}/unsuspend CERT_UNSUSPEND\n"
            + "DELETE /api/cert/{ca}/{serial} CERT_DELETE\n"
            + "GET /api/crl/{ca}/current CRL_READ\n"
            + "GET /api/crl/{ca}/{number} CRL_READ\n"
            + "POST /api/crl/{ca}/generate CRL_GENERATE\n";
    for (String line : declarations.strip().split("\\R")) {
      String[] parts = line.strip().split(" ");
      rule(r, parts[0], parts[1], parts[2]);
    }
    RULES = List.copyOf(r);
  }

  private static void rule(List<Rule> rules, String method, String path, String permissions) {
    var codes = List.of(permissions.split(","));
    codes.forEach(PermissionCatalog::get);
    rules.add(new Rule(method, path, codes, false, false));
  }

  public static List<Rule> rules() {
    return RULES;
  }

  public static Rule match(String method, String path) {
    // Prefer the most specific route: /ca/aliases must not inherit /ca/{name} by declaration order.
    return RULES.stream()
        .filter(r -> r.method().equals(method) && matches(r.path(), path))
        .min(Comparator.comparingInt(r -> (int) r.path().chars().filter(c -> c == '{').count()))
        .orElse(null);
  }

  public static boolean authorized(HttpServletRequest request, WebPrincipal principal) {
    var rule = match(request.getMethod(), RequestContext.path(request));
    if (rule == null) {
      return false;
    }
    // The original version filter restricted every authenticated forced-change account,
    // including super administrators and already-authenticated calls to public API routes.
    if (principal != null
        && principal.passwordChangeRequired()
        && RequestContext.path(request).startsWith("/api/")
        && !Set.of("/api/auth/me", "/api/auth/csrf", "/api/auth/password", "/api/auth/logout")
            .contains(RequestContext.path(request))) {
      return false;
    }
    if (rule.publicEntry()) {
      return true;
    }
    if (principal == null || !principal.isEnabled()) {
      return false;
    }
    if (rule.self()) {
      return true;
    }
    for (String code : rule.anyPermission()) {
      boolean grant =
          principal.getAuthorities().stream()
              .anyMatch(a -> a.getAuthority().equals("PERM_" + code));
      if (grant && PermissionCatalog.get(code).scope().equals("PLATFORM")) {
        grant =
            principal.isSuperAdmin()
                || principal.bindings().stream()
                    .anyMatch(
                        b ->
                            b.scope().equals("PLATFORM")
                                && b.definition().active()
                                && b.definition().permissions().contains(code));
      }
      if (grant) {
        // Mixed/field-sensitive routes authorize each actual branch at the business boundary.
        if (rule.anyPermission().size() == 1
            && PermissionCatalog.get(code).recentAuthRequired()
            && (!request.getMethod().equals("GET") || code.equals("CONFIG_EXPORT"))) {
          RecentAuthentication.require();
        }
        return true;
      }
    }
    return false;
  }

  public static String permissionCodes(HttpServletRequest request) {
    Object captured = request.getAttribute("web.permissionCodes");
    if (captured instanceof Collection<?>) {
      Collection<?> values = (Collection<?>) captured;
      return String.join(",",
          values.stream().map(Object::toString).sorted().collect(Collectors.toList()));
    }
    var rule = match(request.getMethod(), RequestContext.path(request));
    if (rule == null || rule.anyPermission().size() != 1) {
      return "";
    }
    String code = rule.anyPermission().get(0);
    return code.equals("CA_REQUESTOR_BIND") ? "CA_REQUESTOR_ACCESS_UPDATE,CA_REQUESTOR_BIND" : code;
  }

  private static boolean matches(String pattern, String path) {
    String[] a = pattern.split("/", -1), b = path.split("/", -1);
    if (a.length != b.length) {
      return false;
    }
    for (int i = 0; i < a.length; i++) {
      if (a[i].startsWith("{") ? b[i].isEmpty() : !a[i].equals(b[i])) {
        return false;
      }
    }
    return true;
  }

  private ManagementApiPolicy() {}
}
