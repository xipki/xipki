// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.IdentityRequests;
import org.xipki.mgmt.web.dto.RoleRequests;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class IdentitySecurityTest {

  @Test
  void accountRequestsStripIdentifiersAndPreserveDisplayNamesAndFingerprints() {
    var user = Json.read("{\"username\":\" Alice \",\"displayName\":\" Alice Smith \"}\n",
        IdentityRequests.Create.class);
    assertEquals("Alice", user.username());
    assertEquals(" Alice Smith ", user.displayName());

    var binding = Json.read(
        "{\"role\":\" ISSUER \",\"scope\":\" NAMED_CA \",\"caName\":\" Ca1 \",\n"
        + " \"caFingerprint\":\" abc \",\"profiles\":[\" TLS \",\"bad name\"]}\n",
            IdentityRequests.Binding.class);
    assertEquals("ISSUER", binding.role());
    assertEquals("NAMED_CA", binding.scope());
    assertEquals("Ca1", binding.caName());
    assertEquals(" abc ", binding.caFingerprint());
    assertEquals(List.of("TLS", "bad name"), binding.profiles());
    assertNull(Json.read("{}", IdentityRequests.Binding.class).profiles());
  }

  @Test
  void roleRequestsStripCodesAndRetainDuplicatePermissionsForValidation() {
    var role = Json.read(
        "{\"name\":\" Reader \",\"scope\":\" CA \",\"displayName\":\" My reader \",\n"
        + " \"description\":\" Summary \",\"permissions\":[\" CA_READ \"]}\n",
            RoleRequests.Create.class);
    assertEquals("Reader", role.name());
    assertEquals("CA", role.scope());
    assertEquals(" My reader ", role.displayName());
    assertEquals(" Summary ", role.description());
    assertEquals(List.of("CA_READ"), role.permissions());

    var update = Json.read("{\"permissions\":[\" CA_READ\",\"CA_READ \"]}\n",

        RoleRequests.Update.class);
    assertEquals(List.of("CA_READ", "CA_READ"), update.permissions());
    assertNull(Json.read("{}", RoleRequests.Update.class).permissions());
  }

  @Test
  void forcedPasswordChangeRestrictsEvenSuperAdministratorsToRecoveryRoutes() {
    var role =
        new RoleDefinition(
            "SUPER_ADMIN", "Super", "", "PLATFORM",
            true, true, false, 1, PermissionCatalog.codes());
    var principal =
        new WebPrincipal(
            1, "admin", "hash",
            true, null, 1, true,
            List.of(
                new RoleBinding("SUPER_ADMIN", "PLATFORM", null, null, false, List.of(), role)));
    for (var rule : ManagementApiPolicy.rules()) {
      var request =
          (HttpServletRequest)
              Proxy.newProxyInstance(
                  getClass().getClassLoader(), new Class<?>[] {HttpServletRequest.class},
                  (p, m, args) -> {
                      switch (m.getName()) {
                        case "getMethod":
                          return rule.method();
                        case "getContextPath":
                          return "";
                        case "getRequestURI":
                          return rule.path();
                        default:
                          return null;
                      }
                  });
      boolean expected =
          rule.path().startsWith("/health/")
              || Set.of("/api/auth/me", "/api/auth/csrf", "/api/auth/password", "/api/auth/logout")
                  .contains(rule.path());
      assertEquals(
          expected, ManagementApiPolicy.authorized(request, principal),
          rule.method() + " " + rule.path());
    }
  }

  @Test
  void scopedAuthorityNeverGrantsAnotherCaOrProfile() {
    var role =
        new RoleDefinition(
            "ISSUER", "Issuer", "", "CA", false, true, false, 1, Set.of("CA_READ", "CERT_ISSUE"));
    var binding = new RoleBinding("ISSUER", "NAMED_CA", "ca1", "abc", false, List.of("tls"), role);
    assertTrue(binding.allows("CERT_ISSUE", "ca1", "abc", "tls"));
    assertFalse(binding.allows("CERT_ISSUE", "ca1", "other", "tls"));
    assertFalse(binding.allows("CERT_ISSUE", "ca2", "abc", "tls"));
    assertFalse(binding.allows("CERT_ISSUE", "ca1", "abc", "other"));
  }

  @Test
  void disabledRoleDoesNotContributeAuthorities() {
    var role =
        new RoleDefinition("READER", "Reader", "", "CA", false, false, false, 1, Set.of("CA_READ"));
    var principal =
        new WebPrincipal(
            1, "alice", "hash",
            true, null, 1, false,
            List.of(new RoleBinding("READER", "ALL_CAS", null, null, false, List.of(), role)));
    assertTrue(principal.getAuthorities().isEmpty());
    assertFalse(principal.isSuperAdmin());
  }

  @Test
  void mostSpecificPolicyWinsAndUnknownPathsFailClosed() {
    assertEquals("/api/ca/aliases", ManagementApiPolicy.match("GET", "/api/ca/aliases").path());
    assertNull(ManagementApiPolicy.match("POST", "/api/unknown"));
    assertNull(ManagementApiPolicy.match("GET", "/api/ca/a/extra"));
  }

  @Test
  void onlyPasswordResetRequiresASecondPasswordCheck() {
    assertEquals(List.of("USER_PASSWORD_RESET"), PermissionCatalog.entries().stream()
        .filter(PermissionCatalog.Permission::recentAuthRequired)
        .map(PermissionCatalog.Permission::code).collect(Collectors.toList()));
  }

  @Test
  void idleExpiryHonorsTheTimeoutBoundary() {
    assertTrue(SessionManager.expired(1000, 1801000));
    assertFalse(SessionManager.expired(1000, 1800999));
  }

  @Test
  void storedSessionHashesAreNotBearerTokens() {
    String token = SessionManager.token();
    assertEquals(43, token.length());
    assertEquals(64, SessionManager.hash(token).length());
    assertNotEquals(token, SessionManager.hash(token));
    assertNotEquals(token, SessionManager.token());
  }
}
