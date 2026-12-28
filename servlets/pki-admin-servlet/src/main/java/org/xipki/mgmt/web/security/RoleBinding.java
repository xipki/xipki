// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import org.xipki.mgmt.web.core.Json;

import java.io.Serializable;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * @author palos.chen@trustasia.com
 */
public final class RoleBinding implements Serializable, Json.Data {
  private static final long serialVersionUID = 1L;

  private final String role;
  private final String scope;
  private final String caName;
  private final String caFingerprint;
  private final boolean allProfiles;
  private final List<String> profiles;
  private final RoleDefinition definition;

  public RoleBinding(String role, String scope, String caName, String caFingerprint,
                     boolean allProfiles, List<String> profiles, RoleDefinition definition) {
    if (definition == null || !definition.name().equals(role) || definition.deleted()) {
      throw new IllegalArgumentException("Invalid role");
    }
    if (scope == null
        || !Set.of("PLATFORM", "NAMED_CA", "ALL_CAS").contains(scope)
        || "PLATFORM".equals(definition.scope()) != "PLATFORM".equals(scope)) {
      throw new IllegalArgumentException("Invalid role scope");
    }
    if ("NAMED_CA".equals(scope)) {
      if (caName == null || caName.isBlank() || caFingerprint == null || caFingerprint.isBlank()) {
        throw new IllegalArgumentException("Named CA requires identity");
      }
    } else if (caName != null || caFingerprint != null) {
      throw new IllegalArgumentException("Unexpected CA identity");
    }
    profiles = profiles == null ? List.of() : List.copyOf(profiles);
    if (profiles.size() > 200
        || profiles.stream().anyMatch(p -> p == null || !p.matches("[a-zA-Z0-9_.-]{1,128}"))) {
      throw new IllegalArgumentException("Invalid profiles");
    }
    if ("PLATFORM".equals(scope) && (allProfiles || !profiles.isEmpty())
        || allProfiles && !profiles.isEmpty()) {
      throw new IllegalArgumentException("Invalid profile scope");
    }
    this.role = role;
    this.scope = scope;
    this.caName = caName;
    this.caFingerprint = caFingerprint;
    this.allProfiles = allProfiles;
    this.profiles = profiles;
    this.definition = definition;
  }

  public String role() {
    return role;
  }

  public String scope() {
    return scope;
  }

  public String caName() {
    return caName;
  }

  public String caFingerprint() {
    return caFingerprint;
  }

  public boolean allProfiles() {
    return allProfiles;
  }

  public List<String> profiles() {
    return profiles;
  }

  public RoleDefinition definition() {
    return definition;
  }

  public boolean allows(String permission, String ca, String fingerprint, String profile) {
    if (!definition.active() || !definition.permissions().contains(permission)) {
      return false;
    }
    if ("SUPER_ADMIN".equals(role)) {
      return true;
    }
    if ("PLATFORM".equals(scope)) {
      return false;
    }
    if ("NAMED_CA".equals(scope)
        && (!Objects.equals(caName, ca) || !Objects.equals(caFingerprint, fingerprint))) {
      return false;
    }
    if (!PermissionCatalog.get(permission).scope().equals("CA")) {
      return false;
    }
    return !PermissionCatalog.ISSUANCE.contains(permission)
        || (profile != null && (allProfiles || profiles.contains(profile)));
  }

  /** Coarse UI/method authorities. These never replace allows() on an individual CA. */
  public Set<String> globalPermissions() {
    if (!definition.active()) {
      return Set.of();
    }
    var permissions = new TreeSet<>(definition.permissions());
    if (!"SUPER_ADMIN".equals(role)) {
      permissions.removeIf(p -> !PermissionCatalog.get(p).scope().equals(definition.scope()));
    }
    return Collections.unmodifiableSet(permissions);
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof RoleBinding)) {
      return false;
    }
    RoleBinding other = (RoleBinding) obj;
    return Objects.equals(role, other.role)
        && Objects.equals(scope, other.scope)
        && Objects.equals(caName, other.caName)
        && Objects.equals(caFingerprint, other.caFingerprint)
        && allProfiles == other.allProfiles
        && Objects.equals(profiles, other.profiles)
        && Objects.equals(definition, other.definition);
  }

  @Override
  public int hashCode() {
    return Objects.hash(role, scope, caName, caFingerprint, allProfiles, profiles, definition);
  }

  @Override
  public String toString() {
    return "RoleBinding[role=" + role
        + ", scope=" + scope
        + ", caName=" + caName
        + ", caFingerprint=" + caFingerprint
        + ", allProfiles=" + allProfiles
        + ", profiles=" + profiles
        + ", definition=" + definition
        + "]";
  }
}
