// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import org.xipki.mgmt.web.core.Json;

import java.io.Serializable;
import java.util.Objects;
import java.util.Set;

/**
 * @author palos.chen@trustasia.com
 */
public final class RoleDefinition implements Serializable, Json.Data {
  private static final long serialVersionUID = 1L;

  private final String name;
  private final String displayName;
  private final String description;
  private final String scope;
  private final boolean builtin;
  private final boolean enabled;
  private final boolean deleted;
  private final long revision;
  private final Set<String> permissions;

  public RoleDefinition(String name, String displayName, String description, String scope,
                        boolean builtin, boolean enabled, boolean deleted, long revision,
                        Set<String> permissions) {
    permissions = Set.copyOf(permissions);
    this.name = name;
    this.displayName = displayName;
    this.description = description;
    this.scope = scope;
    this.builtin = builtin;
    this.enabled = enabled;
    this.deleted = deleted;
    this.revision = revision;
    this.permissions = permissions;
  }

  public String name() {
    return name;
  }

  public String displayName() {
    return displayName;
  }

  public String description() {
    return description;
  }

  public String scope() {
    return scope;
  }

  public boolean builtin() {
    return builtin;
  }

  public boolean enabled() {
    return enabled;
  }

  public boolean deleted() {
    return deleted;
  }

  public long revision() {
    return revision;
  }

  public Set<String> permissions() {
    return permissions;
  }

  public boolean active() {
    return enabled && !deleted;
  }

  public boolean needsProfiles() {
    return permissions.stream().anyMatch(PermissionCatalog.ISSUANCE::contains);
  }

  public boolean privileged() {
    return "SUPER_ADMIN".equals(name)
        || permissions.stream().anyMatch(p -> PermissionCatalog.get(p).privileged());
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof RoleDefinition)) {
      return false;
    }
    RoleDefinition other = (RoleDefinition) obj;
    return Objects.equals(name, other.name)
        && Objects.equals(displayName, other.displayName)
        && Objects.equals(description, other.description)
        && Objects.equals(scope, other.scope)
        && builtin == other.builtin
        && enabled == other.enabled
        && deleted == other.deleted
        && revision == other.revision
        && Objects.equals(permissions, other.permissions);
  }

  @Override
  public int hashCode() {
    return Objects.hash(name, displayName, description, scope, builtin,
        enabled, deleted, revision, permissions);
  }

  @Override
  public String toString() {
    return "RoleDefinition[name=" + name
        + ", displayName=" + displayName
        + ", description=" + description
        + ", scope=" + scope
        + ", builtin=" + builtin
        + ", enabled=" + enabled
        + ", deleted=" + deleted
        + ", revision=" + revision
        + ", permissions=" + permissions
        + "]";
  }
}
