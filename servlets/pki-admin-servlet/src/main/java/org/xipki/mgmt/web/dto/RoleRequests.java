// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.core.Routes.Request;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * @author palos.chen@trustasia.com
 */
public final class RoleRequests {
  public static final class Create implements Json.Data {
    private final String name;
    private final String scope;
    private final String displayName;
    private final String description;
    private final List<String> permissions;
    private final Boolean confirmed;

    public Create(String name, String scope, String displayName, String description,
                  List<String> permissions, Boolean confirmed) {
      name = Request.strip(name);
      scope = Request.strip(scope);
      permissions = stripPermissions(permissions);
      this.name = name;
      this.scope = scope;
      this.displayName = displayName;
      this.description = description;
      this.permissions = permissions;
      this.confirmed = confirmed;
    }

    public String name() {
      return name;
    }

    public String scope() {
      return scope;
    }

    public String displayName() {
      return displayName;
    }

    public String description() {
      return description;
    }

    public List<String> permissions() {
      return permissions;
    }

    public Boolean confirmed() {
      return confirmed;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Create)) {
        return false;
      }
      Create other = (Create) obj;
      return Objects.equals(name, other.name)
          && Objects.equals(scope, other.scope)
          && Objects.equals(displayName, other.displayName)
          && Objects.equals(description, other.description)
          && Objects.equals(permissions, other.permissions)
          && Objects.equals(confirmed, other.confirmed);
    }

    @Override
    public int hashCode() {
      return Objects.hash(name, scope, displayName, description, permissions, confirmed);
    }

    @Override
    public String toString() {
      return "Create[name=" + name
          + ", scope=" + scope
          + ", displayName=" + displayName
          + ", description=" + description
          + ", permissions=" + permissions
          + ", confirmed=" + confirmed
          + "]";
    }
  }

  public static final class Update implements Json.Data {
    private final Long revision;
    private final Boolean enabled;
    private final String displayName;
    private final String description;
    private final List<String> permissions;
    private final Boolean confirmed;

    public Update(Long revision, Boolean enabled, String displayName, String description,
                  List<String> permissions, Boolean confirmed) {
      permissions = stripPermissions(permissions);
      this.revision = revision;
      this.enabled = enabled;
      this.displayName = displayName;
      this.description = description;
      this.permissions = permissions;
      this.confirmed = confirmed;
    }

    public Long revision() {
      return revision;
    }

    public Boolean enabled() {
      return enabled;
    }

    public String displayName() {
      return displayName;
    }

    public String description() {
      return description;
    }

    public List<String> permissions() {
      return permissions;
    }

    public Boolean confirmed() {
      return confirmed;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Update)) {
        return false;
      }
      Update other = (Update) obj;
      return Objects.equals(revision, other.revision)
          && Objects.equals(enabled, other.enabled)
          && Objects.equals(displayName, other.displayName)
          && Objects.equals(description, other.description)
          && Objects.equals(permissions, other.permissions)
          && Objects.equals(confirmed, other.confirmed);
    }

    @Override
    public int hashCode() {
      return Objects.hash(revision, enabled, displayName, description, permissions, confirmed);
    }

    @Override
    public String toString() {
      return "Update[revision=" + revision
          + ", enabled=" + enabled
          + ", displayName=" + displayName
          + ", description=" + description
          + ", permissions=" + permissions
          + ", confirmed=" + confirmed
          + "]";
    }
  }

  private static List<String> stripPermissions(List<String> permissions) {
    return permissions == null
        ? null : permissions.stream().map(Request::strip).collect(Collectors.toList());
  }

  private RoleRequests() {}
}
