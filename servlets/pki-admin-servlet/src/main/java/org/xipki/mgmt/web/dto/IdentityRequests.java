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
public final class IdentityRequests {
  public static final class Create implements Json.Data {
    private final String username;
    private final String displayName;

    public Create(String username, String displayName) {
      username = Request.strip(username);
      this.username = username;
      this.displayName = displayName;
    }

    public String username() {
      return username;
    }

    public String displayName() {
      return displayName;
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
      return Objects.equals(username, other.username)
          && Objects.equals(displayName, other.displayName);
    }

    @Override
    public int hashCode() {
      return Objects.hash(username, displayName);
    }

    @Override
    public String toString() {
      return "Create[username=" + username + ", displayName=" + displayName + "]";
    }
  }

  public static final class Update implements Json.Data {
    private final String displayName;

    public Update(String displayName) {
      this.displayName = displayName;
    }

    public String displayName() {
      return displayName;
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
      return Objects.equals(displayName, other.displayName);
    }

    @Override
    public int hashCode() {
      return Objects.hash(displayName);
    }

    @Override
    public String toString() {
      return "Update[displayName=" + displayName + "]";
    }
  }

  public static final class Status implements Json.Data {
    private final Boolean enabled;

    public Status(Boolean enabled) {
      this.enabled = enabled;
    }

    public Boolean enabled() {
      return enabled;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Status)) {
        return false;
      }
      Status other = (Status) obj;
      return Objects.equals(enabled, other.enabled);
    }

    @Override
    public int hashCode() {
      return Objects.hash(enabled);
    }

    @Override
    public String toString() {
      return "Status[enabled=" + enabled + "]";
    }
  }

  public static final class Binding implements Json.Data {
    private final String role;
    private final String scope;
    private final String caName;
    private final String caFingerprint;
    private final Boolean allProfiles;
    private final List<String> profiles;

    public Binding(String role, String scope, String caName, String caFingerprint,
                   Boolean allProfiles, List<String> profiles) {
      role = Request.strip(role);
      scope = Request.strip(scope);
      caName = Request.strip(caName);
      profiles = profiles == null
          ? null : profiles.stream().map(Request::strip).collect(Collectors.toList());
      this.role = role;
      this.scope = scope;
      this.caName = caName;
      this.caFingerprint = caFingerprint;
      this.allProfiles = allProfiles;
      this.profiles = profiles;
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

    public Boolean allProfiles() {
      return allProfiles;
    }

    public List<String> profiles() {
      return profiles;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Binding)) {
        return false;
      }
      Binding other = (Binding) obj;
      return Objects.equals(role, other.role)
          && Objects.equals(scope, other.scope)
          && Objects.equals(caName, other.caName)
          && Objects.equals(caFingerprint, other.caFingerprint)
          && Objects.equals(allProfiles, other.allProfiles)
          && Objects.equals(profiles, other.profiles);
    }

    @Override
    public int hashCode() {
      return Objects.hash(role, scope, caName, caFingerprint, allProfiles, profiles);
    }

    @Override
    public String toString() {
      return "Binding[role=" + role
          + ", scope=" + scope
          + ", caName=" + caName
          + ", caFingerprint=" + caFingerprint
          + ", allProfiles=" + allProfiles
          + ", profiles=" + profiles
          + "]";
    }
  }

  public static final class Bindings implements Json.Data {
    private final List<Binding> bindings;

    public Bindings(List<Binding> bindings) {
      this.bindings = bindings;
    }

    public List<Binding> bindings() {
      return bindings;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Bindings)) {
        return false;
      }
      Bindings other = (Bindings) obj;
      return Objects.equals(bindings, other.bindings);
    }

    @Override
    public int hashCode() {
      return Objects.hash(bindings);
    }

    @Override
    public String toString() {
      return "Bindings[bindings=" + bindings + "]";
    }
  }

  public static class Password extends StrictRequest {
    private String currentPassword;
    private String newPassword;

    public String getCurrentPassword() {
      return currentPassword;
    }

    public String getNewPassword() {
      return newPassword;
    }
  }

  public static class Reauth extends StrictRequest {
    private String password;

    public String getPassword() {
      return password;
    }
  }

  private IdentityRequests() {}
}
