// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import java.util.List;

/**
 * @author palos.chen@trustasia.com
 */
public final class IdentityRequests {
  public record Create(String username, String displayName) {}

  public record Update(String displayName) {}

  public record Status(Boolean enabled) {}

  public record Binding(String role, String scope, String caName, String caFingerprint,
      Boolean allProfiles, List<String> profiles) {}

  public record Bindings(List<Binding> bindings) {}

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
