// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.mgmt.web.core.Json;

import java.util.Objects;
import java.util.Set;

/**
 * Public, non-secret capabilities needed before a profile can issue a CA certificate.
 *
 * @author palos.chen@trustasia.com
 */
public final class ProfileCapabilities implements Json.Data {
  private final CertLevel level;
  private final Integer pathLenConstraint;
  private final Set<String> keyAlgorithms;
  private final String diagnostic;

  public ProfileCapabilities(
      CertLevel level, Integer pathLenConstraint, Set<String> keyAlgorithms, String diagnostic) {
    this.level = level;
    this.pathLenConstraint = pathLenConstraint;
    this.keyAlgorithms = keyAlgorithms;
    this.diagnostic = diagnostic;
  }

  public CertLevel level() {
    return level;
  }

  public Integer pathLenConstraint() {
    return pathLenConstraint;
  }

  public Set<String> keyAlgorithms() {
    return keyAlgorithms;
  }

  public String diagnostic() {
    return diagnostic;
  }

  public enum CertLevel {
    ROOT_CA,
    SUB_CA,
    END_ENTITY,
    CROSS,
    UNKNOWN
  }

  public boolean supportsSubCa() {
    return level == CertLevel.SUB_CA;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof ProfileCapabilities)) {
      return false;
    }
    ProfileCapabilities other = (ProfileCapabilities) obj;
    return Objects.equals(level, other.level)
        && Objects.equals(pathLenConstraint, other.pathLenConstraint)
        && Objects.equals(keyAlgorithms, other.keyAlgorithms)
        && Objects.equals(diagnostic, other.diagnostic);
  }

  @Override
  public int hashCode() {
    return Objects.hash(level, pathLenConstraint, keyAlgorithms, diagnostic);
  }

  @Override
  public String toString() {
    return "ProfileCapabilities[level=" + level
        + ", pathLenConstraint=" + pathLenConstraint
        + ", keyAlgorithms=" + keyAlgorithms
        + ", diagnostic=" + diagnostic
        + "]";
  }
}
