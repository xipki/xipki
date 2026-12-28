// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.core.AccessDeniedException;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;

import java.util.Set;
import java.util.TreeSet;

/**
 * Explicit submitted-field policy shared by CA PUT aliases and audit classification.
 *
 * @author palos.chen@trustasia.com
 */
public final class CaFieldPermissions {
  public static Set<String> actions(CaConfigurationRequest r) {
    if (r == null) {
      throw new IllegalArgumentException("Configuration required");
    }
    var actions = new TreeSet<String>();
    if (r.getStatus() != null) {
      actions.add("CA_STATUS_UPDATE");
    }
    if (Boolean.TRUE.equals(r.getAcceptUnknownRevocation())) {
      actions.add("CA_STATUS_UPDATE");
    }
    if (r.getKey() != null
        || r.getSignerType() != null
        || r.getSignerConf() != null
        || Boolean.TRUE.equals(r.getReplaceSigner())) {
      actions.add("CA_KEY_REPLACE");
    }
    if (r.getEncodedCert() != null
        || r.getEncodedCertchain() != null
        || Boolean.TRUE.equals(r.getReplaceCertificates())) {
      actions.add("CA_CERT_REPLACE");
    }
    if (r.getCrlSignerName() != null || r.getKeypairGenNames() != null
        || r.getSaveKeypair() != null) {
      actions.add("CA_CRYPTO_CONFIG_UPDATE");
    }
    if (r.getPermissions() != null) {
      actions.add("CA_ENGINE_PERMISSIONS_UPDATE");
    }
    if (r.getMaxValidity() != null
        || r.getValidityMode() != null
        || r.getCrlControl() != null
        || r.getCtlogControl() != null
        || r.getMtcControl() != null
        || r.getRevokeSuspendedControl() != null
        || r.getSaveCert() != null
        || r.getKeepExpiredCertDays() != null
        || r.getExpirationPeriod() != null
        || r.getExtraControl() != null
        || r.getCaUris() != null
        || r.getNumCrls() != null
        || r.getSerialNoLen() != null) {
      actions.add("CA_CONFIG_UPDATE");
    }
    return Set.copyOf(actions);
  }

  public static String authorize(AccessControl access, String name, CaConfigurationRequest request)
      throws CaMgmtException {
    var actions = actions(request);
    if (actions.isEmpty()) {
      throw new IllegalArgumentException("No configuration changes submitted");
    }
    // All authorization precedes material validation/preparation and any remote write.
    var identity = access.identity(name);
    for (String action : actions) {
      if (!access.allows(action, identity, null)) {
        throw new AccessDeniedException("Permission denied");
      }
      if (PermissionCatalog.get(action).recentAuthRequired()) {
        RecentAuthentication.require();
      }
    }
    if (Boolean.TRUE.equals(request.getReplaceSigner()) && request.getKey() == null) {
      throw new IllegalArgumentException("Signer replacement requires structured key material");
    }
    if (Boolean.TRUE.equals(request.getReplaceCertificates())
        && request.getEncodedCert() == null
        && request.getEncodedCertchain() == null) {
      throw new IllegalArgumentException("Certificate replacement requires certificate material");
    }
    if (Boolean.TRUE.equals(request.getAcceptUnknownRevocation())) {
      RecentAuthentication.require();
    }
    return identity.name();
  }

  private CaFieldPermissions() {}
}
