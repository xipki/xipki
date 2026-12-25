// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.security.auth;

import org.xipki.security.pkix.X509Cert;

import java.util.Locale;

/**
 * Requestor interface.
 *
 * @author Lijun Liao (xipki)
 */
public interface Requestor {

  enum Protocol {
    CMP,
    EST,
    REST,
    SCEP;

    static Protocol of(String str) {
      str = str.toUpperCase(Locale.ROOT);
      return valueOf(str);
    }
  }

  enum Permission {
    ENROLL_CERT,
    REENROLL_CERT,
    GEN_KEYPAIR,
    ENROLL_CROSS,
    UNSUSPEND_CERT,
    REVOKE_CERT;

    static Permission of(String str) {
      str = str.toUpperCase(Locale.ROOT).replace('-', '_');
      return valueOf(str);
    }

  }

  /**
   * Returns the name of this requestor. Will not be used internally for any
   * authentication. Only used for internal logging.
   * @return the name of this requestor.
   */
  String name();

  /**
   * Returns whether the requested certificate profile for given CA is allowed.
   * @param certprofile the certprofile name.
   * @param caName the CA name.
   * @return true if allowed, false otherwise.
   */
  boolean isCertprofilePermitted(String caName, String certprofile);

  /**
   * Returns whether the requestor may revoke and unsuspend the certificates of the given CA. The
   * permissions {@link Permission#REVOKE_CERT} and {@link Permission#UNSUSPEND_CERT} are checked
   * separately.
   * @param caName the CA name.
   * @return true if allowed, false otherwise.
   */
  boolean isRevokeCaPermitted(String caName);

  /**
   * Returns whether the requested permissions is allowed.
   * @param permission the permission.
   *
   * @return true if all requested permissions are allowed, false otherwise.
   */
  boolean isPermitted(Permission permission);

  /**
   * Password-based requestor interface. Used for EST, REST and SCEP gateway.
   */
  interface PasswordRequestor extends Requestor {

    boolean authenticate(char[] password);

    boolean authenticate(byte[] password);

  }

  /**
   * Simple password-based requestor interface, used for the CMP gateway.
   */
  interface SimplePasswordRequestor extends Requestor {

    byte[] keyId();

    char[] password();

  }

  /**
   * Certificate-based requestor interface.
   */

  interface CertRequestor extends Requestor {

    byte[] keyId();

    X509Cert cert();

  }

}
