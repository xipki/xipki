// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import java.math.BigInteger;
import java.security.spec.InvalidKeySpecException;
import java.util.Map;

/**
 * The values of a certificate used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class AcmeCert {

  public abstract byte[] encodedIssuer();

  public abstract byte[] encodedSubject();

  public abstract String issuerText();

  public abstract String subjectText();

  public abstract BigInteger serialNumber();

  /**
   * Returns the end of the validity.
   *
   * @return seconds since January 1, 1970, 00:00:00 GMT.
   */
  public abstract long notAfter();

  /**
   * Whether the JSON web key is the public key of the certificate.
   *
   * @param jwk the JSON web key.
   * @return whether the keys match.
   * @throws InvalidKeySpecException if a key is invalid.
   */
  public abstract boolean matchKey(Map<String, String> jwk) throws InvalidKeySpecException;

}
