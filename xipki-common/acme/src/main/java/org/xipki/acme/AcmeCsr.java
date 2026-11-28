// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import java.util.List;

/**
 * The values of a CSR used by the ACME gateway.
 *
 * @author Lijun Liao (xipki)
 */
public final class AcmeCsr {

  private final byte[] encoded;

  private final String keyType;

  private final String commonName;

  private final List<String> subjectAltNames;

  private final byte[] encodedExtensions;

  private final byte[] encodedSubjectPublicKey;

  /**
   * Constructor.
   *
   * @param encoded the encoded CSR (DER for X.509, CBOR for C509).
   * @param keyType the type of the public key, in the form of
   *        {@link AcmeCertFormat#parseKeyTypes(List, String)}.
   * @param commonName the commonName of the subject, may be null.
   * @param subjectAltNames the names of the extension subjectAlternativeName in the given order:
   *        the value of a dNSName, null for any other name. Null if the extension is absent.
   * @param encodedExtensions the encoded requested extensions, may be null.
   * @param encodedSubjectPublicKey the encoded subject public key.
   */
  public AcmeCsr(byte[] encoded, String keyType, String commonName, List<String> subjectAltNames,
                 byte[] encodedExtensions, byte[] encodedSubjectPublicKey) {
    this.encoded = encoded;
    this.keyType = keyType;
    this.commonName = commonName;
    this.subjectAltNames = subjectAltNames;
    this.encodedExtensions = encodedExtensions;
    this.encodedSubjectPublicKey = encodedSubjectPublicKey;
  }

  public byte[] encoded() {
    return encoded;
  }

  public String keyType() {
    return keyType;
  }

  public String commonName() {
    return commonName;
  }

  /**
   * Returns the names of the extension subjectAlternativeName in the given order: the value of a
   * dNSName, null for any other name.
   *
   * @return the names, null if the extension is absent.
   */
  public List<String> subjectAltNames() {
    return subjectAltNames;
  }

  public byte[] encodedExtensions() {
    return encodedExtensions;
  }

  public byte[] encodedSubjectPublicKey() {
    return encodedSubjectPublicKey;
  }

}
