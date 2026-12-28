// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile;

import org.xipki.codec.util.Args;
import org.xipki.codec.util.AuthorityKeyIdentifierMode;
import org.xipki.codec.util.TripleState;
import org.xipki.pkix.cert.id.ExtensionID;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * Extension Values.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionValues {

  private AuthorityKeyIdentifierMode akiMode;

  private TripleState issuerAltNameMode;

  private final Map<ExtensionID, ExtensionValueBundle> extensions = new HashMap<>();

  public AuthorityKeyIdentifierMode akiMode() {
    return akiMode;
  }

  public void setAkiMode(AuthorityKeyIdentifierMode akiMode) {
    this.akiMode = akiMode;
  }

  public TripleState issuerAltNameMode() {
    return issuerAltNameMode;
  }

  public void setIssuerAltNameMode(TripleState issuerAltNameMode) {
    this.issuerAltNameMode = issuerAltNameMode;
  }

  public void addExtension(ExtensionID type, ExtensionValueBundle value)
      throws CertprofileException {
    Args.notNull(type, "type");
    Args.notNull(value, "value");

    if (extensions.containsKey(type)) {
      throw new CertprofileException("Extension " + type + " exists");
    }
    extensions.put(type, value);
  } // method addExtension

  public Set<ExtensionID> getExtensionTypes() {
    return Collections.unmodifiableSet(extensions.keySet());
  }

  public ExtensionValueBundle getExtensionValue(ExtensionID type) {
    return extensions.get(Args.notNull(type, "type"));
  }

  public ExtensionValueBundle removeExtensionValue(ExtensionID type) {
    return extensions.remove(Args.notNull(type, "type"));
  }

  public int size() {
    return extensions.size();
  }

}
