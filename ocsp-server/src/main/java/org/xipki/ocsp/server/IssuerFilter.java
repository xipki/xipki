// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.CollectionUtil;

import java.util.HashSet;
import java.util.Set;

/**
 * Issuer Filter.
 *
 * @author Lijun Liao (xipki)
 */
public class IssuerFilter {

  private final Set<String> includeSha1Fps;

  private final Set<String> excludeSha1Fps;

  public IssuerFilter(Set<CertVariant> includes, Set<CertVariant> excludes) {
    if (CollectionUtil.isEmpty(includes)) {
      includeSha1Fps = null;
    } else {
      includeSha1Fps = new HashSet<>(includes.size());
      for (CertVariant include : includes) {
        includeSha1Fps.add(HashAlgo.SHA1.base64Hash(include.getEncoded()));
      }
    }

    if (CollectionUtil.isEmpty(excludes)) {
      excludeSha1Fps = null;
    } else {
      excludeSha1Fps = new HashSet<>(excludes.size());
      for (CertVariant exclude : excludes) {
        excludeSha1Fps.add(HashAlgo.SHA1.base64Hash(exclude.getEncoded()));
      }
    }
  }

  public boolean includeAll() {
    return includeSha1Fps == null && excludeSha1Fps == null;
  }

  public boolean includeIssuerWithSha1Fp(String sha1Fp) {
    Args.notBlank(sha1Fp, "sha1Fp");
    return (includeSha1Fps == null || includeSha1Fps.contains(sha1Fp)) &&
        (excludeSha1Fps == null || !excludeSha1Fps.contains(sha1Fp));
  }

}
