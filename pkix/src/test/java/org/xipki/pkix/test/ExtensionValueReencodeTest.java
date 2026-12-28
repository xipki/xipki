// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.util.CertUtil;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/**
 * {@link ExtensionVariant#value()} builds the value of a parsed X.509 extension from the parsed
 * object, without decoding it again. The encoding must be the same as in the certificate.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionValueReencodeTest {

  @Test
  public void parsedValuesHaveTheOriginalEncoding() throws Exception {
    List<Path> files = new ArrayList<>();
    for (String dir : new String[]{"/keycerts", "/ctlog-certs"}) {
      Path path = Paths.get(getClass().getResource(dir).toURI());
      try (Stream<Path> s = Files.list(path)) {
        s.filter(p -> p.toString().endsWith(".crt") || p.toString().endsWith(".pem"))
            .sorted().forEach(files::add);
      }
    }

    int compared = 0;
    List<String> failures = new ArrayList<>();
    for (Path file : files) {
      byte[] der = CertUtil.toRawEncoded(Files.readAllBytes(file));
      if (der.length == 0 || der[0] != 0x30) {
        // C509 certificate
        continue;
      }

      Extensions extns;
      try {
        extns = X509Certificate.fromEncoded(der).getTBSCertificate().getExtensions();
      } catch (Exception ex) {
        throw new Exception("could not parse " + file.getFileName(), ex);
      }
      if (extns == null) {
        continue;
      }

      for (Asn1Oid oid : extns.getExtensionIds()) {
        Extension extn = extns.getExtension(oid);
        if (extn.parsedValue() == null) {
          continue;
        }

        compared++;
        byte[] encoded = ExtensionVariant.ofX509(extn).value().getEncoded();
        if (!Arrays.equals(extn.extnValue(), encoded)) {
          failures.add(file.getFileName() + ": " + oid.getId());
        }
      }
    }

    Assert.assertTrue("no parsed extension compared", compared > 100);
    Assert.assertTrue("different encoding of " + failures, failures.isEmpty());
  }

}
