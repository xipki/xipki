// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.keycerts.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.util.IoUtil;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * @author Lijun Liao (xipki)
 */
public class CollectedPkcs12KeyStoreTest {

  @Test
  public void pkcs12LoadTest() throws Exception {
    List<Path> paths = CollectedCertTest.listFiles("/keycerts", "p12");
    Assert.assertFalse("no PKCS#12 files", paths.isEmpty());

    // in parallel: the key derivation with many iterations takes most of the time. Only half of
    // the processors, other modules may be built at the same time.
    ExecutorService executor = Executors.newFixedThreadPool(
        Math.max(1, Runtime.getRuntime().availableProcessors() / 2));
    try {
      Map<Path, Future<?>> futures = new LinkedHashMap<>();
      for (Path path : paths) {
        futures.put(path, executor.submit(() -> {
          load(path);
          return null;
        }));
      }

      for (Map.Entry<Path, Future<?>> entry : futures.entrySet()) {
        try {
          entry.getValue().get();
        } catch (ExecutionException e) {
          throw new Exception("error loading " + entry.getKey(), e.getCause());
        }
      }
    } finally {
      executor.shutdownNow();
    }
  }

  private static void load(Path path) throws Exception {
    Pkcs12KeyStore ks = Pkcs12KeyStore.fromEncoded(
        IoUtil.read(path.toFile()), "CHANGEIT".toCharArray());
    Set<String> aliases = ks.aliases();
    Assert.assertFalse("aliases", aliases.isEmpty());

    for (String alias : aliases) {
      if (ks.isKeyEntry(alias)) {
        List<X509Certificate> certs = ks.getX509CertificateChain(alias);
        Assert.assertNotNull("getCertificateChain", certs);
        // we do not have empty certs in the examples
        Assert.assertFalse("aliases", certs.isEmpty());
        for (X509Certificate cert : certs) {
          System.out.println(cert);
        }
      } else {
        X509Certificate cert = ks.getX509Certificate(alias);
        System.out.println(cert);
      }
    }
  }

}
