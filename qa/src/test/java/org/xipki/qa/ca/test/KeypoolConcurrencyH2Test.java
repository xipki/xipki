// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.server.kpgen.KeypoolKeypairGenerator;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Hex;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.qa.ca.FillKeypool;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Several threads take keys from the same {@link KeypoolKeypairGenerator}, as the requests to
 * the CA do.
 *
 * @author Lijun Liao (xipki)
 */
public class KeypoolConcurrencyH2Test {

  private static final String PASSWORD = "keypool-password";

  // the database is read by one thread at a time for each key type: with several key types the
  // keys are also decrypted at the same time
  private static final List<KeySpec> KEYSPECS =
      List.of(KeySpec.P256, KeySpec.P384, KeySpec.P521, KeySpec.ED25519);

  // for each key type
  private static final int NUM_KEYS = 200;

  private static final int NUM_THREADS = 8;

  @Test
  public void keysAreTakenByManyThreads() throws Exception {
    try (CaH2TestEnv env = new CaH2TestEnv(CertFormat.X509, "keypool")) {
      Path dbConf = env.extraDbConf("keypool");
      FillKeypool fill = new FillKeypool(new DataSourceFactory(), dbConf.toString());
      try {
        fill.execute(NUM_KEYS, "AES128/GCM", PASSWORD.toCharArray(), KEYSPECS);
      } finally {
        fill.close();
      }

      ConfigurableProperties props = new ConfigurableProperties();
      try (InputStream in = Files.newInputStream(dbConf)) {
        props.load(in);
      }

      ExecutorService executor = Executors.newFixedThreadPool(NUM_THREADS);
      try (DataSourceWrapper datasource =
               new DataSourceFactory().createDataSource("keypool-test", props);
           KeypoolKeypairGenerator generator = new KeypoolKeypairGenerator()) {
        generator.setDatasources(name -> datasource);
        generator.initialize("datasource=keypool,password=" + PASSWORD);

        List<Future<byte[]>> futures = new ArrayList<>();
        for (int i = 0; i < NUM_KEYS; i++) {
          for (KeySpec keyspec : KEYSPECS) {
            futures.add(executor.submit(() ->
                generator.generateKeypair(keyspec, CertFormat.X509).getPublic().getEncoded()));
          }
        }

        Set<String> publicKeys = new HashSet<>();
        for (Future<byte[]> future : futures) {
          publicKeys.add(Hex.encode(future.get()));
        }
        Assert.assertEquals("different keys", futures.size(), publicKeys.size());
      } finally {
        executor.shutdownNow();
      }
    }
  }

}
