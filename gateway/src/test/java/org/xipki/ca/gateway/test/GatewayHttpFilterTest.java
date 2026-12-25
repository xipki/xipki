// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.gateway.GatewayHttpFilter;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.io.XipkiBaseDir;

import java.io.StringReader;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Tests the start and stop of {@link GatewayHttpFilter}.
 *
 * @author Lijun Liao (xipki)
 */
public class GatewayHttpFilterTest {

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/xipki-mgmt-cli/xipki/sql/h2/"
          + "acme-init.h2.sql";

  /** The NonceManager saves the nonces in the file .nonces of the working directory. */
  private static final Path NONCE_FILE = Paths.get(".nonces");

  /** The threads and the database connections of the ACME responder end with the filter. */
  @Test
  public void acmeResponderIsClosed() throws Exception {
    boolean nonceFileExisted = Files.exists(NONCE_FILE);
    Path basedir = Files.createTempDirectory("xipki-gateway-filter-test");
    Path etc = Files.createDirectories(basedir.resolve("etc"));
    writeAcmeConf(basedir, etc);
    Files.writeString(etc.resolve("gateway.json"), "{"
        + "\"protocols\": {\"acme\": true},"
        + "\"pop\": {\"sigAlgos\": [\"SHA256WITHECDSA\"]},"
        + "\"sdkClient\": {\"serverUrl\": \"https://localhost/x/\", \"ssl\": {}},"
        + "\"audit\": {\"type\": \"noop\"},"
        + "\"security\": {}}");

    String origBasedir = setBasedir(basedir.toString());
    try {
      Set<Thread> before = new HashSet<>(Thread.getAllStackTraces().keySet());
      GatewayHttpFilter filter = new GatewayHttpFilter();
      List<String> names = names(acmeThreads(before));
      for (String name : new String[]{"challengeValidator", "certEnroller"}) {
        Assert.assertTrue(name + " in " + names, names.contains(name));
      }

      filter.destroy();

      // the threads check every second whether they are stopped
      long deadline = System.currentTimeMillis() + 10_000;
      while (!acmeThreads(before).isEmpty() && System.currentTimeMillis() < deadline) {
        Thread.sleep(50);
      }
      Assert.assertEquals("running threads", List.of(), names(acmeThreads(before)));
    } finally {
      setBasedir(origBasedir);
      if (!nonceFileExisted) {
        Files.deleteIfExists(NONCE_FILE);
      }
    }
  }

  /** The new threads of the ACME responder and of its connection pool (acme-db). */
  private static List<Thread> acmeThreads(Set<Thread> before) {
    List<Thread> ret = new ArrayList<>();
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      String name = t.getName();
      if (!before.contains(t) && (name.equals("challengeValidator")
          || name.equals("certEnroller") || name.equals("dataToDbWriter")
          || name.contains("acme-db"))) {
        ret.add(t);
      }
    }
    return ret;
  }

  private static List<String> names(List<Thread> threads) {
    List<String> ret = new ArrayList<>();
    for (Thread t : threads) {
      ret.add(t.getName());
    }
    return ret;
  }

  private static void writeAcmeConf(Path basedir, Path etc) throws Exception {
    String dbProps = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:filter_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 2\n"
        + "minimumIdle = 1\n";
    Files.writeString(etc.resolve("acme-db.properties"), dbProps);

    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(dbProps));
    try (DataSourceWrapper ds = new DataSourceFactory().createDataSource("init", props)) {
      ScriptRunner.runScript(ds, Paths.get(SQL_SCRIPT).toAbsolutePath().toString(),
          basedir.resolve("init.log"), basedir.resolve("init.error.log"));
    }

    Files.writeString(etc.resolve("acme-gateway.json"), "{\"acme\": {"
        + "\"baseUrl\": \"https://acme.example.org/acme/\","
        + "\"dbConf\": \"etc/acme-db.properties\", \"syncDbSeconds\": 1,"
        + "\"nonceNumBytes\": 16, \"tokenNumBytes\": 16, \"cacheSize\": 1000,"
        + "\"challengeTypes\": [\"dns-01\"], \"dnsResolvers\": [\"127.0.0.1\"],"
        + "\"cleanupOrder\": {\"expiredCertDays\": 390, \"expiredOrderDays\": 390},"
        + "\"caProfiles\": [{\"ca\": \"ca1\", \"tlsProfile\": \"tls\","
        + " \"keyTypes\": [\"1.2.840.10045.2.1\"]}]}}");
  }

  /** Sets the base directory, returns the old one. */
  private static String setBasedir(String basedir) throws Exception {
    Field field = XipkiBaseDir.class.getDeclaredField("basedir");
    field.setAccessible(true);
    String old = (String) field.get(null);
    field.set(null, basedir);
    return old;
  }

}
