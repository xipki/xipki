// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.gateway.GatewayHttpFilter;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.StringReader;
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
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  /** The threads and the database connections of the ACME responders end with the filter. */
  @Test
  public void acmeRespondersAreClosed() throws Exception {
    Path basedir = Files.createTempDirectory("xipki-gateway-filter-test");
    Path etc = Files.createDirectories(basedir.resolve("etc"));
    writeAcmeConf(basedir, etc, "acme-gateway.json", "acme", "X509", "ca1",
        "1.2.840.10045.2.1");
    writeAcmeConf(basedir, etc, "c509-acme-gateway.json", "cacme", "C509", "ca2", "1");
    Files.writeString(etc.resolve("gateway.json"), "{"
        + "\"protocols\": {\"acme\": true, \"c509acme\": true},"
        + "\"pop\": {\"sigAlgos\": [\"ECDSA-SHA256\"]},"
        + "\"caServers\": ["
        + "{\"certFormat\": \"X509\", \"caNames\": [\"ca1\"],"
        + " \"sdkClient\": {\"serverUrl\": \"https://localhost/x/\", \"ssl\": {}}},"
        + "{\"certFormat\": \"C509\", \"caNames\": [\"ca2\"],"
        + " \"sdkClient\": {\"serverUrl\": \"https://localhost/c/\", \"ssl\": {}}}],"
        + "\"audit\": {\"type\": \"noop\"},"
        + "\"security\": {}}");

    Set<Thread> before = new HashSet<>(Thread.getAllStackTraces().keySet());
    GatewayHttpFilter filter = new GatewayHttpFilter(basedir.toString());
    List<Thread> threads = acmeThreads(before);
    List<String> names = names(threads);
    for (String name : new String[]{"challengeValidator", "certEnroller",
        "cborAcmeChallengeValidator"}) {
      Assert.assertTrue(name + " in " + names, names.contains(name));
    }

    filter.destroy();

    // the threads check every second whether they are stopped
    long deadline = System.currentTimeMillis() + 10_000;
    while (!acmeThreads(before).isEmpty() && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    Assert.assertEquals("running threads", List.of(), names(acmeThreads(before)));
  }

  /** The new threads of the ACME responders and of their connection pools (acme-db). */
  private static List<Thread> acmeThreads(Set<Thread> before) {
    List<Thread> ret = new ArrayList<>();
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      String name = t.getName();
      if (!before.contains(t) && (name.contains("hallengeValidator")
          || name.contains("ertEnroller") || name.equals("dataToDbWriter")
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

  private static void writeAcmeConf(Path basedir, Path etc, String fileName, String path,
                                    String certFormat, String ca, String keyType)
      throws Exception {
    String dbProps = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:filter_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 2\n"
        + "minimumIdle = 1\n";
    String dbConf = "etc/" + path + "-db.properties";
    Files.writeString(basedir.resolve(dbConf), dbProps);

    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(dbProps));
    try (DataSourceWrapper ds = new DataSourceFactory().createDataSource(path + "-init", props)) {
      ScriptRunner.runScript(ds, Paths.get(SQL_SCRIPT).toString(),
          basedir.resolve(path + "-init.log"), basedir.resolve(path + "-init.error.log"));
      if ("C509".equals(certFormat)) {
        try (java.sql.Connection conn = ds.getConnection();
             java.sql.Statement stmt = conn.createStatement()) {
          stmt.executeUpdate(
              "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')");
        }
      }
    }

    Files.writeString(etc.resolve(fileName), "{\"acme\": {"
        + "\"baseUrl\": \"https://acme.example.org/" + path + "/\","
        + "\"dbConf\": \"" + dbConf + "\", \"syncDbSeconds\": 1,"
        + "\"challengeTypes\": [\"dns-01\"], \"dnsResolvers\": [\"127.0.0.1\"],"
        + "\"caProfiles\": [{\"ca\": \"" + ca + "\", \"tlsProfile\": \"tls\","
        + " \"keyTypes\": [\"" + keyType + "\"]}]}}");
  }

}
