// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.Main.LiteServlet;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Config;
import org.xipki.mgmt.web.security.EnrollmentKeyStore;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Map;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class StartupContractTest {

  @TempDir Path directory;

  @Test
  void distinguishesCaRejectionFromUncertainTransportOutcome() {
    assertEquals(400, LiteServlet.error(new CaMgmtException("rejected"), null).status());
    assertEquals(
        503, LiteServlet.error(new CaMgmtException(new IOException("unavailable")), null).status());
  }

  @Test
  void showsTheCaErrorMessageWithMaskedPasswords() {
    assertEquals(
        Map.of("error",
            "CA management request failed: could not load the key: password=**** wrong"),
        LiteServlet.error(
            new CaMgmtException("could not load the key: password=secret wrong"), null).body());
    assertEquals(
        Map.of("error", "CA management request failed"),
        LiteServlet.error(new CaMgmtException((String) null), null).body());
  }

  @Test
  void exposesValidatedSubjectErrorsButHidesUnexpectedArguments() {
    var cause = new IllegalArgumentException("sensitive profile detail");
    var failure = new ApiException(
        400, "CSR subject order does not match the certificate profile", cause);
    assertSame(cause, failure.getCause());
    var error = LiteServlet.error(failure, null);
    assertEquals(400, error.status());
    assertEquals(
        Map.of("error", "CSR subject order does not match the certificate profile"), error.body());
    assertEquals(
        Map.of("error", "Invalid request fields or format"),
        LiteServlet.error(new IllegalArgumentException("secret"), null).body());
  }

  @Test
  void logsUnexpectedFailureStackWithoutExposingExceptionMessages() {
    var cause = new IOException("secret-marker-cause");
    var failure = new IllegalStateException("secret-marker-outer", cause);
    cause.initCause(failure);
    failure.addSuppressed(new IllegalArgumentException("secret-marker-suppressed"));
    var output = new ByteArrayOutputStream();
    var handler = new StreamHandler(output, new SimpleFormatter());
    var logger = Logger.getLogger(Main.class.getName());
    logger.addHandler(handler);
    try {
      var response = LiteServlet.error(failure, null);
      assertEquals(500, response.status());
      assertEquals(Map.of("error", "Internal server error"), response.body());
    } finally {
      logger.removeHandler(handler);
      handler.close();
    }
    String log = output.toString();
    assertTrue(log.contains(IllegalStateException.class.getName()));
    assertTrue(log.contains(IOException.class.getName()));
    assertTrue(log.contains(IllegalArgumentException.class.getName()));
    assertTrue(log.contains(failure.getStackTrace()[0].toString()));
    assertTrue(log.contains(cause.getStackTrace()[0].toString()));
    assertFalse(log.contains("secret-marker-"));
  }

  @Test
  void acceptsSingleTerminalNewlineAndRejectsAmbiguousSecrets() throws Exception {
    Path file = directory.resolve("password");
    Files.writeString(file, "test password\r\n");
    assertEquals(
        "test password", Main.secret(new Config(Map.of("file", file.toString())), "value", "file"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            Main.secret(
                new Config(Map.of("file", file.toString(), "value", "x")), "value", "file"));
    Files.writeString(file, "one\ntwo\n");
    assertThrows(
        IllegalArgumentException.class,
        () -> Main.secret(new Config(Map.of("file", file.toString())), "value", "file"));
  }

  @Test
  void enrollmentKeyFailuresRetainTheFileErrorAndHideItFromHttp() {
    Path secret = directory.resolve("missing");
    var keys = new EnrollmentKeyStore(secret.toString(), directory.toString());
    String id = "a6c4e100-157c-4f48-bbd2-1622079fee38";
    var startup = assertThrows(IllegalStateException.class, keys::requireAvailable);
    var write = assertThrows(IllegalStateException.class, () -> keys.put(id, "value"));
    var read = assertThrows(IllegalStateException.class, () -> keys.get(id));
    for (var failure : new IllegalStateException[] {startup, write, read}) {
      assertInstanceOf(NoSuchFileException.class, failure.getCause());
      var response = LiteServlet.error(failure, null);
      assertEquals(500, response.status());
      assertEquals(Map.of("error", "Internal server error"), response.body());
    }
  }

  @Test
  void bundlesExistingFrontendAndEveryReferencedAsset() throws Exception {
    try (var index = Main.class.getResourceAsStream("/static/index.html")) {
      assertNotNull(index, "Build the existing frontend before packaging the lite backend");
      var matcher =
          Pattern.compile("(?:src|href)=\"\\.(/assets/[^\"]+)\"")
              .matcher(new String(index.readAllBytes(), StandardCharsets.UTF_8));
      int count = 0;
      while (matcher.find()) {
        assertNotNull(Main.class.getResource("/static" + matcher.group(1)));
        count++;
      }
      assertTrue(count > 0);
    }
  }

  @Test
  void multipartParserHasExplicitPartAndHeaderBudgets() throws Exception {
    var tomcat = TestContainer.server(0, directory, new LiteServlet(null, null, null));
    try {
      var connector = tomcat.getConnector();
      assertEquals("17", connector.getProperty("maxPartCount"));
      assertEquals("1024", connector.getProperty("maxPartHeaderSize"));
      assertEquals(256, connector.getProperty("maxConnections"));
    } finally {
      tomcat.destroy();
    }
  }

  @Test
  void settingsAreReadFromTheConfigurationFile(@TempDir Path basedir) throws Exception {
    Path file = basedir.resolve(Config.FILE);
    Files.createDirectories(file.getParent());
    Files.writeString(file, "{\n"
        + "  // comments are allowed, as in ca.json\n"
        + "  \"dbConf\":\"etc/pki-admin/database/pki-admin-db.properties\",\n"
        + "  \"sessionCookieSecure\":true,\n"
        + "  \"reverseProxyMode\":\"GENERAL\"\n"
        + "}\n");
    Config config = Config.load(basedir.toString());
    assertEquals(basedir.resolve("etc/pki-admin/database/pki-admin-db.properties").toString(),
        config.getPath("dbConf"));
    assertEquals("true", config.getProperty("sessionCookieSecure"));
    assertEquals("GENERAL", config.getProperty("reverseProxyMode"));
    assertNull(config.getProperty("caUrl"));
  }
}
