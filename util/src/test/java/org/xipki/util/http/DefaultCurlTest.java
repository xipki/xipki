// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.http;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.exception.GenerationException;
import org.xipki.util.conf.FileOrBinary;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The configuration of {@link DefaultCurl}: optional {@code hostConfs}, readable errors of an
 * invalid configuration, and the error of the initialization for every request (no request
 * without the configured TLS settings).
 *
 * @author Lijun Liao (xipki)
 */
public class DefaultCurlTest {

  /** Nothing listens on port 1: a request that passes the initialization fails to connect. */
  private static final String URL = "http://127.0.0.1:1/test";

  @Test
  public void testConfWithoutHostConfs() throws Exception {
    assertInitialized(curl("{}"));
  }

  @Test
  public void testConfWithEmptyHostConfs() throws Exception {
    assertInitialized(curl("{\"hostConfs\": []}"));
  }

  @Test
  public void testInvalidConfIsReportedForEveryRequest() throws Exception {
    // urlPattern is missing
    DefaultCurl curl = curl("{\"hostConfs\": [{\"sslContext\": {\"trustanchors\": []}}]}");
    GenerationException ex = Assert.assertThrows(GenerationException.class,
        () -> curl.curlGet(URL, false, null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("invalid curl configuration"));

    // the second request is not sent without the configuration either
    Assert.assertThrows(GenerationException.class, () -> curl.curlGet(URL, false, null, null));
  }

  @Test
  public void testUnusableTlsConfIsReportedForEveryRequest() throws Exception {
    // the trust anchor cannot be read: no requests with the default TLS settings
    DefaultCurl curl = curl("{\"hostConfs\": [{\"urlPattern\": [\"127.0.0.1:1/*\"],"
        + " \"sslContext\": {\"trustanchors\": [{\"file\": \"/no/such/file.pem\"}]}}]}");
    GenerationException ex = Assert.assertThrows(GenerationException.class,
        () -> curl.curlGet(URL, false, null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(
        "could not initialize the TLS configuration for URL pattern"));
    Assert.assertThrows(GenerationException.class, () -> curl.curlGet(URL, false, null, null));
  }

  @Test
  public void testUnusableSslContextConfIsReportedForEveryRequest() throws Exception {
    // set directly instead of via confFile: no requests with the default TLS settings either
    DefaultCurl curl = new DefaultCurl();
    curl.setSslContextConf(new SslContextConf(
        new FileOrBinary[]{FileOrBinary.ofFile("/no/such/file.pem")}, null));
    GenerationException ex = Assert.assertThrows(GenerationException.class,
        () -> curl.curlGet(URL, false, null, null));
    Assert.assertTrue(ex.getMessage(),
        ex.getMessage().contains("could not initialize the TLS configuration: "));
    Assert.assertThrows(GenerationException.class, () -> curl.curlGet(URL, false, null, null));
  }

  @Test
  public void testDuplicatedUrlPatternIsReported() throws Exception {
    DefaultCurl curl = curl("{\"hostConfs\": ["
        + "{\"urlPattern\": [\"127.0.0.1:1/*\"], \"sslContext\": {\"trustanchors\": []}},"
        + "{\"urlPattern\": [\"127.0.0.1:1/*\"], \"sslContext\": {\"trustanchors\": []}}]}");
    GenerationException ex = Assert.assertThrows(GenerationException.class,
        () -> curl.curlGet(URL, false, null, null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("invalid curl configuration"));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("duplicated urlPattern"));
  }

  private static void assertInitialized(DefaultCurl curl) {
    Exception ex = Assert.assertThrows(Exception.class,
        () -> curl.curlGet(URL, false, null, null));
    Assert.assertFalse("initialization failed: " + ex, ex instanceof GenerationException);
    Assert.assertTrue("connection error expected: " + ex, ex instanceof IOException);
  }

  private static DefaultCurl curl(String conf) throws IOException {
    Path file = Files.createTempFile("curl", ".json");
    Files.writeString(file, conf);
    DefaultCurl curl = new DefaultCurl();
    curl.setConfFile(file.toString());
    return curl;
  }

}
