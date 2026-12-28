// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.dummyservlet.crl;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.Map;

/**
 * The content type of the CRLs depends on the entry CERTFORMAT of the CA database.
 *
 * @author Lijun Liao (xipki)
 */
public class CrlHttpFilterH2Test {

  private static final byte[] CRL = {1, 2, 3, 4};

  private static final byte[] DELTA_CRL = {5, 6, 7};

  private static final byte[] SHA1 = new byte[20];

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  @Test
  public void x509() throws Exception {
    assertServed(null, "application/pkix-crl");
    assertServed("X509", "application/pkix-crl");
  }

  @Test
  public void c509() throws Exception {
    assertServed("C509", "application/c509-crl+cbor");
  }

  @Test
  public void invalidCertFormat() throws Exception {
    try (Connection conn = initDb("X510")) {
      Assert.assertThrows(InvalidConfException.class,
          () -> new CrlHttpFilter(tmp.getRoot().getPath()));
    }
  }

  private void assertServed(String certFormat, String contentType) throws Exception {
    try (Connection conn = initDb(certFormat)) {
      CrlHttpFilter filter = new CrlHttpFilter(tmp.getRoot().getPath());
      try {
        get(filter, Map.of("type", "crl", "name", "ca1")).assertOk(contentType, CRL);
        get(filter, Map.of("type", "deltacrl", "name", "ca1")).assertOk(contentType, DELTA_CRL);
        get(filter, Map.of("type", "crl", "name", "ca1", "hashalgo", "sha1"))
            .assertOk("application/octet-stream", SHA1);
        Assert.assertEquals(404, get(filter, Map.of("type", "crl", "name", "ca2")).status);
      } finally {
        filter.destroy();
      }
    }
  }

  /** Creates the CA database, it exists as long as the returned connection is open. */
  private Connection initDb(String certFormat) throws Exception {
    String url = "jdbc:h2:mem:dummy-" + certFormat;
    Path conf = tmp.getRoot().toPath().resolve("etc/ca/database/ca-db.properties");
    Files.createDirectories(conf.getParent());
    Files.writeString(conf, "dataSourceClassName=org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url=" + url + "\ndataSource.user=root\ndataSource.password=123456\n");

    Connection conn = DriverManager.getConnection(url, "root", "123456");
    try (Statement st = conn.createStatement()) {
      st.execute("CREATE TABLE DBSCHEMA (NAME VARCHAR(45), VALUE2 VARCHAR(100))");
      if (certFormat != null) {
        st.execute("INSERT INTO DBSCHEMA VALUES ('CERTFORMAT', '" + certFormat + "')");
      }
      st.execute("CREATE TABLE CA (ID SMALLINT, NAME VARCHAR(45))");
      st.execute("INSERT INTO CA VALUES (1, 'ca1')");
      st.execute("CREATE TABLE CRL (CA_ID SMALLINT, CRL_NO BIGINT, DELTACRL SMALLINT,"
          + " SHA1 CHAR(28), CRL VARCHAR(1000))");
      String sha1 = Base64.encodeToString(SHA1);
      st.execute("INSERT INTO CRL VALUES (1, 7, 0, '" + sha1 + "', '"
          + Base64.encodeToString(CRL) + "')");
      st.execute("INSERT INTO CRL VALUES (1, 8, 1, '" + sha1 + "', '"
          + Base64.encodeToString(DELTA_CRL) + "')");
    }
    return conn;
  }

  private static Response get(CrlHttpFilter filter, Map<String, String> params)
      throws IOException {
    XiHttpRequest req = (XiHttpRequest) Proxy.newProxyInstance(
        CrlHttpFilterH2Test.class.getClassLoader(), new Class<?>[]{XiHttpRequest.class},
        (proxy, method, args) ->
            "getParameter".equals(method.getName()) ? params.get((String) args[0]) : null);
    Response resp = new Response();
    filter.doFilter(req, resp);
    return resp;
  }

  private static class Response implements XiHttpResponse {

    private int status;

    private String contentType;

    private final ByteArrayOutputStream body = new ByteArrayOutputStream();

    void assertOk(String expectedContentType, byte[] expectedBody) {
      Assert.assertEquals(200, status);
      Assert.assertEquals(expectedContentType, contentType);
      Assert.assertArrayEquals(expectedBody, body.toByteArray());
    }

    @Override
    public void setStatus(int sc) {
      this.status = sc;
    }

    @Override
    public void sendError(int sc) {
      this.status = sc;
    }

    @Override
    public void setContentType(String type) {
      this.contentType = type;
    }

    @Override
    public void addHeader(String name, String value) {
    }

    @Override
    public void setHeader(String name, String value) {
    }

    @Override
    public void setContentLength(int len) {
    }

    @Override
    public OutputStream getOutputStream() {
      return body;
    }
  }

}
