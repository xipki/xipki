// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.apache.catalina.startup.Tomcat;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xipki.mgmt.web.Main.LiteServlet;
import org.xipki.mgmt.web.audit.AuditEvent;
import org.xipki.mgmt.web.audit.AuditService;
import org.xipki.mgmt.web.audit.AuditTargetCapture;
import org.xipki.mgmt.web.controller.AuditController;
import org.xipki.mgmt.web.controller.AuthController;
import org.xipki.mgmt.web.controller.UserController;
import org.xipki.mgmt.web.core.Config;
import org.xipki.mgmt.web.core.Jdbc;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.core.Password;
import org.xipki.mgmt.web.core.RequestContext;
import org.xipki.mgmt.web.core.Routes;
import org.xipki.mgmt.web.core.Transactions;
import org.xipki.mgmt.web.db.WebSchemaInitializer;
import org.xipki.mgmt.web.dto.ApiResponse;
import org.xipki.mgmt.web.security.AccountService;
import org.xipki.mgmt.web.security.LoginThrottle;
import org.xipki.mgmt.web.security.SessionManager;
import org.xipki.mgmt.web.security.WebUserDetailsService;
import org.xipki.pkix.cert.CertVariant;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real Tomcat, HTTP cookies/multipart, JDBC identities and audit; no production CA mutations.
 *
 * @author palos.chen@trustasia.com
 */
class HttpIntegrationTest {

  @TempDir Path directory;
  private Jdbc jdbc;
  private Tomcat server;
  private HttpClient browser;
  private String base;
  private final AtomicReference<String> failingAudit = new AtomicReference<>();
  private final AtomicInteger mutations = new AtomicInteger();
  private String username;
  private CertVariant clientCert;
  private static final String PASSWORD = "Http test original password 42!";

  @BeforeEach
  void start() throws Exception {
    var source = TestDatabases.open("http");
    new WebSchemaInitializer(source, "lite-bootstrap", "lite bootstrap test password")
        .ensureCurrent();
    jdbc = new Jdbc(source);
    var transactions = new Transactions(jdbc);
    var password = new Password();
    username = "http-" + UUID.randomUUID().toString().substring(0, 8);
    long userId =
        jdbc.insert(
            "INSERT INTO web_user(username,password_hash,display_name,password_change_required)"
                + " VALUES (?,?,?,TRUE)",
            username, password.encode(PASSWORD), "HTTP user");
    jdbc.update(
        "INSERT INTO web_role_binding(user_id,role_name,scope_type,all_profiles) VALUES"
            + " (?,'CERT_REQUESTER','ALL_CAS',TRUE)",
        userId);
    var audit =
        new AuditService(jdbc) {
          @Override
          public void record(AuditEvent event) {
            if (event.result().equals(failingAudit.get())) {
              throw new IllegalStateException("Test audit unavailable");
            }
            if ("TARGET_ATTEMPT".equals(failingAudit.get())
                && event.result().equals("ATTEMPT")
                && event.resourceId().contains("ca=")) {
              throw new IllegalStateException("Test enriched audit unavailable");
            }
            super.record(event);
          }
        };
    var users = new WebUserDetailsService(jdbc);
    var sessions = new SessionManager(jdbc, users, new Config(Map.of()), audit);
    var accounts = new AccountService(jdbc, password, users, audit, transactions);
    Routes routes = new Routes(new AuditTargetCapture(audit));
    new IdentityRoutes(
            new AuthController(
                users, password, sessions, accounts, new LoginThrottle(jdbc, transactions),
                new Config(Map.of("authMode", "both",
                    "adminClientCertFile", clientCertFile().toString(),
                    "adminClientUsername", username, "reverseProxyMode", "GENERAL"))),
            new UserController(accounts, null, null), null, new AuditController(audit), sessions)
        .register(routes);
    routes.add("GET", "/health/live", r -> Map.of("status", "UP"));
    routes.add("GET", "/health/ready", r -> Map.of("status", "UP"));
    routes.add(
        "POST", "/api/cert/enroll",
        r -> {
          String ca = r.required("ca");
          byte[] bytes = r.upload("csr").getBytes();
          mutations.incrementAndGet();
          return ApiResponse.ok(Map.of("ca", ca, "size", bytes.length));
        });
    server = TestContainer.server(0, directory, new LiteServlet(routes, sessions, audit));
    server.start();
    base = "http://127.0.0.1:" + server.getConnector().getLocalPort() + "/pki-admin";
    CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
    browser = HttpClient.newBuilder().cookieHandler(cookies).build();
  }

  @AfterEach
  void stop() throws Exception {
    if (server != null) {
      server.stop();
      server.destroy();
    }
    RequestContext.clear();
  }

  @Test
  void auditListAndExportUseTheSameFilters() throws Exception {
    jdbc.update("UPDATE web_user SET password_change_required=FALSE WHERE username=?", username);
    jdbc.update("INSERT INTO web_role_binding(user_id,role_name,scope_type,all_profiles)"
        + " SELECT id,'AUDITOR','PLATFORM',FALSE FROM web_user WHERE username=?", username);
    String credentials = Json.write(Map.of("username", username, "password", PASSWORD));
    assertEquals(200, post("/api/auth/login", credentials, csrf()).statusCode());

    String actor = " " + username;
    String filters = "?actor=%20" + username + "&action=%20test-query&result=SUCCESS%20"
        + "&resourceType=%20ca%20&resourceId=root"
        + "&from=%202025-01-01T00:00:00Z&to=2025-01-03T00:00:00Z%20";
    jdbc.update("INSERT INTO web_audit_event"
        + " (actor_username,action,result,resource_type,resource_id,event_time,request_id) VALUES"
        + " (?,'test-query','SUCCESS','ca','root','2025-01-02','match'),"
        + " (?,'test-query','SUCCESS','ca','other','2025-01-02','wrong-ca'),"
        + " (?,'test-query','SUCCESS','ca','root','2025-02-01','outside-range'),"
        + " (?,'test-query','SUCCESS','ca','root','2025-01-02','other-actor')",
        actor, actor, actor, username);
    var list = get("/api/audit" + filters);
    assertEquals(200, list.statusCode());
    var data = (Map<?, ?>) Json.read(list.body(), Map.class).get("data");
    assertEquals(0, ((Number) data.get("page")).intValue());
    assertEquals(50, ((Number) data.get("size")).intValue());
    var items = (List<?>) data.get("items");
    assertEquals(1, items.size());
    assertEquals("match", ((Map<?, ?>) items.get(0)).get("request_id"));
    var page = get("/api/audit" + filters + "&page=%201%20&size=%201%20");
    assertEquals(200, page.statusCode());
    var next = (Map<?, ?>) Json.read(page.body(), Map.class).get("data");
    assertEquals(List.of(), next.get("items"));

    var export = get("/api/audit/export" + filters + "&page=1&size=1");
    assertEquals(200, export.statusCode());
    assertEquals("false", export.headers().firstValue("X-Export-Truncated").orElseThrow());
    assertEquals(2, export.body().lines().count());
    assertTrue(export.body().contains("\"match\""));
    for (String path : List.of("/api/audit", "/api/audit/export")) {
      assertEquals(400, get(path + "?from=invalid").statusCode());
      assertEquals(400, get(path + "?from=2025-02-01T00:00:00Z&to=2025-01-01T00:00:00Z")
          .statusCode());
    }
  }

  @Test
  void anonymousBootstrapCsrfForcedPasswordAndSessionRevocation() throws Exception {
    assertEquals(401, get("/api/auth/me").statusCode());
    assertEquals(200, get("/health/live").statusCode());
    assertEquals(200, get("/").statusCode());
    var withoutSlash = get("");
    assertEquals(302, withoutSlash.statusCode());
    assertEquals("/pki-admin/", withoutSlash.headers().firstValue("Location").orElse(null));
    assertEquals(404, get("/assets/does-not-exist.js").statusCode());
    String credentials = Json.write(Map.of("username", username, "password", PASSWORD));
    assertEquals(403, post("/api/auth/login", credentials, null).statusCode());
    String csrf = csrf();
    assertEquals(403, post("/api/auth/login", credentials, "wrong").statusCode());
    assertEquals(200, post("/api/auth/login", credentials, csrf).statusCode());
    var me = get("/api/auth/me");
    assertEquals(200, me.statusCode());
    assertTrue(me.body().contains("\"passwordChangeRequired\":true"));
    csrf = csrf();
    assertEquals(
        403, post("/api/auth/reauth", Json.write(Map.of("password", PASSWORD)), csrf).statusCode());
    assertEquals(403, multipart("small", csrf).statusCode());
    assertEquals(0, mutations.get());
    assertEquals(403, post("/api/auth/password", Json.write(Map.of(
        "currentPassword", "incorrect", "newPassword", "Changed HTTP password 42!")), csrf)
        .statusCode());
    assertEquals(
        200,
        post(
                "/api/auth/password",
                Json.write(
                    Map.of(
                        "currentPassword", PASSWORD, "newPassword", "Changed HTTP password 42!")),
                csrf)
            .statusCode());
    assertEquals(401, get("/api/auth/me").statusCode());
    assertEquals(
        200,
        post(
                "/api/auth/login",
                Json.write(Map.of("username", username, "password", "Changed HTTP password 42!")),
                csrf())
            .statusCode());
    assertEquals(400, put("/api/auth/profile", "{\"displayName\":1}", csrf()).statusCode());
    assertEquals(400, put("/api/auth/profile", "{\"typo\":null}", csrf()).statusCode());
    assertEquals(
        200, put("/api/auth/profile", "{\"displayName\":\"测试 HTTP\"}", csrf()).statusCode());
    assertEquals(
        "测试 HTTP",
        jdbc.queryForObject(
            "SELECT display_name FROM web_user WHERE username=?", String.class, username));
    var upload = multipart("test-csr", csrf());
    assertEquals(200, upload.statusCode(), upload.body());
    assertTrue(upload.body().contains("\"size\":8"));
    assertEquals(413, multipart("x".repeat(2 * 1024 * 1024 + 1), csrf()).statusCode());
    assertEquals(1, mutations.get());
    jdbc.update("UPDATE web_user SET auth_version=auth_version+1 WHERE username=?", username);
    assertEquals(401, get("/api/auth/me").statusCode());
  }

  @Test
  void administratorConfirmsOwnPasswordOnlyForPasswordReset() throws Exception {
    jdbc.update("UPDATE web_user SET password_change_required=FALSE WHERE username=?", username);
    String login = Json.write(Map.of("username", username, "password", PASSWORD));
    assertEquals(200, post("/api/auth/login", login, csrf()).statusCode());
    String csrf = csrf();
    assertEquals(403, post("/api/users/1/reset-password", "{}", csrf).statusCode());
    jdbc.update("INSERT INTO web_role_binding(user_id,role_name,scope_type,all_profiles)"
        + " SELECT id,'SUPER_ADMIN','PLATFORM',FALSE FROM web_user WHERE username=?", username);

    var target = post("/api/users", Json.write(Map.of("username", username + "-target")), csrf);
    assertEquals(200, target.statusCode());
    var user = (Map<?, ?>) Json.read(target.body(), Map.class).get("data");
    String path = "/api/users/" + user.get("id");
    assertEquals(403, post(path + "/sessions/revoke", "{}", null).statusCode());
    assertEquals(200, post(path + "/sessions/revoke", "{}", csrf).statusCode());

    String reset = path + "/reset-password";
    assertEquals(403, post(reset, "{}", csrf).statusCode());
    assertEquals(403, post("/api/auth/reauth",
        Json.write(Map.of("password", user.get("temporaryPassword"))), csrf).statusCode());
    assertEquals(403, post(reset, "{}", csrf).statusCode());
    assertEquals(200, post("/api/auth/reauth",
        Json.write(Map.of("password", PASSWORD)), csrf).statusCode());
    assertEquals(200, post(reset, "{}", csrf).statusCode());
    assertEquals(403, post(reset, "{}", csrf).statusCode());
  }

  @Test
  void auditFailurePreventsMutationAndOverridesResponseBeforeCommit() throws Exception {
    jdbc.update("UPDATE web_user SET password_change_required=FALSE WHERE username=?", username);
    assertEquals(
        200,
        post(
                "/api/auth/login",
                Json.write(Map.of("username", username, "password", PASSWORD)),
                csrf())
            .statusCode());
    String csrf = csrf();
    failingAudit.set("ATTEMPT");
    assertEquals(503, multipart("test", csrf).statusCode());
    assertEquals(0, mutations.get());
    failingAudit.set("TARGET_ATTEMPT");
    assertEquals(503, multipart("test", csrf).statusCode());
    assertEquals(0, mutations.get());
    failingAudit.set("SUCCESS");
    var result = multipart("test", csrf);
    assertEquals(503, result.statusCode());
    assertTrue(result.body().contains("verify operation result"));
    assertEquals(1, mutations.get());
    failingAudit.set(null);
    assertEquals(200, get("/api/auth/me").statusCode());
    assertTrue(
        jdbc.queryForObject(
                "SELECT COUNT(*) FROM web_audit_event WHERE actor_username=? AND result='ATTEMPT'",
                Integer.class, username)
            > 0);
    assertTrue(
        jdbc.queryForObject(
                "SELECT COUNT(*) FROM web_audit_event WHERE actor_username=? AND result='ATTEMPT'"
                    + " AND resource_id LIKE '%ca=example%' AND resource_id LIKE"
                    + " '%profile=server%'",
                Integer.class, username)
            > 0);
  }

  @Test
  void anonymousBootstrapDoesNotGrowSessionOrAuditTables() throws Exception {
    long sessionsBefore = jdbc.queryForObject("SELECT COUNT(*) FROM lite_session", Long.class);
    long auditBefore = jdbc.queryForObject("SELECT COUNT(*) FROM web_audit_event", Long.class);
    HttpClient anonymous = HttpClient.newHttpClient();
    for (int i = 0; i < 25; i++) {
      var response =
          anonymous.send(
              HttpRequest.newBuilder(URI.create(base + "/api/auth/csrf")).GET().build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, response.statusCode());
      assertNotNull(Json.read(response.body(), Map.class).get("token"));
    }
    assertEquals(
        sessionsBefore, jdbc.queryForObject("SELECT COUNT(*) FROM lite_session", Long.class));
    assertEquals(
        auditBefore, jdbc.queryForObject("SELECT COUNT(*) FROM web_audit_event", Long.class));
  }

  @Test
  void multipartPartCountIsBoundedBeforeDispatch() throws Exception {
    jdbc.update("UPDATE web_user SET password_change_required=FALSE WHERE username=?", username);
    assertEquals(
        200,
        post(
                "/api/auth/login",
                Json.write(Map.of("username", username, "password", PASSWORD)),
                csrf())
            .statusCode());
    var body = new StringBuilder();
    for (int i = 0; i < 20; i++) {
      String field = i == 0 ? "ca" : i == 1 ? "profile" : i == 2 ? "csr" : "extra" + i;
      body.append("--boundary\r\nContent-Disposition: form-data; name=\"")
          .append(field)
          .append("\"\r\n\r\nexample\r\n");
    }
    body.append("--boundary--\r\n");
    assertEquals(
        413,
        send(
                "POST", "/api/cert/enroll", body.toString(),
                csrf(), "multipart/form-data; boundary=boundary")
            .statusCode());
    assertEquals(0, mutations.get());
  }

  @Test
  void certificateLoginReadsTheClientCertificateFromTheReverseProxy() throws Exception {
    assertEquals(401, certificateLogin(null).statusCode());
    assertEquals(401, certificateLogin(TestCertificates.placeholder(ecKey())).statusCode());
    assertEquals(401, get("/api/auth/me").statusCode());
    assertEquals(200, certificateLogin(clientCert).statusCode());
    assertEquals(200, get("/api/auth/me").statusCode());
  }

  private HttpResponse<String> certificateLogin(CertVariant cert) throws Exception {
    var request =
        HttpRequest.newBuilder(URI.create(base + "/api/auth/certificate"))
            .header("Content-Type", "application/json")
            .header("X-CSRF-TOKEN", csrf())
            .POST(HttpRequest.BodyPublishers.ofString("{}"));
    if (cert != null) {
      // As forwarded by nginx: URL-encoded PEM.
      String pem = new String(cert.pemEncode(), StandardCharsets.US_ASCII);
      request.header("SSL_CLIENT_VERIFY", "SUCCESS")
          .header("SSL_CLIENT_CERT", pem.strip().replace("\r", "").replace("\n", "%0A"));
    }
    return browser.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private Path clientCertFile() throws Exception {
    clientCert = TestCertificates.placeholder(ecKey());
    Path file = directory.resolve("admin-client.pem");
    Files.write(file, clientCert.pemEncode());
    return file;
  }

  private static KeyPair ecKey() throws Exception {
    var generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }

  private HttpResponse<String> get(String path) throws Exception {
    return browser.send(
        HttpRequest.newBuilder(URI.create(base + path)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private String csrf() throws Exception {
    return (String) Json.read(get("/api/auth/csrf").body(), Map.class).get("token");
  }

  private HttpResponse<String> post(String path, String body, String csrf) throws Exception {
    return send("POST", path, body, csrf, "application/json");
  }

  private HttpResponse<String> put(String path, String body, String csrf) throws Exception {
    return send("PUT", path, body, csrf, "application/json");
  }

  private HttpResponse<String> multipart(String content, String csrf) throws Exception {
    String body =
        "--boundary\r\n"
            + "Content-Disposition: form-data; name=\"ca\"\r\n\r\n"
            + "example\r\n"
            + "--boundary\r\n"
            + "Content-Disposition: form-data; name=\"profile\"\r\n\r\n"
            + "server\r\n"
            + "--boundary\r\n"
            + "Content-Disposition: form-data; name=\"csr\"; filename=\"request.pem\"\r\n"
            + "Content-Type: application/octet-stream\r\n\r\n"
            + content
            + "\r\n--boundary--\r\n";
    return send("POST", "/api/cert/enroll", body, csrf, "multipart/form-data; boundary=boundary");
  }

  private HttpResponse<String> send(
      String method, String path, String body, String csrf, String type) throws Exception {
    var request =
        HttpRequest.newBuilder(URI.create(base + path))
            .header("Content-Type", type)
            .method(method, HttpRequest.BodyPublishers.ofString(body));
    if (csrf != null) {
      request.header("X-CSRF-TOKEN", csrf);
    }
    return browser.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }
}
