// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.pki.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.c509.C509AcmeCertUtil;
import org.xipki.ca.gateway.acme.c509.C509AcmeResponder;
import org.xipki.ca.gateway.acme.x509.X509AcmeResponder;
import org.xipki.ca.gateway.test.FakeDnsServer;
import org.xipki.ca.gateway.test.TestHttpRequest;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpRequest;
import picocli.CommandLine;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.Writer;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The ACME commands of the PKI client shell ({@code acme-*}), executed as in the CLI against a
 * gateway in the HTTP server of the JDK: JSON ACME ({@link X509AcmeResponder}) with an X.509 CA,
 * and with {@code --c509} CBOR ACME ({@link C509AcmeResponder}) with a C509 CA. The dns-01
 * challenges are answered by a fake DNS server, which gets the TXT records printed by the
 * command.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmePkiClientShellH2Test {

  private static final String SQL_SCRIPT = "../../assemblies/xipki-setup/src/assembly/"
      + "unfiltered/shared/xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static final Pattern TXT_PATTERN =
      Pattern.compile("_acme-challenge\\.(\\S+)\\. TXT \"([^\"]+)\"");

  private static FakeDnsServer dns;

  private static Path home;

  /** The service method of an ACME responder. */
  private interface Service {

    HttpResponse service(XiHttpRequest req, byte[] request, AuditEvent event);

  }

  /** An ACME gateway of one format, with its CA, served under /acme/ or /cacme/. */
  private static final class Gateway implements AutoCloseable {

    private final boolean c509;

    private final Path work;

    private AutoCloseable env;

    private DataSourceWrapper datasource;

    private AutoCloseable responder;

    private HttpServer httpServer;

    private String directoryUrl;

    // additional fields of the ACME configuration, each followed by a comma.
    private final String extraConf;

    private Gateway(boolean c509) throws Exception {
      this(c509, "");
    }

    // the DNS resolver of the gateway
    private final String dnsResolver;

    private Gateway(boolean c509, String extraConf) throws Exception {
      this(c509, extraConf, dns.address());
    }

    private Gateway(boolean c509, String extraConf, String dnsResolver) throws Exception {
      this.c509 = c509;
      this.extraConf = extraConf;
      this.dnsResolver = dnsResolver;
      this.work = Files.createDirectories(home.resolve((c509 ? "work-c509" : "work-x509")
          + (extraConf.isEmpty() ? "" : "-" + UUID.randomUUID().toString().substring(0, 8))));
      try {
        start();
      } catch (Exception ex) {
        close();
        throw ex;
      }
    }

    private void start() throws Exception {
      String dbProps = "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
          + "dataSource.url = jdbc:h2:mem:acmeshell_"
          + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1\n"
          + "dataSource.user = sa\n"
          + "dataSource.password = \n"
          + "autoCommit = true\n"
          + "maximumPoolSize = 5\n"
          + "minimumIdle = 1\n";
      Path dbConf = work.resolve("acme-db.properties");
      Files.writeString(dbConf, dbProps);
      ConfigurableProperties props = new ConfigurableProperties();
      props.load(new StringReader(dbProps));
      datasource = new DataSourceFactory().createDataSource("acme-shell-test", props);
      ScriptRunner.runScript(datasource, Paths.get(SQL_SCRIPT).toString(),
          work.resolve("acme-init.log"), work.resolve("acme-init.error.log"));

      String prefix = c509 ? "/cacme" : "/acme";
      httpServer = HttpServer.create(
          new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
      String host = "127.0.0.1:" + httpServer.getAddress().getPort();
      String baseUrl = "http://" + host + prefix + "/";
      directoryUrl = baseUrl + "directory";

      Service service;
      if (c509) {
        Connection conn = datasource.getConnection();
        try (PreparedStatement ps = conn.prepareStatement(
            "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')")) {
          ps.executeUpdate();
        } finally {
          datasource.returnConnection(conn);
        }

        org.xipki.ca.gateway.test.c509.GatewayTestEnv c509Env =
            new org.xipki.ca.gateway.test.c509.GatewayTestEnv();
        env = c509Env;
        String keyType = C509AcmeCertUtil.parseCsr(
            c509Csr(KeyUtil.generateC509KeyPair2(KeySpec.P256), "x.example.org")).keyType();
        C509AcmeResponder r = new C509AcmeResponder(c509Env.sdk(),
            GatewayUtil.c509CsrVerifier(c509Env.ca().securities().securityFactory(),
                c509Env.popControl()),
            AcmeConf.Acme.parse(JsonParser.parseMap(conf(extraConf, baseUrl, dbConf, keyType,
                org.xipki.ca.gateway.test.c509.GatewayTestEnv.CA,
                org.xipki.ca.gateway.test.c509.GatewayTestEnv.PROFILE), false)),
            work.toString());
        r.start();
        responder = r::close;
        service = r::service;
      } else {
        org.xipki.ca.gateway.test.GatewayTestEnv x509Env =
            new org.xipki.ca.gateway.test.GatewayTestEnv();
        env = x509Env;
        X509AcmeResponder r = new X509AcmeResponder(x509Env.sdk(),
            GatewayUtil.csrVerifier(x509Env.ca().securities().securityFactory(),
                x509Env.popControl()),
            AcmeConf.Acme.parse(JsonParser.parseMap(conf(extraConf, baseUrl, dbConf,
                "1.2.840.10045.2.1",
                org.xipki.ca.gateway.test.GatewayTestEnv.CA,
                org.xipki.ca.gateway.test.GatewayTestEnv.PROFILE), false)),
            work.toString());
        r.start();
        responder = r::close;
        service = r::service;
      }

      httpServer.createContext(prefix, exchange -> serve(exchange, host, prefix, service));
      httpServer.start();
    }

    private String conf(String extraConf, String baseUrl, Path dbConf, String keyType,
                        String ca, String profile) {
      return "{\n"
          + extraConf
          + "  \"baseUrl\": \"" + baseUrl + "\",\n"
          + "  \"dbConf\": \"" + dbConf.toAbsolutePath().toString().replace("\\", "/") + "\",\n"
          + "  \"syncDbSeconds\": 1,\n"
          + "  \"challengeTypes\": [\"dns-01\"],\n"
          + "  \"dnsResolvers\": [\"" + dnsResolver + "\"],\n"
          + "  \"caProfiles\": [{\"keyTypes\": [\"" + keyType + "\"],"
          + " \"ca\": \"" + ca + "\", \"tlsProfile\": \"" + profile + "\"}]\n"
          + "}\n";
    }

    private static void serve(HttpExchange exchange, String host, String prefix, Service service)
        throws IOException {
      try {
        byte[] request;
        try (InputStream in = exchange.getRequestBody()) {
          request = in.readAllBytes();
        }

        TestHttpRequest req = new TestHttpRequest(exchange.getRequestMethod())
            .header("Host", host);
        String ct = exchange.getRequestHeaders().getFirst("Content-Type");
        if (ct != null) {
          req.header("Content-Type", ct);
        }
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH,
            exchange.getRequestURI().getPath().substring(prefix.length()));

        HttpResponse resp = service.service(req, request, new AuditEvent("test"));
        if (resp.headers() != null) {
          for (Map.Entry<String, List<String>> e : resp.headers().entrySet()) {
            for (String v : e.getValue()) {
              exchange.getResponseHeaders().add(e.getKey(), v);
            }
          }
        }
        if (resp.contentType() != null) {
          exchange.getResponseHeaders().set("Content-Type", resp.contentType());
        }

        byte[] body = resp.body();
        boolean noBody = body == null || body.length == 0
            || "HEAD".equals(exchange.getRequestMethod());
        exchange.sendResponseHeaders(resp.statusCode(), noBody ? -1 : body.length);
        if (!noBody) {
          try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
          }
        }
      } finally {
        exchange.close();
      }
    }

    private Path newKeystore(String name) throws Exception {
      KeystoreGenerationParameters params =
          new KeystoreGenerationParameters("CHANGEIT".toCharArray());
      Path file = work.resolve(name);
      Files.write(file, c509 ? KeyUtil.generateC509KeyPair3(KeySpec.P256, params).keystore()
          : KeyUtil.generateX509KeyPair3(KeySpec.P256, params).keystore());
      return file;
    }

    private byte[] csr(String domain) throws Exception {
      return c509 ? c509Csr(KeyUtil.generateC509KeyPair2(KeySpec.P256), domain)
          : x509Csr(KeyUtil.generateX509KeyPair2(KeySpec.P256), domain);
    }

    /** The command line with the common options, and --c509 for C509. */
    private String[] cmd(String command, Path p12, String... args) {
      List<String> ret = new ArrayList<>();
      ret.add(command);
      ret.addAll(Arrays.asList("--url", directoryUrl, "--p12", p12.toString(),
          "--password", "CHANGEIT"));
      if (c509) {
        ret.add("--c509");
      }
      ret.addAll(Arrays.asList(args));
      return ret.toArray(new String[0]);
    }

    @Override
    public void close() {
      if (httpServer != null) {
        httpServer.stop(0);
      }
      closeQuietly(responder);
      if (datasource != null) {
        datasource.close();
      }
      closeQuietly(env);
    }

    private static void closeQuietly(AutoCloseable closeable) {
      if (closeable != null) {
        try {
          closeable.close();
        } catch (Exception ex) {
          // ignore
        }
      }
    }

  }

  @BeforeClass
  public static void init() throws Exception {
    home = Files.createTempDirectory("xipki-acme-shell");
    Path etc = Files.createDirectories(home.resolve("xipki/etc"));
    Files.writeString(etc.resolve("security.json"), "{}");
    dns = new FakeDnsServer();
    System.setProperty("org.xipki.shell.home", home.toString());
  }

  @AfterClass
  public static void shutdown() {
    System.clearProperty("org.xipki.shell.home");
    if (dns != null) {
      dns.close();
    }
  }

  private static byte[] c509Csr(KeyPairWithSubjectPublicKeyInfo kp, String domain)
      throws Exception {
    return C509CertificationRequestBuilder.of(new C509Name("CN=" + domain),
            kp.subjectPublicKeyInfo().c509())
        .extension(C509Extension.nonCritical(ConstExtensionId.subjectAltName,
            C509AltName.of(C509GeneralName.dns(domain))))
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  private static byte[] x509Csr(KeyPairWithSubjectPublicKeyInfo kp, String domain)
      throws Exception {
    Extension san = Extension.ofSubjectAlternativeName(false,
        new GeneralNames(GeneralName.ofDnsName(domain)));
    return new X509CertificationRequest.CsrBuilder(
        new X500Name("CN=" + domain + ",O=myorg,C=DE"), kp.subjectPublicKeyInfo().x509())
        .setAttribute(Attribute.ofExtensionRequest(new Extensions(san)))
        .build(KeyUtil.getSigner(kp.keypair().getPrivate(), kp.keypair().getPublic())
            .contentSigner())
        .getEncoded();
  }

  @Test
  public void x509EnrollRevokeKeyChangeDeactivate() throws Exception {
    try (Gateway gw = new Gateway(false)) {
      enrollRevokeKeyChangeDeactivate(gw);
    }
  }

  @Test
  public void c509EnrollRevokeKeyChangeDeactivate() throws Exception {
    try (Gateway gw = new Gateway(true)) {
      enrollRevokeKeyChangeDeactivate(gw);
    }
  }

  @Test
  public void x509EnrollWithExternalAccountBinding() throws Exception {
    enrollWithExternalAccountBinding(false);
  }

  @Test
  public void c509EnrollWithExternalAccountBinding() throws Exception {
    enrollWithExternalAccountBinding(true);
  }

  @Test
  public void x509EnrollWithDnsServer() throws Exception {
    enrollWithDnsServer(false);
  }

  @Test
  public void c509EnrollWithDnsServer() throws Exception {
    enrollWithDnsServer(true);
  }

  /**
   * acme-enroll --dns-server: the command answers the dns-01 TXT records itself, without
   * waiting; the gateway uses it as resolver (as in the QA).
   */
  private static void enrollWithDnsServer(boolean c509) throws Exception {
    int port;
    try (DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }
    String dnsServer = "127.0.0.1:" + port;

    try (Gateway gw = new Gateway(c509, "", dnsServer)) {
      Path account = gw.newKeystore("account-dns.p12");
      for (int i = 0; i < 2; i++) {
        // twice: the server is closed after each enrollment and can be started again
        String domain = "shell-dns-" + UUID.randomUUID().toString().substring(0, 8)
            + ".example.org";
        Path csrFile = gw.work.resolve("csr-dns" + i + ".bin");
        Files.write(csrFile, gw.csr(domain));
        Path certFile = gw.work.resolve("cert-dns" + i + ".bin");
        String out = ok(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(),
            "--challenge", "dns-01", "--dns-server", dnsServer, "--timeout", "20",
            "--out", certFile.toString()));
        Assert.assertTrue(out, out.contains("serving the DNS TXT record _acme-challenge."
            + domain));
        Assert.assertFalse(out, out.contains("Press ENTER"));
        Assert.assertTrue(Files.size(certFile) > 0);
      }

      // only with dns-01
      Result r = run(gw.cmd("acme-enroll", account, "--csr", gw.work.resolve("csr-dns0.bin")
              .toString(), "--challenge", "http-01", "--dns-server", dnsServer,
          "--out", gw.work.resolve("cert-http.bin").toString()));
      Assert.assertNotEquals(0, r.exitCode);
      Assert.assertTrue(r.err, r.err.contains("--dns-server requires --challenge dns-01"));
    }
  }

  /** acme-enroll with --eab-kid and --eab-key against a gateway that requires the binding. */
  private static void enrollWithExternalAccountBinding(boolean c509) throws Exception {
    byte[] macKey = new byte[32];
    new java.security.SecureRandom().nextBytes(macKey);
    String macKeyB64 = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(macKey);
    String eabConf = "  \"externalAccountRequired\": true,\n"
        + "  \"eabKeys\": [{\"kid\": \"kid-1\", \"key\": \"" + macKeyB64 + "\"}],\n";

    try (Gateway gw = new Gateway(c509, eabConf)) {
      String domain = "shell-eab-" + UUID.randomUUID().toString().substring(0, 8)
          + ".example.org";
      Path csrFile = gw.work.resolve("csr-eab.bin");
      Files.write(csrFile, gw.csr(domain));
      Path certFile = gw.work.resolve("cert-eab.bin");

      // without binding
      Path account = gw.newKeystore("account-eab.p12");
      Result r = run(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(),
          "--challenge", "dns-01", "--timeout", "20", "--out", certFile.toString()));
      Assert.assertNotEquals(0, r.exitCode);
      Assert.assertTrue(r.err, r.err.contains("externalAccountRequired"));

      // only one of the options
      r = run(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(), "--eab-kid", "kid-1",
          "--challenge", "dns-01", "--timeout", "20", "--out", certFile.toString()));
      Assert.assertNotEquals(0, r.exitCode);
      Assert.assertTrue(r.err, r.err.contains("--eab-kid and --eab-key"));

      // wrong MAC key
      r = run(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(),
          "--eab-kid", "kid-1", "--eab-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "--challenge", "dns-01", "--timeout", "20", "--out", certFile.toString()));
      Assert.assertNotEquals(0, r.exitCode);
      Assert.assertTrue(r.err, r.err.contains("unauthorized"));

      // valid
      ok(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(),
          "--eab-kid", "kid-1", "--eab-key", macKeyB64,
          "--challenge", "dns-01", "--timeout", "20", "--out", certFile.toString()));
      Assert.assertTrue(Files.size(certFile) > 0);

      // the existing account does not need the binding any more
      ok(gw.cmd("acme-revoke", account, "--cert", certFile.toString()));

      // one account per kid
      Path account2 = gw.newKeystore("account-eab2.p12");
      r = run(gw.cmd("acme-enroll", account2, "--csr", csrFile.toString(),
          "--eab-kid", "kid-1", "--eab-key", macKeyB64,
          "--challenge", "dns-01", "--timeout", "20", "--out", certFile.toString()));
      Assert.assertNotEquals(0, r.exitCode);
      Assert.assertTrue(r.err, r.err.contains("unauthorized"));
    }
  }

  private static void enrollRevokeKeyChangeDeactivate(Gateway gw) throws Exception {
    Path account = gw.newKeystore("account.p12");
    String domain = "shell-" + UUID.randomUUID().toString().substring(0, 8) + ".example.org";
    Path csrFile = gw.work.resolve("csr.bin");
    Files.write(csrFile, gw.csr(domain));
    Path certFile = gw.work.resolve("cert.bin");
    Path chainFile = gw.work.resolve("chain.pem");

    String out = ok(gw.cmd("acme-enroll", account, "--csr", csrFile.toString(),
        "--challenge", "dns-01", "--contact", "mailto:admin@example.org", "--timeout", "20",
        "--out", certFile.toString(), "--chain-out", chainFile.toString()));
    Assert.assertTrue(out, out.contains("_acme-challenge." + domain));

    String chain = Files.readString(chainFile);
    if (gw.c509) {
      C509Certificate cert = C509Certificate.parse(Files.readAllBytes(certFile));
      Assert.assertTrue(cert.toString(), cert.toString().contains(domain));
      Assert.assertTrue(chain, chain.contains("-----BEGIN C509 CERTIFICATE-----"));
    } else {
      X509Cert cert = X509Util.parseCert(Files.readAllBytes(certFile));
      Assert.assertTrue(cert.subjectText(), cert.subjectText().contains(domain));
      Assert.assertTrue(chain, chain.contains("-----BEGIN CERTIFICATE-----"));
    }

    ok(gw.cmd("acme-revoke", account, "--cert", certFile.toString(),
        "--reason", "keyCompromise"));
    Result again = run(gw.cmd("acme-revoke", account, "--cert", certFile.toString()));
    Assert.assertNotEquals(0, again.exitCode);
    Assert.assertTrue(again.err, again.err.contains("alreadyRevoked"));

    Path newAccount = gw.newKeystore("account2.p12");
    ok(gw.cmd("acme-key-change", account, "--new-p12", newAccount.toString(),
        "--new-password", "CHANGEIT"));

    // the old key has no account any more
    Result old = run(gw.cmd("acme-account-deactivate", account));
    Assert.assertNotEquals(0, old.exitCode);
    Assert.assertTrue(old.err, old.err.contains("accountDoesNotExist"));

    ok(gw.cmd("acme-account-deactivate", newAccount));
  }

  private static String ok(String... args) {
    Result r = run(args);
    Assert.assertEquals(String.join(" ", args) + "\nout: " + r.out + "\nerr: " + r.err,
        0, r.exitCode);
    return r.out;
  }

  /** The output of the command; a printed dns-01 TXT record is set in the fake DNS server. */
  private static final class DnsWriter extends Writer {

    private final StringBuilder buf = new StringBuilder();

    private int scanned;

    @Override
    public synchronized void write(char[] cbuf, int off, int len) {
      buf.append(cbuf, off, len);
      int lineEnd = buf.lastIndexOf("\n");
      if (lineEnd > scanned) {
        Matcher m = TXT_PATTERN.matcher(buf.substring(scanned, lineEnd));
        while (m.find()) {
          dns.setTxt("_acme-challenge." + m.group(1), m.group(2));
        }
        scanned = lineEnd;
      }
    }

    @Override
    public void flush() {
    }

    @Override
    public void close() {
    }

    @Override
    public synchronized String toString() {
      return buf.toString();
    }

  }

  private static Result run(String... args) {
    InputStream oldIn = System.in;
    PrintStream oldOut = System.out;
    DnsWriter out = new DnsWriter();
    StringWriter err = new StringWriter();
    ByteArrayOutputStream sysOut = new ByteArrayOutputStream();
    try {
      // the prompt "Press ENTER" reads the end of the input
      System.setIn(new ByteArrayInputStream(new byte[0]));
      System.setOut(new PrintStream(sysOut, true, StandardCharsets.UTF_8));
      CommandLine cl = new CommandLine(new PkiClientShellMain.RootCommand());
      cl.setOut(new PrintWriter(out, true));
      cl.setErr(new PrintWriter(err, true));
      int exitCode = cl.execute(args);
      return new Result(exitCode, out + sysOut.toString(StandardCharsets.UTF_8), err.toString());
    } finally {
      System.setIn(oldIn);
      System.setOut(oldOut);
    }
  }

  private static final class Result {

    private final int exitCode;

    private final String out;

    private final String err;

    private Result(int exitCode, String out, String err) {
      this.exitCode = exitCode;
      this.out = out;
      this.err = err;
    }

  }

}
