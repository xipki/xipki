// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.pki.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import picocli.CommandLine;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The commands of the PKI client shell (C509: {@code ocsp-status --c509}), executed as in the CLI
 * (picocli, root command of the module) in a temporary shell home, against the C509 OCSP server
 * ({@link OcspServer}, store {@code xipki-ca-db} on the CA database of {@link CaH2TestEnv}) in
 * the HTTP server of the JDK.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class C509PkiClientShellH2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static final String CT_RESPONSE = "application/c509-ocspresp+cbor";

  private static final AtomicInteger COUNTER = new AtomicInteger();

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static OcspServer ocspServer;

  private static HttpServer httpServer;

  private static Path caCertFile;

  private static Path home;

  private static Path work;

  /** The format of the certificates of the CA and the OCSP responder. */
  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return new CertFormat[]{CertFormat.C509, CertFormat.X509};
  }

  @Parameterized.Parameter
  public CertFormat certFormat;

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    home = Files.createTempDirectory("xipki-c509-pki-client-shell");
    work = Files.createDirectories(home.resolve("work"));
    Path etc = Files.createDirectories(home.resolve("xipki/etc"));
    Files.writeString(etc.resolve("security.json"), "{}");

    env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(certFormat));
    caManager = env.caManager();
    caCertFile = work.resolve("ca.cbor");
    Files.write(caCertFile, env.caCertVariant().getEncoded());

    KeystoreGenerationParameters params =
        new KeystoreGenerationParameters("CHANGEIT".toCharArray());
    byte[] signerKeystore = certFormat == CertFormat.C509
        ? KeyUtil.generateC509KeyPair3(KeySpec.P256, params).keystore()
        : KeyUtil.generateX509KeyPair3(KeySpec.P256, params).keystore();
    String dbConf = env.caDbConf().toAbsolutePath().toString().replace("\\", "/");
    Path conf = work.resolve("ocsp-responder.json");
    Files.writeString(conf, "{\"master\": true, \"unknownIssuerBehaviour\": \"malformedRequest\","
        + " \"datasources\": [{\"name\": \"cadb\", \"conf\": {\"file\": \"" + dbConf + "\"}}],"
        + " \"requestOptions\": [{\"name\": \"request1\", \"hashAlgorithms\": [\"SHA1\","
        + " \"SHA256\"], \"maxRequestListCount\": 10, \"maxRequestSize\": 4096,"
        + " \"nonce\": {\"maxLen\": 32, \"minLen\": 4, \"occurrence\": \"optional\"},"
        + " \"signatureRequired\": false, \"supportsHttpGet\": true,"
        + " \"validateSignature\": false}],"
        + " \"responders\": [{\"name\": \"responder1\", \"inheritCaRevocation\": true,"
        + " \"mode\": \"RFC2560\", \"request\": \"request1\", \"response\": \"response1\","
        + " \"servletPaths\": [\"/\"], \"signer\": \"signer1\", \"stores\": [\"store1\"]}],"
        + " \"responseOptions\": [{\"name\": \"response1\", \"embedCertsMode\": \"CERT\","
        + " \"includeRevReason\": true}],"
        + " \"signers\": [{\"name\": \"signer1\", \"type\": \"pkcs12\","
        + " \"key\": \"password=CHANGEIT,keystore=base64:"
        + Base64.encodeToString(signerKeystore) + "\"}],"
        + " \"stores\": [{\"name\": \"store1\", \"ignoreExpiredCert\": true,"
        + " \"ignoreNotYetValidCert\": true, \"minNextUpdatePeriod\": \"1d\","
        + " \"unknownCertBehaviour\": \"notIssued\", \"updateInterval\": \"10m\","
        + " \"source\": {\"datasource\": \"cadb\", \"type\": \"xipki-ca-db\", \"conf\": {}}}]}");
    ocspServer = new OcspServer(env.workDir().toString());
    ocspServer.setSecurityFactory(env.securities().securityFactory());
    ocspServer.setConfFile(conf.toString());
    ocspServer.init(true);
    Responder responder = ocspServer.getResponder("responder1");
    Assert.assertNotNull("responder1", responder);

    httpServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    httpServer.createContext("/ocsp", exchange -> serveOcsp(exchange, responder));
    httpServer.start();

    System.setProperty("org.xipki.shell.home", home.toString());
  }

  private static void serveOcsp(HttpExchange exchange, Responder responder) throws IOException {
    try {
      byte[] request;
      try (InputStream in = exchange.getRequestBody()) {
        request = in.readAllBytes();
      }
      boolean x509 = "application/ocsp-request".equals(
          exchange.getRequestHeaders().getFirst("Content-Type"));
      byte[] response = ocspServer.answer(x509 ? OcspType.X509 : OcspType.C509, responder,
          request, false).response();
      exchange.getResponseHeaders().set("Content-Type",
          x509 ? "application/ocsp-response" : CT_RESPONSE);
      exchange.sendResponseHeaders(200, response.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(response);
      }
    } finally {
      exchange.close();
    }
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    System.clearProperty("org.xipki.shell.home");
    if (httpServer != null) {
      httpServer.stop(0);
    }
    if (ocspServer != null) {
      ocspServer.close();
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void ocspStatusGood() throws Exception {
    CertVariant cert = issue();
    Path certFile = work.resolve(COUNTER.incrementAndGet() + "-good.cbor");
    Files.write(certFile, cert.getEncoded());

    String out = ok("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url(),
        "--cert", certFile.toString());
    Assert.assertTrue(out, out.contains("serial=0x" + cert.serialNumber().toString(16)
        + " status=GOOD"));

    Path signerCertFile = work.resolve(COUNTER.incrementAndGet() + "-signer.pem");
    // hex serial without prefix, with nonce and verbose
    out = ok("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url(),
        "--serial", cert.serialNumber().toString(16), "--hex", "--nonce", "-v",
        "--ocsp-cert-out", signerCertFile.toString());
    Assert.assertTrue(out, out.contains("status=GOOD"));
    Assert.assertTrue(out, out.contains("producedAt="));
    Assert.assertEquals(certFormat, CertUtil.parseCert(signerCertFile.toFile()).certFormat());
  }

  @Test
  public void ocspStatusRevoked() throws Exception {
    CertVariant cert = issue();
    caManager.revokeCertificate(CA, cert.serialNumber(), CrlReason.KEY_COMPROMISE);
    String out = ok("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url(),
        "--serial", "0x" + cert.serialNumber().toString(16));
    // the reason by its name
    Assert.assertTrue(out, out.contains("status=revoked with reason=keyCompromise"));
  }

  @Test
  public void ocspStatusUnknownAndInvalidInput() throws Exception {
    String out = ok("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url(),
        "--serial", "0x123456789abcdef");
    Assert.assertTrue(out, out.contains("status="));
    Assert.assertFalse(out, out.contains("status=GOOD"));

    Result r = run("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url());
    Assert.assertNotEquals(0, r.exitCode);
    Assert.assertTrue(r.err, r.err.contains("neither serial nor cert is set"));
  }

  /** CMP and SCEP clients that cannot be started do not prevent OCSP. */
  @Test
  public void ocspWithoutCmpAndScep() throws Exception {
    String serial = issue().serialNumber().toString();
    Path cmpConf = home.resolve("xipki/etc/cmp-client.json");
    Path curlConf = home.resolve("xipki/etc/curl.json");

    // the configuration files are missing
    Assert.assertFalse(Files.exists(cmpConf));
    Assert.assertFalse(Files.exists(curlConf));
    assertOnlyOcspWorks(serial, true);
    // the same in the next commands of the shell
    assertOnlyOcspWorks(serial, true);

    // the configuration files are invalid
    try {
      Files.writeString(cmpConf, "no JSON");
      Files.writeString(curlConf, "no JSON");
      assertOnlyOcspWorks(serial, false);
    } finally {
      Files.deleteIfExists(cmpConf);
      Files.deleteIfExists(curlConf);
    }
  }

  // ----- helpers -----

  private void assertOnlyOcspWorks(String serial, boolean confMissing) {
    Result r = run("cmp-cacert", "--ca", CA, "--out", work.resolve("cmp-ca.der").toString());
    Assert.assertNotEquals(0, r.exitCode);
    if (confMissing) {
      Assert.assertTrue(r.err, r.err.contains("cmp-client.json"));
    }

    if (certFormat == CertFormat.X509) {
      r = run("scep-get-cert", "--url", url(), "--ca-cert", caCertFile.toString(),
          "--p12", work.resolve("none.p12").toString(), "--password", "CHANGEIT",
          "--serial", "1", "--out", work.resolve("scep.der").toString());
      Assert.assertNotEquals(0, r.exitCode);
      if (confMissing) {
        Assert.assertTrue(r.err, r.err.contains("curl.json"));
      }
    }

    String out = ok("ocsp-status", "--c509", "--issuer", caCertFile.toString(), "--url", url(),
        "--serial", serial);
    Assert.assertTrue(out, out.contains("status=GOOD"));

    if (certFormat == CertFormat.X509) {
      out = ok("ocsp-status", "--issuer", caCertFile.toString(), "--url", url(),
          "--serial", serial);
      Assert.assertTrue(out, out.contains("status=good"));
    }
  }

  private static CertVariant issue() throws Exception {
    String subject = "CN=c" + COUNTER.incrementAndGet() + ".example.org,O=myorg,C=DE";
    return CertUtil.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS, subject,
        null, null).cert());
  }

  private static String url() {
    return "http://127.0.0.1:" + httpServer.getAddress().getPort() + "/ocsp";
  }

  private static String ok(String... args) {
    Result r = run(args);
    Assert.assertEquals(String.join(" ", args) + "\nout: " + r.out + "\nerr: " + r.err,
        0, r.exitCode);
    return r.out;
  }

  private static Result run(String... args) {
    InputStream oldIn = System.in;
    PrintStream oldOut = System.out;
    StringWriter out = new StringWriter();
    StringWriter err = new StringWriter();
    ByteArrayOutputStream sysOut = new ByteArrayOutputStream();
    try {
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
