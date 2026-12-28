// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.qa;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.C509Util;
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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The OCSP commands of the QA shell for C509 certificates, executed as in the CLI
 * (picocli, root command of the module) in a temporary shell home, against the C509 OCSP server
 * ({@link OcspServer}, store {@code xipki-ca-db} on the CA database of {@link CaH2TestEnv}) in
 * the HTTP server of the JDK.
 *
 * @author Lijun Liao (xipki)
 */
public class QaC509OcspH2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static final String CT_RESPONSE = "application/c509-ocspresp+cbor";

  private static final AtomicInteger COUNTER = new AtomicInteger();

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static OcspServer ocspServer;

  private static HttpServer httpServer;

  private static Path caCertFile;

  private static Path work;

  @BeforeClass
  public static void init() throws Exception {
    Path home = Files.createTempDirectory("xipki-qa-shell-c509");
    work = Files.createDirectories(home.resolve("work"));
    Path etc = Files.createDirectories(home.resolve("xipki/etc"));
    Files.writeString(etc.resolve("security.json"), "{}");

    env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(CertFormat.C509));
    caManager = env.caManager();
    caCertFile = work.resolve("ca.cbor");
    Files.write(caCertFile, env.c509CaCert().getEncoded());

    byte[] signerKeystore = KeyUtil.generateC509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters("CHANGEIT".toCharArray())).keystore();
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
      byte[] response = ocspServer.answer(OcspType.C509, responder, request, false).response();
      exchange.getResponseHeaders().set("Content-Type", CT_RESPONSE);
      exchange.sendResponseHeaders(200, response.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(response);
      }
    } finally {
      exchange.close();
    }
  }

  @AfterClass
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
  public void goodAndRevoked() throws Exception {
    C509Cert good = issue();
    Path goodFile = work.resolve("good.cbor");
    Files.write(goodFile, good.getEncoded());
    C509Cert revoked = issue();
    caManager.revokeCertificate(CA, revoked.serialNumber(), CrlReason.KEY_COMPROMISE);

    String out = ok(args("--cert", goodFile.toString(), "--exp-status", "good", "--nonce", "-v"));
    Assert.assertTrue(out, out.contains("OCSP response is valid"));
    ok(args("--cert", goodFile.toString(), "--exp-status", "good", "--exp-sig-alg",
        "SHA256withECDSA"));
    ok(args("--serial", hex(revoked), "--exp-status", "keyCompromise"));
    ok(args("--serial", hex(good) + "," + hex(revoked), "--exp-status", "good,keyCompromise"));
  }

  @Test
  public void notIssued() throws Exception {
    ok(args("--serial", "0x123456789abcdef", "--exp-status", "notIssued"));
  }

  @Test
  public void unexpectedStatus() throws Exception {
    Result r = run(args("--serial", hex(issue()), "--exp-status", "keyCompromise"));
    Assert.assertNotEquals(0, r.exitCode);
    Assert.assertTrue(r.out, r.out.contains("is='good', but expected='keyCompromise'"));

    // successful response, although an error is expected
    r = run(args("--serial", hex(issue()), "--exp-error", "malformedRequest"));
    Assert.assertNotEquals(0, r.exitCode);
    Assert.assertTrue(r.out, r.out.contains("is successful, but expected 'malformedRequest'"));

    // C509 OCSP responses have no certHash
    r = run(args("--serial", hex(issue()), "--exp-status", "good", "--exp-certhash", "required"));
    Assert.assertNotEquals(0, r.exitCode);
    Assert.assertTrue(r.out, r.out.contains("OCSP.CERTHASH"));
  }

  @Test
  public void unknownIssuer() throws Exception {
    Path issuer = work.resolve("other-issuer.cbor");
    Files.write(issuer, issue().getEncoded());
    ok("qa-ocsp-status", "--url", url(), "--issuer", issuer.toString(), "--serial", "2",
        "--exp-error", "malformedRequest");

    // an error, although a status is expected
    Result r = run("qa-ocsp-status", "--url", url(), "--issuer", issuer.toString(),
        "--serial", "2", "--exp-status", "good");
    Assert.assertNotEquals(0, r.exitCode);
    Assert.assertTrue(r.out, r.out.contains("OCSP.STATUS"));
  }

  @Test
  public void batch() throws Exception {
    C509Cert revoked = issue();
    caManager.revokeCertificate(CA, revoked.serialNumber(), CrlReason.SUPERSEDED);
    Path snFile = work.resolve("sn.txt");
    Files.writeString(snFile, hex(issue()) + ",good\n" + hex(revoked) + ",superseded\n"
        + "0x123456789abcdef,not-issued\n");
    Path outDir = work.resolve("batch");
    String out = ok("batch-ocsp-status", "--issuer", caCertFile.toString(), "--url", url(),
        "--sn-file", snFile.toString(), "--out-dir", outDir.toString(),
        "--unknown-as", "notIssued", "--save-req", "--save-resp");
    Assert.assertTrue(out, out.contains("successful: 4"));
    Assert.assertTrue(Files.exists(
        outDir.resolve("messages/123456789abcdef/response.cbor")));
  }

  @Test
  public void speed() throws Exception {
    ok("speed-ocsp-status", "--issuer", caCertFile.toString(), "--url", url(),
        "--serial", hex(issue()), "--duration", "1s", "--thread", "1", "--max-num", "5");
  }

  // ----- helpers -----

  private static C509Cert issue() throws Exception {
    String subject = "CN=c" + COUNTER.incrementAndGet() + ".example.org,O=myorg,C=DE";
    return C509Util.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS, subject,
        null, null).cert());
  }

  private static String hex(C509Cert cert) {
    return "0x" + cert.serialNumber().toString(16);
  }

  /** qa-ocsp-status with the issuer, the URL and the given arguments. */
  private static String[] args(String... args) {
    List<String> list = new ArrayList<>(List.of("qa-ocsp-status", "--issuer",
        caCertFile.toString(), "--url", url()));
    list.addAll(List.of(args));
    return list.toArray(new String[0]);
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
      CommandLine cl = new CommandLine(new QaShellMain.RootCommand());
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
