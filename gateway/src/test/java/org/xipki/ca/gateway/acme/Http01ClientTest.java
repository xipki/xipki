// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

/**
 * JUnit test case of {@link Http01Client}.
 * @author Lijun Liao (xipki)
 */
public class Http01ClientTest {

  private static final String PATH = "/.well-known/acme-challenge/token";

  private ServerSocket serverSocket;

  private Thread serverThread;

  private final List<String> requests = Collections.synchronizedList(new ArrayList<>());

  private final AtomicReference<Function<String, String>> handler =
      new AtomicReference<>();

  @Before
  public void startServer() throws IOException {
    serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
    serverThread = new Thread(() -> {
      while (!serverSocket.isClosed()) {
        try (Socket socket = serverSocket.accept()) {
          String request = readRequest(socket.getInputStream());
          requests.add(request);
          OutputStream out = socket.getOutputStream();
          out.write(handler.get().apply(request).getBytes(StandardCharsets.ISO_8859_1));
          out.flush();
        } catch (IOException ex) {
          // server closed
        }
      }
    });
    serverThread.setDaemon(true);
    serverThread.start();
  }

  @After
  public void stopServer() throws Exception {
    serverSocket.close();
    serverThread.join(5000);
  }

  private Http01Client client() {
    int port = serverSocket.getLocalPort();
    return new Http01Client(host -> {
      if (host.equals("forbidden.test")) {
        throw new UnknownHostException("host resolves to forbidden address");
      }
      return new InetAddress[]{InetAddress.getLoopbackAddress()};
    }, null, port, port);
  }

  /** The total timeout applies to all addresses together, not to each of them. */
  @Test(timeout = 60_000)
  public void totalTimeoutForManyAddresses() throws Exception {
    InetAddress loopback = InetAddress.getLoopbackAddress();
    int port;
    try (ServerSocket server = new ServerSocket(0, 1, loopback)) {
      port = server.getLocalPort();
    }

    // The connects to the closed port are refused at once. All of them together take much
    // longer than the timeout.
    InetAddress[] addresses = new InetAddress[1_000_000];
    Arrays.fill(addresses, loopback);
    Http01Client client = new Http01Client(host -> addresses, null, port, port, 500);
    assertTimeout(client, 500);
  }

  /** A server which sends its TLS handshake byte by byte does not extend the total timeout. */
  @Test(timeout = 60_000)
  public void totalTimeoutForSlowTlsHandshake() throws Exception {
    try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
      int port = server.getLocalPort();
      Thread thread = new Thread(() -> {
        try (Socket socket = server.accept()) {
          readRequest(socket.getInputStream());
          socket.getOutputStream().write(("HTTP/1.1 302 Found\r\nLocation: https://example.com:"
              + port + "/\r\nContent-Length: 0\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
        } catch (IOException ex) {
          return;
        }

        try (Socket socket = server.accept()) {
          OutputStream out = socket.getOutputStream();
          // header of a handshake record with 16 KB, followed by its content
          out.write(new byte[] {0x16, 3, 3, 0x40, 0});
          for (int i = 0; i < 100; i++) {
            out.write(2);
            out.flush();
            Thread.sleep(100);
          }
        } catch (IOException | InterruptedException ex) {
          // closed by the client
        }
      });
      thread.setDaemon(true);
      thread.start();

      Http01Client client = new Http01Client(
          host -> new InetAddress[] {InetAddress.getLoopbackAddress()},
          (SSLSocketFactory) SSLSocketFactory.getDefault(), port, port, 1500);
      assertTimeout(client, 1500);
    }
  }

  private static void assertTimeout(Http01Client client, int timeoutMs) {
    long start = System.nanoTime();
    Assert.assertThrows(IOException.class, () -> client.get("example.com", PATH));
    long ms = (System.nanoTime() - start) / 1_000_000;
    Assert.assertTrue("failed too early, after " + ms + " ms", ms >= timeoutMs - 100);
    Assert.assertTrue("ended only after " + ms + " ms", ms < timeoutMs + 3000);
  }

  @Test
  public void contentLength() throws IOException {
    handler.set(req -> "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde");
    byte[] body = client().get("example.com", PATH);
    Assert.assertEquals("abcde", new String(body, StandardCharsets.UTF_8));

    String request = requests.get(0);
    Assert.assertTrue(request, request.startsWith("GET " + PATH + " HTTP/1.1\r\n"));
    Assert.assertTrue(request, request.contains("\r\nHost: example.com\r\n"));
  }

  @Test
  public void chunked() throws IOException {
    handler.set(req -> "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        + "3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n");
    Assert.assertEquals("abcde", new String(client().get("example.com", PATH),
        StandardCharsets.UTF_8));
  }

  @Test
  public void readUntilClose() throws IOException {
    handler.set(req -> "HTTP/1.0 200 OK\r\n\r\nabcde");
    Assert.assertEquals("abcde", new String(client().get("example.com", PATH),
        StandardCharsets.UTF_8));
  }

  @Test
  public void non200IsRejected() {
    handler.set(req -> "HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nabcde");
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));
  }

  @Test
  public void bodyTooLarge() {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 5000; i++) {
      sb.append('a');
    }
    String body = sb.toString();

    handler.set(req -> "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + body);
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));

    handler.set(req -> "HTTP/1.0 200 OK\r\n\r\n" + body);
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));
  }

  @Test
  public void chunkSizeOverflowIsRejected() {
    // 1 + 0x7fffffff overflows int: must be rejected, not allocate 2 GB
    handler.set(req -> "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        + "1\r\na\r\n7fffffff\r\n");
    assertRejected("chunk size overflow");
  }

  @Test
  public void chunkedBodyTooLarge() {
    StringBuilder sb = new StringBuilder("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    // 5 chunks of 1000 bytes: more than 4 KB in total
    String chunk = "a".repeat(1000);
    for (int i = 0; i < 5; i++) {
      sb.append("3e8\r\n").append(chunk).append("\r\n");
    }
    sb.append("0\r\n\r\n");
    String response = sb.toString();
    handler.set(req -> response);
    assertRejected("chunked body too large");
  }

  @Test
  public void malformedResponsesAreRejected() {
    String[] responses = {
        // invalid status line
        "HTTP/1.1\r\n\r\n",
        "FOO 200 OK\r\n\r\n",
        "HTTP/1.1 abc OK\r\n\r\n",
        // invalid header line
        "HTTP/1.1 200 OK\r\nno-colon\r\n\r\nabc",
        // duplicated Content-Length (request smuggling)
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        // invalid Content-Length
        "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nab",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nab",
        // Content-Length larger than the body
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab",
        // invalid chunk size and terminator
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
        // redirect without Location, with invalid Location, to an unsupported scheme
        "HTTP/1.1 302 Found\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: http://[bad\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: ftp://example.com/x\r\n\r\n",
        // response ends in the header
        "HTTP/1.1 200 OK\r\nContent-",
    };
    for (String response : responses) {
      handler.set(req -> response);
      assertRejected(response);
    }
  }

  @Test
  public void headerTooLarge() {
    handler.set(req -> "HTTP/1.1 200 OK\r\nX-Big: " + "a".repeat(9000) + "\r\n\r\nabc");
    assertRejected("header too large");
  }

  @Test
  public void chunkedWinsOverContentLength() throws IOException {
    handler.set(req -> "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n"
        + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    Assert.assertEquals("abc", new String(client().get("example.com", PATH),
        StandardCharsets.UTF_8));
  }

  @Test
  public void lfOnlyLineEndingsAndRelativeRedirect() throws IOException {
    handler.set(req -> req.startsWith("GET " + PATH + " ")
        ? "HTTP/1.1 301 Moved\nLocation: /other?x=1\n\n"
        : "HTTP/1.1 200 OK\nContent-Length: 2\n\nok");
    Assert.assertEquals("ok", new String(client().get("example.com", PATH),
        StandardCharsets.UTF_8));
    Assert.assertTrue(requests.get(1), requests.get(1).startsWith("GET /other?x=1 HTTP/1.1"));
    Assert.assertTrue(requests.get(1), requests.get(1).contains("\r\nHost: example.com\r\n"));
  }

  private void assertRejected(String name) {
    try {
      client().get("example.com", PATH);
      Assert.fail(name + ": accepted");
    } catch (IOException ex) {
      // expected
    } catch (RuntimeException | OutOfMemoryError ex) {
      throw new AssertionError(name + ": rejected with " + ex + " instead of an IOException", ex);
    }
  }

  @Test
  public void redirectIsFollowed() throws IOException {
    int port = serverSocket.getLocalPort();
    handler.set(req -> req.startsWith("GET " + PATH + " ")
        ? "HTTP/1.1 302 Found\r\nLocation: http://other.example.com:" + port
            + "/new?a=b\r\nContent-Length: 0\r\n\r\n"
        : "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde");

    Assert.assertEquals("abcde", new String(client().get("example.com", PATH),
        StandardCharsets.UTF_8));
    Assert.assertEquals(2, requests.size());
    String request = requests.get(1);
    Assert.assertTrue(request, request.startsWith("GET /new?a=b HTTP/1.1\r\n"));
    Assert.assertTrue(request, request.contains("\r\nHost: other.example.com\r\n"));
  }

  @Test
  public void redirectToForbiddenHostIsRejected() {
    int port = serverSocket.getLocalPort();
    handler.set(req -> "HTTP/1.1 302 Found\r\nLocation: http://forbidden.test:" + port
        + "/\r\nContent-Length: 0\r\n\r\n");
    Assert.assertThrows(UnknownHostException.class, () -> client().get("example.com", PATH));
    Assert.assertEquals(1, requests.size());
  }

  @Test
  public void redirectToOtherPortIsRejected() {
    handler.set(req -> "HTTP/1.1 302 Found\r\nLocation: http://example.com:8080/\r\n"
        + "Content-Length: 0\r\n\r\n");
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));
  }

  @Test
  public void redirectToHttpsWithoutSslIsRejected() {
    int port = serverSocket.getLocalPort();
    handler.set(req -> "HTTP/1.1 302 Found\r\nLocation: https://example.com:" + port
        + "/\r\nContent-Length: 0\r\n\r\n");
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));
  }

  @Test
  public void tooManyRedirects() {
    handler.set(req -> "HTTP/1.1 302 Found\r\nLocation: " + PATH + "\r\nContent-Length: 0\r\n\r\n");
    Assert.assertThrows(IOException.class, () -> client().get("example.com", PATH));
    // initial request + 5 redirects
    Assert.assertEquals(6, requests.size());
  }

  private static String readRequest(InputStream in) throws IOException {
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    int b;
    while ((b = in.read()) != -1) {
      bout.write(b);
      byte[] bytes = bout.toByteArray();
      int n = bytes.length;
      if (n >= 4 && bytes[n - 4] == '\r' && bytes[n - 3] == '\n'
          && bytes[n - 2] == '\r' && bytes[n - 1] == '\n') {
        break;
      }
    }
    return new String(bout.toByteArray(), StandardCharsets.ISO_8859_1);
  }

}
