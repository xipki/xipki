// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.acme.client.AcmeTransport;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;

/**
 * Timeout of the HTTP transport of the ACME client.
 *
 * @author Lijun Liao (xipki)
 */
public class HttpTransportTest {

  /** The server accepts the connection, but does not answer. */
  @Test(timeout = 30000)
  public void serverWithoutAnswer() throws Exception {
    try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      String url = "http://" + server.getInetAddress().getHostAddress() + ":"
          + server.getLocalPort() + "/directory";
      AcmeTransport transport = new AcmeTransport.HttpTransport(null, null, 2000, 200);
      Assert.assertThrows(SocketTimeoutException.class,
          () -> transport.send("GET", url, null, null, null));
    }
  }

}
