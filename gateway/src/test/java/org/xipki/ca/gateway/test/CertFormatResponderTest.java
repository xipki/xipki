// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.gateway.CaServers;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayResponder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.CertFormat;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.http.HttpResponse;

import java.util.List;

/**
 * Tests of EST for X.509 and C509 in one gateway: the URL determines the CA, and the CA the format.
 *
 * @author Lijun Liao (xipki)
 */
public class CertFormatResponderTest {

  private static final String SDK = "\"sdkClient\": {\"serverUrl\": "
      + "\"https://localhost:8444/ca/\", \"ssl\": {\"storeType\": \"pkcs12\"}}";

  private static final String X509 = "{\"certFormat\": \"X509\", \"caNames\": [\"subca\"], "
      + SDK + "}";

  private static final String C509 = "{\"certFormat\": \"C509\", \"caNames\": [\"C509SubCA\"], "
      + SDK + "}";

  private static final int SC_X509 = 210;

  private static final int SC_C509 = 211;

  private static final GatewayResponder X509_RESPONDER =
      (path, request, httpRequest, event) -> new HttpResponse(SC_X509);

  private static final GatewayResponder C509_RESPONDER =
      (path, request, httpRequest, event) -> new HttpResponse(SC_C509);

  private static final List<GatewayConf.CaProfileConf> ALIASES = List.of(
      new GatewayConf.CaProfileConf("default", "subca", "tls"),
      new GatewayConf.CaProfileConf("c5", "c509subca", "tls"));

  @Test
  public void urlDeterminesFormat() throws Exception {
    GatewayResponder responder = caServers(X509 + "," + C509)
        .responder(X509_RESPONDER, C509_RESPONDER, ALIASES);

    for (String path : new String[]{"/cacerts", "/default/cacerts", "/subca/tls/cacerts",
        "/SubCA/cacerts"}) {
      Assert.assertEquals(path, SC_X509, service(responder, path));
    }

    for (String path : new String[]{"/c5/cacerts", "/C5/cacerts", "/c509subca/tls/cacerts",
        "/C509SUBCA/cacerts"}) {
      Assert.assertEquals(path, SC_C509, service(responder, path));
    }

    // a path with CA and profile does not contain an alias
    for (String path : new String[]{"/", "/unknown/cacerts", "/unknown/tls/cacerts",
        "/c5/tls/cacerts"}) {
      Assert.assertEquals(path, 404, service(responder, path));
    }
    AuditEvent event = new AuditEvent("test");
    responder.service("/unknown/cacerts", null, new TestHttpRequest("GET"), event);
    Assert.assertEquals(AuditStatus.FAILED, event.status());
  }

  @Test
  public void noDefaultAlias() throws Exception {
    GatewayResponder responder = caServers(X509 + "," + C509)
        .responder(X509_RESPONDER, C509_RESPONDER, null);
    Assert.assertEquals(404, service(responder, "/cacerts"));
    Assert.assertEquals(SC_C509, service(responder, "/c509subca/tls/cacerts"));
  }

  /** With one CA server, all requests go to its responder. */
  @Test
  public void oneFormat() throws Exception {
    CaServers caServers = caServers(C509);
    Assert.assertNull(caServers.sdkClient(CertFormat.X509));
    Assert.assertNotNull(caServers.sdkClient(CertFormat.C509));
    Assert.assertSame(C509_RESPONDER, caServers.responder(null, C509_RESPONDER, ALIASES));
    // ACME, CMP and SCEP
    Assert.assertThrows(InvalidConfException.class, caServers::x509SdkClient);

    caServers = new CaServers(parse("{" + SDK + "}").caServers(), null);
    Assert.assertNull(caServers.sdkClient(CertFormat.C509));
    Assert.assertNotNull(caServers.x509SdkClient());
    Assert.assertSame(X509_RESPONDER, caServers.responder(X509_RESPONDER, null, ALIASES));
  }

  /** A missing certFormat means X.509. */
  @Test
  public void missingCertFormat() throws Exception {
    CaServers caServers = caServers("{" + SDK + "}");
    Assert.assertNotNull(caServers.x509SdkClient());
    Assert.assertNull(caServers.sdkClient(CertFormat.C509));

    GatewayResponder responder =
        caServers(X509.replace("\"certFormat\": \"X509\", ", "") + "," + C509)
            .responder(X509_RESPONDER, C509_RESPONDER, ALIASES);
    Assert.assertEquals(SC_X509, service(responder, "/cacerts"));
    Assert.assertEquals(SC_C509, service(responder, "/c5/cacerts"));
  }

  @Test
  public void invalidConf() throws Exception {
    Assert.assertNull(parse("{}").caServers());
    for (String caServers : new String[]{
        "",
        X509 + "," + X509,                               // two servers of the same format
        X509 + "," + C509.replace("C509SubCA", "SUBCA"), // CA in both servers
        X509 + "," + C509.replace("[\"C509SubCA\"]", "[]"),
        X509.replace("X509", "X500")}) {
      Assert.assertThrows(caServers, CodecException.class,
          () -> parse("{\"caServers\": [" + caServers + "]}"));
    }
    Assert.assertThrows(CodecException.class,
        () -> parse("{" + SDK + ", \"caServers\": [" + X509 + "]}"));

    // alias with unknown CA
    CaServers both = caServers(X509 + "," + C509);
    Assert.assertThrows(InvalidConfException.class,
        () -> both.responder(X509_RESPONDER, C509_RESPONDER,
            List.of(new GatewayConf.CaProfileConf("default", "unknown", "tls"))));
  }

  private static GatewayConf.ProtocolConf parse(String json) throws Exception {
    return GatewayConf.ProtocolConf.parse0(JsonParser.parseMap(json, true));
  }

  private static CaServers caServers(String json) throws Exception {
    return new CaServers(parse("{\"caServers\": [" + json + "]}").caServers(), null);
  }

  private static int service(GatewayResponder responder, String path) {
    return responder.service(path, null, new TestHttpRequest("GET"), new AuditEvent("test"))
        .statusCode();
  }

}
