// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client.test.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509ErrorOCSPResponse;
import org.xipki.c509.ocsp.C509OCSPRequest;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509PerIssuerOCSPResponse;
import org.xipki.c509.ocsp.C509ResponseStatus;
import org.xipki.c509.ocsp.C509SimpleOCSPResponse;
import org.xipki.c509.ocsp.C509SingleCertResponse;
import org.xipki.ocsp.client.C509HttpOcspRequestor;
import org.xipki.ocsp.client.OcspRequestorException;
import org.xipki.ocsp.client.OcspResponseException;
import org.xipki.ocsp.client.RequestOptions;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.http.ReqRespDebug;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Integration test of {@link C509HttpOcspRequestor} against a real OCSP responder, see
 * {@link OcspTestResponder}. Misbehaving responders are simulated by replaying a response
 * captured for another request.
 *
 * @author Lijun Liao (xipki)
 */
public class HttpOcspRequestorTest {

  private static final BigInteger SN_GOOD = OcspTestResponder.SN_GOOD;

  private static final BigInteger SN_REVOKED = OcspTestResponder.SN_REVOKED;

  private static OcspTestResponder server;

  private static C509HttpOcspRequestor requestor;

  private static CertVariant caCert;

  @BeforeClass
  public static void init() throws Exception {
    server = new OcspTestResponder();
    caCert = CertVariant.ofC509(server.caCert());
    requestor = newRequestor(null);
  }

  @AfterClass
  public static void shutdown() {
    if (server != null) {
      server.close();
    }
  }

  @Test
  public void goodAndRevokedViaPost() throws Exception {
    Map<BigInteger, C509CertStatus> statuses = statuses(requestor.ask(caCert,
        new BigInteger[] {SN_GOOD, SN_REVOKED}, server.url("/ocsp"), options(), null));
    Assert.assertEquals("POST", server.lastMethod());
    Assert.assertEquals(C509OCSPRequest.Kind.BASIC, lastRequestKind());
    Assert.assertEquals(C509CertStatus.Kind.GOOD, statuses.get(SN_GOOD).kind());
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, statuses.get(SN_REVOKED).kind());
  }

  @Test
  public void singleSerialNumberUsesSimpleRequest() throws Exception {
    Map<BigInteger, C509CertStatus> statuses =
        statuses(requestor.ask(caCert, SN_REVOKED, server.url("/ocsp"), options(), null));
    Assert.assertEquals(C509OCSPRequest.Kind.SIMPLE, lastRequestKind());
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, statuses.get(SN_REVOKED).kind());
  }

  @Test
  public void viaGet() throws Exception {
    RequestOptions options = options();
    options.setUseHttpGetForRequest(true);
    Map<BigInteger, C509CertStatus> statuses =
        statuses(requestor.ask(caCert, SN_GOOD, server.url("/ocsp"), options, null));
    Assert.assertEquals("GET", server.lastMethod());
    Assert.assertEquals(C509CertStatus.Kind.GOOD, statuses.get(SN_GOOD).kind());
  }

  @Test
  public void nonceIsSentAndChecked() throws Exception {
    // useNonce is true by default: the responder echoes the nonce, and the client checks it
    ReqRespDebug debug = new ReqRespDebug(true, true);
    requestor.ask(caCert, SN_GOOD, server.url("/ocsp"), options(), debug);
    Assert.assertNotNull("nonce in the request",
        C509OCSPRequest.parse(debug.get(0).request()).nonce());
  }

  @Test
  public void replayedResponseWithOtherNonceIsRejected() throws Exception {
    server.setFixedResponse(capture(SN_GOOD, true));
    Assert.assertThrows(OcspResponseException.OcspNonceUnmatched.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/fixed"), options(), null));
  }

  @Test
  public void responseWithoutNonce() throws Exception {
    server.setFixedResponse(capture(SN_GOOD, false));
    Assert.assertThrows(OcspResponseException.OcspNonceUnmatched.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/fixed"), options(), null));

    RequestOptions options = options();
    options.setAllowNoNonceInResponse(true);
    Assert.assertEquals(C509CertStatus.Kind.GOOD, statuses(requestor.ask(caCert, SN_GOOD,
        server.url("/fixed"), options, null)).get(SN_GOOD).kind());
  }

  @Test
  public void responseForOtherSerialNumberIsRejected() throws Exception {
    server.setFixedResponse(capture(SN_GOOD, false));
    Assert.assertThrows(OcspResponseException.OcspTargetUnmatched.class,
        () -> requestor.ask(caCert, SN_REVOKED, server.url("/fixed"), noNonce(), null));
  }

  @Test
  public void responseForOtherSerialNumbersIsRejected() throws Exception {
    server.setFixedResponse(capture(new BigInteger[] {SN_GOOD, SN_REVOKED}));
    BigInteger other = SN_REVOKED.add(BigInteger.TEN);
    Assert.assertThrows(OcspResponseException.OcspTargetUnmatched.class,
        () -> requestor.ask(caCert, new BigInteger[] {SN_GOOD, other},
            server.url("/fixed"), noNonce(), null));
  }

  @Test
  public void responseWithTooFewEntriesIsRejected() throws Exception {
    server.setFixedResponse(capture(SN_GOOD, false));
    Assert.assertThrows(OcspResponseException.OcspTargetUnmatched.class,
        () -> requestor.ask(caCert, new BigInteger[] {SN_GOOD, SN_REVOKED},
            server.url("/fixed"), noNonce(), null));
  }

  @Test
  public void unsuccessfulResponseIsReturned() throws Exception {
    // the responder does not know the issuer: malformedRequest
    CertVariant otherIssuer = CertVariant.ofC509(
        OcspTestResponder.certOf(OcspTestResponder.newKeystore()));
    C509OCSPResponse resp =
        requestor.ask(otherIssuer, SN_GOOD, server.url("/ocsp"), options(), null);
    Assert.assertEquals(C509OCSPResponse.Kind.ERROR, resp.kind());
    Assert.assertEquals(C509ResponseStatus.malformedRequest,
        ((C509ErrorOCSPResponse) resp).status());
  }

  @Test
  public void wrongContentTypeIsRejected() {
    Assert.assertThrows(OcspResponseException.ResponderUnreachable.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/wrong-type"), options(), null));
  }

  @Test
  public void httpErrorIsRejected() {
    Assert.assertThrows(OcspResponseException.ResponderUnreachable.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/error"), options(), null));
  }

  @Test
  public void invalidResponseIsRejected() throws Exception {
    server.setFixedResponse(new byte[] {(byte) 0x84, 0x01});
    Assert.assertThrows(OcspResponseException.InvalidResponse.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/fixed"), options(), null));
  }

  @Test
  public void signedRequest() throws Exception {
    C509HttpOcspRequestor signingRequestor = newRequestor(server.newRequestorConf());
    RequestOptions options = options();
    options.setSignRequest(true);
    Map<BigInteger, C509CertStatus> statuses = statuses(signingRequestor.ask(caCert,
        new BigInteger[] {SN_GOOD, SN_REVOKED}, server.url("/ocsp"), options, null));
    Assert.assertEquals(C509OCSPRequest.Kind.BASIC, lastRequestKind());
    Assert.assertEquals(2, statuses.size());

    // also a single serial number is sent in a signed request
    statuses(signingRequestor.ask(caCert, SN_GOOD, server.url("/ocsp"), options, null));
    Assert.assertEquals(C509OCSPRequest.Kind.BASIC, lastRequestKind());
  }

  @Test
  public void signedRequestWithoutSignerIsRejected() {
    RequestOptions options = options();
    options.setSignRequest(true);
    Assert.assertThrows(OcspRequestorException.class,
        () -> requestor.ask(caCert, SN_GOOD, server.url("/ocsp"), options, null));
  }

  // ----- helpers -----

  private static C509HttpOcspRequestor newRequestor(String confFile) {
    C509HttpOcspRequestor ret = new C509HttpOcspRequestor();
    ret.setSecurityFactory(server.securities().securityFactory());
    ret.setConfFile(confFile);
    ret.init();
    return ret;
  }

  private static C509OCSPRequest.Kind lastRequestKind() throws Exception {
    return C509OCSPRequest.parse(server.lastRequest()).kind();
  }

  private static RequestOptions options() {
    return new RequestOptions();
  }

  private static RequestOptions noNonce() {
    RequestOptions options = new RequestOptions();
    options.setUseNonce(false);
    return options;
  }

  /** Returns a real response of the responder to a request for the given serial number. */
  private static byte[] capture(BigInteger serial, boolean useNonce) throws Exception {
    RequestOptions options = options();
    options.setUseNonce(useNonce);
    ReqRespDebug debug = new ReqRespDebug(false, true);
    requestor.ask(caCert, serial, server.url("/ocsp"), options, debug);
    return debug.get(0).response();
  }

  /** Returns a real response (without nonce) for the given serial numbers. */
  private static byte[] capture(BigInteger[] serials) throws Exception {
    ReqRespDebug debug = new ReqRespDebug(false, true);
    requestor.ask(caCert, serials, server.url("/ocsp"), noNonce(), debug);
    return debug.get(0).response();
  }

  private static Map<BigInteger, C509CertStatus> statuses(C509OCSPResponse resp) {
    Map<BigInteger, C509CertStatus> statuses = new LinkedHashMap<>();
    if (resp.kind() == C509OCSPResponse.Kind.SIMPLE) {
      C509SingleCertResponse answer = ((C509SimpleOCSPResponse) resp).answer();
      statuses.put(answer.serialNumber(), answer.status());
    } else {
      Assert.assertEquals(C509OCSPResponse.Kind.BASIC, resp.kind());
      for (C509PerIssuerOCSPResponse perIssuer : ((C509BasicOCSPResponse) resp).responses()) {
        for (C509SingleCertResponse answer : perIssuer.answers()) {
          statuses.put(answer.serialNumber(), answer.status());
        }
      }
    }
    return statuses;
  }

}
