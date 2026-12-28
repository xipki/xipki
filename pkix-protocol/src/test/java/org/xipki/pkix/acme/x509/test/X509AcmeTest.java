// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.acme.x509.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.acme.x509.X509AccountResponse;
import org.xipki.pkix.acme.x509.X509AuthzResponse;
import org.xipki.pkix.acme.x509.X509ChallengeResponse;
import org.xipki.pkix.acme.x509.X509FinalizeOrderPayload;
import org.xipki.pkix.acme.x509.X509Identifier;
import org.xipki.pkix.acme.x509.X509JoseMessage;
import org.xipki.pkix.acme.x509.X509KeyChangeInnerPayload;
import org.xipki.pkix.acme.x509.X509NewAccountPayload;
import org.xipki.pkix.acme.x509.X509NewOrderPayload;
import org.xipki.pkix.acme.x509.X509OrderResponse;
import org.xipki.pkix.acme.x509.X509OrdersResponse;
import org.xipki.pkix.acme.x509.X509Problem;
import org.xipki.pkix.acme.x509.X509RevokeCertPayload;
import org.xipki.pkix.acme.x509.X509Subproblem;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests of the JSON ACME messages (RFC 8555) used for X.509: encoding and parsing, and the
 * examples of RFC 8555. The counterpart of {@code C509AcmeTest} for C509.
 *
 * @author Lijun Liao (xipki)
 */
public class X509AcmeTest {

  /** Encodes the message as JSON text and parses it again. */
  private static JsonMap roundTrip(JsonEncodable message) throws Exception {
    return JsonParser.parseMap(JsonBuilder.toJson(message.toCodec()), false);
  }

  @Test
  public void testAccount() throws Exception {
    X509AccountResponse account = new X509AccountResponse(AccountStatus.valid,
        List.of("mailto:admin@example.org"), null, Boolean.TRUE,
        "https://example.com/acme/orders/rzGoeA");
    X509AccountResponse parsed = X509AccountResponse.parse(roundTrip(account));
    Assert.assertEquals(AccountStatus.valid, parsed.status());
    Assert.assertEquals(List.of("mailto:admin@example.org"), parsed.contact());
    Assert.assertEquals(Boolean.TRUE, parsed.termsOfServiceAgreed());
    Assert.assertEquals("https://example.com/acme/orders/rzGoeA", parsed.orders());
    Assert.assertNull(parsed.externalAccountBinding());

    // the deactivation request (RFC 8555, Section 7.3.6) contains only the status
    JsonMap json = roundTrip(
        new X509AccountResponse(AccountStatus.deactivated, null, null, null, null));
    Assert.assertEquals(List.of("status"), json.getKeys());
    Assert.assertEquals("deactivated", json.getString("status"));
  }

  @Test
  public void testNewAccount() throws Exception {
    X509JoseMessage eab = new X509JoseMessage("cHJvdA", "cGF5bG9hZA", "c2ln");
    X509NewAccountPayload payload = new X509NewAccountPayload(Boolean.TRUE, null,
        List.of("mailto:cert-admin@example.org"), eab);
    X509NewAccountPayload parsed = X509NewAccountPayload.parse(roundTrip(payload));
    Assert.assertEquals(Boolean.TRUE, parsed.termsOfServiceAgreed());
    Assert.assertNull(parsed.onlyReturnExisting());
    Assert.assertEquals(List.of("mailto:cert-admin@example.org"), parsed.contact());
    Assert.assertEquals("cHJvdA", parsed.externalAccountBinding().getProtected());
    Assert.assertEquals("cGF5bG9hZA", parsed.externalAccountBinding().payload());
    Assert.assertEquals("c2ln", parsed.externalAccountBinding().signature());
  }

  @Test
  public void testOrder() throws Exception {
    List<X509Identifier> ids = List.of(new X509Identifier("dns", "www.example.org"),
        new X509Identifier("dns", "example.org"));
    X509OrderResponse order = new X509OrderResponse(OrderStatus.valid, "2016-01-20T14:09:07.99Z",
        "2016-01-01T00:00:00Z", "2016-01-08T00:00:00Z", ids,
        List.of("https://example.com/acme/authz/PAniVnsZcis"),
        "https://example.com/acme/order/TOlocE8rfgo/finalize",
        "https://example.com/acme/cert/mAt3xBGaobw");
    X509OrderResponse parsed = X509OrderResponse.parse(roundTrip(order));
    Assert.assertEquals(OrderStatus.valid, parsed.status());
    Assert.assertEquals("2016-01-20T14:09:07.99Z", parsed.expires());
    Assert.assertEquals("2016-01-01T00:00:00Z", parsed.notBefore());
    Assert.assertEquals("2016-01-08T00:00:00Z", parsed.notAfter());
    Assert.assertEquals(2, parsed.identifiers().size());
    Assert.assertEquals("www.example.org", parsed.identifiers().get(0).value());
    Assert.assertEquals(List.of("https://example.com/acme/authz/PAniVnsZcis"),
        parsed.authorizations());
    Assert.assertEquals("https://example.com/acme/order/TOlocE8rfgo/finalize",
        parsed.getFinalize());
    Assert.assertEquals("https://example.com/acme/cert/mAt3xBGaobw", parsed.certificate());

    X509NewOrderPayload newOrder = X509NewOrderPayload.parse(roundTrip(
        new X509NewOrderPayload(ids, null, null)));
    Assert.assertEquals(2, newOrder.identifiers().size());
    Assert.assertEquals("example.org", newOrder.identifiers().get(1).value());
    Assert.assertNull(newOrder.notBefore());

    X509OrdersResponse orders = X509OrdersResponse.parse(roundTrip(
        new X509OrdersResponse(List.of("https://example.com/acme/order/TOlocE8rfgo"))));
    Assert.assertEquals(List.of("https://example.com/acme/order/TOlocE8rfgo"), orders.orders());
  }

  @Test
  public void testAuthorizationAndChallenge() throws Exception {
    X509ChallengeResponse chall = new X509ChallengeResponse(ChallengeStatus.valid, "http-01",
        "https://example.com/acme/chall/prV_B7yEyA4", "DGyRejmCefe7v4NfDGDKfA",
        "2014-12-01T12:05:13.72Z");
    X509AuthzResponse authz = new X509AuthzResponse(AuthzStatus.valid, "2015-03-01T14:09:07.99Z",
        new X509Identifier("dns", "www.example.org"), List.of(chall));

    X509AuthzResponse parsed = X509AuthzResponse.parse(roundTrip(authz));
    Assert.assertEquals(AuthzStatus.valid, parsed.status());
    Assert.assertEquals("2015-03-01T14:09:07.99Z", parsed.expires());
    Assert.assertEquals("www.example.org", parsed.identifier().value());
    Assert.assertEquals(1, parsed.challenges().size());

    X509ChallengeResponse c = parsed.challenges().get(0);
    Assert.assertEquals(ChallengeStatus.valid, c.status());
    Assert.assertEquals("http-01", c.type());
    Assert.assertEquals("https://example.com/acme/chall/prV_B7yEyA4", c.url());
    Assert.assertEquals("DGyRejmCefe7v4NfDGDKfA", c.token());
    Assert.assertEquals("2014-12-01T12:05:13.72Z", c.validated());
  }

  @Test
  public void testRequestPayloads() throws Exception {
    Assert.assertEquals("MIIBPTCBxAIBADBFMQ",
        X509FinalizeOrderPayload.parse(
            roundTrip(new X509FinalizeOrderPayload("MIIBPTCBxAIBADBFMQ"))).csr());

    X509RevokeCertPayload revoke = X509RevokeCertPayload.parse(
        roundTrip(new X509RevokeCertPayload(4, "MIIEDTCCAvegAwIBAgIRAP8")));
    Assert.assertEquals(Integer.valueOf(4), revoke.reason());
    Assert.assertEquals("MIIEDTCCAvegAwIBAgIRAP8", revoke.certificate());
    // without reason
    Assert.assertNull(X509RevokeCertPayload.parse(
        roundTrip(new X509RevokeCertPayload(null, "MIIE"))).reason());

    Map<String, String> oldKey = new LinkedHashMap<>();
    oldKey.put("crv", "P-256");
    oldKey.put("kty", "EC");
    oldKey.put("x", "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0");
    oldKey.put("y", "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps");
    X509KeyChangeInnerPayload keyChange = X509KeyChangeInnerPayload.parse(roundTrip(
        new X509KeyChangeInnerPayload("https://example.com/acme/acct/evOfKhNU60wg", oldKey)));
    Assert.assertEquals("https://example.com/acme/acct/evOfKhNU60wg", keyChange.account());
    Assert.assertEquals(oldKey, keyChange.oldKey());
  }

  @Test
  public void testProblem() throws Exception {
    X509Problem problem = new X509Problem("urn:ietf:params:acme:error:malformed",
        "Some of the identifiers requested were rejected",
        List.of(new X509Subproblem("urn:ietf:params:acme:error:malformed",
            "Invalid underscore in DNS name \"_example.org\"",
            new X509Identifier("dns", "_example.org"))));
    X509Problem parsed = X509Problem.parse(roundTrip(problem));
    Assert.assertEquals("urn:ietf:params:acme:error:malformed", parsed.type());
    Assert.assertEquals("Some of the identifiers requested were rejected", parsed.detail());
    Assert.assertEquals(1, parsed.subproblems().size());
    Assert.assertEquals("_example.org", parsed.subproblems().get(0).identifier().value());
  }

  /** The examples of RFC 8555 (Sections 7.1.2 to 7.1.4, 7.3 and 6.7.1), as sent by a server. */
  @Test
  public void testRfcExamples() throws Exception {
    X509AccountResponse account = X509AccountResponse.parse(JsonParser.parseMap("{\n"
        + "  \"status\": \"valid\",\n"
        + "  \"contact\": [\n"
        + "    \"mailto:cert-admin@example.org\",\n"
        + "    \"mailto:admin@example.org\"\n"
        + "  ],\n"
        + "  \"termsOfServiceAgreed\": true,\n"
        + "  \"orders\": \"https://example.com/acme/orders/rzGoeA\"\n"
        + "}", false));
    Assert.assertEquals(AccountStatus.valid, account.status());
    Assert.assertEquals(2, account.contact().size());

    X509OrderResponse order = X509OrderResponse.parse(JsonParser.parseMap("{\n"
        + "  \"status\": \"valid\",\n"
        + "  \"expires\": \"2016-01-20T14:09:07.99Z\",\n"
        + "  \"identifiers\": [\n"
        + "    { \"type\": \"dns\", \"value\": \"www.example.org\" },\n"
        + "    { \"type\": \"dns\", \"value\": \"example.org\" }\n"
        + "  ],\n"
        + "  \"notBefore\": \"2016-01-01T00:00:00Z\",\n"
        + "  \"notAfter\": \"2016-01-08T00:00:00Z\",\n"
        + "  \"authorizations\": [\n"
        + "    \"https://example.com/acme/authz/PAniVnsZcis\",\n"
        + "    \"https://example.com/acme/authz/r4HqLzrSrpI\"\n"
        + "  ],\n"
        + "  \"finalize\": \"https://example.com/acme/order/TOlocE8rfgo/finalize\",\n"
        + "  \"certificate\": \"https://example.com/acme/cert/mAt3xBGaobw\"\n"
        + "}", false));
    Assert.assertEquals(OrderStatus.valid, order.status());
    Assert.assertEquals(2, order.authorizations().size());

    X509AuthzResponse authz = X509AuthzResponse.parse(JsonParser.parseMap("{\n"
        + "  \"status\": \"valid\",\n"
        + "  \"expires\": \"2015-03-01T14:09:07.99Z\",\n"
        + "  \"identifier\": { \"type\": \"dns\", \"value\": \"www.example.org\" },\n"
        + "  \"challenges\": [\n"
        + "    {\n"
        + "      \"url\": \"https://example.com/acme/chall/prV_B7yEyA4\",\n"
        + "      \"type\": \"http-01\",\n"
        + "      \"status\": \"valid\",\n"
        + "      \"token\": \"DGyRejmCefe7v4NfDGDKfA\",\n"
        + "      \"validated\": \"2014-12-01T12:05:58.16Z\"\n"
        + "    }\n"
        + "  ],\n"
        + "  \"wildcard\": false\n"
        + "}", false));
    Assert.assertEquals(AuthzStatus.valid, authz.status());
    Assert.assertEquals("DGyRejmCefe7v4NfDGDKfA", authz.challenges().get(0).token());

    X509Problem problem = X509Problem.parse(JsonParser.parseMap("{\n"
        + "  \"type\": \"urn:ietf:params:acme:error:malformed\",\n"
        + "  \"detail\": \"Some of the identifiers requested were rejected\",\n"
        + "  \"subproblems\": [\n"
        + "    {\n"
        + "      \"type\": \"urn:ietf:params:acme:error:malformed\",\n"
        + "      \"detail\": \"Invalid underscore in DNS name \\\"_example.org\\\"\",\n"
        + "      \"identifier\": { \"type\": \"dns\", \"value\": \"_example.org\" }\n"
        + "    },\n"
        + "    {\n"
        + "      \"type\": \"urn:ietf:params:acme:error:rejectedIdentifier\",\n"
        + "      \"detail\": \"This CA will not issue for \\\"example.net\\\"\",\n"
        + "      \"identifier\": { \"type\": \"dns\", \"value\": \"example.net\" }\n"
        + "    }\n"
        + "  ]\n"
        + "}", false));
    Assert.assertEquals(2, problem.subproblems().size());
    Assert.assertEquals("urn:ietf:params:acme:error:rejectedIdentifier",
        problem.subproblems().get(1).type());
  }

}
