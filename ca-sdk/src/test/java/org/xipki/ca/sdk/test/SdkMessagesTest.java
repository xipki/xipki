// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.sdk.CaNameResponse;
import org.xipki.ca.sdk.CertChainResponse;
import org.xipki.ca.sdk.CertprofileInfoRequest;
import org.xipki.ca.sdk.CertprofileInfoResponse;
import org.xipki.ca.sdk.ConfirmCertsRequest;
import org.xipki.ca.sdk.CrlInfoResponse;
import org.xipki.ca.sdk.CrlResponse;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.ErrorEntry;
import org.xipki.ca.sdk.ErrorResponse;
import org.xipki.ca.sdk.GenCrlRequest;
import org.xipki.ca.sdk.GetCertRequest;
import org.xipki.ca.sdk.GetCrlRequest;
import org.xipki.ca.sdk.OldCertInfo;
import org.xipki.ca.sdk.PayloadResponse;
import org.xipki.ca.sdk.PollCertRequest;
import org.xipki.ca.sdk.RevokeCertsRequest;
import org.xipki.ca.sdk.RevokeCertsResponse;
import org.xipki.ca.sdk.SdkEncodable;
import org.xipki.ca.sdk.SingleCertSerialEntry;
import org.xipki.ca.sdk.TransactionIdRequest;
import org.xipki.ca.sdk.UnSuspendOrRemoveCertsResponse;
import org.xipki.ca.sdk.UnsuspendOrRemoveCertsRequest;
import org.xipki.ca.sdk.NameType;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.CrlReason;

import java.math.BigInteger;
import java.time.Instant;

/**
 * CBOR round trips of the messages between gateway and CA (SDK): every field is set, the
 * message is encoded, decoded and encoded again, and the two encodings must be equal. This
 * finds fields that are lost or written and read in different forms.
 *
 * @author Lijun Liao (xipki)
 */
public class SdkMessagesTest {

  private static final Instant T1 = Instant.parse("2026-01-01T00:00:00Z");

  private static final Instant T2 = Instant.parse("2027-01-01T00:00:00Z");

  private static final BigInteger SERIAL = new BigInteger("1234567890abcdef", 16);

  private static final byte[] SHA1 = new byte[20];

  private static final byte[] AKI = {1, 2, 3, 4};

  /** Decodes an encoded message. */
  private interface Decoder<T> {
    T decode(byte[] encoded) throws CodecException;
  }

  // ---------------------------------------------------------------- requests

  @Test
  public void simpleRequests() throws Exception {
    roundTrip(new CertprofileInfoRequest("tls"), CertprofileInfoRequest::decode);
    roundTrip(new GenCrlRequest("http://example.org/ca.crl"), GenCrlRequest::decode);
    roundTrip(new GetCrlRequest(5L, T1, "http://example.org/ca.crl"), GetCrlRequest::decode);
    roundTrip(new TransactionIdRequest("tid-1"), TransactionIdRequest::decode);
    roundTrip(new ConfirmCertsRequest("tid-1", new ConfirmCertsRequest.Entry[]{
        new ConfirmCertsRequest.Entry(true, BigInteger.ONE, SHA1),
        new ConfirmCertsRequest.Entry(false, BigInteger.TWO, SHA1)}),
        ConfirmCertsRequest::decode);
  }

  @Test
  public void namesInBothForms() throws Exception {
    // as text and as DER-encoded name
    roundTrip(new GetCertRequest(SERIAL, new NameType("CN=ca,O=myorg,C=DE")),
        GetCertRequest::decode);
    roundTrip(new GetCertRequest(SERIAL, new NameType(
        new org.xipki.asn1.x500.X500Name("CN=ca,O=myorg,C=DE"))), GetCertRequest::decode);
  }

  @Test
  public void enrollCertsRequest() throws Exception {
    EnrollCertsRequest.Entry withKey = new EnrollCertsRequest.Entry();
    withKey.setCertReqId(BigInteger.ONE);
    withKey.setCertprofile("tls");
    withKey.setSubjectPublicKey(new byte[]{1, 2, 3});
    withKey.setSubject(new NameType("CN=a.example.org,C=DE"));
    withKey.setExtensions(new byte[]{4, 5});
    withKey.setNotBefore(T1);
    withKey.setNotAfter(T2);
    withKey.setOldCertInfo(new OldCertInfo(true, new OldCertInfo.ByIssuerAndSerial(
        new NameType("CN=ca,C=DE"), SERIAL)));

    EnrollCertsRequest.Entry withCsr = new EnrollCertsRequest.Entry();
    withCsr.setCertReqId(BigInteger.TWO);
    withCsr.setCertprofile("tls");
    withCsr.setP10req(new byte[]{6, 7, 8});
    withCsr.setOldCertInfo(new OldCertInfo(false,
        new OldCertInfo.BySha1FpAndSerial(SHA1, SERIAL)));

    EnrollCertsRequest.Entry renewal = new EnrollCertsRequest.Entry();
    renewal.setCertReqId(BigInteger.valueOf(3));
    renewal.setCertprofile("tls");
    renewal.setP10req(new byte[]{9});
    renewal.setOldCertInfo(new OldCertInfo(true,
        new OldCertInfo.BySubject(new byte[]{10}, new byte[]{11})));

    EnrollCertsRequest req = new EnrollCertsRequest();
    req.setTransactionId("tid-1");
    req.setGroupEnroll(true);
    req.setExplicitConfirm(true);
    req.setConfirmWaitTimeMs(5000);
    req.setCaCertMode(EmbedCertsMode.CERT);
    req.setEntries(new EnrollCertsRequest.Entry[]{withKey, withCsr, renewal});
    roundTrip(req, EnrollCertsRequest::decode);
  }

  @Test
  public void caIdentifierRequests() throws Exception {
    NameType issuer = new NameType("CN=ca,C=DE");
    roundTrip(new PollCertRequest(SHA1, issuer, AKI, "tid-1", new PollCertRequest.Entry[]{
        new PollCertRequest.Entry(BigInteger.ONE, new NameType("CN=a,C=DE"))}),
        PollCertRequest::decode);
    roundTrip(new RevokeCertsRequest(SHA1, issuer, AKI, new RevokeCertsRequest.Entry[]{
        new RevokeCertsRequest.Entry(SERIAL, CrlReason.KEY_COMPROMISE, T1),
        new RevokeCertsRequest.Entry(SERIAL.add(BigInteger.ONE), CrlReason.CERTIFICATE_HOLD,
            null)}), RevokeCertsRequest::decode);
    roundTrip(new UnsuspendOrRemoveCertsRequest(SHA1, issuer, AKI,
        new BigInteger[]{SERIAL, BigInteger.ZERO}), UnsuspendOrRemoveCertsRequest::decode);
    // only some of the identifiers
    roundTrip(new RevokeCertsRequest(null, issuer, null, new RevokeCertsRequest.Entry[]{
        new RevokeCertsRequest.Entry(SERIAL, CrlReason.UNSPECIFIED, null)}),
        RevokeCertsRequest::decode);
  }

  // ---------------------------------------------------------------- responses

  @Test
  public void simpleResponses() throws Exception {
    roundTrip(new CaNameResponse("ca1", new String[]{"alias1", "alias2"}),
        CaNameResponse::decode);
    roundTrip(new CertChainResponse(new byte[][]{{1, 2}, {3, 4}}), CertChainResponse::decode);
    roundTrip(new CertprofileInfoResponse(new String[]{"2.5.29.15"},
        new String[]{"2.5.29.37"}, new KeySpec[]{KeySpec.P256, KeySpec.RSA2048}),
        CertprofileInfoResponse::decode);
    roundTrip(new CrlInfoResponse(new byte[]{1, 2, 3}), CrlInfoResponse::decode);
    roundTrip(new CrlResponse(new byte[]{4, 5, 6}), CrlResponse::decode);
    roundTrip(new PayloadResponse(new byte[]{7, 8}), PayloadResponse::decode);
    roundTrip(new ErrorResponse("tid-1", ErrorCode.BAD_REQUEST, "bad request"),
        ErrorResponse::decode);
  }

  @Test
  public void enrollResponse() throws Exception {
    EnrollOrPollCertsResponse resp = new EnrollOrPollCertsResponse();
    resp.setTransactionId("tid-1");
    resp.setConfirmWaitTime(5000L);
    resp.setExtraCerts(new byte[][]{{1}, {2}});
    resp.setEntries(new EnrollOrPollCertsResponse.Entry[]{
        new EnrollOrPollCertsResponse.Entry(BigInteger.ONE, null, new byte[]{3}, new byte[]{4}),
        new EnrollOrPollCertsResponse.Entry(BigInteger.TWO,
            new ErrorEntry(ErrorCode.UNKNOWN_CERT_PROFILE, "unknown profile"), null, null)});
    roundTrip(resp, EnrollOrPollCertsResponse::decode);
  }

  @Test
  public void revokeAndUnsuspendResponses() throws Exception {
    SingleCertSerialEntry[] entries = {
        new SingleCertSerialEntry(SERIAL, null),
        new SingleCertSerialEntry(BigInteger.ZERO,
            new ErrorEntry(ErrorCode.UNKNOWN_CERT, "unknown certificate"))};
    roundTrip(new RevokeCertsResponse(entries), RevokeCertsResponse::decode);
    roundTrip(new UnSuspendOrRemoveCertsResponse(entries),
        UnSuspendOrRemoveCertsResponse::decode);
  }

  // ---------------------------------------------------------------- helpers

  /** Encode, decode, encode again: the encodings must be equal. Returns the decoded message. */
  private static <T extends SdkEncodable> T roundTrip(T message, Decoder<T> decoder)
      throws Exception {
    String name = message.getClass().getName();
    byte[] encoded = message.encode();
    T decoded = decoder.decode(encoded);
    Assert.assertArrayEquals(name, encoded, decoded.encode());
    return decoded;
  }

}
