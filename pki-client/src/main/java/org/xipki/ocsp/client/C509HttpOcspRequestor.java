// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client;

import org.xipki.c509.ext.C509PreferredSignatureAlgorithm;
import org.xipki.c509.ocsp.*;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.http.ReqRespDebug;
import org.xipki.util.http.ReqRespDebug.ReqRespPair;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URL;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * HTTP OCSP Requestor.
 *
 * @author Lijun Liao (xipki)
 */
public class C509HttpOcspRequestor extends AbstractHttpOcspRequestor
    implements C509OcspRequestor {

  public C509HttpOcspRequestor() {
    super("application/c509-ocspreq+cbor", "application/c509-ocspresp+cbor");
  }

  @Override
  public C509OCSPResponse ask(
      CertVariant issuerCert, BigInteger serialNumber, URL responderUrl,
      RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException {
    return ask(issuerCert, new BigInteger[]{serialNumber}, responderUrl, requestOptions, debug);
  }

  @Override
  public C509OCSPResponse ask(
      CertVariant issuerCert, BigInteger[] serialNumbers, URL responderUrl,
      RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException {
    Args.notNull(issuerCert, "issuerCert");
    Args.notNull(responderUrl, "responderUrl");
    Args.positive(serialNumbers.length, "serialNumbers.length");

    byte[] nonce = null;
    if (Args.notNull(requestOptions, "requestOptions").isUseNonce()) {
      nonce = nextNonce(requestOptions.nonceLen());
    }

    C509OCSPRequest ocspReq = buildRequest(issuerCert, serialNumbers, nonce, requestOptions);
    C509HashedId issuerHash;

    int index = 0;
    if (ocspReq instanceof C509SimpleOCSPRequest) {
      C509SimpleOCSPRequest req = (C509SimpleOCSPRequest) ocspReq;
      issuerHash = req.issuerHash();
      index++;
    } else {
      List<C509PerIssuerOCSPRequest> perIssuerRequests =
          ((C509BasicOCSPRequest) ocspReq).requests();

      if (perIssuerRequests.size() != 1) {
        throw new IllegalStateException("shall not reach here");
      }

      C509PerIssuerOCSPRequest perIssuerRequest = perIssuerRequests.get(0);
      issuerHash = perIssuerRequest.issuerHash();
      for (C509SingleCertRequest query : perIssuerRequest.queries()) {
        index++;
      }
    }

    if (index != serialNumbers.length) {
      throw new IllegalStateException("shall not reach here");
    }

    byte[] encodedReq;
    try {
      encodedReq = ocspReq.getEncoded();
    } catch (CodecException e) {
      throw new RuntimeException(e);
    }

    ReqRespPair msgPair = null;
    if (debug != null) {
      msgPair = new ReqRespPair();
      debug.add(msgPair);
      if (debug.saveRequest()) {
        msgPair.setRequest(encodedReq);
      }
    }

    byte[] encodedResp;
    try {
      encodedResp = send(encodedReq, responderUrl, requestOptions);
    } catch (IOException ex) {
      throw new OcspResponseException.ResponderUnreachable("IOException: " + ex.getMessage(), ex);
    }

    if (msgPair != null && debug.saveResponse()) {
      msgPair.setResponse(encodedResp);
    }

    C509OCSPResponse resp;
    try {
      resp = C509OCSPResponse.parse(encodedResp);
    } catch (CodecException ex) {
      throw new OcspResponseException.InvalidResponse("IOException: " + ex.getMessage(), ex);
    }

    C509OCSPResponse.Kind respKind = resp.kind();
    if (respKind == C509OCSPResponse.Kind.ERROR) {
      return resp;
    }

    if (nonce != null) {
      byte[] receivedNonce = resp.nonce();
      if (receivedNonce == null) {
        if (!requestOptions.isAllowNoNonceInResponse()) {
          throw new OcspResponseException.OcspNonceUnmatched(nonce, null);
        }
      } else {
        if (!Arrays.equals(nonce, receivedNonce)) {
          throw new OcspResponseException.OcspNonceUnmatched(nonce, receivedNonce);
        }
      }
    }

    C509HashedId respIssuerHash;
    Set<BigInteger> serialsInResp = new HashSet<>();

    if (resp.kind() == C509OCSPResponse.Kind.SIMPLE) {
      C509SimpleOCSPResponse ocspResp = (C509SimpleOCSPResponse) resp;
      respIssuerHash = ocspResp.issuerHash();
      serialsInResp.add(ocspResp.answer().serialNumber());
    } else {
      C509BasicOCSPResponse ocspResp = (C509BasicOCSPResponse) resp;
      List<C509PerIssuerOCSPResponse> singleResponses = ocspResp.body().responses();
      if (singleResponses.size() != 1) {
        String msg = StringUtil.concat("response covering ",
            Integer.toString(singleResponses.size()), " issuers",
            " is returned, expected is 1");
        throw new OcspResponseException.OcspTargetUnmatched(msg);
      }

      respIssuerHash = singleResponses.get(0).issuerHash();
      for (var m : singleResponses.get(0).answers()) {
        BigInteger serialNumber = m.serialNumber();
        if (!serialsInResp.add(serialNumber)) {
          throw new OcspResponseException.OcspTargetUnmatched(
              "serialNumber " + serialNumber + "is contained in at least two singleResponses");
        }
      }
    }

    int numSerialsInResp = serialsInResp.size();

    if (numSerialsInResp != serialNumbers.length) {
      String msg = StringUtil.concat("response covers ",
          Integer.toString(numSerialsInResp), " singleResponse",
          (numSerialsInResp > 1 ? "s" : ""), " is returned, expected is ",
          Integer.toString(serialNumbers.length));
      throw new OcspResponseException.OcspTargetUnmatched(msg);
    }

    // the response must answer exactly the requested serial numbers, e.g. not a replayed
    // response for another certificate
    for (BigInteger serialNumber : serialNumbers) {
      if (!serialsInResp.contains(serialNumber)) {
        throw new OcspResponseException.OcspTargetUnmatched(
            "serialNumber " + serialNumber + " is not answered");
      }
    }

    if (!issuerHash.equals(respIssuerHash)) {
      throw new OcspResponseException.OcspTargetUnmatched("the issuer is not requested");
    }

    return resp;
  } // method ask

  private C509OCSPRequest buildRequest(
      CertVariant caCert, BigInteger[] serialNumbers, byte[] nonce, RequestOptions requestOptions)
      throws OcspRequestorException {
    HashAlgo hashAlgo = requestOptions.hashAlgorithm();
    List<SignAlgo> prefSigAlgs = requestOptions.preferredSignatureAlgorithms();

    C509OCSPRequestBuilder reqBuilder;
    try {
      reqBuilder = new C509OCSPRequestBuilder(
          hashAlgo.c509AlgId(), requestOptions.hashedIdLen(), nonce);
    } catch (NoSuchAlgorithmException ex) {
      throw new OcspRequestorException(ex.getMessage(), ex);
    }

    if (prefSigAlgs != null && !prefSigAlgs.isEmpty()) {
      List<C509PreferredSignatureAlgorithm> sigAlgs = new ArrayList<>(prefSigAlgs.size());
      for (SignAlgo prefSigAlg : prefSigAlgs) {
        Integer c509AlgId = prefSigAlg.c509AlgorithmIdentifier();
        if (c509AlgId != null) {
          sigAlgs.add(new C509PreferredSignatureAlgorithm(c509AlgId));
        }
      }

      if (!sigAlgs.isEmpty()) {
        reqBuilder.preferredSignatureAlgorithms(
            sigAlgs.toArray(new C509PreferredSignatureAlgorithm[0]));
      }
    }

    try {
      boolean useSimpleReq = serialNumbers.length == 1 && !requestOptions.isSignRequest();
      if (useSimpleReq) {
        return reqBuilder.buildSimple(caCert.getEncoded(), serialNumbers[0], null);
      }

      C509PerIssuerOCSPRequestBuilder perIssuerBuilder =
          reqBuilder.forIssuer(caCert.getEncoded(), null);
      for (BigInteger serialNumber : serialNumbers) {
        perIssuerBuilder.query(serialNumber);
      }

      if (requestOptions.isSignRequest()) {
        return reqBuilder.buildSigned(signer().asC509Signer(), EmbedCertsMode.CHAIN);
      } else {
        return reqBuilder.buildUnsigned();
      }
    } catch (SignatureException ex) {
      throw new OcspRequestorException(ex.getMessage(), ex);
    }
  } // method buildRequest

}
