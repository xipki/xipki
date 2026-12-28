// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client;

import org.xipki.asn1.ocsp.BasicOCSPResponse;
import org.xipki.asn1.ocsp.CertID;
import org.xipki.asn1.ocsp.OCSPRequest;
import org.xipki.asn1.ocsp.OCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponseStatus;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithm;
import org.xipki.asn1.ocsp.PreferredSignatureAlgorithms;
import org.xipki.asn1.ocsp.Request;
import org.xipki.asn1.ocsp.SingleResponse;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.X509TBSCertificate;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.asn1.x509.id.OcspOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.util.exception.PkixException;
import org.xipki.util.http.ReqRespDebug;
import org.xipki.util.http.ReqRespDebug.ReqRespPair;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;

/**
 * HTTP OCSP Requestor.
 *
 * @author Lijun Liao (xipki)
 */
public class HttpOcspRequestor extends AbstractHttpOcspRequestor
    implements OcspRequestor {

  public HttpOcspRequestor() {
    super("application/ocsp-request", "application/ocsp-response");
  }

  @Override
  public OCSPResponse ask(X509Cert issuerCert, BigInteger serialNumber,
                          URL responderUrl, RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException {
    return ask(issuerCert, new BigInteger[]{serialNumber}, responderUrl, requestOptions, debug);
  }

  @Override
  public OCSPResponse ask(X509Cert issuerCert, BigInteger[] serialNumbers,
                          URL responderUrl, RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException {
    Args.notNull(issuerCert, "issuerCert");
    Args.notNull(responderUrl, "responderUrl");

    byte[] nonce = null;
    if (Args.notNull(requestOptions, "requestOptions").isUseNonce()) {
      nonce = nextNonce(requestOptions.nonceLen());
    }

    OCSPRequest ocspReq = buildRequest(issuerCert, serialNumbers, nonce, requestOptions);
    byte[] encodedReq = ocspReq.getEncoded();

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

    OCSPResponse ocspResp;
    try {
      ocspResp = OCSPResponse.fromEncoded(encodedResp);
    } catch (CodecException ex) {
      throw new OcspResponseException.InvalidResponse("IOException: " + ex.getMessage(), ex);
    }

    if (!ocspResp.getResponseStatus().equals(OCSPResponseStatus.SUCCESSFUL)) {
      return ocspResp;
    }

    BasicOCSPResponse basicOcspResp = ocspResp.getBasicOCSPResponse();
    if (basicOcspResp == null) {
      return ocspResp;
    }

    if (nonce != null) {
      Extension nonceExtn = basicOcspResp.getExtension(OcspOIDs.id_pkix_ocsp_nonce);
      if (nonceExtn == null) {
        if (!requestOptions.isAllowNoNonceInResponse()) {
          throw new OcspResponseException.OcspNonceUnmatched(nonce, null);
        }
      } else {
        byte[] receivedNonce = nonceExtn.ocspNonce();
        if (!Arrays.equals(nonce, receivedNonce)) {
          throw new OcspResponseException.OcspNonceUnmatched(nonce, receivedNonce);
        }
      }
    }

    SingleResponse.Seq0 singleResponses = basicOcspResp.getTbsResponseData().getResponses();
    if (singleResponses == null || singleResponses.isEmpty()) {
      String msg = StringUtil.concat(
          "response with no singleResponse is returned, expected is ",
          Integer.toString(serialNumbers.length));
      throw new OcspResponseException.OcspTargetUnmatched(msg);
    }

    final int countSingleResponses = singleResponses.size();

    if (countSingleResponses != serialNumbers.length) {
      String msg = StringUtil.concat("response with ", Integer.toString(countSingleResponses),
          " singleResponse", (countSingleResponses > 1 ? "s" : ""),
          " is returned, expected is ", Integer.toString(serialNumbers.length));
      throw new OcspResponseException.OcspTargetUnmatched(msg);
    }

    Request reqAt0 = ocspReq.getTbsRequest().getRequestList().get(0);

    CertID certId = reqAt0.getReqCert();
    Asn1Oid issuerHashAlg = certId.getHashAlgorithm().getAlgorithm();
    byte[] issuerKeyHash = certId.issuerKeyHash();
    byte[] issuerNameHash = certId.issuerNameHash();

    if (serialNumbers.length == 1) {
      SingleResponse singleResp = singleResponses.get(0);
      CertID cid = singleResp.getCertID();
      boolean issuerMatch = issuerHashAlg.equals(cid.getHashAlgorithm().getAlgorithm())
          && Arrays.equals(issuerKeyHash,  cid.issuerKeyHash())
          && Arrays.equals(issuerNameHash, cid.issuerNameHash());

      if (!issuerMatch) {
        throw new OcspResponseException.OcspTargetUnmatched("the issuer is not requested");
      }

      BigInteger serialNumber = cid.serialNumber();
      if (!serialNumbers[0].equals(serialNumber)) {
        throw new OcspResponseException.OcspTargetUnmatched("the serialNumber is not requested");
      }
    } else {
      List<BigInteger> tmpSerials1 = Arrays.asList(serialNumbers);
      List<BigInteger> tmpSerials2 = new ArrayList<>(tmpSerials1);

      for (int i = 0; i < countSingleResponses; i++) {
        SingleResponse singleResp = singleResponses.get(i);
        CertID cid = singleResp.getCertID();
        boolean issuerMatch = issuerHashAlg.equals(cid.getHashAlgorithm().getAlgorithm())
            && Arrays.equals(issuerKeyHash, cid.issuerKeyHash())
            && Arrays.equals(issuerNameHash, cid.issuerNameHash());

        if (!issuerMatch) {
          throw new OcspResponseException.OcspTargetUnmatched(
              "the issuer specified in singleResponse[" + i + "] is not requested");
        }

        BigInteger serialNumber = cid.serialNumber();
        if (!tmpSerials2.remove(serialNumber)) {
          if (tmpSerials1.contains(serialNumber)) {
            throw new OcspResponseException.OcspTargetUnmatched(
                "serialNumber " + LogUtil.formatCsn(serialNumber)
                + "is contained in at least two singleResponses");
          } else {
            throw new OcspResponseException.OcspTargetUnmatched(
                "serialNumber " + LogUtil.formatCsn(serialNumber) + " specified in "
                + "singleResponse[" + i + "] is not requested");
          }
        }
      } // end for
    } // end if

    return ocspResp;
  } // method ask

  private OCSPRequest buildRequest(
      X509Cert caCert, BigInteger[] serialNumbers, byte[] nonce, RequestOptions requestOptions)
      throws OcspRequestorException {
    HashAlgo hashAlgo = requestOptions.hashAlgorithm();
    List<SignAlgo> prefSigAlgs = requestOptions.preferredSignatureAlgorithms();

    OcspRequestBuilder reqBuilder = new OcspRequestBuilder();
    List<Extension> extensions = new LinkedList<>();
    if (nonce != null) {
      extensions.add(Extension.ofOcspNonce(false, nonce));
    }

    if (prefSigAlgs != null && !prefSigAlgs.isEmpty()) {
      List<PreferredSignatureAlgorithm> vec = new LinkedList<>();
      for (SignAlgo algId : prefSigAlgs) {
        vec.add(new PreferredSignatureAlgorithm(algId.algorithmIdentifier()));
      }

      Extension extn = Extension.ofPreferredSignatureAlgorithms(false,
          new PreferredSignatureAlgorithms(vec));
      extensions.add(extn);
    }

    if (CollectionUtil.isNotEmpty(extensions)) {
      reqBuilder.setRequestExtensions(new Extensions(extensions.toArray(new Extension[0])));
    }

    try {
      Asn1OctetString issuerNameHash =
          new Asn1OctetString(hashAlgo.hash(caCert.subject().getEncoded()));

      X509TBSCertificate tbsCert = caCert.getCert().getTBSCertificate();
      Asn1OctetString issuerKeyHash = new Asn1OctetString(
          hashAlgo.hash(tbsCert.getSubjectPublicKeyInfo().subjectPublicKey()));

      for (BigInteger serialNumber : serialNumbers) {
        CertID certId = new CertID(hashAlgo.algorithmIdentifier(),
            issuerNameHash, issuerKeyHash, new Asn1Integer(serialNumber));

        reqBuilder.addRequest(certId);
      }

      if (requestOptions.isSignRequest()) {
        ConcurrentSigner signer = signer();

        reqBuilder.setRequestorName(signer.cert().x509().subject());
        CertVariant[] certChain0 = signer.certChain();
        X509Certificate[] certChain = new X509Certificate[certChain0.length];
        for (int i = 0; i < certChain.length; i++) {
          certChain[i] = certChain0[i].x509().getCert();
        }

        return reqBuilder.build(signer, certChain);
      } else {
        return reqBuilder.build();
      } // end if
    } catch (OcspRequestorException ex) {
      throw ex;
    } catch (PkixException ex) {
      throw new OcspRequestorException(ex.getMessage(), ex);
    }
  } // method buildRequest

}
