// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client;

import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.http.ReqRespDebug;

import java.math.BigInteger;
import java.net.URL;

/**
 * OCSP Requestor interface.
 *
 * @author Lijun Liao (xipki)
 */
public interface C509OcspRequestor {

  /**
   * Asks for the status of the given certificate.
   *
   * @param issuerCert
   *          Issuer certificate (X.509 or C509). Must not be {@code null}.
   * @param serialNumber
   *          Serial number of the target certificate. Must not be {@code null}.
   * @param responderUrl
   *          Responder URL. Must not be {@code null}.
   * @param requestOptions
   *          Request options. Must not be {@code null}.
   * @param debug
   *          Request/response debug control. Could be {@code null}.
   * @return the OCSP response.
   * @throws OcspRequestorException
   *         if cannot build the OCSP request
   * @throws OcspResponseException
   *         if the OCSP responder cannot be reached or the response does not
   *         match the requested certificate.
   */
  C509OCSPResponse ask(
      CertVariant issuerCert, BigInteger serialNumber, URL responderUrl,
      RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException;

  /**
   * Asks for the status of the given certificates.
   *
   * @param issuerCert
   *        Issuer certificate (X.509 or C509). Must not be {@code null}.
   * @param serialNumbers
   *        Serial numbers of the target certificates. Must not be {@code null}.
   * @param responderUrl
   *        Responder URL. Must not be {@code null}.
   * @param requestOptions
   *        Request options. Must not be {@code null}.
   * @param debug
   *        Request/response debug control. Could be {@code null}.
   * @return the OCSP response.
   * @throws OcspRequestorException
   *         if cannot build the OCSP request
   * @throws OcspResponseException
   *         if the OCSP responder cannot be reached or the response does not
   *         match the requested certificates.
   */
  C509OCSPResponse ask(
      CertVariant issuerCert, BigInteger[] serialNumbers,
      URL responderUrl, RequestOptions requestOptions, ReqRespDebug debug)
      throws OcspResponseException, OcspRequestorException;

}
