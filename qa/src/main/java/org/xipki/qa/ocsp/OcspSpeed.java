// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ocsp;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.ocsp.BasicOCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponseStatus;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.speed.SpeedExecutor;
import org.xipki.ocsp.client.C509HttpOcspRequestor;
import org.xipki.ocsp.client.C509OcspRequestor;
import org.xipki.ocsp.client.HttpOcspRequestor;
import org.xipki.ocsp.client.OcspRequestor;
import org.xipki.ocsp.client.RequestOptions;
import org.xipki.pkix.cert.CertVariant;

import java.math.BigInteger;
import java.net.MalformedURLException;
import java.net.URL;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Speed test of OCSP responders, X.509 or C509.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspSpeed extends SpeedExecutor {

  final class Tester implements Runnable {

    Tester() {
    }

    @Override
    public void run() {
      while (!stop()) {
        BigInteger sn = nextSerialNumber();
        if (sn == null) {
          break;
        }

        try {
          boolean valid = ask(new BigInteger[]{sn});
          account(1, valid ? 0 : 1);
        } catch (Throwable th) {
          LOG.warn("{}: {}", th.getClass().getName(), th.getMessage());
          account(1, 1);
        }
      }
    }

  } // class Tester

  private static final Logger LOG = LoggerFactory.getLogger(OcspSpeed.class);

  /** The client for X.509 OCSP, or null. */
  private final OcspRequestor client;

  /** The client for C509 OCSP, or null. */
  private final C509OcspRequestor c509Client;

  private final CertVariant issuerCert;

  private final URL responderUrl;

  private final RequestOptions requestOptions;

  private final Iterator<BigInteger> serials;

  private final int maxRequests;

  private final AtomicInteger processedRequests = new AtomicInteger(0);

  /**
   * Constructor.
   * @param issuerCert the certificate of the issuer, X.509 or C509.
   * @param c509 whether to use C509 OCSP, X.509 OCSP otherwise. X.509 OCSP needs an X.509
   *        issuer certificate.
   * @param responderUrl the URL of the OCSP responder.
   * @param requestOptions the options of the requests.
   * @param serials the serial numbers to ask for.
   * @param maxRequests the maximal number of requests, not limited if not positive.
   * @param description the description of the test.
   * @throws MalformedURLException if the responderUrl is invalid.
   */
  public OcspSpeed(
      CertVariant issuerCert, boolean c509, String responderUrl, RequestOptions requestOptions,
      Iterator<BigInteger> serials, int maxRequests, String description)
      throws MalformedURLException {
    super(description);

    this.issuerCert = Args.notNull(issuerCert, "issuerCert");
    if (c509) {
      this.client = null;
      this.c509Client = new C509HttpOcspRequestor();
    } else {
      if (!issuerCert.hasX509()) {
        throw new IllegalArgumentException("X.509 OCSP needs an X.509 issuer certificate");
      }
      this.client = new HttpOcspRequestor();
      this.c509Client = null;
    }
    this.responderUrl = new URL(Args.notNull(responderUrl, "responderUrl"));
    this.requestOptions = Args.notNull(requestOptions, "requestOptions");
    this.maxRequests = maxRequests;
    this.serials = Args.notNull(serials, "serials");
  }

  @Override
  protected Runnable getTester() {
    return new Tester();
  }

  private BigInteger nextSerialNumber() {
    if (maxRequests > 0) {
      int num = processedRequests.getAndAdd(1);
      if (num >= maxRequests) {
        return null;
      }
    }

    try {
      return this.serials.next();
    } catch (NoSuchElementException ex) {
      return null;
    }
  }

  public boolean ask(BigInteger[] serialNumbers) {
    if (c509Client != null) {
      return askC509(serialNumbers);
    }

    OCSPResponse ocspResp;
    try {
      ocspResp = client.ask(issuerCert.x509(), serialNumbers, responderUrl, requestOptions, null);
    } catch (Exception e) {
      LOG.warn("error client.ask", e);
      return false;
    }

    if (!OCSPResponseStatus.SUCCESSFUL.equals(ocspResp.getResponseStatus())) {
      LOG.warn("bad response: response status is other than SUCCESSFUL: {}",
          ocspResp.getResponseStatus());
      return false;
    }

    BasicOCSPResponse basicOCSPResponse = ocspResp.getBasicOCSPResponse();
    if (basicOCSPResponse == null) {
      LOG.warn("bad response: response is not BasicOCSPResp");
      return false;
    }

    return true;
  } // method ask

  private boolean askC509(BigInteger[] serialNumbers) {
    C509OCSPResponse ocspResp;
    try {
      ocspResp = c509Client.ask(issuerCert, serialNumbers, responderUrl, requestOptions, null);
    } catch (Exception e) {
      LOG.warn("error client.ask", e);
      return false;
    }

    if (C509OCSPResponse.Kind.ERROR == ocspResp.kind()) {
      LOG.warn("bad response: response status is other than SUCCESSFUL: {}",
          ocspResp.kind());
      return false;
    }

    return true;
  } // method askC509

}
