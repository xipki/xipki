// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.pki.client;

import org.xipki.asn1.ocsp.BasicOCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponse;
import org.xipki.asn1.ocsp.OCSPResponseStatus;
import org.xipki.asn1.ocsp.OcspCertStatus;
import org.xipki.asn1.ocsp.RevokedInfo;
import org.xipki.asn1.ocsp.SingleResponse;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.ocsp.C509CertChainVariant;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509CertStatusInfo;
import org.xipki.c509.ocsp.C509CertStatusInfos;
import org.xipki.c509.ocsp.C509ErrorOCSPResponse;
import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.ocsp.client.RequestOptions;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.shell.Completion;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.security.XiShellBaseCommand;
import org.xipki.shell.xi.Completers;
import org.xipki.util.http.ReqRespDebug;
import org.xipki.util.misc.CollectionUtil;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

/**
 * OCSP client commands: OCSP (RFC 6960) for X.509 certificates, and with {@code --c509} C509
 * OCSP for C509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspCommands {

  @Command(name = "ocsp-status", description = "request certificate status, with --c509 "
      + "via C509 OCSP", mixinStandardHelpOptions = true)
  static class OcspStatusCommand extends XiShellBaseCommand {

    @Option(names = "--c509", description = "C509 OCSP instead of OCSP (RFC 6960)")
    private boolean c509;

    @Option(names = {"--issuer", "-i"}, required = true,
        description = "issuer certificate file: X.509, with --c509 X.509 or C509")
    @Completion(FilePathCompleter.class)
    private String issuerCertFile;

    @Option(names = "--url", description = "OCSP responder URL")
    private String serverUrl;

    @Option(names = "--nonce", description = "use nonce")
    private Boolean useNonce = Boolean.FALSE;

    @Option(names = "--nonce-len", description = "nonce length in octets")
    private Integer nonceLen;

    @Option(names = "--allow-no-nonce-in-resp", description = "allow response without nonce")
    private Boolean allowNoNonceInResponse = Boolean.FALSE;

    @Option(names = "--hash", description = "hash algorithm name (not with --c509), "
        + "default SHA256")
    @Completion(Completers.HashAlgoCompleter.class)
    private String hashAlgo;

    @Option(names = "--hashedid-len", description = "length of HashedId in range [8, 64] "
        + "(only with --c509), default 16")
    private Integer hashedIdLen;

    @Option(names = "--sig-alg", split = ",", description = "preferred signature algorithms")
    @Completion(Completers.SigAlgoCompleter.class)
    private List<String> prefSigAlgs;

    @Option(names = "--http-get", description = "use HTTP GET for small request")
    private Boolean useHttpGetForSmallRequest = Boolean.FALSE;

    @Option(names = "--sign", description = "sign request")
    private Boolean signRequest = Boolean.FALSE;

    @Option(names = "--req-out", description = "where to save the request")
    @Completion(FilePathCompleter.class)
    private String reqout;

    @Option(names = "--resp-out", description = "where to save the response")
    @Completion(FilePathCompleter.class)
    private String respout;

    @Option(names = {"--verbose", "-v"}, description = "show response details verbosely")
    private Boolean verbose = Boolean.FALSE;

    @Option(names = "--hex", description = "serial number without prefix is hex number")
    private Boolean hex = Boolean.FALSE;

    @Option(names = {"--serial", "-s"}, description = "comma-separated serial numbers")
    private String serialNumberList;

    @Option(names = {"--cert", "-c"}, split = ",",
        description = "certificate files: X.509, with --c509 X.509 or C509")
    @Completion(FilePathCompleter.class)
    private List<String> certFiles;

    @Option(names = {"--ocsp-cert-out"}, description = "file to save the OCSP signer certificate")
    @Completion(FilePathCompleter.class)
    private String ocspCertOutFile;

    @Override
    public void run() {
      try {
        if (StringUtil.isBlank(serialNumberList) && CollectionUtil.isEmpty(certFiles)) {
          throw new IOException("neither serial nor cert is set");
        }

        if (c509 && hashAlgo != null) {
          throw new IllegalArgumentException("--hash is not allowed with --c509");
        } else if (!c509 && hashedIdLen != null) {
          throw new IllegalArgumentException("--hashedid-len is allowed only with --c509");
        }

        CertVariant issuerCert = CertUtil.parseCert(new File(issuerCertFile));
        if (!c509 && !issuerCert.hasX509()) {
          throw new IOException("issuer certificate is not an X.509 certificate, use --c509");
        }

        List<BigInteger> serials = new LinkedList<>();
        if (CollectionUtil.isNotEmpty(certFiles)) {
          String detectedUrl = null;
          for (String certFile : certFiles) {
            CertVariant cert = CertUtil.parseCert(new File(certFile));
            if (!c509 && !cert.hasX509()) {
              throw new IOException("certificate " + certFile
                  + " is not an X.509 certificate, use --c509");
            }
            if (!CertUtil.issues(issuerCert, cert)) {
              throw new IOException("certificate " + certFile +
                  " is not issued by the given issuer");
            }
            if (StringUtil.isBlank(serverUrl)) {
              List<String> ocspUrls = cert.ocspUrls();
              if (CollectionUtil.isEmpty(ocspUrls)) {
                throw new IOException("could not extract OCSP responder URL");
              }
              String url = ocspUrls.get(0);
              if (detectedUrl != null && !detectedUrl.equals(url)) {
                throw new IOException("given certificates have different OCSP responder URLs");
              }
              detectedUrl = url;
            }
            serials.add(cert.serialNumber());
          }
          if (StringUtil.isBlank(serverUrl)) {
            serverUrl = detectedUrl;
          }
        } else {
          for (String token : serialNumberList.split("[, ]+")) {
            if (StringUtil.isBlank(token)) {
              continue;
            }
            serials.add(toBigInt(token, hex));
          }
        }

        if (StringUtil.isBlank(serverUrl)) {
          throw new IOException("could not get URL for the OCSP responder");
        }

        RequestOptions options = new RequestOptions();
        options.setUseNonce(useNonce);
        if (nonceLen != null) {
          options.setNonceLen(nonceLen);
        }
        if (c509) {
          options.setHashedIdLen(hashedIdLen == null ? 16 : hashedIdLen);
        } else {
          options.setHashAlgorithm(HashAlgo.getInstance(hashAlgo == null ? "SHA256" : hashAlgo));
        }
        options.setAllowNoNonceInResponse(allowNoNonceInResponse);
        options.setSignRequest(signRequest);
        options.setUseHttpGetForRequest(useHttpGetForSmallRequest);
        if (CollectionUtil.isNotEmpty(prefSigAlgs)) {
          SignAlgo[] algos = new SignAlgo[prefSigAlgs.size()];
          for (int i = 0; i < algos.length; i++) {
            algos[i] = SignAlgo.ofName(prefSigAlgs.get(i));
          }
          options.setPreferredSignatureAlgorithms(algos);
        }

        ReqRespDebug debug = null;
        if (StringUtil.isNotBlank(reqout) || StringUtil.isNotBlank(respout)) {
          debug = new ReqRespDebug(StringUtil.isNotBlank(reqout), StringUtil.isNotBlank(respout));
        }

        BigInteger[] serialArray = serials.toArray(new BigInteger[0]);
        try {
          if (c509) {
            printC509(PkiClientRuntime.getC509OcspRequestor().ask(issuerCert, serialArray,
                new URL(serverUrl), options, debug), serials);
          } else {
            printX509(PkiClientRuntime.getOcspRequestor().ask(issuerCert.x509(), serialArray,
                new URL(serverUrl), options, debug), serials);
          }
        } finally {
          if (debug != null && debug.size() > 0) {
            ReqRespDebug.ReqRespPair reqResp = debug.get(0);
            if (StringUtil.isNotBlank(reqout) && reqResp.request() != null) {
              IoUtil.save(reqout, reqResp.request());
            }
            if (StringUtil.isNotBlank(respout) && reqResp.response() != null) {
              IoUtil.save(respout, reqResp.response());
            }
          }
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private void printX509(OCSPResponse response, List<BigInteger> serials) throws Exception {
      if (ocspCertOutFile != null) {
        X509Certificate.Seq0 ocspSignerCerts =
            response.getResponseBytes().getBasicOCSPResponse().getCerts();
        if (ocspSignerCerts != null && !ocspSignerCerts.isEmpty()) {
          StringBuilder sb = new StringBuilder();
          for (X509Certificate m : ocspSignerCerts) {
            sb.append(X509Util.toPemCert(new X509Cert(m)));
          }
          IoUtil.save(ocspCertOutFile, sb.toString().getBytes(StandardCharsets.US_ASCII));
        }
      }

      if (!OCSPResponseStatus.SUCCESSFUL.equals(response.getResponseStatus()) ){
        println("response status: " + response.getResponseStatus());
        return;
      }

      BasicOCSPResponse basicResp = response.getBasicOCSPResponse();
      if (Boolean.TRUE.equals(verbose)) {
        println("producedAt=" + basicResp.producedAt());
        if (basicResp.getSignatureAlgorithm() != null) {
          try {
            println("signatureAlg=" + SignAlgo.ofAlgorithmIdentifier(
                basicResp.getSignatureAlgorithm()).jceName());
          } catch (Exception ex) {
            println("signatureAlg=" + basicResp.getSignatureAlgorithm().getAlgorithm().getId());
          }
        }
      }

      SingleResponse.Seq0 singleResponses = basicResp.getResponses();
      for (int i = 0; i < singleResponses.size(); i++) {
        SingleResponse singleResp = singleResponses.get(i);
        OcspCertStatus status = singleResp.getCertStatus();
        String statusText;
        if (status == null || OcspCertStatus.GOOD.equals(status)) {
          statusText = "good";
        } else if (status.getRevoked() != null) {
          RevokedInfo revokedInfo = status.getRevoked();
          statusText = "revoked";
          if (revokedInfo.getRevocationReason() != null) {
            statusText += " reason="
                + revokedInfo.getRevocationReason().getEnumeratedName();
          }
          if (revokedInfo.getRevocationTime() != null) {
            statusText += " revocationTime=" + revokedInfo.getRevocationTime();
          }
        } else if (OcspCertStatus.UNKNOWN.equals(status)) {
          statusText = "unknown";
        } else {
          statusText = status.toString();
        }

        BigInteger sn = i < serials.size() ? serials.get(i) : null;
        StringBuilder msg = new StringBuilder("serial=")
            .append(sn == null ? "n/a" : sn.toString()).append(" status=").append(statusText);
        if (Boolean.TRUE.equals(verbose)) {
          msg.append(" thisUpdate=").append(singleResp.getThisUpdate());
          if (singleResp.getNextUpdate() != null) {
            msg.append(" nextUpdate=").append(singleResp.getNextUpdate());
          }
        }
        println(msg.toString());
      }
    }

    private void printC509(C509OCSPResponse response, List<BigInteger> serials)
        throws Exception {
      if (response instanceof C509ErrorOCSPResponse){
        println("response status: " + ((C509ErrorOCSPResponse) response).status());
        return;
      }

      if (ocspCertOutFile != null) {
        C509CertChainVariant ocspSignerCerts = response.responderCerts();
        if (ocspSignerCerts != null && ocspSignerCerts.firstEncoded() != null) {
          StringBuilder sb = new StringBuilder();
          if (ocspSignerCerts.c509() != null) {
            for (C509Certificate m : ocspSignerCerts.c509().certificates()) {
              sb.append(CertUtil.toPemCert(CertVariant.ofC509(new C509Cert(m))));
            }
          } else {
            for (byte[] m : ocspSignerCerts.x509()) {
              sb.append(CertUtil.toPemCert(CertUtil.parseCert(m)));
            }
          }
          IoUtil.save(ocspCertOutFile, sb.toString().getBytes(StandardCharsets.US_ASCII));
        }
      }

      if (Boolean.TRUE.equals(verbose)) {
        println("producedAt=" + response.producedAt());
        int sigAlgId = response.signatureAlgorithm();
        try {
          println("signatureAlg=" + SignAlgo.ofC509AlgorithmIdentifier(sigAlgId));
        } catch (Exception ex) {
          println("signatureAlg=" + ConstSignatureAlgorithm.describe(sigAlgId));
        }
      }

      Map<C509HashedId, C509CertStatusInfos> statuses = response.getCertStatuses();
      if (statuses.isEmpty()) {
        println("no status is returned");
        return;
      } else if (statuses.size() != 1) {
        println("Statuses for " + statuses.size() + " issuers are returned, but expected 1");
        return;
      }

      C509CertStatusInfos statusList = statuses.values().iterator().next();

      for (BigInteger sn : serials) {
        C509CertStatusInfo singleResp = statusList.getStatusForSerialNumber(sn);

        C509CertStatus status = singleResp.status();
        String statusText;
        if (status.kind() == C509CertStatus.Kind.REVOKED) {
          statusText = "revoked with reason=" + reasonText(status.reason());
          if (status.revocationTime() != null) {
            statusText += ", revocationTime=" + status.revocationTime();
          }
        } else {
          statusText = status.kind().name();
        }

        StringBuilder msg = new StringBuilder("serial=0x").append(sn.toString(16))
                              .append(" status=").append(statusText);
        if (Boolean.TRUE.equals(verbose)) {
          msg.append(" thisUpdate=").append(singleResp.thisUpdate());
          if (singleResp.nextUpdate() != null) {
            msg.append(" nextUpdate=").append(singleResp.nextUpdate());
          }
        }
        println(msg.toString());
      }
    }

  }

  /** The name of the revocation reason (e.g. keyCompromise), or the code if unknown. */
  private static String reasonText(int code) {
    try {
      return CrlReason.forReasonCode(code).description();
    } catch (IllegalArgumentException ex) {
      return Integer.toString(code);
    }
  }

}
