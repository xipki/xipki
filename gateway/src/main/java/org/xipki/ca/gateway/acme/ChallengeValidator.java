// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.dns.DnsClient;
import org.xipki.dns.DnsRecord;
import org.xipki.dns.NetDnsTransport;
import org.xipki.dns.dnssec.DnssecValidator;
import org.xipki.dns.dnssec.TrustAnchorsFile;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.util.misc.LogUtil;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Timer;

/**
 * Challenge Validator.
 *
 * @author Lijun Liao (xipki)
 */
public class ChallengeValidator implements Runnable {

  private static final TrustManager trustAll = new X509TrustManager() {

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  };

  private static final Logger LOG = LoggerFactory.getLogger(ChallengeValidator.class);

  private static final long TRUST_ANCHORS_CHECK_INTERVAL_MS = 60_000;

  // RFC 8737, section 6.2
  private static final String ACME_TLS_1_PROTOCOL = "acme-tls/1";

  private final AcmeRepo repo;

  private final DnsClient dnsClient;

  // resolves the hosts of http-01 and tls-alpn-01, without DNSSEC validation
  private final DnsClient addressClient;

  private final DnssecValidator dnssecValidator;

  private final TrustAnchorsFile trustAnchorsFile;

  private long nextTrustAnchorsCheck;

  private final boolean allowPrivateChallengeTargets;

  private final SSLSocketFactory trustAllSocketFactory;

  private final Http01Client http01Client;

  public ChallengeValidator(AcmeRepo repo, AcmeConf.Acme conf, String basedir)
      throws InvalidConfException {
    this.repo = Args.notNull(repo, "repo");
    Args.notNull(conf, "conf");
    List<InetSocketAddress> dnsServers;
    try {
      dnsServers = NetDnsTransport.parseServers(conf.dnsResolvers());
    } catch (IOException ex) {
      throw new InvalidConfException("could not initialize DNS resolver", ex);
    }

    NetDnsTransport transport = new NetDnsTransport(dnsServers, conf.dnssecValidation(),
        NetDnsTransport.DEFAULT_TIMEOUT_MS);

    if (conf.dnssecValidation()) {
      this.trustAnchorsFile = new TrustAnchorsFile(
          Path.of(IoUtil.resolvePath(basedir, conf.dnssecTrustAnchorsFile())));
      try {
        this.dnssecValidator = new DnssecValidator(transport, trustAnchorsFile.load(),
            Clock.systemUTC());
      } catch (IOException | IllegalArgumentException ex) {
        throw new InvalidConfException(
            "could not load DNSSEC trust anchors from " + conf.dnssecTrustAnchorsFile(), ex);
      }
      this.nextTrustAnchorsCheck = System.currentTimeMillis() + TRUST_ANCHORS_CHECK_INTERVAL_MS;
    } else {
      this.trustAnchorsFile = null;
      this.dnssecValidator = null;
    }
    this.dnsClient = new DnsClient(transport, dnssecValidator);
    // Without DNSSEC (CD=0), a validating resolver still rejects bogus addresses.
    this.addressClient = dnssecValidator == null ? dnsClient
        : new DnsClient(new NetDnsTransport(dnsServers, false,
            NetDnsTransport.DEFAULT_TIMEOUT_MS), null);
    this.allowPrivateChallengeTargets = conf.allowPrivateChallengeTargets();

    try {
      SSLContext sslContext = SSLContext.getInstance("TLS");
      sslContext.init(null, new TrustManager[]{trustAll}, null);
      this.trustAllSocketFactory = sslContext.getSocketFactory();
    } catch (NoSuchAlgorithmException | KeyManagementException ex) {
      throw new InvalidConfException("could not initialize SSLContext", ex);
    }

    this.http01Client = new Http01Client(this::resolveChallengeHost, trustAllSocketFactory);
  }

  private boolean stopMe;

  @Override
  public void run() {
    while (!stopMe) {
      reloadTrustAnchorsIfChanged();
      try {
        singleRun();
      } catch (Throwable t) {
        LogUtil.error(LOG, t, "expected error");
      }

      try {
        Thread.sleep(1000); // sleep for 1 second.
      } catch (InterruptedException e) {
      }
    }
  }

  public void singleRun() throws AcmeSystemException {
    Iterator<ChallId> challIds = repo.getChallengesToValidate();

    while (challIds.hasNext()) {
      ChallId challId = challIds.next();
      if (challId == null) {
        continue;
      }

      LOG.info("validate challenge {}", challId);

      AcmeChallenge2 chall2 = repo.getChallenge(challId);
      if (chall2 == null) {
        continue;
      }

      AcmeChallenge chall = chall2.challenge();
      AcmeIdentifier identifier = chall2.identifier();

      AcmeOrder order = (chall.authz() == null) ? null : chall.authz().order();
      if (order != null) {
        order.updateStatus();
        if (order.status() != OrderStatus.pending) {
          LOG.info("ignore challenge {}: status of the order is {}", challId, order.status());
          repo.flushOrderIfNotCached(order);
          continue;
        }
      }

      String receivedAuthorization = null;
      try {
        receivedAuthorization = receiveAuthorization(chall, challId, identifier);
      } catch (RuntimeException | StackOverflowError ex) {
        // The response is controlled by the client: an unexpected error must only fail this
        // challenge, and not block the validation of the others.
        LogUtil.error(LOG, ex, "unexpected error while validating challenge " + challId +
            " for identifier " + identifier);
      }

      boolean authorizationValid = false;
      if (receivedAuthorization != null) {
        authorizationValid = chall.expectedAuthorization().equals(receivedAuthorization.trim());
      }

      if (authorizationValid) {
        LOG.info("validated challenge {}/{} for identifier {}/{}",
            chall.type(), challId, identifier.type(), identifier.value());
        chall.setValidated(Instant.now().truncatedTo(ChronoUnit.SECONDS));
        chall.setStatus(ChallengeStatus.valid);
      } else {
        LOG.warn("validation failed for challenge {}/{} for identifier {}/{} " +
                "(receivedPresent={}, expectedPresent={})",
            chall.type(), challId, identifier.type(), identifier.value(),
            receivedAuthorization != null, chall.expectedAuthorization() != null);
        chall.setStatus(ChallengeStatus.invalid);
      }

      if (order != null) {
        repo.flushOrderIfNotCached(order);
      }
    }

  }

  /**
   * Returns the authorization received from the host of the identifier, or {@code null}.
   */
  private String receiveAuthorization(
      AcmeChallenge chall, ChallId challId, AcmeIdentifier identifier) {
    String type = chall.type();
    switch (type) {
      case AcmeConstants.HTTP_01: {
        String host = identifier.value();
        try {
          byte[] content = http01Client.get(host, "/.well-known/acme-challenge/" + chall.token());
          return new String(content, StandardCharsets.UTF_8);
        } catch (IOException ex) {
          String message =  "error while validating challenge " + challId +
                            " for identifier " + identifier;
          LogUtil.error(LOG, ex, message);
          return null;
        }
      }
      case AcmeConstants.TLS_ALPN_01: {
        Certificate[] certs = null;
        String host = identifier.value();
        try {
          InetAddress[] addresses = resolveChallengeHost(host);
          long deadline = System.currentTimeMillis() + Http01Client.TOTAL_TIMEOUT_MS;
          Socket plainSocket = Http01Client.connect(addresses, 443, deadline);
          Timer timer = Http01Client.closeAt(plainSocket, deadline);
          try (SSLSocket socket = (SSLSocket) trustAllSocketFactory.createSocket(
              plainSocket, host, 443, true)) {
            socket.setSoTimeout(Http01Client.CONNECT_TIMEOUT_MS);
            SSLParameters params = socket.getSSLParameters();
            params.setApplicationProtocols(new String[]{ACME_TLS_1_PROTOCOL});
            params.setProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
            params.setServerNames(Collections.singletonList(new SNIHostName(host)));
            socket.setSSLParameters(params);
            socket.startHandshake();

            String negotiatedProtocol = socket.getApplicationProtocol();
            if (ACME_TLS_1_PROTOCOL.equals(negotiatedProtocol)) {
              SSLSession session = socket.getSession();
              certs = session.getPeerCertificates();
            } else {
              LOG.warn("tls-alpn-01: negotiated ALPN protocol '{}' instead of '{}' for {}",
                  negotiatedProtocol, ACME_TLS_1_PROTOCOL, host);
            }
          } finally {
            timer.cancel();
            plainSocket.close();
          }
        } catch (IOException | IllegalArgumentException ex) {
          String message =  "error while validating challenge " + challId +
                            " for identifier " + identifier;
          LogUtil.error(LOG, ex, message);
        }

        if (certs == null || certs.length == 0) {
          return null;
        }

        try {
          byte[] encodedCert = certs[0].getEncoded();
          int byte0 = 0xff & encodedCert[0];
          if (byte0 == 0x30) {
            return tlsAlpnAuthorization(encodedCert, identifier);
          }

          LOG.warn("unsupported certificate of the server while validating challenge {} "
              + "for identifier {}", challId, identifier);
        } catch (CodecException | CertificateEncodingException ex) {
          String message =  "error parsing certificate while validation challenge "
              + challId + " for identifier " + identifier;
          LogUtil.error(LOG, ex, message);
        }
        return null;
      }
      case AcmeConstants.DNS_01: {
        return validateDns(identifier, challId, chall.expectedAuthorization());
      }
      default: {
        throw new RuntimeException("unknown challenge type '" + type + "'");
      }
    }
  }

  /**
   * RFC 8737, section 3: returns the authorization in the critical extension acmeIdentifier if
   * the certificate has the identifier as its only subjectAltName, otherwise {@code null}.
   */
  static String tlsAlpnAuthorization(byte[] encodedCert, AcmeIdentifier identifier)
      throws CodecException {
    org.xipki.asn1.x509.X509Certificate x509Cert =
        org.xipki.asn1.x509.X509Certificate.fromEncoded(encodedCert);

    // check the SAN
    Extension extension = x509Cert.getExtension(ExtensionOIDs.subjectAlternativeName);
    if (extension == null) {
      return null;
    }

    GeneralNames generalNames = extension.getSubjectAlternativeName();
    if (generalNames.size() != 1
        || generalNames.get(0).getTagNo() != GeneralName.tag_dNSName
        || !identifier.value().equalsIgnoreCase(generalNames.get(0).dNSName())) {
      return null;
    }

    // check the critical extension id_pe_acmeIdentifier
    extension = x509Cert.getExtension(ExtensionOIDs.id_pe_acmeIdentifier);
    if (extension == null || !extension.isCritical()) {
      return null;
    }

    Asn1OctetString extnValue = extension.getAcmeAuthorization();
    return extnValue == null ? null
        : Base64.getUrlNoPaddingEncoder().encodeToString(extnValue.getOctets());
  }

  /**
   * Reloads the DNSSEC trust anchors if the file has been changed, at most once per
   * minute. If the new file is invalid, the current trust anchors are kept.
   */
  private void reloadTrustAnchorsIfChanged() {
    if (trustAnchorsFile == null) {
      return;
    }

    long now = System.currentTimeMillis();
    if (now < nextTrustAnchorsCheck) {
      return;
    }
    nextTrustAnchorsCheck = now + TRUST_ANCHORS_CHECK_INTERVAL_MS;

    try {
      List<DnsRecord> anchors = trustAnchorsFile.loadIfChanged();
      if (anchors != null) {
        dnssecValidator.setTrustAnchors(anchors);
        LOG.info("reloaded {} DNSSEC trust anchors from {}", anchors.size(),
            trustAnchorsFile.path());
      }
    } catch (IOException | IllegalArgumentException ex) {
      LogUtil.error(LOG, ex, "could not reload DNSSEC trust anchors from "
          + trustAnchorsFile.path() + ", keep the current ones");
    }
  }

  /**
   * Returns the expected authorization if one of the TXT records matches it exactly,
   * otherwise {@code null}.
   */
  private String validateDns(
      AcmeIdentifier identifier, ChallId challId,
      String expectedAuthorization) {
    String host = identifier.value();
    if (host.startsWith("*.")) {
      host = host.substring(2);
    }

    LOG.debug("dns-01: host='{}'", identifier.value());

    String acmeDomain = "_acme-challenge." + host;
    try {
      List<String> txtValues = dnsClient.queryTxt(acmeDomain);
      if (txtValues.contains(expectedAuthorization)) {
        return expectedAuthorization;
      }

      LOG.debug("dns-01: none of the {} TXT records of '{}' matches", txtValues.size(), acmeDomain);
    } catch (IOException | IllegalArgumentException ex) {
      String message =  "error while validating challenge " + challId +
                        " for identifier " + identifier;
      LogUtil.error(LOG, ex, message);
    }

    return null;
  }

  /**
   * Resolves the challenge host with the configured DNS resolvers (A and AAAA records).
   * The caller must connect to the returned addresses instead of resolving the host
   * again, to prevent DNS rebinding.
   */
  private InetAddress[] resolveChallengeHost(String host) throws IOException {
    InetAddress[] addresses;
    if (host.indexOf(':') != -1 || host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
      // IP literal, e.g. in the location of a redirect: no DNS lookup
      addresses = new InetAddress[]{InetAddress.getByName(host)};
    } else {
      List<InetAddress> list;
      try {
        list = addressClient.queryAddresses(host);
      } catch (IllegalArgumentException ex) {
        throw new UnknownHostException("invalid host name " + host);
      }

      if (list.isEmpty()) {
        throw new UnknownHostException("found no address of host " + host);
      }
      addresses = list.toArray(new InetAddress[0]);
    }

    if (allowPrivateChallengeTargets) {
      return addresses;
    }

    for (InetAddress address : addresses) {
      if (isForbiddenAddress(address)) {
        throw new UnknownHostException("host resolves to forbidden address " +
            address.getHostAddress());
      }
    }
    return addresses;
  }

  private static boolean isForbiddenAddress(InetAddress address) {
    if (address.isAnyLocalAddress() || address.isLoopbackAddress()
        || address.isLinkLocalAddress() || address.isSiteLocalAddress()
        || address.isMulticastAddress()) {
      return true;
    }

    byte[] bytes = address.getAddress();
    if (address instanceof Inet4Address) {
      int b0 = bytes[0] & 0xFF;
      int b1 = bytes[1] & 0xFF;
      if (b0 == 0 || b0 == 127) {
        return true;
      }

      if (b0 == 169 && b1 == 254) {
        return true;
      }

      if (b0 == 100 && b1 >= 64 && b1 <= 127) {
        return true;
      }

      return b0 >= 224;
    }

    if (address instanceof Inet6Address) {
      int b0 = bytes[0] & 0xFF;
      int b1 = bytes[1] & 0xFF;
      if ((b0 & 0xFE) == 0xFC) {
        return true;
      }

      return b0 == 0xFE && (b1 & 0xC0) == 0x80;
    }

    return false;
  }

  public void close() {
    stopMe = true;
  }

}
