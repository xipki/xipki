// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.acme.AcmeProtocolConf;
import org.xipki.ca.gateway.acme.c509.C509AcmeHttpServlet;
import org.xipki.ca.gateway.acme.c509.C509AcmeResponder;
import org.xipki.ca.gateway.acme.x509.X509AcmeHttpServlet;
import org.xipki.ca.gateway.acme.x509.X509AcmeResponder;
import org.xipki.ca.gateway.cmp.CmpControl;
import org.xipki.ca.gateway.cmp.CmpHttpServlet;
import org.xipki.ca.gateway.cmp.CmpProtocolConf;
import org.xipki.ca.gateway.cmp.CmpResponder;
import org.xipki.ca.gateway.est.C509EstResponder;
import org.xipki.ca.gateway.est.EstHttpServlet;
import org.xipki.ca.gateway.est.EstProtocolConf;
import org.xipki.ca.gateway.est.X509EstResponder;
import org.xipki.ca.gateway.rest.RestHttpServlet;
import org.xipki.ca.gateway.rest.RestProtocolConf;
import org.xipki.ca.gateway.rest.RestResponder;
import org.xipki.ca.gateway.scep.CaNameScepSigners;
import org.xipki.ca.gateway.scep.ScepHttpServlet;
import org.xipki.ca.gateway.scep.ScepProtocolConf;
import org.xipki.ca.gateway.scep.ScepResponder;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.ReflectiveUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.Securities;
import org.xipki.pkix.auth.RequestorAuthenticator;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.audit.Audits;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpFilter;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;
import org.xipki.util.misc.LogUtil;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Gateway Http Filter.
 *
 * @author Lijun Liao (xipki)
 */
public class GatewayHttpFilter implements XiHttpFilter {

  private static final Logger LOG = LoggerFactory.getLogger(GatewayHttpFilter.class);

  private static final String DFLT_CFG = "etc/gateway.json";
  private static final String ACME_CFG = "etc/acme-gateway.json";
  private static final String C509_ACME_CFG = "etc/c509-acme-gateway.json";
  private static final String CMP_CFG  = "etc/cmp-gateway.json";
  private static final String EST_CFG  = "etc/est-gateway.json";
  private static final String REST_CFG = "etc/rest-gateway.json";
  private static final String SCEP_CFG = "etc/scep-gateway.json";

  private X509AcmeResponder acmeResponder;

  private X509AcmeHttpServlet acmeServlet;

  private C509AcmeResponder cacmeResponder;

  private C509AcmeHttpServlet cacmeServlet;

  private CmpHttpServlet cmpServlet;

  private EstHttpServlet estServlet;

  /** REST for X.509. */
  private RestHttpServlet restServlet;

  /** REST for C509. */
  private RestHttpServlet crestServlet;

  private ScepHttpServlet scepServlet;

  private final String basedir;

  private Securities securities;

  /**
   * The KEM challenges (kemc): each combination of {EST, REST} and {X.509, C509}, and CMP have
   * their own store, a challenge can only be used by the protocol and format it was issued for.
   */
  private final List<KemChallengeStore> kemChallengeStores = new CopyOnWriteArrayList<>();

  static {
    LOG.info("XiPKI CA Protocol Gateway version {}",
        StringUtil.getBundleVersion(X509AcmeResponder.class));
  }

  public GatewayHttpFilter(String basedir) throws Exception {
    this.basedir = basedir;

    GatewayConf gatewayConf;
    try {
      gatewayConf = GatewayConf.readConfFromFile(IoUtil.resolvePath(basedir, DFLT_CFG));
    } catch (InvalidConfException ex) {
      throw new InvalidConfException("could not parse configuration file " + DFLT_CFG, ex);
    }

    securities = new Securities();
    securities.init(gatewayConf.security(), basedir);

    Audits.init(gatewayConf.audit().type(), gatewayConf.audit().conf(), basedir);
    if (Audits.getAuditService() == null) {
      throw new InvalidConfException("could not init AuditService");
    }

    CaServers gCaServers = new CaServers(gatewayConf.caServers(), basedir);
    boolean gLogReqResp = gatewayConf.isLogReqResp();
    String reverseProxyMode = gatewayConf.reverseProxyMode();
    PopControl gPopControl = new PopControl(gatewayConf.pop(), basedir);

    GatewayConf.SupportedProtocols protocols = gatewayConf.protocols();
    // X.509: acme, cmp, est, rest, scep; C509: c509acme, c509est, c509rest
    logProtocol("ACME (X.509)", protocols.isAcme());
    if (protocols.isAcme()) {
      initAcme(gLogReqResp, gCaServers, gPopControl);
    }

    logProtocol("CBOR ACME (C509)", protocols.isC509acme());
    if (protocols.isC509acme()) {
      initC509Acme(gLogReqResp, gCaServers, gPopControl);
    }

    logProtocol("CMP (X.509)", protocols.isCmp());
    if (protocols.isCmp()) {
      initCmp(gLogReqResp, gCaServers, gPopControl, reverseProxyMode);
    }

    logProtocol("EST (X.509)", protocols.isEst());
    logProtocol("EST (C509)", protocols.isC509est());
    if (protocols.isEst() || protocols.isC509est()) {
      initEst(gLogReqResp, gCaServers, gPopControl, reverseProxyMode,
          protocols.isEst(), protocols.isC509est());
    }

    logProtocol("REST (X.509)", protocols.isRest());
    logProtocol("REST (C509)", protocols.isC509rest());
    if (protocols.isRest() || protocols.isC509rest()) {
      initRest(gLogReqResp, gCaServers, gPopControl, reverseProxyMode,
          protocols.isRest(), protocols.isC509rest());
    }

    logProtocol("SCEP (X.509)", protocols.isScep());
    if (protocols.isScep()) {
      initScep(gLogReqResp, gCaServers, gPopControl);
    }
    GatewayUtil.auditLogPciEvent(LOG, "Gateway", true, "START");
  }

  private static void logProtocol(String name, boolean enabled) {
    LOG.info("{} is {}", name, (enabled ? "enabled" : "disabled"));
  }

  private void initAcme(boolean gLogReqResp, CaServers gCaServers, PopControl gPopControl) {
    try {
      AcmeProtocolConf pconf = AcmeProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, ACME_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp : pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      X509AcmeResponder responder = new X509AcmeResponder(caServers.x509SdkClient(),
          GatewayUtil.csrVerifier(securities.securityFactory(), popControl),
          pconf.acme(), basedir);

      responder.start();
      acmeResponder = responder;
      acmeServlet = new X509AcmeHttpServlet(logReqResp, responder);
      LOG.info("started ACME gateway");
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting ACME gateway");
    }
  }

  private void initC509Acme(boolean gLogReqResp, CaServers gCaServers, PopControl gPopControl) {
    try {
      AcmeProtocolConf pconf = AcmeProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, C509_ACME_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp : pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      SdkClient sdkClient = caServers.sdkClient(CertFormat.C509);
      if (sdkClient == null) {
        throw new InvalidConfException("c509acme is enabled, but no C509 CA server is configured");
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      C509AcmeResponder responder = new C509AcmeResponder(sdkClient,
          GatewayUtil.c509CsrVerifier(securities.securityFactory(), popControl),
          pconf.acme(), basedir);

      responder.start();
      cacmeResponder = responder;
      cacmeServlet = new C509AcmeHttpServlet(logReqResp, responder);
      LOG.info("started CBOR ACME gateway");
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting CBOR ACME gateway");
    }
  }

  private void initCmp(boolean gLogReqResp, CaServers gCaServers,
                      PopControl gPopControl, String reverseProxyMode) {
    try {
      CmpProtocolConf pconf = CmpProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, CMP_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp : pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      RequestorAuthenticator authenticator = newAuthenticator(pconf.authenticator());
      CaNameSigners signers = newCaSigners(securities, pconf.signers());
      CmpControl cmpControl = new CmpControl(pconf.cmp());

      CmpResponder responder = new CmpResponder(cmpControl, caServers.x509SdkClient(),
          securities.securityFactory(), signers, authenticator, popControl,
          newKemPopHandler());

      cmpServlet = new CmpHttpServlet(logReqResp, reverseProxyMode, responder);
      LOG.info("started CMP gateway");
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting CMP gateway");
    }
  }

  private void initEst(boolean gLogReqResp, CaServers gCaServers,
                       PopControl gPopControl, String reverseProxyMode,
                       boolean x509Enabled, boolean c509Enabled) {
    try {
      EstProtocolConf pconf = EstProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, EST_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp : pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      RequestorAuthenticator authenticator = newAuthenticator(pconf.authenticator());
      GatewayConf.CaProfilesControl caProfilesControl =
          new GatewayConf.CaProfilesControl(pconf.caProfiles());

      SdkClient x509Sdk = sdkClient(caServers, CertFormat.X509, x509Enabled, "est");
      GatewayResponder x509 = (x509Sdk == null) ? null
          : new X509EstResponder(x509Sdk, securities.securityFactory(),
              authenticator, popControl, caProfilesControl, reverseProxyMode,
              newKemPopHandler());

      SdkClient c509Sdk = sdkClient(caServers, CertFormat.C509, c509Enabled, "c509est");
      GatewayResponder c509 = (c509Sdk == null) ? null
          : new C509EstResponder(c509Sdk, securities.securityFactory(),
              authenticator, popControl, caProfilesControl, reverseProxyMode,
              newKemPopHandler());

      if (x509 == null && c509 == null) {
        return;
      }

      estServlet = new EstHttpServlet(logReqResp,
          caServers.responder(x509, c509, pconf.caProfiles()));
      LOG.info("started EST gateway");
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting EST gateway");
    }
  }

  /**
   * Returns the SDK client of the format if the protocol is enabled for it. If the protocol is
   * enabled, but no CA server of the format is configured, the error is logged and the protocol
   * is not started for this format; the other format is not affected.
   *
   * @return the SDK client, null if the protocol is not started for the format.
   */
  private static SdkClient sdkClient(CaServers caServers, CertFormat format, boolean enabled,
                                     String protocol) {
    if (!enabled) {
      return null;
    }

    SdkClient sdk = caServers.sdkClient(format);
    if (sdk == null) {
      LOG.error("{} is enabled, but no {} CA server is configured, {} is not started",
          protocol, format, protocol);
    }
    return sdk;
  }

  /** A KEM PoP handler with its own challenge store, closed in {@link #destroy()}. */
  private KemPopHandler newKemPopHandler() {
    KemChallengeStore store = new KemChallengeStore();
    kemChallengeStores.add(store);
    return new KemPopHandler(store);
  }

  private void initRest(boolean gLogReqResp, CaServers gCaServers,
                        PopControl gPopControl, String reverseProxyMode,
                        boolean x509Enabled, boolean c509Enabled) {
    try {
      RestProtocolConf pconf = RestProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, REST_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp :  pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      RequestorAuthenticator authenticator = newAuthenticator(pconf.authenticator());
      GatewayConf.CaProfilesControl caProfilesControl =
          new GatewayConf.CaProfilesControl(pconf.caProfiles());

      // Only the URL prefix determines the format: /rest/ for X.509, /crest/ for C509.
      SdkClient x509Sdk = sdkClient(caServers, CertFormat.X509, x509Enabled, "rest");
      if (x509Sdk != null) {
        restServlet = new RestHttpServlet(logReqResp,
            new RestResponder(CertFormat.X509, x509Sdk, securities.securityFactory(),
                authenticator, popControl, caProfilesControl, reverseProxyMode,
                newKemPopHandler()));
      }

      SdkClient c509Sdk = sdkClient(caServers, CertFormat.C509, c509Enabled, "c509rest");
      if (c509Sdk != null) {
        crestServlet = new RestHttpServlet(logReqResp,
            new RestResponder(CertFormat.C509, c509Sdk, securities.securityFactory(),
                authenticator, popControl, caProfilesControl, reverseProxyMode,
                newKemPopHandler()));
      }

      if (restServlet != null || crestServlet != null) {
        LOG.info("started REST gateway");
      }
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting REST gateway");
    }
  }

  private void initScep(boolean gLogReqResp, CaServers gCaServers, PopControl gPopControl) {
    try {
      ScepProtocolConf pconf = ScepProtocolConf.readConfFromFile(
          IoUtil.resolvePath(basedir, SCEP_CFG));

      boolean logReqResp = (pconf.logReqResp() == null) ? gLogReqResp : pconf.logReqResp();

      CaServers caServers = gCaServers;
      if (pconf.caServers() != null) {
        caServers = new CaServers(pconf.caServers(), basedir);
        caServers.setLogReqResp(logReqResp);
      }

      PopControl popControl = (pconf.pop() == null)
          ? gPopControl : new PopControl(pconf.pop(), basedir);

      RequestorAuthenticator authenticator = newAuthenticator(pconf.authenticator());
      GatewayConf.CaProfilesControl caProfilesControl =
          new GatewayConf.CaProfilesControl(pconf.caProfiles());
      CaNameScepSigners signers = new CaNameScepSigners(
          newCaSigners(securities, pconf.signers()), pconf.decryptors(), basedir);

      ScepResponder responder = new ScepResponder(pconf.scep(), caServers.x509SdkClient(),
          securities.securityFactory(), signers, authenticator, popControl, caProfilesControl);

      scepServlet = new ScepHttpServlet(logReqResp, responder);
      LOG.info("started SCEP gateway");
    } catch (Throwable ex) {
      LogUtil.error(LOG, ex, "error starting SCEP gateway");
    }
  }

  @Override
  public void destroy() {
    try {
      if (acmeResponder != null) {
        acmeResponder.close();
        acmeResponder = null;
      }

      if (cacmeResponder != null) {
        cacmeResponder.close();
        cacmeResponder = null;
      }

      for (KemChallengeStore store : kemChallengeStores) {
        store.close();
      }
      kemChallengeStores.clear();

      if (securities != null) {
        securities.close();
        securities = null;
      }
      GatewayUtil.auditLogPciEvent(LOG, "Gateway", true, "SHUTDOWN");
      GatewayUtil.closeAudits(LOG);
    } catch (Exception e) {
      //LOG.error("error closing audit service", e);
    }
  }

  @Override
  public void doFilter(XiHttpRequest req, XiHttpResponse resp) throws Exception {
    String path = req.getServletPath();
    // /.well-known/est/ (RFC 7030) and /.well-known/cmp/ (CMP over HTTP) are aliases of
    // /est/ and /cmp/.
    if (path.startsWith("/.well-known/est/") || path.startsWith("/.well-known/cmp/")) {
      // 12 = "/.well-known".length()
      path = path.substring(12);
    }

    if (path.startsWith("/acme/")) {
      if (acmeServlet != null) {
        // 5 = "/acme".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(5));
        acmeServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_NOT_FOUND);
      }
    } else if (path.startsWith("/cacme/")) {
      if (cacmeServlet != null) {
        // 6 = "/cacme".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(6));
        cacmeServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_NOT_FOUND);
      }
    } else if (path.startsWith("/cmp/")) {
      if (cmpServlet != null) {
        // 4 = "/cmp".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(4));
        cmpServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_FORBIDDEN);
      }
    } else if (path.startsWith("/est/")) {
      if (estServlet != null) {
        // 4 = "/est".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(4));
        estServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_FORBIDDEN);
      }
    } else if (path.startsWith("/rest/")) {
      if (restServlet != null) {
        // 5 = "/rest".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(5));
        restServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_FORBIDDEN);
      }
    } else if (path.startsWith("/crest/")) {
      if (crestServlet != null) {
        // 6 = "/crest".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(6));
        crestServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_FORBIDDEN);
      }
    } else if (path.startsWith("/scep/")) {
      if (scepServlet != null) {
        // 5 = "/scep".length()
        req.setAttribute(HttpConstants.ATTR_XIPKI_PATH, path.substring(5));
        scepServlet.service(req, resp);
      } else {
        resp.sendError(HttpStatusCode.SC_FORBIDDEN);
      }
    } else {
      resp.sendError(HttpStatusCode.SC_NOT_FOUND);
    }
  }

  private RequestorAuthenticator newAuthenticator(String authenticatorClazzAndConf)
      throws InvalidConfException {
    if (authenticatorClazzAndConf == null) {
      return null;
    }

    int sepIndex = authenticatorClazzAndConf.indexOf(' ');
    String clazzName;
    String conf = null;
    if (sepIndex == -1) {
      clazzName = authenticatorClazzAndConf;
    } else {
      clazzName = authenticatorClazzAndConf.substring(0, sepIndex);
      conf = authenticatorClazzAndConf.substring(sepIndex + 1);
    }

    RequestorAuthenticator authenticator;
    try {
      authenticator = ReflectiveUtil.newInstance(clazzName);
    } catch (GenerationException e) {
      String msg = "could not load RequestorAuthenticator " + clazzName;
      LOG.error(msg, e);
      throw new InvalidConfException(msg);
    }

    try {
      authenticator.init(conf, basedir);
    } catch (XiSecurityException e) {
      throw new InvalidConfException(e);
    }
    return authenticator;
  }

  private CaNameSigners newCaSigners(
      Securities securities, GatewayConf.CaNameSignersConf signersConf)
      throws InvalidConfException, GenerationException {
    if (signersConf == null) {
      return null;
    }

    ConcurrentSigner defaultSigner = buildSigner(securities, signersConf.getDefault());
    List<GatewayConf.CaNameSignerConf> signerConfs = signersConf.signers();
    Map<String, ConcurrentSigner> signerMap = null;
    if (signerConfs != null && !signerConfs.isEmpty()) {
      signerMap = new HashMap<>();
      for (GatewayConf.CaNameSignerConf m : signerConfs) {
        ConcurrentSigner signer = buildSigner(securities, m.signer());
        for (String name : m.names()) {
          signerMap.put(name, signer);
        }
      }
    }

    return new CaNameSigners(defaultSigner, signerMap);
  }

  private ConcurrentSigner buildSigner(
      Securities securities, GatewayConf.SignerConf signerConf)
      throws InvalidConfException, GenerationException {
    if (signerConf == null) {
      return null;
    }

    return securities.securityFactory().createSigner(signerConf.type(),
            new SignerConf(signerConf.conf()),
            CertUtil.parseCerts(signerConf.certs(), basedir).toArray(new CertVariant[0]));
  }

}
