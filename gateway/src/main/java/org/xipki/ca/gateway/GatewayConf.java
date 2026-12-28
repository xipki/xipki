// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.ca.sdk.SdkClientConf;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.Securities;
import org.xipki.util.audit.Audits;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.KeystoreConf;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Gateway configuration.
 *
 * @author Lijun Liao (xipki)
 */
public class GatewayConf {

  /**
   * Supported Protocols.
   */
  public static class SupportedProtocols {

    /** ACME (RFC 8555) for X.509 CAs: {@code /acme/}. */
    private boolean acme;

    /** CBOR ACME (draft-liao-acme-c509) for C509 CAs: {@code /cacme/}. */
    private boolean c509acme;

    private boolean cmp;

    /** EST for X.509 CAs. */
    private boolean est;

    /** EST for C509 CAs. */
    private boolean c509est;

    /** REST for X.509 CAs: {@code /rest/}. */
    private boolean rest;

    /** REST for C509 CAs: {@code /crest/}. */
    private boolean c509rest;

    private boolean scep;

    public boolean isAcme() {
      return acme;
    }

    public void setAcme(boolean acme) {
      this.acme = acme;
    }

    public boolean isC509acme() {
      return c509acme;
    }

    public void setC509acme(boolean c509acme) {
      this.c509acme = c509acme;
    }

    public boolean isC509est() {
      return c509est;
    }

    public void setC509est(boolean c509est) {
      this.c509est = c509est;
    }

    public boolean isC509rest() {
      return c509rest;
    }

    public void setC509rest(boolean c509rest) {
      this.c509rest = c509rest;
    }

    public boolean isCmp() {
      return cmp;
    }

    public void setCmp(boolean cmp) {
      this.cmp = cmp;
    }

    public boolean isEst() {
      return est;
    }

    public void setEst(boolean est) {
      this.est = est;
    }

    public boolean isRest() {
      return rest;
    }

    public void setRest(boolean rest) {
      this.rest = rest;
    }

    public boolean isScep() {
      return scep;
    }

    public void setScep(boolean scep) {
      this.scep = scep;
    }

    public static SupportedProtocols parse(JsonMap json) throws CodecException {
      SupportedProtocols ret = new SupportedProtocols();
      ret.setAcme    (json.getBool("acme",     false));
      ret.setC509acme(json.getBool("c509acme", false));
      ret.setCmp     (json.getBool("cmp",      false));
      ret.setEst     (json.getBool("est",      false));
      ret.setC509est (json.getBool("c509est",  false));
      ret.setRest    (json.getBool("rest",     false));
      ret.setC509rest(json.getBool("c509rest", false));
      ret.setScep    (json.getBool("scep",     false));
      return ret;
    }
  }

  private final SupportedProtocols protocols;

  private final PopControlConf pop;

  private final CaServersConf caServers;

  private final Audits.AuditConf audit;

  private final Securities.SecurityConf security;

  private boolean logReqResp;

  private String reverseProxyMode;

  public GatewayConf(SupportedProtocols protocols, PopControlConf pop,
                    CaServersConf caServers, Audits.AuditConf audit,
                    Securities.SecurityConf security) {
    this.protocols = Args.notNull(protocols, "protocols");
    this.pop = Args.notNull(pop, "pop");
    this.caServers = Args.notNull(caServers, "caServers");
    this.audit = Args.notNull(audit, "audit");
    this.security = Args.notNull(security, "security");
  }

  public static GatewayConf readConfFromFile(String fileName)
      throws InvalidConfException {
    Args.notBlank(fileName, "fileName");
    try {
      JsonMap map = JsonParser.parseMap(Path.of(fileName), true);
      return GatewayConf.parse(map);
    } catch (CodecException e) {
      throw new InvalidConfException("invalid GatewayConf: " + fileName, e);
    }
  }

  public boolean isLogReqResp() {
    return logReqResp;
  }

  public void setLogReqResp(boolean logReqResp) {
    this.logReqResp = logReqResp;
  }

  public String reverseProxyMode() {
    return reverseProxyMode;
  }

  public void setReverseProxyMode(String reverseProxyMode) {
    this.reverseProxyMode = reverseProxyMode;
  }

  public PopControlConf pop() {
    return pop;
  }

  public CaServersConf caServers() {
    return caServers;
  }

  public Audits.AuditConf audit() {
    return audit;
  }

  public Securities.SecurityConf security() {
    return security;
  }

  public SupportedProtocols protocols() {
    return protocols;
  }

  public static GatewayConf parse(JsonMap json) throws CodecException {
    JsonMap map = json.getMap("protocols");
    SupportedProtocols protocols = (map == null) ? null : SupportedProtocols.parse(map);

    map = json.getMap("pop");
    PopControlConf pop = (map == null) ? null : PopControlConf.parse(map);

    CaServersConf caServers = CaServersConf.parse(json);

    map = json.getMap("audit");
    Audits.AuditConf audit = (map == null) ? null : Audits.AuditConf.parse(map);

    map = json.getMap("security");
    Securities.SecurityConf security = (map == null) ? null : Securities.SecurityConf.parse(map);

    GatewayConf ret = new GatewayConf(protocols, pop, caServers, audit, security);
    Boolean b = json.getBool("logReqResp");
    if (b != null) {
      ret.setLogReqResp(b);
    }

    String str = json.getString("reverseProxyMode");
    if (str != null) {
      ret.setReverseProxyMode(str);
    }

    return ret;
  }

  /**
   * CA Name Signer configuration.
   */
  public static class CaNameSignerConf {

    private final List<String> names;

    private final SignerConf signer;

    public CaNameSignerConf(SignerConf signer, List<String> names) {
      this.names  = names;
      this.signer = signer;
    }

    public List<String> names() {
      return names;
    }

    public SignerConf signer() {
      return signer;
    }

    public static CaNameSignerConf parse(JsonMap json) throws CodecException {
      JsonMap map = json.getMap("signer");
      SignerConf signer = (map == null) ? null : SignerConf.parse(map);
      return new CaNameSignerConf(signer, json.getStringList("names"));
    }

  }

  /**
   * CA Name Signers configuration.
   */

  public static class CaNameSignersConf {

    private final SignerConf default_;

    private final List<CaNameSignerConf> signers;

    public CaNameSignersConf(SignerConf default_, List<CaNameSignerConf> signers) {
      this.default_ = default_;
      this.signers = signers;
    }

    public SignerConf getDefault() {
      return default_;
    }

    public List<CaNameSignerConf> signers() {
      return signers;
    }

    public static CaNameSignersConf parse(JsonMap json) throws CodecException {
      JsonMap map = json.getMap("default");
      SignerConf default_ = (map == null) ? null : SignerConf.parse(map);
      JsonList list = json.getList("signers");
      List<CaNameSignerConf> signers = null;
      if (list != null) {
        signers = new ArrayList<>(list.size());
        for (JsonMap v : list.toMapList()) {
          signers.add(CaNameSignerConf.parse(v));
        }
      }

      return new CaNameSignersConf(default_, signers);
    }

  }

  /**
   * Configuration of the connection to the CA server of one certificate format.
   */
  public static class CaServerConf {

    private final CertFormat certFormat;

    private final List<String> caNames;

    private final SdkClientConf sdkClient;

    public CaServerConf(CertFormat certFormat, List<String> caNames, SdkClientConf sdkClient) {
      this.certFormat = Args.notNull(certFormat, "certFormat");
      this.caNames = caNames;
      this.sdkClient = Args.notNull(sdkClient, "sdkClient");
    }

    public CertFormat certFormat() {
      return certFormat;
    }

    /** Names and aliases of the CAs. May be null if there is only one CA server. */
    public List<String> caNames() {
      return caNames;
    }

    public SdkClientConf sdkClient() {
      return sdkClient;
    }

    /** Parses the configuration. A missing {@code certFormat} means X.509. */
    public static CaServerConf parse(JsonMap json) throws CodecException {
      String str = json.getString("certFormat");
      CertFormat certFormat = (str == null) ? CertFormat.X509 : null;
      for (CertFormat m : CertFormat.values()) {
        if (m.name().equalsIgnoreCase(str)) {
          certFormat = m;
        }
      }

      if (certFormat == null) {
        throw new CodecException("invalid certFormat '" + str + "', expected X509 or C509");
      }

      return new CaServerConf(certFormat, json.getStringList("caNames"),
          SdkClientConf.parse(json.getNnMap("sdkClient")));
    }

  }

  /**
   * Configuration of the CA servers: at most one for X.509 and one for C509. If both are
   * configured, the names of all CAs must be given, so that every CA name, and hence every URL,
   * belongs to exactly one format.
   */
  public static class CaServersConf {

    private final List<CaServerConf> servers;

    private final Map<String, CertFormat> caFormats = new HashMap<>();

    public CaServersConf(List<CaServerConf> servers) throws InvalidConfException {
      if (servers == null || servers.isEmpty()) {
        throw new InvalidConfException("caServers must not be empty");
      }

      Set<CertFormat> formats = new HashSet<>();
      for (CaServerConf server : servers) {
        CertFormat format = server.certFormat();
        if (!formats.add(format)) {
          throw new InvalidConfException("more than one caServer for the certFormat " + format);
        }

        List<String> caNames = server.caNames();
        if (servers.size() > 1 && (caNames == null || caNames.isEmpty())) {
          throw new InvalidConfException("caNames of the caServer " + format
              + " must be set, since there is more than one caServer");
        }

        if (caNames != null) {
          for (String caName : caNames) {
            if (caFormats.put(caName.toLowerCase(Locale.ROOT), format) != null) {
              throw new InvalidConfException("CA name " + caName + " duplicated in caServers");
            }
          }
        }
      }
      this.servers = servers;
    }

    /** The only CA server is an X.509 one. */
    public static CaServersConf ofX509(SdkClientConf sdkClient) throws InvalidConfException {
      return new CaServersConf(List.of(new CaServerConf(CertFormat.X509, null, sdkClient)));
    }

    public List<CaServerConf> servers() {
      return servers;
    }

    /** The format of the CA, or null if the CA is unknown. */
    public CertFormat certFormat(String caName) {
      return servers.size() == 1 ? servers.get(0).certFormat()
          : caFormats.get(caName.toLowerCase(Locale.ROOT));
    }

    /**
     * Checks that the CAs of all aliases are known, if there is more than one CA server.
     */
    public void validate(List<CaProfileConf> caProfiles) throws InvalidConfException {
      if (caProfiles == null) {
        return;
      }

      for (CaProfileConf m : caProfiles) {
        if (certFormat(m.ca()) == null) {
          throw new InvalidConfException("CA " + m.ca() + " of the caProfile " + m.name()
              + " is not listed in caServers");
        }
      }
    }

    /**
     * Parses either {@code caServers}, or {@code sdkClient} if there is only an X.509 CA server.
     * @return the configuration, or null if none of them is present.
     */
    static CaServersConf parse(JsonMap json) throws CodecException {
      JsonList list = json.getList("caServers");
      JsonMap map = json.getMap("sdkClient");
      if (list != null && map != null) {
        throw new CodecException("caServers and sdkClient must not be both present");
      }

      try {
        if (list == null) {
          return map == null ? null : ofX509(SdkClientConf.parse(map));
        }

        List<CaServerConf> servers = new ArrayList<>(2);
        for (JsonMap v : list.toMapList()) {
          servers.add(CaServerConf.parse(v));
        }
        return new CaServersConf(servers);
      } catch (InvalidConfException ex) {
        throw new CodecException(ex.getMessage(), ex);
      }
    }

  }

  /**
   * CA Profile configuration.
   */
  public static class CaProfileConf {

    private final String name;

    private final String ca;

    private final String certprofile;

    public CaProfileConf(String name, String ca, String certprofile) {
      this.name = Args.toNonBlankLower(name, "name");
      this.ca = Args.notBlank(ca, "ca");
      this.certprofile = Args.notBlank(certprofile, "certprofile");
    }

    public String name() {
      return name;
    }

    public String ca() {
      return ca;
    }

    public String certprofile() {
      return certprofile;
    }

    public static CaProfileConf parse(JsonMap json) throws CodecException {
      return new CaProfileConf(json.getNnString("name"),
          json.getNnString("ca"), json.getNnString("certprofile"));
    }

  }

  /**
   * CA Profiles Control settings.
   */
  public static class CaProfilesControl {

    private final List<CaProfileConf> caProfiles;

    public CaProfilesControl(List<CaProfileConf> caProfiles) throws InvalidConfException {
      if (caProfiles == null) {
        this.caProfiles = new ArrayList<>();
      } else {
        for (CaProfileConf conf : caProfiles) {
          if (conf == null) {
            throw new InvalidConfException("caProfiles must not contain null element");
          }
        }
        this.caProfiles = caProfiles;
      }

      Set<String> names = new HashSet<>();
      for (CaProfileConf entry : this.caProfiles) {
        String name = entry.name();
        checkName(name, "caProfile name");
        if (names.contains(name)) {
          throw new InvalidConfException("caProfile " + name + " duplicated");
        }

        names.add(name);
      }
    }

    public CaProfileConf getCaProfile(String name) {
      for (CaProfileConf conf : caProfiles) {
        if (conf.name().equalsIgnoreCase(name)) {
          return conf;
        }
      }
      return null;
    }

    private static void checkName(String param, String paramName) throws InvalidConfException {
      if (param == null || param.isEmpty()) {
        throw new InvalidConfException(paramName + " must not be blank");
      }

      for (int i = 0; i < param.length(); i++) {
        char c = param.charAt(i);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
            || (c >= 'A' && c <= 'Z') || (c == '-') || (c == '_') || (c == '.')) {
          continue;
        }

        throw new InvalidConfException("invalid char '" + c + "' in " + paramName);
      }
    }

  }

  /**
   * Pop Control configuration.
   */
  public static class PopControlConf {

    private final List<String> sigAlgos;

    private final KeystoreConf dh;

    public PopControlConf(List<String> sigAlgos, KeystoreConf dh) {
      this.sigAlgos = sigAlgos;
      this.dh = dh;
    }

    public List<String> sigAlgos() {
      return this.sigAlgos;
    }

    public KeystoreConf dh() {
      return this.dh;
    }

    public static PopControlConf parse(JsonMap json) throws CodecException {
      JsonMap map = json.getMap("dh");
      KeystoreConf dh = (map == null) ? null : KeystoreConf.parse(map);
      return new PopControlConf(json.getStringList("sigAlgos"), dh);
    }

  }

  /**
   * Protocol configuration.
   */
  public static class ProtocolConf {

    private final Boolean logReqResp;

    private final PopControlConf pop;

    private final CaServersConf caServers;

    public ProtocolConf(Boolean logReqResp, PopControlConf pop, CaServersConf caServers) {
      this.logReqResp = logReqResp;
      this.pop = pop;
      this.caServers = caServers;
    }

    public Boolean logReqResp() {
      return logReqResp;
    }

    public PopControlConf pop() {
      return pop;
    }

    public CaServersConf caServers() {
      return caServers;
    }

    public static ProtocolConf parse0(JsonMap json) throws CodecException {
      Boolean logReqResp = json.getBool("logReqResp");
      JsonMap map = json.getMap("pop");
      PopControlConf pop = (map == null) ? null : PopControlConf.parse(map);
      return new ProtocolConf(logReqResp, pop, CaServersConf.parse(json));
    }

  }

  /**
   * Signer configuration.
   */
  public static class SignerConf {

    private final List<FileOrBinary> certs;

    private final String type;

    private final String conf;

    public SignerConf(String type, String conf, List<FileOrBinary> certs) {
      this.type = Args.notBlank(type, "type");
      this.conf = Args.notBlank(conf, "conf");
      this.certs = certs;
    }

    public List<FileOrBinary> certs() {
      return certs;
    }

    public String type() {
        return type;
    }

    public String conf() {
      return conf;
    }

    public static SignerConf parse(JsonMap json) throws CodecException {
      return new SignerConf(json.getNnString("type"),
          json.getNnString("conf"), FileOrBinary.parseList(json.getList("certs")));
    }

  }
}
