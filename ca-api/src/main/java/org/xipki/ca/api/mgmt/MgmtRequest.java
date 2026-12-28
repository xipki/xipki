// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt;

import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.mgmt.entry.KeypairGenEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CrlReason;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;

/**
 * Request to mgmt Request.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class MgmtRequest extends MgmtMessage {

  /**
   * Request to add Or Change DB Schema.
   */
  public static class AddOrChangeDbSchema extends MgmtRequest {

    private final String name;
    private final String value;

    public AddOrChangeDbSchema(String name, String value) {
      this.name = Args.notBlank(name, "name");
      this.value = value;
    }

    public String name() {
      return name;
    }

    public String value() {
      return value;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("name", name);
      ret.put("value", value);
      return ret;
    }

    public static AddOrChangeDbSchema parse(JsonMap json) throws CodecException {
      return new AddOrChangeDbSchema(json.getString("name"), json.getString("value"));
    }

  }

  /**
   * Request to add CA Alias.
   */
  public static class AddCaAlias extends CaNameRequest {

    private final String aliasName;

    public String aliasName() {
      return aliasName;
    }

    public AddCaAlias(String caName, String aliasName) {
      super(caName);
      this.aliasName = Args.notBlank(aliasName, "aliasName");
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      toJson(ret);
      ret.put("aliasName", aliasName);
      return ret;
    }

    public static AddCaAlias parse(JsonMap json) throws CodecException {
      return new AddCaAlias(json.getNnString("caName"), json.getNnString("aliasName"));
    }

  } // class AddCaAlias

  /**
   * Request to add CA.
   */
  public static class AddCa extends MgmtRequest {

    private final CaEntry caEntry;

    public AddCa(CaEntry caEntry) {
      this.caEntry = Args.notNull(caEntry, "caEntry");
    }

    public CaEntry caEntry() {
      return caEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("caEntry", caEntry.toCodec());
      return ret;
    }

    public static AddCa parse(JsonMap json) throws CodecException {
      return new AddCa(CaEntry.parse(json.getNnMap("caEntry")));
    }

  } // class AddCa

  /**
   * Request to add Certprofile.
   */
  public static class AddCertprofile extends MgmtRequest {

    private final CertprofileEntry certprofileEntry;

    public AddCertprofile(CertprofileEntry certprofileEntry) {
      this.certprofileEntry = Args.notNull(certprofileEntry, "certprofileEntry");
    }

    public CertprofileEntry certprofileEntry() {
      return certprofileEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("certprofileEntry", certprofileEntry.toCodec());
      return ret;
    }

    public static AddCertprofile parse(JsonMap json) throws CodecException {
      return new AddCertprofile(CertprofileEntry.parse( json.getNnMap("certprofileEntry")));
    }

  } // class AddCertprofile

  /**
   * Request to add Certprofile To CA.
   */
  public static class AddCertprofileToCa extends CaNameRequest {

    private final String profileName;

    public AddCertprofileToCa(String caName, String profileName) {
      super(caName);
      this.profileName = Args.notBlank(profileName, "profileName");
    }

    public String profileName() {
      return profileName;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      toJson(ret);
      ret.put("profileName", profileName);
      return ret;
    }

    public static AddCertprofileToCa parse(JsonMap json)
        throws CodecException {
      return new AddCertprofileToCa(json.getNnString("caName"),
          json.getNnString("profileName"));
    }

  } // class AddCertprofileToCa

  /**
   * Request to add Keypair Gen.
   */
  public static class AddKeypairGen extends MgmtRequest {

    private final KeypairGenEntry entry;

    public AddKeypairGen(KeypairGenEntry entry) {
      this.entry = Args.notNull(entry, "entry");
    }

    public KeypairGenEntry entry() {
      return entry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("entry", entry.toCodec());
      return ret;
    }

    public static AddKeypairGen parse(JsonMap json) throws CodecException {
      return new AddKeypairGen(KeypairGenEntry.parse(json.getNnMap("entry")));
    }

  } // class AddKeypairGen

  /**
   * Request to add Publisher.
   */
  public static class AddPublisher extends MgmtRequest {

    private final PublisherEntry publisherEntry;

    public AddPublisher(PublisherEntry publisherEntry) {
      this.publisherEntry = Args.notNull(publisherEntry, "publisherEntry");
    }

    public PublisherEntry publisherEntry() {
      return publisherEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("publisherEntry", publisherEntry.toCodec());
      return ret;
    }

    public static AddPublisher parse(JsonMap json) throws CodecException {
      return new AddPublisher(PublisherEntry.parse(json.getNnMap("publisherEntry")));
    }

  } // class AddPublisher

  /**
   * Request to add Publisher To CA.
   */
  public static class AddPublisherToCa extends CaNameRequest {

    private final String publisherName;

    public AddPublisherToCa(String caName, String publisherName) {
      super(caName);
      this.publisherName = Args.notBlank(publisherName, "publisherName");
    }

    public String publisherName() {
      return publisherName;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("publisherName", publisherName);
      return ret;
    }

    public static AddPublisherToCa parse(JsonMap json) throws CodecException {
      return new AddPublisherToCa(json.getNnString("caName"),
          json.getNnString("publisherName"));
    }
  } // class AddPublisherToCa

  /**
   * Request to add Requestor.
   */
  public static class AddRequestor extends MgmtRequest {

    private final RequestorEntry requestorEntry;

    public AddRequestor(RequestorEntry requestorEntry) {
      this.requestorEntry = Args.notNull(requestorEntry, "requestorEntry");
    }

    public RequestorEntry requestorEntry() {
      return requestorEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("requestorEntry", requestorEntry.toCodec());
      return ret;
    }

    public static AddRequestor parse(JsonMap json) throws CodecException {
      return new AddRequestor(RequestorEntry.parse(json.getNnMap("requestorEntry")));
    }

  } // class AddRequestor

  /**
   * Request to add Requestor To CA.
   */
  public static class AddRequestorToCa extends CaNameRequest {

    private final CaHasRequestorEntry requestor;

    public AddRequestorToCa(String caName, CaHasRequestorEntry requestor) {
      super(caName);
      this.requestor = Args.notNull(requestor, "requestor");
    }

    public CaHasRequestorEntry requestor() {
      return requestor;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("requestor", requestor.toCodec());
      return ret;
    }

    public static AddRequestorToCa parse(JsonMap json) throws CodecException {
      return new AddRequestorToCa(json.getNnString("caName"),
          CaHasRequestorEntry.parse(json.getNnMap("requestor")));
    }

  } // class AddRequestorToCa

  /**
   * Request to add Signer.
   */
  public static class AddSigner extends MgmtRequest {

    private final SignerEntry signerEntry;

    public AddSigner(SignerEntry signerEntry) {
      this.signerEntry = Args.notNull(signerEntry, "signerEntry");
    }

    public SignerEntry signerEntry() {
      return signerEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("signerEntry", signerEntry.toCodec());
      return ret;
    }

    public static AddSigner parse(JsonMap json) throws CodecException {
      return new AddSigner(SignerEntry.parse(json.getNnMap("signerEntry")));
    }

  } // class AddSigner

  public abstract static class CaNameRequest extends MgmtRequest {

    protected final String caName;

    protected CaNameRequest(String caName) {
      this.caName = Args.notBlank(caName, "caName");
    }

    public String caName() {
      return caName;
    }

    protected void toJson(JsonMap json) {
      json.put("caName", caName);
    }

  } // class CaNameRequest

  /**
   * Request to change CA.
   */
  public static class ChangeCa extends MgmtRequest {

    private final ChangeCaEntry changeCaEntry;

    public ChangeCa(ChangeCaEntry changeCaEntry) {
      this.changeCaEntry = Args.notNull(changeCaEntry, "changeCaEntry");
    }

    public ChangeCaEntry changeCaEntry() {
      return changeCaEntry;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("changeCaEntry", changeCaEntry.toCodec());
      return ret;
    }

    public static ChangeCa parse(JsonMap json) throws CodecException {
      return new ChangeCa(ChangeCaEntry.parse(json.getNnMap("changeCaEntry")));
    }

  } // class ChangeCa

  /**
   * Request to change Signer.
   */
  public static class ChangeSigner extends MgmtRequest {

    private final String name;

    private String type;

    private String conf;

    private String base64Cert;

    public String name() {
      return name;
    }

    public ChangeSigner(String name) {
      this.name = Args.notBlank(name, "name");
    }

    public String type() {
      return type;
    }

    public void setType(String type) {
      this.type = type;
    }

    public String conf() {
      return conf;
    }

    public void setConf(String conf) {
      this.conf = conf;
    }

    public String base64Cert() {
      return base64Cert;
    }

    public void setBase64Cert(String base64Cert) {
      this.base64Cert = base64Cert;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("name", name);
      ret.put("type", type);
      ret.put("conf", conf);
      ret.put("base64Cert", base64Cert);
      return ret;
    }

    public static ChangeSigner parse(JsonMap json) throws CodecException {
      ChangeSigner ret = new ChangeSigner(json.getNnString("name"));
      ret.setType(json.getString("type"));
      ret.setConf(json.getString("conf"));
      ret.setBase64Cert(json.getString("base64Cert"));
      return ret;
    }

  } // class ChangeSigner

  /**
   * Request to change Type Conf Entity.
   */
  public static class ChangeTypeConfEntity extends MgmtRequest {

    private final String name;

    private final String type;

    private final String conf;

    public ChangeTypeConfEntity(String name, String type, String conf) {
      this.name = Args.notNull(name, "name");
      this.type = type;
      this.conf = conf;
    }

    public String name() {
      return name;
    }

    public String type() {
      return type;
    }

    public String conf() {
      return conf;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("name", name);
      ret.put("type", type);
      ret.put("conf", conf);
      return ret;
    }

    public static ChangeTypeConfEntity parse(JsonMap json) throws CodecException {
      return new ChangeTypeConfEntity(json.getNnString("name"),
          json.getString("type"), json.getString("conf"));
    }

  } // class ChangeTypeConfEntity

  /**
   * Request to export Conf.
   */
  public static class ExportConf extends MgmtRequest {

    private final List<String> caNames;

    public ExportConf(List<String> caNames) {
      this.caNames = caNames;
    }

    public List<String> caNames() {
      return caNames;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.putStrings("caNames", caNames);
      return ret;
    }

    public static ExportConf parse(JsonMap json) throws CodecException {
      return new ExportConf(json.getStringList("caNames"));
    }

  } // class ExportConf

  private abstract static class AbstractGenerateCert extends CaNameRequest {

    private final String profileName;

    private final Instant notBefore;

    private final Instant notAfter;

    protected AbstractGenerateCert(String caName, String profileName,
                                  Instant notBefore, Instant notAfter) {
      super(caName);
      this.profileName = Args.notBlank(profileName, "profileName");
      this.notBefore = notBefore;
      this.notAfter = notAfter;
    }

    public String profileName() {
      return profileName;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public Instant notAfter() {
      return notAfter;
    }

    @Override
    protected void toJson(JsonMap json) {
      super.toJson(json);
      json.put("profileName", profileName);
      json.put("notBefore", notBefore);
      json.put("notAfter", notAfter);
    }

  } // class GenerateCertificate

  /**
   * Request to generate Cert.
   */
  public static class GenerateCert extends AbstractGenerateCert {

    private final byte[] encodedCsr;

    public GenerateCert(String caName, String profileName, Instant notBefore,
                        Instant notAfter, byte[] encodedCsr) {
      super(caName, profileName, notBefore, notAfter);
      this.encodedCsr = Args.notNull(encodedCsr, "encodedCsr");
    }

    public byte[] encodedCsr() {
      return encodedCsr;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("encodedCsr", encodedCsr);
      return ret;
    }

    public static GenerateCert parse(JsonMap json) throws CodecException {
      return new GenerateCert(json.getNnString("caName"), json.getNnString("profileName"),
          json.getInstant("notBefore"), json.getInstant("notAfter"),
          json.getNnBytes("encodedCsr"));
    }

  } // class GenerateCertificate

  /**
   * Request to generate Key Cert.
   */
  public static class GenerateKeyCert extends AbstractGenerateCert {

    private final String subject;

    public GenerateKeyCert(String caName, String profileName, Instant notBefore,
                          Instant notAfter, String subject) {
      super(caName, profileName, notBefore, notAfter);
      this.subject = Args.notBlank(subject, "subject");
    }

    public String subject() {
      return subject;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("subject", subject);
      return ret;
    }

    public static GenerateKeyCert parse(JsonMap json) throws CodecException {
      return new GenerateKeyCert(json.getNnString("caName"), json.getNnString("profileName"),
          json.getInstant("notBefore"), json.getInstant("notAfter"),
          json.getNnString("subject"));
    }
  } // class GenerateKeyCert

  /**
   * Request to generate Cross Certificate.
   */
  public static class GenerateCrossCertificate extends CaNameRequest {

    private final String profileName;

    private final byte[] encodedCsr;

    private final byte[] encodedTargetCert;

    private final Instant notBefore;

    private final Instant notAfter;

    public GenerateCrossCertificate(
        String caName, String profileName, byte[] encodedCsr,
        byte[] encodedTargetCert, Instant notBefore, Instant notAfter) {
      super(caName);
      this.profileName = Args.notBlank(profileName, "profileName");
      this.encodedCsr = encodedCsr;
      this.encodedTargetCert = encodedTargetCert;
      this.notBefore = notBefore;
      this.notAfter = notAfter;
    }

    public String profileName() {
      return profileName;
    }

    public byte[] encodedCsr() {
      return encodedCsr;
    }

    public byte[] encodedTargetCert() {
      return encodedTargetCert;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public Instant notAfter() {
      return notAfter;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);

      ret.put("profileName", profileName);
      ret.put("encodedCsr", encodedCsr);
      ret.put("encodedTargetCert", encodedTargetCert);
      ret.put("notBefore", notBefore);
      ret.put("notAfter",  notAfter);
      return ret;
    }

    public static GenerateCrossCertificate parse(JsonMap json) throws CodecException {
      return new GenerateCrossCertificate( json.getNnString("caName"),
          json.getNnString("profileName"), json.getBytes("encodedCsr"),
          json.getBytes("encodedTargetCert"), json.getInstant("notBefore"),
          json.getInstant("notAfter"));
    }

  } // class GenerateCrossCertificate

  /**
   * Request to generate Root CA.
   */
  public static class GenerateRootCa extends MgmtRequest {

    private final CaEntry caEntry;

    private final String profileName;

    private final String subject;

    private List<String> subjectAltNames;

    private String serialNumber;

    private Instant notBefore;

    private Instant notAfter;

    public GenerateRootCa(CaEntry caEntry, String profileName, String subject) {
      this.caEntry = Args.notNull(caEntry, "caEntry");
      this.profileName = Args.notBlank(profileName, "profileName");
      this.subject = Args.notBlank(subject, "subject");
    }

    public CaEntry caEntry() {
      return caEntry;
    }

    public String profileName() {
      return profileName;
    }

    public String subject() {
      return subject;
    }

    public List<String> subjectAltNames() {
      return subjectAltNames;
    }

    public void setSubjectAltNames(List<String> subjectAltNames) {
      this.subjectAltNames = subjectAltNames;
    }

    public String serialNumber() {
      return serialNumber;
    }

    public void setSerialNumber(String serialNumber) {
      this.serialNumber = serialNumber;
    }

    public Instant notBefore() {
      return notBefore;
    }

    public void setNotBefore(Instant notBefore) {
      this.notBefore = notBefore;
    }

    public Instant notAfter() {
      return notAfter;
    }

    public void setNotAfter(Instant notAfter) {
      this.notAfter = notAfter;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("caEntry", caEntry.toCodec());
      ret.put("profileName", profileName);
      ret.put("subject", subject);
      ret.putStrings("subjectAltNames", subjectAltNames);
      ret.put("serialNumber", serialNumber);
      ret.put("notBefore", notBefore);
      ret.put("notAfter",  notAfter);
      return ret;
    }

    public static GenerateRootCa parse(JsonMap json) throws CodecException {
      GenerateRootCa ret = new GenerateRootCa( CaEntry.parse(json.getNnMap("caEntry")),
          json.getNnString("profileName"), json.getNnString("subject"));

      ret.setSubjectAltNames(json.getStringList("subjectAltNames"));
      ret.setSerialNumber(json.getString("serialNumber"));
      ret.setNotBefore(json.getInstant("notBefore"));
      ret.setNotAfter(json.getInstant("notAfter"));
      return ret;
    }

  } // class GenerateRootCa

  /**
   * Request to get Cert.
   */
  public static class GetCert extends MgmtRequest {

    /**
     * CA name. Either caName or issuerDn must be set.
     */
    private final String caName;

    /**
     * Issuer DN. Either caName or issuerDn must be set.
     */
    private final byte[] encodedIssuerDn;

    private final BigInteger serialNumber;

    public String caName() {
      return caName;
    }

    public byte[] encodedIssuerDn() {
      return encodedIssuerDn;
    }

    public GetCert(String caName, BigInteger serialNumber) {
      this.caName = Args.notBlank(caName, "caName");
      this.encodedIssuerDn = null;
      this.serialNumber = serialNumber;
    }

    public GetCert(byte[] encodedIssuerDn, BigInteger serialNumber) {
      this.caName = null;
      this.encodedIssuerDn = Args.notNull(encodedIssuerDn, "encodedIssuerDn");
      this.serialNumber = serialNumber;
    }

    public BigInteger serialNumber() {
      return serialNumber;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("caName", caName);
      ret.put("encodedIssuerDn", encodedIssuerDn);
      ret.put("serialNumber", serialNumber);
      return ret;
    }

    public static GetCert parse(JsonMap json) throws CodecException {
      String caName = json.getString("caName");
      BigInteger serialNumber = json.getBigInteger("serialNumber");

      if (caName != null) {
        return new GetCert(caName, serialNumber);
      } else {
        return new GetCert(json.getNnBytes("encodedIssuerDn"), serialNumber);
      }
    }

  } // class GetCert

  public static class GetCertStatistics extends MgmtRequest {

    private final String from;

    private final String to;

    private final List<String> cas;

    private final List<String> certProfiles;

    private final List<String> requestors;

    private final boolean revokedOnly;

    public GetCertStatistics(
        String from, String to, boolean revokedOnly,
        List<String> cas, List<String> certProfiles, List<String> requestors) {
      this.from = from;
      this.to = to;
      this.revokedOnly = revokedOnly;
      this.cas = cas;
      this.certProfiles = certProfiles;
      this.requestors = requestors;
    }

    public String getFrom() {
      return from;
    }

    public String getTo() {
      return to;
    }

    public List<String> getCas() {
      return cas;
    }

    public List<String> getCertProfiles() {
      return certProfiles;
    }

    public List<String> getRequestors() {
      return requestors;
    }

    public boolean isRevokedOnly() {
      return revokedOnly;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("revokedOnly", revokedOnly);
      if (from != null) {
        ret.put("from", from);
      }

      if (to != null) {
        ret.put("to", to);
      }

      if (cas != null) {
        ret.put("ca", cas.toArray(new String[0]));
      }

      if (certProfiles != null) {
        ret.put("certProfiles", certProfiles.toArray(new String[0]));
      }

      if (requestors != null) {
        ret.put("requestors", requestors.toArray(new String[0]));
      }

      return ret;
    }

    public static GetCertStatistics parse(JsonMap json) throws CodecException {
      return new GetCertStatistics(json.getString("from"), json.getString("to"),
          json.getBool("revokedOnly"), json.getStringList("ca"),
          json.getStringList("certProfiles"), json.getStringList("requestors"));
    }

  }

  /**
   * Request to get Crl.
   */
  public static class GetCrl extends CaNameRequest {

    private final Long crlNumber;

    public GetCrl(String caName, Long crlNumber) {
      super(caName);
      this.crlNumber = crlNumber;
    }

    public Long crlNumber() {
      return crlNumber;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("crlNumber", crlNumber);
      return ret;
    }

    public static GetCrl parse(JsonMap json) throws CodecException {
      return new GetCrl(json.getNnString("caName"), json.getLong("crlNumber"));
    }

  } // class GetCrl

  /**
   * Request to get the DBSCHEMA entries.
   */
  public static class GetDbSchemas extends MgmtRequest {

    private final boolean withReserved;

    public GetDbSchemas(boolean withReserved) {
      this.withReserved = withReserved;
    }

    public boolean withReserved() {
      return withReserved;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("withReserved", withReserved);
      return ret;
    }

    /**
     * Parses the request. A request without body (older clients) does not return the reserved
     * entries.
     *
     * @param json the request, may be {@code null}.
     * @return the parsed request.
     * @throws CodecException if the request is invalid.
     */
    public static GetDbSchemas parse(JsonMap json) throws CodecException {
      return new GetDbSchemas(json != null && json.getBool("withReserved", false));
    }

  } // class GetDbSchemas

  /**
   * Request to list Certificates.
   */
  public static class ListCertificates extends CaNameRequest {

    private String subjectDnPattern;

    private Instant validFrom;

    private Instant validTo;

    private CertListOrderBy orderBy;

    private int numEntries;

    public ListCertificates(String caName) {
      super(caName);
    }

    public String subjectDnPattern() {
      return subjectDnPattern;
    }

    public void setSubjectDnPattern(String subjectDnPattern) {
      this.subjectDnPattern = subjectDnPattern;
    }

    public Instant validFrom() {
      return validFrom;
    }

    public void setValidFrom(Instant validFrom) {
      this.validFrom = validFrom;
    }

    public Instant validTo() {
      return validTo;
    }

    public void setValidTo(Instant validTo) {
      this.validTo = validTo;
    }

    public CertListOrderBy orderBy() {
      return orderBy;
    }

    public void setOrderBy(CertListOrderBy orderBy) {
      this.orderBy = orderBy;
    }

    public int numEntries() {
      return numEntries;
    }

    public void setNumEntries(int numEntries) {
      this.numEntries = numEntries;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("subjectDnPattern", subjectDnPattern);
      ret.put("validFrom", validFrom);
      ret.put("validTo", validTo);
      if (orderBy != null) {
        ret.put("orderBy", orderBy.text());
      }
      ret.put("numEntries", numEntries);
      return ret;
    }

    public static ListCertificates parse(JsonMap json) throws CodecException {
      ListCertificates ret = new ListCertificates(json.getNnString("caName"));
      ret.setSubjectDnPattern(json.getString("subjectDnPattern"));
      ret.setValidFrom(json.getInstant("validFrom"));
      ret.setValidTo(json.getInstant("validTo"));
      ret.setNumEntries(json.getNnInt("numEntries"));
      String str = json.getString("orderBy");
      if (str != null) {
        ret.setOrderBy(CertListOrderBy.forValue(str));
      }
      return ret;
    }

  } // class ListCertificates

  /**
   * Request to load Conf.
   */
  public static class LoadConf extends MgmtRequest {

    private final byte[] confBytes;

    public LoadConf(byte[] confBytes) {
      this.confBytes = Args.notNull(confBytes, "confBytes");
    }

    public byte[] confBytes() {
      return confBytes;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("confBytes", confBytes);
      return ret;
    }

    public static LoadConf parse(JsonMap json) throws CodecException {
      return new LoadConf(json.getNnBytes("confBytes"));
    }

  } // class LoadConf

  /**
   * Request to name.
   */
  public static class Name extends MgmtRequest {

    private final String name;

    public Name(String name) {
      this.name = name;
    }

    public String name() {
      return name;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("name", name);
      return ret;
    }

    public static Name parse(JsonMap json) throws CodecException {
      return new Name(json.getNnString("name"));
    }

  } // class Name

  /**
   * Request to remove Certificate.
   */
  public static class RemoveCertificate extends CaNameRequest {

    private final BigInteger serialNumber;

    public RemoveCertificate(String caName, BigInteger serialNumber) {
      super(caName);
      this.serialNumber = Args.notNull(serialNumber, "serialNumber");
    }

    public BigInteger serialNumber() {
      return serialNumber;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("serialNumber", serialNumber);
      return ret;
    }

    public static RemoveCertificate parse(JsonMap json) throws CodecException {
      return new RemoveCertificate(json.getNnString("caName"),
          json.getNnBigInteger("serialNumber"));
    }
  } // class RemoveCertificate

  /**
   * Request to remove Entity From CA.
   */
  public static class RemoveEntityFromCa extends CaNameRequest {

    private final String entityName;

    public String entityName() {
      return entityName;
    }

    public RemoveEntityFromCa(String caName, String entityName) {
      super(caName);
      this.entityName = Args.notBlank(entityName, "entityName");
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("entityName", entityName);
      return ret;
    }

    public static RemoveEntityFromCa parse(JsonMap json) throws CodecException {
      return new RemoveEntityFromCa(json.getNnString("caName"), json.getNnString("entityName"));
    }

  } // class RemoveEntityFromCa

  /**
   * Request to republish Certificates.
   */
  public static class RepublishCertificates extends CaNameRequest {

    private final List<String> publisherNames;

    private final int numThreads;

    public RepublishCertificates(String caName, List<String> publisherNames, int numThreads) {
      super(caName);
      this.publisherNames = publisherNames;
      this.numThreads = Args.positive(numThreads, "numThreads");
    }

    public List<String> publisherNames() {
      return publisherNames;
    }

    public int numThreads() {
      return numThreads;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("numThreads", numThreads);
      ret.putStrings("publisherNames", publisherNames);
      return ret;
    }

    public static RepublishCertificates parse(JsonMap json) throws CodecException {
      return new RepublishCertificates(json.getNnString("caName"),
          json.getStringList("publisherNames"), json.getInt("numThreads", 1));
    }

  } // class RepublishCertificates

  /**
   * Request to revoke CA.
   */
  public static class RevokeCa extends CaNameRequest {

    private final CertRevocationInfo revocationInfo;

    public RevokeCa(String caName, CertRevocationInfo revocationInfo) {
      super(caName);
      this.revocationInfo = revocationInfo;
    }

    public CertRevocationInfo revocationInfo() {
      return revocationInfo;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("revocationInfo", revocationInfo.toCodec());
      return ret;
    }

    public static RevokeCa parse(JsonMap json) throws CodecException {
      CertRevocationInfo revInfo = null;
      JsonMap map = json.getMap("revocationInfo");
      if (map != null) {
        revInfo = CertRevocationInfo.parse(map);
      }
      return new RevokeCa(json.getNnString("caName"), revInfo);
    }

  } // class RevokeCa

  /**
   * Request to revoke Certificate.
   */
  public static class RevokeCertificate extends CaNameRequest {

    private final BigInteger serialNumber;

    private final CrlReason reason;

    private final Instant invalidityTime;

    public RevokeCertificate(String caName, BigInteger serialNumber,
                            CrlReason reason, Instant invalidityTime) {
      super(caName);
      this.serialNumber = Args.notNull(serialNumber, "serialNumber");
      this.reason = reason;
      this.invalidityTime = invalidityTime;
    }

    public BigInteger serialNumber() {
      return serialNumber;
    }

    public CrlReason reason() {
      return reason;
    }

    public Instant invalidityTime() {
      return invalidityTime;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("serialNumber", serialNumber);
      ret.putEnum("reason", reason);
      ret.put("invalidityTime", invalidityTime);
      return ret;
    }

    public static RevokeCertificate parse(JsonMap json) throws CodecException {
      String str = json.getString("reason");
      CrlReason reason = null;
      if (str != null) {
        reason = CrlReason.forNameOrText(str);
      }

      return new RevokeCertificate(json.getNnString("caName"),
          json.getNnBigInteger("serialNumber"), reason, json.getInstant("invalidityTime"));
    }

  } // class RevokeCertificate

  /**
   * Request to unsuspend Certificate.
   */
  public static class UnsuspendCertificate extends CaNameRequest {

    private final BigInteger serialNumber;

    public UnsuspendCertificate(String caName, BigInteger serialNumber) {
      super(caName);
      this.serialNumber = Args.notNull(serialNumber, "serialNumber");
    }

    public BigInteger serialNumber() {
      return serialNumber;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("serialNumber", serialNumber);
      return ret;
    }

    public static UnsuspendCertificate parse(JsonMap json) throws CodecException {
      return new UnsuspendCertificate(json.getNnString("caName"),
          json.getNnBigInteger("serialNumber"));
    }

  } // class UnrevokeCertificate

  /**
   * Request to check the issuance log of a Merkle Tree CA.
   */
  public static class CheckMtcLog extends CaNameRequest {

    private final boolean repair;

    public CheckMtcLog(String caName, boolean repair) {
      super(caName);
      this.repair = repair;
    }

    public boolean isRepair() {
      return repair;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      super.toJson(ret);
      ret.put("repair", repair);
      return ret;
    }

    public static CheckMtcLog parse(JsonMap json) throws CodecException {
      return new CheckMtcLog(json.getNnString("caName"), json.getBool("repair", false));
    }

  } // class CheckMtcLog

  /**
   * Request to token Info P11.
   */
  public static class TokenInfoP11 extends MgmtRequest {

    private final boolean verbose;

    private final String moduleName;

    private final Integer slotIndex;

    public TokenInfoP11(String moduleName, Integer slotIndex, boolean verbose) {
      this.moduleName = moduleName;
      this.slotIndex = slotIndex;
      this.verbose = verbose;
    }

    public boolean isVerbose() {
      return verbose;
    }

    public String moduleName() {
      return moduleName;
    }

    public Integer slotIndex() {
      return slotIndex;
    }

    @Override
    public JsonMap toCodec() {
      JsonMap ret = new JsonMap();
      ret.put("verbose", verbose);
      ret.put("moduleName", moduleName);
      ret.put("slotIndex", slotIndex);
      return ret;
    }

    public static TokenInfoP11 parse(JsonMap json) throws CodecException {
      return new TokenInfoP11(json.getString("moduleName"),
          json.getInt("slotIndex"), json.getBool("verbose", false));
    }
  }

}
