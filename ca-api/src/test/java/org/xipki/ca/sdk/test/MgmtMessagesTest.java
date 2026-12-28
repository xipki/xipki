// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.BasicConstraints;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.KeyUsage;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.ext.C509BasicConstraints;
import org.xipki.c509.ext.C509KeyUsage;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.mgmt.*;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.mgmt.entry.KeypairGenEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.api.mgmt.entry.RequestorEntry;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.api.profile.ctrl.CertDomain;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeyPairWithSubjectPublicKeyInfo;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * JSON round trips of the messages of the CA management (requests, responses and the entries
 * they contain): every field is set, the message is encoded, parsed and encoded again, and
 * the two encodings must be equal. This finds fields that are lost or written and read in
 * different forms.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class MgmtMessagesTest {

  @Parameterized.Parameter
  public CertFormat format;

  private static final Instant T1 = Instant.parse("2026-01-01T00:00:00Z");

  private static final Instant T2 = Instant.parse("2027-01-01T00:00:00Z");

  private static final BigInteger SERIAL = new BigInteger("1234567890abcdef", 16);

  private static CertVariant cert;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    // self-signed CA certificate, CaEntry accepts only CA certificates
    cert = certFormat == CertFormat.C509 ? newC509CaCert() : newX509CaCert();
  }

  private static CertVariant newX509CaCert() throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateX509KeyPair2(KeySpec.P256);
    X500Name subject = new X500Name("CN=ca1,O=myorg,C=DE");
    X509Certificate.V3CertBuilder builder = new X509Certificate.V3CertBuilder(BigInteger.ONE,
        T1, T2, subject, kp.subjectPublicKeyInfo().x509());
    builder.addExtension(Extension.ofBasicConstraints(true, new BasicConstraints(true)));
    builder.addExtension(Extension.ofKeyUsage(true, new KeyUsage(
        List.of(KeyUsage.keyCertSign, KeyUsage.cRLSign))));
    return CertVariant.ofX509(
        new X509Cert(builder.build(KeyUtil.getSigner(kp.keypair().getPrivate(),
          kp.keypair().getPublic()).contentSigner())));
  }

  private static CertVariant newC509CaCert() throws Exception {
    KeyPairWithSubjectPublicKeyInfo kp = KeyUtil.generateC509KeyPair2(KeySpec.P256);
    C509CertificateBuilder builder = C509CertificateBuilder
        .of(new C509Name("CN=ca1,O=myorg,C=DE"), kp.subjectPublicKeyInfo().c509())
        .serialNumber(BigInteger.ONE).validity(T1, T2).autoSubjectKeyId(true)
        .extension(ConstExtensionId.basicConstraints, true, C509BasicConstraints.UNLIMITED_CA)
        .extension(ConstExtensionId.keyUsage, true,
            C509KeyUsage.of(C509KeyUsage.KEY_CERT_SIGN, C509KeyUsage.CRL_SIGN));
    return CertVariant.ofC509(
        new C509Cert(builder.build(KeyUtil.getSigner(kp.keypair().getPrivate(),
          kp.keypair().getPublic()).contentSigner())));
  }

  /** Parses a JSON object to a message. */
  private interface Parser<T> {
    T parse(JsonMap json) throws CodecException;
  }

  // ---------------------------------------------------------------- requests

  @Test
  public void simpleRequests() throws Exception {
    roundTrip(new MgmtRequest.AddOrChangeDbSchema("name1", "value1"),
        MgmtRequest.AddOrChangeDbSchema::parse);
    roundTrip(new MgmtRequest.AddCaAlias("ca1", "alias1"), MgmtRequest.AddCaAlias::parse);
    roundTrip(new MgmtRequest.AddCertprofileToCa("ca1", "profile1"),
        MgmtRequest.AddCertprofileToCa::parse);
    roundTrip(new MgmtRequest.AddPublisherToCa("ca1", "publisher1"),
        MgmtRequest.AddPublisherToCa::parse);
    roundTrip(new MgmtRequest.ChangeTypeConfEntity("name1", "type1", "conf1"),
        MgmtRequest.ChangeTypeConfEntity::parse);
    roundTrip(new MgmtRequest.ExportConf(List.of("ca1", "ca2")), MgmtRequest.ExportConf::parse);
    roundTrip(new MgmtRequest.GetCrl("ca1", 5L), MgmtRequest.GetCrl::parse);
    roundTrip(new MgmtRequest.LoadConf(new byte[]{1, 2, 3}), MgmtRequest.LoadConf::parse);
    roundTrip(new MgmtRequest.Name("name1"), MgmtRequest.Name::parse);
    roundTrip(new MgmtRequest.RemoveCertificate("ca1", SERIAL),
        MgmtRequest.RemoveCertificate::parse);
    roundTrip(new MgmtRequest.RemoveEntityFromCa("ca1", "entity1"),
        MgmtRequest.RemoveEntityFromCa::parse);
    roundTrip(new MgmtRequest.RepublishCertificates("ca1", List.of("p1", "p2"), 4),
        MgmtRequest.RepublishCertificates::parse);
    roundTrip(new MgmtRequest.UnsuspendCertificate("ca1", SERIAL),
        MgmtRequest.UnsuspendCertificate::parse);
    roundTrip(new MgmtRequest.TokenInfoP11("module1", 2, true), MgmtRequest.TokenInfoP11::parse);
  }

  @Test
  public void entityRequests() throws Exception {
    roundTrip(new MgmtRequest.AddCa(caEntry()), MgmtRequest.AddCa::parse);
    roundTrip(new MgmtRequest.AddCertprofile(new CertprofileEntry(new NameId(3, "profile1"),
        "xijson", "{\"conf\": 1}")), MgmtRequest.AddCertprofile::parse);
    roundTrip(new MgmtRequest.AddKeypairGen(new KeypairGenEntry("kg1", "keypool", "conf1")),
        MgmtRequest.AddKeypairGen::parse);
    roundTrip(new MgmtRequest.AddPublisher(new PublisherEntry(new NameId(4, "publisher1"),
        "ocsp", "conf1")), MgmtRequest.AddPublisher::parse);
    roundTrip(new MgmtRequest.AddRequestor(requestorEntry()), MgmtRequest.AddRequestor::parse);
    roundTrip(new MgmtRequest.AddRequestorToCa("ca1", caHasRequestor()),
        MgmtRequest.AddRequestorToCa::parse);
    roundTrip(new MgmtRequest.AddSigner(signerEntry()), MgmtRequest.AddSigner::parse);

    MgmtRequest.ChangeSigner changeSigner = new MgmtRequest.ChangeSigner("signer1");
    changeSigner.setType("pkcs12");
    changeSigner.setConf("conf1");
    changeSigner.setBase64Cert(Base64.encodeToString(cert.getEncoded()));
    roundTrip(changeSigner, MgmtRequest.ChangeSigner::parse);
  }

  @Test
  public void changeCa() throws Exception {
    ChangeCaEntry entry = new ChangeCaEntry(new NameId(1, "ca1"));
    entry.setStatus(CaStatus.inactive);
    entry.setMaxValidity(Validity.getInstance("5y"));
    entry.setSignerType("pkcs12");
    entry.setSignerConf("password=1");
    entry.setCrlControl("interval.hours=24");
    entry.setCtlogControl("enabled=true,sslcontext.name=ctlog1,servers=http://ct.example.org");
    entry.setRevokeSuspendedControl("enabled=true,targetReason=keyCompromise,unchangedSince=15d");
    entry.setCrlSignerName("crlsigner1");
    entry.setKeypairGenNames(List.of("software", "kg1"));
    entry.setValidityMode(ValidityMode.CUTOFF);
    entry.setSaveCert(true);
    entry.setSaveKeypair(false);
    entry.setPermissions(List.of("enroll_cert", "revoke_cert"));
    entry.setExpirationPeriod(30);
    entry.setKeepExpiredCertDays(10);
    entry.setExtraControl("name-a=value-a");
    entry.setSerialNoLen(16);
    entry.setCaUris(caUris());
    entry.setEncodedCert(cert.getEncoded());
    entry.setEncodedCertchain(List.of(cert.getEncoded()));
    entry.setNumCrls(5);
    roundTrip(new MgmtRequest.ChangeCa(entry), MgmtRequest.ChangeCa::parse);
  }

  @Test
  public void certificateRequests() throws Exception {
    roundTrip(new MgmtRequest.GenerateCert("ca1", "profile1", T1, T2, new byte[]{1, 2}),
        MgmtRequest.GenerateCert::parse);
    roundTrip(new MgmtRequest.GenerateKeyCert("ca1", "profile1", T1, T2, "CN=a,C=DE"),
        MgmtRequest.GenerateKeyCert::parse);
    roundTrip(new MgmtRequest.GenerateCrossCertificate("ca1", "profile1", new byte[]{1, 2},
        cert.getEncoded(), T1, T2), MgmtRequest.GenerateCrossCertificate::parse);

    MgmtRequest.GenerateRootCa rootCa = new MgmtRequest.GenerateRootCa(caEntry(), "rootca",
        "CN=root,C=DE");
    rootCa.setSerialNumber("1");
    rootCa.setNotBefore(T1);
    rootCa.setNotAfter(T2);
    roundTrip(rootCa, MgmtRequest.GenerateRootCa::parse);

    roundTrip(new MgmtRequest.GetCert("ca1", SERIAL), MgmtRequest.GetCert::parse);
    roundTrip(new MgmtRequest.GetCert(encodedName("CN=issuer,C=DE"), SERIAL),
        MgmtRequest.GetCert::parse);
    roundTrip(new MgmtRequest.GetCertStatistics("2026-01", "2026-12", true, List.of("ca1"),
        List.of("profile1"), List.of("requestor1")), MgmtRequest.GetCertStatistics::parse);

    MgmtRequest.ListCertificates list = new MgmtRequest.ListCertificates("ca1");
    list.setSubjectDnPattern("CN=*.example.org");
    list.setValidFrom(T1);
    list.setValidTo(T2);
    list.setOrderBy(CertListOrderBy.NOT_BEFORE_DESC);
    list.setNumEntries(10);
    roundTrip(list, MgmtRequest.ListCertificates::parse);

    roundTrip(new MgmtRequest.RevokeCa("ca1", new CertRevocationInfo(CrlReason.CA_COMPROMISE,
        T1, T1.minusSeconds(3600))), MgmtRequest.RevokeCa::parse);
    roundTrip(new MgmtRequest.RevokeCertificate("ca1", SERIAL, CrlReason.KEY_COMPROMISE,
        T1.minusSeconds(3600)), MgmtRequest.RevokeCertificate::parse);
  }

  // ---------------------------------------------------------------- responses

  @Test
  public void simpleResponses() throws Exception {
    Map<String, String> schemas = new LinkedHashMap<>();
    schemas.put("VENDOR", "XIPKI");
    schemas.put("VERSION", "8");
    MgmtResponse.GetDbSchemas dbSchemas = roundTrip(new MgmtResponse.GetDbSchemas(schemas),
        MgmtResponse.GetDbSchemas::parse);
    Assert.assertEquals(schemas, dbSchemas.result());

    roundTrip(new MgmtResponse.KeyCertBytes(new byte[]{1}, cert.getEncoded()),
        MgmtResponse.KeyCertBytes::parse);
    roundTrip(new MgmtResponse.ByteArray(new byte[]{1, 2, 3}), MgmtResponse.ByteArray::parse);
    roundTrip(new MgmtResponse.GetCaSystemStatus(CaSystemStatus.STARTED_AS_MASTER),
        MgmtResponse.GetCaSystemStatus::parse);
    roundTrip(new MgmtResponse.GetSimpleCertprofileInfo(new SimpleProfileInfo(
        CertDomain.CABForumBR, CertLevel.SubCA, "5y", "P256")),
        MgmtResponse.GetSimpleCertprofileInfo::parse);
    roundTrip(new MgmtResponse.StringResponse("text1"), MgmtResponse.StringResponse::parse);
    // a set: the order of the encoded list is not defined, compare the parsed sets
    Set<String> strings = Set.of("a", "b");
    Assert.assertEquals(strings, MgmtResponse.StringSet.parse(JsonParser.parseMap(
        new MgmtResponse.StringSet(strings).getEncoded(), false)).result());
  }

  @Test
  public void entityResponses() throws Exception {
    MgmtResponse.GetCa ca = roundTrip(new MgmtResponse.GetCa(caEntry()),
        MgmtResponse.GetCa::parse);
    Assert.assertEquals(CrlReason.CERTIFICATE_HOLD,
        ca.result().base().revocationInfo().reason());

    roundTrip(new MgmtResponse.GetCertprofile(new CertprofileEntry(new NameId(3, "profile1"),
        "xijson", "{\"conf\": 1}")), MgmtResponse.GetCertprofile::parse);
    roundTrip(new MgmtResponse.GetKeypairGen(new KeypairGenEntry("kg1", "keypool", "conf1")),
        MgmtResponse.GetKeypairGen::parse);
    roundTrip(new MgmtResponse.GetPublisher(new PublisherEntry(new NameId(4, "publisher1"),
        "ocsp", "conf1")), MgmtResponse.GetPublisher::parse);
    roundTrip(new MgmtResponse.GetRequestor(requestorEntry()), MgmtResponse.GetRequestor::parse);
    roundTrip(new MgmtResponse.GetRequestorsForCa(Set.of(caHasRequestor())),
        MgmtResponse.GetRequestorsForCa::parse);
    roundTrip(new MgmtResponse.GetSigner(signerEntry()), MgmtResponse.GetSigner::parse);
  }

  @Test
  public void certificateResponses() throws Exception {
    MgmtResponse.GetCert getCert = roundTrip(new MgmtResponse.GetCert(cert,
        new CertRevocationInfo(CrlReason.KEY_COMPROMISE, T1, T1.minusSeconds(60)), "profile1"),
        MgmtResponse.GetCert::parse);
    Assert.assertEquals(CrlReason.KEY_COMPROMISE, getCert.revInfo().reason());
    Assert.assertEquals("profile1", getCert.certprofile());

    roundTrip(new MgmtResponse.ListCertificates(List.of(
        new CertListInfo(SERIAL, "CN=a,C=DE", T1, T2, null),
        new CertListInfo(SERIAL.add(BigInteger.ONE), "CN=b,C=DE", T1, T2,
            new CertRevocationInfo(CrlReason.CERTIFICATE_HOLD, T1, null)))),
        MgmtResponse.ListCertificates::parse);

    CertStatistics.Summary summary = new CertStatistics.Summary();
    summary.setByCa(Map.of("ca1", 3));
    summary.setByProfile(Map.of("profile1", 3));
    summary.setByRequestor(Map.of("requestor1", 3));
    CertStatistics statistics = new CertStatistics(new CertStatistics.YearMonth(2026, 1),
        new CertStatistics.YearMonth(2026, 12), summary,
        List.of(new CertStatistics.ByYear(2026, 3, List.of(new CertStatistics.ByMonth(1, 3)))));
    roundTrip(new MgmtResponse.GetCertStatistics(statistics),
        MgmtResponse.GetCertStatistics::parse);
  }

  // ---------------------------------------------------------------- helpers

  /** Encode, parse, encode again: the encodings must be equal. Returns the parsed message. */
  private static <T extends MgmtMessage> T roundTrip(T message, Parser<T> parser)
      throws Exception {
    String name = message.getClass().getName();
    byte[] encoded = message.getEncoded();
    Assert.assertNotNull(name + ": encoding", encoded);
    T parsed = parser.parse(JsonParser.parseMap(encoded, false));
    byte[] reencoded = parsed.getEncoded();
    // the order of the members of JSON objects is not relevant
    Assert.assertEquals(name, canonical(JsonParser.parseMap(encoded, false)),
        canonical(JsonParser.parseMap(reencoded, false)));
    return parsed;
  }

  /** JSON objects as sorted maps, recursively. */
  private static Object canonical(Object value) {
    if (value instanceof JsonMap) {
      JsonMap map = (JsonMap) value;
      Map<String, Object> ret = new TreeMap<>();
      for (String key : map.getKeys()) {
        ret.put(key, canonical(map.getObject(key)));
      }
      return ret;
    } else if (value instanceof JsonList) {
      JsonList list = (JsonList) value;
      List<Object> ret = new ArrayList<>(list.size());
      for (int i = 0; i < list.size(); i++) {
        ret.add(canonical(list.getAt(i)));
      }
      return ret;
    } else {
      return value;
    }
  }

  private byte[] encodedName(String text) throws Exception {
    return format == CertFormat.C509 ? new C509Name(text).getEncoded()
        : new X500Name(text).getEncoded();
  }

  private static CaUris caUris() {
    return new CaUris(List.of("http://example.org/ca.der"), List.of("http://example.org/ocsp"),
        List.of("http://example.org/ca.crl"), List.of("http://example.org/delta.crl"));
  }

  private static CaEntry caEntry() throws Exception {
    BaseCaInfo base = new BaseCaInfo("pkcs12", new Permissions(PermissionConstants.ALL));
    base.setSnSize(20);
    base.setNextCrlNo(7);
    base.setNumCrls(30);
    base.setExpirationPeriod(365);
    base.setKeepExpiredCertDays(-1);
    base.setStatus(CaStatus.active);
    base.setValidityMode(ValidityMode.STRICT);
    base.setMaxValidity(Validity.getInstance("10y"));
    base.setCaUris(caUris());
    base.setCrlControl(new CrlControl("interval.hours=24,fullcrl.intervals=7,overlap=90d"));
    base.setCtlogControl(new CtlogControl(true, List.of("http://ct.example.org"), "ctlog1"));
    base.setRevokeSuspendedControl(new RevokeSuspendedControl(true));
    base.setCrlSignerName("crlsigner1");
    base.setKeypairGenNames(List.of("software"));
    base.setSaveCert(true);
    base.setSaveKeypair(true);
    base.setExtraControl(new ConfPairs("name-a", "value-a"));
    base.setRevocationInfo(new CertRevocationInfo(CrlReason.CERTIFICATE_HOLD, T1, null));
    CaEntry entry = new CaEntry(base, new NameId(1, "ca1"), "password=CHANGEIT");
    setCert(entry);
    return entry;
  }

  private static void setCert(CaEntry entry) throws CaMgmtException {
    entry.setCert(cert);
    entry.setCertchain(List.of(cert));
  }

  private static RequestorEntry requestorEntry() {
    return new RequestorEntry(new NameId(5, "requestor1"), RequestorEntry.TYPE_CERT,
        Base64.encodeToString(cert.getEncoded()));
  }

  private static CaHasRequestorEntry caHasRequestor() {
    return new CaHasRequestorEntry(new NameId(5, "requestor1"),
        new Permissions(PermissionConstants.ENROLL_CERT | PermissionConstants.REVOKE_CERT),
        List.of("profile1", "profile2"));
  }

  private static SignerEntry signerEntry() {
    return new SignerEntry("signer1", "pkcs12", "password=CHANGEIT",
        Base64.encodeToString(cert.getEncoded()));
  }

}
