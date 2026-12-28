// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.asn1.x509.qualified.QcPSB;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf.QcPsbType;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.exception.CodecException;
import org.xipki.asn1.x509.id.QCStatementOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.QCStatementID;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Test of the QCStatement QcPSB (ETSI TS 119 412-6 V1.2.1, Annex A): countryOfLegislation
 * is an ISO 3166 alpha-2 country code or 'EU'. QCStatements is an X.509-only extension.
 *
 * @author Lijun Liao (xipki)
 */
public class QcPsbTest {

  private static final String SUBJECT = "{\"type\": \"country\"}, {\"type\": \"commonName\"}";

  @Test
  public void testOid() {
    Assert.assertEquals("0.4.0.194126.1.3", QCStatementOIDs.id_etsi_qcs_QcPSB.getId());
    Assert.assertSame(QCStatementID.etsi_qcs_QcPSB, QCStatementID.ofText("QcPSB"));
    Assert.assertSame(QCStatementID.etsi_qcs_QcPSB, QCStatementID.ofText("0.4.0.194126.1.3"));
  }

  @Test
  public void testCountryOfLegislation() {
    Assert.assertTrue(QcPsbType.isValidCountryOfLegislation("EU"));
    Assert.assertTrue(QcPsbType.isValidCountryOfLegislation("DE"));
    Assert.assertFalse(QcPsbType.isValidCountryOfLegislation("eu"));
    Assert.assertFalse(QcPsbType.isValidCountryOfLegislation("de"));
    Assert.assertFalse(QcPsbType.isValidCountryOfLegislation("XX"));
    Assert.assertFalse(QcPsbType.isValidCountryOfLegislation("DEU"));
    Assert.assertFalse(QcPsbType.isValidCountryOfLegislation(null));
  }

  @Test
  public void testEncodeDecode() {
    QcPsbType psb = new QcPsbType("EU", "authentic source", "Regulation (EU) 2024/1183");
    Asn1Sequence seq = psb.toASN1();
    QcPsbType decoded = QcPsbType.getInstance(seq);
    Assert.assertEquals("EU", decoded.countryOfLegislation());
    Assert.assertEquals("authentic source", decoded.authSourceIdentification());
    Assert.assertEquals("Regulation (EU) 2024/1183", decoded.legislationIdentification());

    Assert.assertThrows(IllegalArgumentException.class,
        () -> new QcPsbType("XX", "a", "b").toASN1());
  }

  @Test
  public void testProfile() throws Exception {
    // valid
    profile(qcPsbValue("EU"), null);
    profile(qcPsbValue("DE"), null);
    profile(constantValue(qcPsb("EU", "a", "b")), null);

    // invalid countryOfLegislation
    assertInvalidProfile(qcPsbValue("XX"), null);
    // invalid constant: country 'XX'
    assertInvalidProfile(constantValue(qcPsb("XX", "a", "b")), null);
    // qcPsb for another QCStatement
    assertInvalidProfile(null, "{\"statementId\": \"QcCompliance\", \"statementValue\": "
        + qcPsbValue("EU") + "}");
    // no value, but QCStatements is not permitted in request
    assertInvalidProfile(null, null);
  }

  @Test
  public void testFixedValue() throws Exception {
    XijsonCertprofile profile = profile(qcPsbValue("EU"), null);
    QCStatement stmt = issuedStatement(profile, null);
    Assert.assertEquals(QCStatementOIDs.id_etsi_qcs_QcPSB, stmt.getStatementId());
    Assert.assertEquals(qcPsb("EU", "authentic source", "legislation").toAsn1Primitive(),
        stmt.getStatementInfo());
  }

  @Test
  public void testFromRequest() throws Exception {
    XijsonCertprofile profile = profile(null, "optional");

    // valid
    assertIssued(profile, qcPsb("EU", "authentic source", "legislation"));
    assertIssued(profile, qcPsb("DE", "authentic source", "legislation"));

    // invalid countryOfLegislation
    assertRejected(profile, qcPsb("XX", "a", "b"));
    assertRejected(profile, qcPsb("eu", "a", "b"));
    // empty fields
    assertRejected(profile, qcPsb("EU", " ", "b"));
    assertRejected(profile, qcPsb("EU", "a", ""));
    // no QcPSB in the request
    assertRejected(profile, QCStatement.ofQcCompliance());
  }

  @Test
  public void testParse() throws Exception {
    // QCStatement parses QcPSB
    QCStatement stmt = QCStatement.fromEncoded(QCStatement.createNoParse(
        QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb("EU", "a", "b")).getEncoded());
    QcPSB psb = stmt.getQcPSB();
    Assert.assertNotNull(psb);
    Assert.assertEquals("EU", psb.countryOfLegislation());
    Assert.assertEquals("a", psb.authSourceIdentification());
    Assert.assertEquals("b", psb.legislationIdentification());
    Assert.assertEquals(stmt.toAsn1Primitive(), QCStatement.ofQcPSB(psb).toAsn1Primitive());

    // invalid syntax: the request cannot be parsed
    assertUnparsable(qcPsb("DEU", "a", "b"));
    // 2 fields, and UTF8String instead of PrintableString
    assertUnparsable(new Asn1Sequence(new Asn1PrintableString("EU"), new Asn1Utf8String("a")));
    assertUnparsable(new Asn1Sequence(
        new Asn1Utf8String("EU"), new Asn1Utf8String("a"), new Asn1Utf8String("b")));
    // no statementInfo
    assertUnparsable(null);
  }

  private static void assertUnparsable(Asn1Sequence qcPsb) {
    byte[] encoded = QCStatement.createNoParse(QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb)
        .getEncoded();
    Assert.assertThrows(CodecException.class, () -> QCStatement.fromEncoded(encoded));
  }

  @Test
  public void testCheckQcStatements() throws Exception {
    ProfileUtil.checkQcStatements(new QCStatements(QCStatement.createNoParse(
        QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb("EU", "a", "b"))));
    Assert.assertThrows(BadCertTemplateException.class,
        () -> ProfileUtil.checkQcStatements(new QCStatements(QCStatement.createNoParse(
            QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb("XX", "a", "b")))));
  }

  private static Asn1Sequence qcPsb(String country, String authSource, String legislation) {
    return new Asn1Sequence(new Asn1PrintableString(country),
        new Asn1Utf8String(authSource), new Asn1Utf8String(legislation));
  }

  private static String qcPsbValue(String country) {
    return "{\"qcPsb\": {\"countryOfLegislation\": \"" + country + "\", "
        + "\"authSourceIdentification\": \"authentic source\", "
        + "\"legislationIdentification\": \"legislation\"}}";
  }

  private static String constantValue(Asn1Encodable value) {
    return "{\"constant\": {\"type\": \"RAW\", \"value\": \""
        + Base64.encodeToString(value.getEncoded()) + "\"}}";
  }

  private static QCStatement issuedStatement(XijsonCertprofile profile, QCStatement reqStmt)
      throws Exception {
    Map<ExtensionID, ExtensionVariant> reqExtns = new HashMap<>();
    if (reqStmt != null) {
      reqExtns.put(ExtensionID.qcStatements, ExtensionVariant.ofX509(Extension.create(
          ExtensionID.qcStatements.id().nonNullOid(), false, new QCStatements(reqStmt))));
    }

    NameVariant subject = NameVariant.ofX509("C=DE,CN=test");
    Instant now = Instant.now();
    ExtensionValues values = profile.getExtensions(
        Collections.singletonList(ExtensionID.qcStatements), subject, subject, reqExtns,
        now, now.plusSeconds(60), null);
    QCStatements qcs = QCStatements.fromAsn1(
        values.getExtensionValue(ExtensionID.qcStatements).value().x509().asSequence());
    Assert.assertEquals(1, qcs.size());
    return qcs.get(0);
  }

  private static void assertIssued(XijsonCertprofile profile, Asn1Sequence qcPsb)
      throws Exception {
    QCStatement stmt = issuedStatement(profile,
        QCStatement.createNoParse(QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb));
    Assert.assertEquals(QCStatementOIDs.id_etsi_qcs_QcPSB, stmt.getStatementId());
    Assert.assertEquals(qcPsb.toAsn1Primitive(), stmt.getStatementInfo());
  }

  private static void assertRejected(XijsonCertprofile profile, Asn1Sequence qcPsb) {
    assertRejected(profile, QCStatement.createNoParse(QCStatementOIDs.id_etsi_qcs_QcPSB, qcPsb));
  }

  private static void assertRejected(XijsonCertprofile profile, QCStatement stmt) {
    Assert.assertThrows(BadCertTemplateException.class, () -> issuedStatement(profile, stmt));
  }

  private static void assertInvalidProfile(String value, String statement) {
    Assert.assertThrows(CertprofileException.class, () -> profileWithStatement(
        statement != null ? statement : statement(value), null));
  }

  private static XijsonCertprofile profile(String value, String inRequest)
      throws CertprofileException {
    return profileWithStatement(statement(value), inRequest);
  }

  private static String statement(String value) {
    return "{\"statementId\": \"QcPSB\""
        + (value == null ? "" : ", \"statementValue\": " + value) + "}";
  }

  private static XijsonCertprofile profileWithStatement(String statement, String inRequest)
      throws CertprofileException {
    String extn = "{\"type\": \"QCStatements\", \"required\": true"
        + (inRequest == null ? "" : ", \"inRequest\": \"" + inRequest + "\"")
        + ", \"qcStatements\": {\"qcStatements\": [" + statement + "]}}";
    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(CertFormat.X509, XijsonCertprofileTest.build("", SUBJECT, extn));
    return profile;
  }

}
