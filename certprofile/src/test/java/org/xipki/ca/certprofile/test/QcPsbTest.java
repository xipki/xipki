// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.test;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.id.AttributeType;
import org.xipki.ca.api.profile.id.ExtensionID;
import org.xipki.ca.api.profile.id.QCStatementID;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.ConstantExtnValue;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf.QcPsbType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.security.OIDs;
import org.xipki.util.codec.TripleState;
import org.xipki.security.exception.BadCertTemplateException;
import org.xipki.util.extra.exception.CertprofileException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Test of the QCStatement QcPSB (ETSI TS 119 412-6 V1.2.1, Annex A): countryOfLegislation
 * is an ISO 3166 alpha-2 country code or 'EU'.
 *
 * @author Lijun Liao (xipki)
 */
public class QcPsbTest extends ProfileConfBuilder {

  @Test
  public void testOid() {
    Assert.assertEquals("0.4.0.194126.1.3", OIDs.QCS.id_etsi_qcs_QcPSB.getId());
    Assert.assertEquals(QCStatementID.etsi_qcs_QcPSB, QCStatementID.ofOidOrName("QcPSB"));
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
    ASN1Sequence seq = psb.toASN1();
    QcPsbType decoded = QcPsbType.getInstance(seq);
    Assert.assertEquals("EU", decoded.countryOfLegislation());
    Assert.assertEquals("authentic source", decoded.authSourceIdentification());
    Assert.assertEquals("Regulation (EU) 2024/1183", decoded.legislationIdentification());

    try {
      new QcPsbType("XX", "a", "b").toASN1();
      Assert.fail("IllegalArgumentException expected");
    } catch (IllegalArgumentException ex) {
      // expected
    }
  }

  @Test
  public void testProfile() throws Exception {
    // valid
    initProfile(new ExtensionValueConf.QcStatementValueType(null, null, null, null,
        new QcPsbType("EU", "authentic source", "legislation")));
    initProfile(new ExtensionValueConf.QcStatementValueType(null, null, null, null,
        new QcPsbType("DE", "authentic source", "legislation")));
    initProfile(new ExtensionValueConf.QcStatementValueType(
        new ConstantExtnValue(ConstantExtnValue.Type.ASN1,
            new QcPsbType("EU", "a", "b").toASN1().getEncoded()), null, null, null));

    // invalid countryOfLegislation
    assertInvalidProfile(new ExtensionValueConf.QcStatementValueType(null, null, null, null,
        new QcPsbType("XX", "authentic source", "legislation")));

    // invalid constant: country 'XX'
    byte[] invalidConstant = qcPsb("XX", "a", "b").getEncoded();
    assertInvalidProfile(new ExtensionValueConf.QcStatementValueType(
        new ConstantExtnValue(ConstantExtnValue.Type.ASN1, invalidConstant),
        null, null, null));

    // no value, but QCStatements is not permitted in request
    assertInvalidProfile(null);
  }

  @Test
  public void testFromRequest() throws Exception {
    XijsonCertprofile profile = initProfile(null, TripleState.optional);

    // valid
    assertIssued(profile, qcPsb("EU", "authentic source", "legislation"));
    assertIssued(profile, qcPsb("DE", "authentic source", "legislation"));

    // invalid countryOfLegislation
    assertRejected(profile, qcPsb("XX", "a", "b"));
    assertRejected(profile, qcPsb("eu", "a", "b"));
    assertRejected(profile, qcPsb("DEU", "a", "b"));
    // empty fields
    assertRejected(profile, qcPsb("EU", " ", "b"));
    assertRejected(profile, qcPsb("EU", "a", ""));
    // wrong syntax: 2 fields, and UTF8String instead of PrintableString
    assertRejected(profile, new DERSequence(new ASN1Encodable[]{
        new DERPrintableString("EU"), new DERUTF8String("a")}));
    assertRejected(profile, new DERSequence(new ASN1Encodable[]{
        new DERUTF8String("EU"), new DERUTF8String("a"), new DERUTF8String("b")}));
    // no statementInfo
    assertRejected(profile, null);
    // no QcPSB in the request
    assertRejected(profile, (QCStatement) null);
  }

  @Test
  public void testCheckQcStatements() throws Exception {
    ProfileUtil.checkQcStatements(new DERSequence(
        new QCStatement(OIDs.QCS.id_etsi_qcs_QcPSB, qcPsb("EU", "a", "b"))));
    try {
      ProfileUtil.checkQcStatements(new DERSequence(
          new QCStatement(OIDs.QCS.id_etsi_qcs_QcPSB, qcPsb("XX", "a", "b"))));
      Assert.fail("BadCertTemplateException expected");
    } catch (BadCertTemplateException ex) {
      // expected
    }
  }

  private static ASN1Sequence qcPsb(String country, String authSource, String legislation) {
    return new DERSequence(new ASN1Encodable[]{new DERPrintableString(country),
        new DERUTF8String(authSource), new DERUTF8String(legislation)});
  }

  private static ExtensionValues getExtensions(XijsonCertprofile profile, QCStatement stmt)
      throws Exception {
    Map<ASN1ObjectIdentifier, Extension> reqExtns = new HashMap<>();
    QCStatement other = new QCStatement(OIDs.QCS.id_etsi_qcs_QcCompliance);
    DERSequence qcs = (stmt == null) ? new DERSequence(other) : new DERSequence(stmt);
    reqExtns.put(OIDs.Extn.qCStatements,
        new Extension(OIDs.Extn.qCStatements, false, qcs.getEncoded()));

    List<ASN1ObjectIdentifier> types = new ArrayList<>();
    types.add(OIDs.Extn.qCStatements);
    Instant now = Instant.now();
    X500Name subject = new X500Name("C=DE,CN=test");
    return profile.getExtensions(types, subject, subject, reqExtns, now,
        now.plusSeconds(60), null);
  }

  private static void assertIssued(XijsonCertprofile profile, ASN1Encodable qcPsb)
      throws Exception {
    ExtensionValues values = getExtensions(profile,
        new QCStatement(OIDs.QCS.id_etsi_qcs_QcPSB, qcPsb));
    ASN1Sequence qcs = ASN1Sequence.getInstance(
        values.getExtensionValue(OIDs.Extn.qCStatements).value());
    QCStatement stmt = QCStatement.getInstance(qcs.getObjectAt(0));
    Assert.assertEquals(OIDs.QCS.id_etsi_qcs_QcPSB, stmt.getStatementId());
    Assert.assertEquals(qcPsb.toASN1Primitive(), stmt.getStatementInfo().toASN1Primitive());
  }

  private static void assertRejected(XijsonCertprofile profile, ASN1Encodable qcPsb)
      throws Exception {
    assertRejected(profile, new QCStatement(OIDs.QCS.id_etsi_qcs_QcPSB, qcPsb));
  }

  private static void assertRejected(XijsonCertprofile profile, QCStatement stmt)
      throws Exception {
    try {
      getExtensions(profile, stmt);
      Assert.fail("BadCertTemplateException expected");
    } catch (BadCertTemplateException ex) {
      // expected
    }
  }

  private static void assertInvalidProfile(ExtensionValueConf.QcStatementValueType value) {
    try {
      initProfile(value);
      Assert.fail("CertprofileException expected");
    } catch (CertprofileException ex) {
      // expected
    }
  }

  private static XijsonCertprofile initProfile(
      ExtensionValueConf.QcStatementValueType value) throws CertprofileException {
    return initProfile(value, null);
  }

  private static XijsonCertprofile initProfile(
      ExtensionValueConf.QcStatementValueType value, TripleState inRequest)
      throws CertprofileException {
    XijsonCertprofileType conf = getBaseProfile("certprofile qcpsb", CertLevel.EndEntity, "2y",
        KeypairGenMode.FORBIDDEM, AllowKeyMode.EC);
    addRdns(conf, rdn(AttributeType.C), rdn(AttributeType.CN));

    ExtensionType extn = new ExtensionType(ExtensionID.qcStatements, false, true);
    if (inRequest != null) {
      extn.setInRequest(inRequest);
    }
    extn.setQcStatements(new ExtensionValueConf.QcStatements(Collections.singletonList(
        new ExtensionValueConf.QcStatementType(QCStatementID.etsi_qcs_QcPSB, value))));
    conf.extensions().add(extn);

    XijsonCertprofile profile = new XijsonCertprofile();
    profile.initialize(conf);
    return profile;
  }

}
