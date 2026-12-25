// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.cmp;

import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.crmf.CertReqMsg;
import org.bouncycastle.asn1.crmf.CertRequest;
import org.bouncycastle.asn1.crmf.CertTemplateBuilder;
import org.bouncycastle.asn1.crmf.DhSigStatic;
import org.bouncycastle.asn1.crmf.POPOSigningKey;
import org.bouncycastle.asn1.crmf.ProofOfPossession;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.CertificationRequestInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.crmf.CertificateRequestMessage;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.GatewayUtil;
import org.xipki.ca.gateway.PopControl;
import org.xipki.security.OIDs;
import org.xipki.security.Securities;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

/**
 * Malformed DH-based proofs of possession in PKCS#10 and CRMF requests are rejected, without
 * internal error.
 *
 * @author Lijun Liao (xipki)
 */
public class DhPopTest {

  private static final X500Name SUBJECT = new X500Name("CN=dhpop.example.org");

  private static final AlgorithmIdentifier DHPOP =
      new AlgorithmIdentifier(OIDs.Xipki.id_alg_dhPop_x25519);

  private static final byte[] HASH_VALUE = new byte[64];

  private static byte[] withIssuerAndSerial;

  private static Securities securities;

  private static PopControl popControl;

  @BeforeClass
  public static void init() throws Exception {
    securities = new Securities();
    securities.init();
    popControl = new PopControl(new GatewayConf.PopControlConf(null, null, null));
    withIssuerAndSerial = new DhSigStatic(new IssuerAndSerialNumber(
        new X500Name("CN=DH"), BigInteger.ONE), HASH_VALUE).getEncoded();
  }

  @AfterClass
  public static void shutdown() {
    if (securities != null) {
      securities.close();
    }
  }

  @Test
  public void rsaSubjectKey() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("RSA");
    kpGen.initialize(2048);
    assertRejected(kpGen, withIssuerAndSerial);
  }

  @Test
  public void ecSubjectKey() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    assertRejected(kpGen, withIssuerAndSerial);
  }

  /** The issuer and serial number of the static DH key are optional in DhSigStatic. */
  @Test
  public void withoutIssuerAndSerialNumber() throws Exception {
    assertRejected(KeyPairGenerator.getInstance("X25519"),
        new DhSigStatic(HASH_VALUE).getEncoded());
  }

  @Test
  public void signatureIsNoDhSigStatic() throws Exception {
    assertRejected(KeyPairGenerator.getInstance("X25519"), HASH_VALUE);
  }

  private static void assertRejected(KeyPairGenerator kpGen, byte[] signature) throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(
        kpGen.generateKeyPair().getPublic().getEncoded());

    CertificationRequest csr = new CertificationRequest(
        new CertificationRequestInfo(SUBJECT, spki, new DERSet()), DHPOP,
        new DERBitString(signature));
    Assert.assertFalse("PKCS#10", GatewayUtil.verifyCsr(csr, securities.securityFactory(),
        popControl));

    CertRequest certReq = new CertRequest(1,
        new CertTemplateBuilder().setSubject(SUBJECT).setPublicKey(spki).build(), null);
    CertificateRequestMessage crmf = new CertificateRequestMessage(new CertReqMsg(certReq,
        new ProofOfPossession(new POPOSigningKey(null, DHPOP, new DERBitString(signature))),
        null));
    CmpResponder responder = new CmpResponder(null, null, securities.securityFactory(), null,
        null, popControl);
    Assert.assertFalse("CRMF", responder.verifyPop(crmf, spki));
  }

}
