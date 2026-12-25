// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.security.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.util.X509Util;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/**
 * Test of {@link X509Cert}.
 *
 * @author Lijun Liao (xipki)
 */
public class X509CertTest {

  @Test
  public void subjectAndIssuerText() throws Exception {
    X500Name issuer = new X500Name("C=DE,O=myorg,CN=issuer");
    X500Name subject = new X500Name("C=DE,O=myorg,CN=subject");
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(256);
    KeyPair keyPair = kpGen.generateKeyPair();
    Instant now = Instant.now();
    X509Cert cert = new X509Cert(new JcaX509v3CertificateBuilder(issuer, BigInteger.ONE,
        Date.from(now), Date.from(now.plus(1, ChronoUnit.DAYS)), subject, keyPair.getPublic())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));

    Assert.assertEquals(X509Util.x500NameText(issuer), cert.issuerText());
    Assert.assertEquals(X509Util.x500NameText(subject), cert.subjectText());
  }

}
