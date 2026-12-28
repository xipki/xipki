// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0
package test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.OIDs;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.asn1.x509.id.CurveOIDs;
import org.xipki.asn1.x509.id.IanaOIDs;
import org.xipki.asn1.x509.id.NistOIDs;
import org.xipki.asn1.x509.id.OiwOIDs;
import org.xipki.asn1.x509.id.PkcsOIDs;
import org.xipki.asn1.x509.id.X9OIDs;

/**
 * The names of the OID classes in pkix-asn1 are known to {@link OIDs} of crypto-codec without
 * the classes being used first.
 *
 * @author Lijun Liao (xipki)
 */
public class OidNameTest {

  @Test
  public void namesOfPkixOids() {
    // only strings: OIDs loads the OID classes of pkix-asn1 through PkixOIDs
    Assert.assertEquals("subjectKeyIdentifier", OIDs.getName("2.5.29.14"));
    Assert.assertEquals("MACAddress", OIDs.getName("1.3.6.1.5.5.7.8.12"));
    Assert.assertEquals("2.5.29.14 (subjectKeyIdentifier)",
        OIDs.oidToDisplayName(new Asn1Oid("2.5.29.14")));
    // OIDs of the PKIX classes not defined in OIDs
    Assert.assertEquals("anyExtendedKeyUsage", OIDs.getName("2.5.29.37.0"));
    Assert.assertEquals("id-alg-mtcProof", OIDs.getName("1.3.6.1.5.5.7.6.67"));
    // defined in OIDs (crypto-codec)
    Assert.assertEquals("secp521r1", OIDs.getName("1.3.132.0.35"));
    Assert.assertTrue(OIDs.isPqcAlgorithm("2.16.840.1.101.3.4.3.20")); // SLH-DSA
  }

  @Test
  public void constantsReferenceOids() {
    // the classes of pkix-asn1 use the constants of OIDs, under the same name
    Assert.assertSame(OIDs.id_Ed25519, CurveOIDs.id_Ed25519);
    Assert.assertSame(OIDs.id_Ed25519, AlgorithmOIDs.id_Ed25519);
    Assert.assertSame(OIDs.secp256r1, X9OIDs.secp256r1);
    Assert.assertSame(OIDs.id_rsaEncryption, PkcsOIDs.id_rsaEncryption);
    Assert.assertSame(OIDs.id_sha1, OiwOIDs.id_sha1);
    Assert.assertSame(OIDs.id_ml_dsa_44, NistOIDs.id_ml_dsa_44);
    Assert.assertSame(OIDs.id_MLDSA44_Ed25519_SHA512, IanaOIDs.id_MLDSA44_Ed25519_SHA512);
  }

}
