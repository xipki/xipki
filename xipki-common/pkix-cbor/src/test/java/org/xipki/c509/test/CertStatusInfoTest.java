// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.test;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.CoseC509;
import org.xipki.c509.ext.C509AcmeAuthorization;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509KeyUsage;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509CertStatusInfo;
import org.xipki.c509.ocsp.C509CertStatusInfos;
import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.c509.ocsp.C509Hasher;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509OCSPResponseBuilder;
import org.xipki.c509.ocsp.C509SimpleOCSPResponse;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.sign.C509ExtendedSigner;
import org.xipki.codec.c509.C509KeyPair;
import org.xipki.codec.c509.id.ConstHashAlgorithm;
import org.xipki.codec.c509.id.ConstPublicKeyAlgorithm;
import org.xipki.codec.crypto.EmbedCertsMode;

import java.math.BigInteger;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Map;

/**
 * The certificate status of decoded C509 OCSP responses ({@link C509CertStatusInfos},
 * {@link C509CertStatusInfo}: absolute times), and the extension
 * {@link C509AcmeAuthorization}.
 *
 * @author Lijun Liao (xipki)
 */
public class CertStatusInfoTest {

  private static final int HASHED_ID_LEN = 16;

  private static C509KeyPair caKey;

  private static C509Certificate ca;

  private static C509KeyPair responderKey;

  private static C509Certificate responder;

  @BeforeClass
  public static void setup() throws Exception {
    caKey = TestKeys.generate(ConstPublicKeyAlgorithm.ec_secp256r1);
    ca = Fixtures.rootCa(caKey, "C=DE, CN=Status Info Test CA");
    responderKey = TestKeys.generate(ConstPublicKeyAlgorithm.ed25519);
    responder = Fixtures.issue(caKey, ca, new C509Name("CN=OCSP responder"),
        responderKey.subjectPublicKey(), null, b -> b.extension(
            C509Extension.critical(ConstExtensionId.keyUsage,
                C509KeyUsage.of(C509KeyUsage.DIGITAL_SIGNATURE))));
  }

  private static C509ExtendedSigner responderSigner() {
    return TestKeys.signer(TestKeys.signatureAlgorithmFor(ConstPublicKeyAlgorithm.ed25519),
        responderKey.privateKey(), CoseC509.of(responder, ca));
  }

  @Test
  public void basicResponseStatuses() throws Exception {
    C509HashedId caHash = new C509Hasher(ConstHashAlgorithm.SHA256, HASHED_ID_LEN)
        .hashedIdForCert(ca);
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    Instant revokedAt = now.minusSeconds(60);

    C509OCSPResponseBuilder b = new C509OCSPResponseBuilder(ConstHashAlgorithm.SHA256, now, null);
    b.forIssuer(caHash, null)
        .answer(BigInteger.ONE, C509CertStatus.GOOD, now, now.plusSeconds(600))
        .answer(BigInteger.TEN, C509CertStatus.revoked(revokedAt, 1), now.minusSeconds(5), null);
    C509BasicOCSPResponse built = b.buildBasic(responderSigner(), EmbedCertsMode.NONE);

    // the statuses of the decoded response
    C509OCSPResponse decoded = C509Cbor.parse(built.getEncoded(), C509OCSPResponse::read);
    Map<C509HashedId, C509CertStatusInfos> statuses = decoded.getCertStatuses();
    Assert.assertEquals(1, statuses.size());
    C509CertStatusInfos infos = statuses.get(caHash);
    Assert.assertNotNull("statuses of the issuer", infos);
    Assert.assertEquals(2, infos.size());

    C509CertStatusInfo good = infos.getStatusAt(0);
    Assert.assertSame(good, infos.getStatusForSerialNumber(BigInteger.ONE));
    Assert.assertEquals(C509CertStatus.Kind.GOOD, good.status().kind());
    // absolute times, not offsets to producedAt
    Assert.assertEquals(now, good.thisUpdate());
    Assert.assertEquals(now.plusSeconds(600), good.nextUpdate());
    Assert.assertNotNull(good.extensions());

    C509CertStatusInfo revoked = infos.getStatusForSerialNumber(BigInteger.TEN);
    Assert.assertEquals(BigInteger.TEN, revoked.serialNumber());
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, revoked.status().kind());
    Assert.assertEquals(revokedAt, revoked.status().revocationTime());
    Assert.assertEquals(now.minusSeconds(5), revoked.thisUpdate());
    Assert.assertNull(revoked.nextUpdate());

    Assert.assertNull("not answered", infos.getStatusForSerialNumber(BigInteger.TWO));
  }

  @Test
  public void simpleResponseStatus() throws Exception {
    C509HashedId caHash = new C509Hasher(ConstHashAlgorithm.SHA256, HASHED_ID_LEN)
        .hashedIdForCert(ca);
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

    C509SimpleOCSPResponse built = new C509OCSPResponseBuilder(ConstHashAlgorithm.SHA256, now,
        null).buildSimple(caHash, BigInteger.TWO, C509CertStatus.UNKNOWN, now,
        now.plusSeconds(60), responderSigner(), EmbedCertsMode.NONE, null);

    C509OCSPResponse decoded = C509Cbor.parse(built.getEncoded(), C509OCSPResponse::read);
    C509CertStatusInfos infos = decoded.getCertStatuses().get(caHash);
    Assert.assertEquals(1, infos.size());
    C509CertStatusInfo info = infos.getStatusForSerialNumber(BigInteger.TWO);
    Assert.assertEquals(C509CertStatus.Kind.UNKNOWN, info.status().kind());
    Assert.assertEquals(now, info.thisUpdate());
    Assert.assertEquals(now.plusSeconds(60), info.nextUpdate());
  }

  @Test
  public void statusInfosMustNotBeEmpty() {
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new C509CertStatusInfos(Collections.emptyList()));
  }

  @Test
  public void acmeAuthorization() throws Exception {
    byte[] auth = new byte[32];
    auth[0] = 1;
    C509Extension extn = C509Extension.critical(ConstExtensionId.vendor_acmeIdentifier,
        new C509AcmeAuthorization(auth));
    C509Extension decoded = C509Cbor.parse(extn.getEncoded(), C509Extension::read);
    Assert.assertTrue(decoded.isCritical());
    Assert.assertArrayEquals(auth, decoded.value(C509AcmeAuthorization.class).authorization());
    Assert.assertEquals(extn.toString(), decoded.toString());
  }

}
