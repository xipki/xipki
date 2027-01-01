// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.junit.jupiter.api.Test;
import org.xipki.codec.Base64;
import org.xipki.mgmt.web.TestCertificates;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CertRequests.Inspection;
import org.xipki.mgmt.web.service.CertificateMaterial;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * @author palos.chen@trustasia.com
 */
class RequestorCertConfTest {

  // XiPKI pkix test vectors c509-test-vectors-05: cert/selfsign-secp256r1/c509cert-t2.bin
  private static final String C509_CERT =
      "iwJCEjQA9hpnddcAGmlXCoBIEjRWeJCrze8BWEEE9BNZaocSWZW04Ni3vvvE1u2x"
          + "H2GvCKsyQI1P+fkHjdurNjWv1JbVZWoi79w9WcRIKpmDa7NY+/TKeNOTBDbIV4gB"
          + "VB87wZ3hlIMAZsbq58udIRM57dlCAhhgIyAIAVhAt2A+t+Qc+fmISErriiboYcWS"
          + "PEm8X+L/A8x/9iqQkSxht1ymvKico+vJOSVoGx3KO2eM88M/QV+WIsLyoNhSuw==";

  @Test
  void acceptsX509AndC509AsPemOrBase64AndStoresBase64OfTheBinaryEncoding() throws Exception {
    var generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(256);
    var x509 = TestCertificates.placeholder(generator.generateKeyPair());
    String x509Base64 = Base64.encodeToString(x509.getEncoded());
    String x509Pem = new String(x509.pemEncode(), StandardCharsets.US_ASCII);

    assertEquals(x509Base64, RequestorController.certConf("cert", x509Base64));
    assertEquals(x509Base64, RequestorController.certConf("CERT", " " + x509Pem + "\n"));
    assertEquals(x509Base64, RequestorController.certConf(
        "cert", x509Base64.substring(0, 20) + "\n" + x509Base64.substring(20)));

    assertEquals(C509_CERT, RequestorController.certConf("cert", C509_CERT));
    String c509Pem = new String(CertificateMaterial.parseCertificate(Base64.decode(C509_CERT))
        .pemEncode(), StandardCharsets.US_ASCII);
    assertEquals(C509_CERT, RequestorController.certConf("cert", c509Pem));

    for (String invalid : new String[] {"", "not a certificate", "MIIB"}) {
      assertEquals(400, assertThrows(ApiException.class,
          () -> RequestorController.certConf("cert", invalid)).status());
    }
    // other types and an unchanged configuration are passed as they are
    assertEquals("a=b", RequestorController.certConf("other", "a=b"));
    assertNull(RequestorController.certConf("cert", null));
  }

  @Test
  void previewsC509WithoutConvertingTheCertificateToX509() throws Exception {
    var controller = new CertController(null, null, null);
    var summary = controller.inspectCertificate(new Inspection(C509_CERT)).getData();
    var fields = Json.read(Json.write(summary), Map.class);
    var cert = CertificateMaterial.parseCertificate(Base64.decode(C509_CERT));
    assertEquals(C509_CERT, fields.get("base64"));
    assertEquals(cert.subjectText(), fields.get("subject"));
    assertEquals(cert.issuerText(), fields.get("issuer"));
  }

  @Test
  void signerCertificateIsNormalizedAndAnEmptyOneIsKept() throws Exception {
    String c509Pem = new String(CertificateMaterial.parseCertificate(Base64.decode(C509_CERT))
        .pemEncode(), StandardCharsets.US_ASCII);
    assertEquals(C509_CERT, SignerController.certificate(c509Pem));
    assertEquals(C509_CERT, SignerController.certificate(C509_CERT));
    assertNull(SignerController.certificate(null));
    assertEquals("", SignerController.certificate(""));
    assertEquals(400, assertThrows(ApiException.class,
        () -> SignerController.certificate("not a certificate")).status());
  }

  @Test
  void signerTypeJceksIsNotOffered() {
    for (String type : new String[] {"jceks", " JCEKS "}) {
      assertEquals(400, assertThrows(ApiException.class,
          () -> SignerController.requireOfferedType(type.strip())).status());
    }
    SignerController.requireOfferedType("pkcs12");
    SignerController.requireOfferedType(null);
  }

}
