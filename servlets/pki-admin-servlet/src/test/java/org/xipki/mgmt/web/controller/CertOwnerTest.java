// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.mgmt.web.TestCertificates;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Upload;
import org.xipki.mgmt.web.dto.CertRequests.EnrollmentTarget;
import org.xipki.mgmt.web.dto.CertRequests.RequestedValidity;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.CertificateOwnership;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.pkix.cert.CertVariant;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The owner of a new certificate can't be saved: the user would never find the certificate.
 *
 * @author Lijun Liao (xipki)
 */
class CertOwnerTest {

  private final List<BigInteger> revoked = new ArrayList<>();

  @Test
  void certificateWithoutOwnerIsRevoked() throws Exception {
    KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    CertVariant cert = TestCertificates.placeholder(keys);

    ApiException error = enroll(keys, cert, false);
    assertEquals(500, error.status());
    assertTrue(error.getMessage().contains(cert.serialNumber().toString(16)));
    assertTrue(error.getMessage().endsWith("has been revoked"), error.getMessage());
    assertEquals(List.of(cert.serialNumber()), revoked);
  }

  @Test
  void failedRevocationIsReported() throws Exception {
    KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    CertVariant cert = TestCertificates.placeholder(keys);

    ApiException error = enroll(keys, cert, true);
    assertEquals(500, error.status());
    assertTrue(error.getMessage().contains(cert.serialNumber().toString(16)));
    assertTrue(error.getMessage().endsWith("is still valid"), error.getMessage());
    assertEquals("database unavailable", error.getCause().getMessage());
    assertEquals("CA unavailable", error.getCause().getSuppressed()[0].getMessage());
  }

  private ApiException enroll(KeyPair keys, CertVariant cert, boolean revocationFails)
      throws Exception {
    var service = new CaManagementService(CaManagerTestProxy.create((method, args) -> {
      switch (method.getName()) {
        case "generateCertificate":
          return cert;
        case "revokeCertificate":
          if (revocationFails) {
            throw new CaMgmtException("CA unavailable");
          }
          assertEquals("ca1", args[0]);
          revoked.add((BigInteger) args[1]);
          return null;
        default:
          throw new UnsupportedOperationException(method.getName());
      }
    }));
    var access = new AccessControl(service) {
      @Override
      public Issuance requireIssue(String permission, String ca, String profile) {
        return new Issuance(new CaIdentity(ca, "fingerprint"), profile);
      }
    };
    var ownership = new CertificateOwnership(null) {
      @Override
      public void record(AccessControl.CaIdentity ca, String serial, String profile) {
        throw new IllegalStateException("database unavailable");
      }
    };

    byte[] csr = TestCertificates.createCsr(
        "CN=Test", keys.getPublic(), keys.getPrivate(), "Ed25519");
    var controller = new CertController(service, access, ownership);
    return assertThrows(ApiException.class, () -> controller.enrollCert(request(),
        new EnrollmentTarget("ca1", "leaf"), upload(csr), new RequestedValidity(null, null)));
  }

  private static HttpServletRequest request() {
    return (HttpServletRequest) Proxy.newProxyInstance(
        CertOwnerTest.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class},
        (proxy, method, args) ->
            method.getName().equals("getContentLengthLong") ? (Object) 0L : null);
  }

  private static Upload upload(byte[] content) {
    return new Upload() {
      @Override
      public byte[] getBytes() {
        return content;
      }

      @Override
      public long getSize() {
        return content.length;
      }

      @Override
      public boolean isEmpty() {
        return false;
      }

      @Override
      public String getOriginalFilename() {
        return "test.csr";
      }

      @Override
      public String getContentType() {
        return null;
      }
    };
  }

}
