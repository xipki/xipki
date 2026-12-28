// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.xipki.crypto.core.CertFormat;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaSystemStatus;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.controller.CertController;
import org.xipki.mgmt.web.controller.CrlController;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.RouteRequests;
import org.xipki.mgmt.web.dto.CertRequests.EnrollmentTarget;
import org.xipki.mgmt.web.dto.CertRequests.RequestedValidity;
import org.xipki.mgmt.web.dto.KeyCertDownloadRequest;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.util.misc.NameId;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class CaAvailabilityTest {

  @Test
  void readinessDoesNotDependOnDbSchemaManagement() throws Exception {
    var client =
        new Client() {
          @Override
          public CaSystemStatus getCaSystemStatus() {
            return CaSystemStatus.STARTED_AS_MASTER;
          }

          @Override
          public Set<String> getCaNames() {
            return Set.of();
          }

          @Override
          public Map<String, String> getDbSchemas() {
            throw new AssertionError("Readiness must not request DB schemas");
          }
        };
    assertTrue(new CaManagementService(client.manager()).isReady());
  }

  @Test
  void inactiveCaIsRejectedBeforeRemoteCertificateQuery() throws Exception {
    var client = new Client();
    var service = new CaManagementService(client.manager());
    var controller = new CertController(service, authorized(service), null);
    var query = CaRoutes.certListQuery(RouteRequests.query(Map.of("ca", "inactive")));
    var error = assertThrows(ApiException.class, () -> controller.listCerts(null, query));
    assertEquals(409, error.status());
    assertTrue(error.getMessage().contains("not running"));
    assertEquals(0, client.queries);
  }

  @Test
  void runningCaStillUsesCertificateQuery() throws Exception {
    var client = new Client();
    var service = new CaManagementService(client.manager());
    var query = CaRoutes.certListQuery(RouteRequests.query(Map.of("ca", "running")));
    assertFalse(query.paged());
    assertNull(query.cursor());
    var controller = new CertController(service, authorized(service), null);
    assertTrue(controller.listCerts(null, query).getData().isEmpty());
    assertEquals(1, client.queries);
    assertEquals(20, client.lastLimit);
    assertEquals(CertListOrderBy.NOT_BEFORE, client.lastOrder);
    // no subject filter
    assertNull(client.lastSubject);
  }

  @Test
  void certificateListBindsNamedFiltersAndPageOptions() {
    String from = "2026-10-01T12:00:00Z", to = "2026-10-02T12:00:00Z";
    var request = RouteRequests.query(Map.of(
        "ca", " running ", "subject", "CN=Alice", "validFrom", " " + from, "validTo", to + " ",
        "orderBy", " SUBJECT_DESC ", "limit", "\t7 ", "paged", " TRUE ", "cursor", " opaque "));
    var query = CaRoutes.certListQuery(request);
    assertEquals("running", query.ca());
    assertEquals("CN=Alice", query.subject());
    assertEquals(Instant.parse(from), query.validFrom());
    assertEquals(Instant.parse(to), query.validTo());
    assertEquals(CertListOrderBy.SUBJECT_DESC, query.order());
    assertEquals(7, query.limit());
    assertTrue(query.paged());
    assertEquals(" opaque ", query.cursor());
  }

  @Test
  void certificateListPreservesHttpParameterErrors() {
    var missing = assertThrows(ApiException.class,
        () -> CaRoutes.certListQuery(RouteRequests.query(Map.of())));
    assertEquals(400, missing.status());
    assertEquals("Missing request parameter", missing.getMessage());

    for (var parameters : List.of(
        Map.of("ca", "running", "limit", "x"), Map.of("ca", "running", "paged", "1"))) {
      var invalid = assertThrows(ApiException.class,
          () -> CaRoutes.certListQuery(RouteRequests.query(parameters)));
      assertEquals(400, invalid.status());
      assertEquals("Invalid request parameter", invalid.getMessage());
    }
  }

  @Test
  void inactiveCaIsRejectedBeforeCrlOperations() throws Exception {
    var service = new CaManagementService(new Client().manager());
    var controller = new CrlController(service, authorized(service));
    assertEquals(
        409, assertThrows(ApiException.class, () -> controller.generateCrl("inactive")).status());
    assertEquals(
        409,
        assertThrows(ApiException.class, () -> controller.downloadCurrentCrl("inactive")).status());
    assertEquals(
        409,
        assertThrows(ApiException.class, () -> controller.downloadCrl("inactive", "1")).status());
  }

  @Test
  void keyEnrollmentChecksSubjectAndValidityBeforeIssuance() {
    // the subject is parsed in the certificate format of the CA
    var controller =
        new CertController(new CaManagementService(new Client().manager()), null, null);
    var form = RouteRequests.query(Map.of(
        "ca", " child ", "profile", " leaf ",
        "notBefore", "2026-12-02T00:00:00Z", "notAfter", "2026-12-01T00:00:00Z"));
    var target = CaRoutes.enrollmentTarget(form);
    var validity = CaRoutes.requestedValidity(form);
    assertEquals(new EnrollmentTarget("child", "leaf"), target);
    var response = response();

    var subjectError = assertThrows(IllegalArgumentException.class,
        () -> controller.enrollKeyCert(form.req(), response, target, " ", validity));
    assertEquals("Missing required value", subjectError.getMessage());

    var rangeError = assertThrows(IllegalArgumentException.class,
        () -> controller.enrollKeyCert(form.req(), response, target, "CN=leaf", validity));
    assertEquals("Invalid time range", rangeError.getMessage());
  }

  @Test
  void missingKeypairGeneratorRejectsBothKeyGenerationRoutesBeforeRemoteIssuance()
      throws Exception {
    var client = new Client();
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public Issuance requireIssue(String permission, String ca, String profile) {
            return new Issuance(new CaIdentity(ca, "fingerprint"), profile);
          }
        };
    var controller = new CertController(service, access, null);
    var request =
        (HttpServletRequest)
            Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> 0L);
    var response = response();
    var target = new EnrollmentTarget("child", "leaf");
    var direct = assertThrows(ApiException.class, () -> controller.enrollKeyCert(
        request, response, target, "CN=leaf", new RequestedValidity(null, null)));
    var download = new KeyCertDownloadRequest();
    download.setCa("child");
    download.setProfile("leaf");
    download.setSubject("CN=leaf");
    download.setDownloadPassword("long-test-password");
    var packaged =
        assertThrows(ApiException.class, () -> controller.downloadKeyCert(request, download));
    assertEquals(409, direct.status());
    assertEquals(direct.getMessage(), packaged.getMessage());
    assertEquals(0, client.keyGenerations);
  }

  private static HttpServletResponse response() {
    return (HttpServletResponse) Proxy.newProxyInstance(
        CaAvailabilityTest.class.getClassLoader(), new Class<?>[] {HttpServletResponse.class},
        (proxy, method, args) -> null);
  }

  private static AccessControl authorized(CaManagementService service) {
    return new AccessControl(service) {
      @Override
      public CaIdentity require(String permission, String ca, String profile) {
        return new CaIdentity(ca, "fingerprint");
      }

      @Override
      public boolean allows(String permission, CaIdentity ca, String profile) {
        return true;
      }
    };
  }

  private static class Client {
    int queries;
    String lastSubject;
    CertListOrderBy lastOrder;
    int lastLimit;
    int keyGenerations;

    CaManager manager() {
      return CaManagerTestProxy.create(
          (method, arguments) -> {
              switch (method.getName()) {
                case "getCaSystemStatus":
                  return getCaSystemStatus();
                case "getCertFormat":
                  return CertFormat.X509;
                case "getCaNames":
                  return getCaNames();
                case "getDbSchemas":
                  return getDbSchemas();
                case "getSuccessfulCaNames":
                  return getSuccessfulCaNames();
                case "getCa":
                  return getCa((String) arguments[0]);
                case "generateKeyCert":
                  return generateKeyCert(
                      (String) arguments[0], (String) arguments[1], (String) arguments[2],
                      (Instant) arguments[3], (Instant) arguments[4]);
                case "listCertificates":
                  return listCertificates(
                      (String) arguments[0], (String) arguments[1],
                      (Instant) arguments[2], (Instant) arguments[3],
                      (CertListOrderBy) arguments[4], (int) arguments[5]);
                default:
                  throw new UnsupportedOperationException(method.getName());
              }
          });
    }

    public CaSystemStatus getCaSystemStatus() {
      return CaSystemStatus.STARTED_AS_MASTER;
    }

    public Set<String> getCaNames() {
      return Set.of("running");
    }

    public Map<String, String> getDbSchemas() {
      return Map.of();
    }

    public Set<String> getSuccessfulCaNames() {
      return Set.of("running");
    }

    public CaEntry getCa(String ca) {
      return new CaEntry(new BaseCaInfo("PKCS12", new Permissions(0)), new NameId(null, ca), null);
    }

    public KeyCertBytesPair generateKeyCert(
        String ca, String profile, String subject, Instant from, Instant to) {
      keyGenerations++;
      throw new AssertionError("Remote key generation must not be called");
    }

    public List<CertListInfo> listCertificates(
        String ca, String subject, Instant from, Instant to, CertListOrderBy order,
        int limit) throws CaMgmtException {
      queries++;
      lastSubject = subject;
      lastOrder = order;
      lastLimit = limit;
      if (!ca.equals("running")) {
        throw new CaMgmtException("unknown CA " + ca);
      }
      return List.of();
    }
  }
}
