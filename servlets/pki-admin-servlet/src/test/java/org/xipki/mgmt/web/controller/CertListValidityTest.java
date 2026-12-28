// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.xipki.crypto.core.CertFormat;
import org.xipki.mgmt.web.TestCertificates;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.mgmt.web.ca.CaManagerTestProxy;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.dto.CertDto;
import org.xipki.mgmt.web.dto.CertRequests.CertListQuery;
import org.xipki.mgmt.web.dto.CertRequests.ListOptions;
import org.xipki.mgmt.web.security.AccessControl.CaIdentity;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.CertificateOwnership;
import org.xipki.mgmt.web.service.CaManagementService;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * @author palos.chen@trustasia.com
 */
class CertListValidityTest {

  @Test
  void certificateQueryChecksLimitsAndSortOrder() {
    for (int limit : List.of(0, 1001)) {
      var error = assertThrows(IllegalArgumentException.class,
          () -> query(new ListOptions("notBefore", limit, false, null)));
      assertEquals("Invalid query limit", error.getMessage());
    }
    var invalidOrder = assertThrows(IllegalArgumentException.class,
        () -> query(new ListOptions("", 20, false, null)));
    assertEquals("Invalid query order", invalidOrder.getMessage());
  }

  @Test
  void ownCertificatesUseTheSameValidityWindowAsXiPki() throws Exception {
    Instant from = Instant.parse("2026-10-01T12:00:00Z");
    Instant to = Instant.parse("2026-10-02T12:00:00Z");
    var client =
        new Client(
            Map.of(
                BigInteger.ONE,
                certificate(BigInteger.ONE, from.minusSeconds(2), to.plusSeconds(1)),
                BigInteger.TWO,
                certificate(BigInteger.TWO, from.plusSeconds(1), to.minusSeconds(1)),
                BigInteger.valueOf(3),
                certificate(BigInteger.valueOf(3), from.minusSeconds(1), to.plusSeconds(1)),
                BigInteger.valueOf(4),
                certificate(BigInteger.valueOf(4), from.minusSeconds(2), to)));
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public Page page(CaIdentity ca, String cursor, int limit) {
            return new Page(List.of("1", "2", "3", "4"), null);
          }
        };

    var query = new CertListQuery("running", null, from.toString(), to.toString(),
        new ListOptions("notBefore", 20, true, null));
    var result = new CertController(service, access, ownership)
        .listCerts(response(new HashMap<>()), query);

    assertEquals(List.of("1"),
        result.getData().stream().map(CertDto::getSerialNumber).collect(Collectors.toList()));
  }

  @Test
  void ownCertificateSubjectSearchAcceptsXiPkiWildcard() throws Exception {
    var client =
        new Client(
            Map.of(
                BigInteger.ONE,
                certificate(
                    BigInteger.ONE, Instant.parse("2026-01-01T00:00:00Z"),
                    Instant.parse("2027-01-01T00:00:00Z"), "CN=Alice")));
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public Page page(CaIdentity ca, String cursor, int limit) {
            return new Page(List.of("1"), null);
          }
        };

    var query = new CertListQuery("running", "CN=Al*", null, null,
        new ListOptions("notBefore", 20, true, null));
    var result = new CertController(service, access, ownership)
        .listCerts(response(new HashMap<>()), query);

    assertEquals(List.of("1"),
        result.getData().stream().map(CertDto::getSerialNumber).collect(Collectors.toList()));
  }

  @Test
  void ownCertificateSubjectSearchAllowsOtherRdnsBetweenRequestedRdns() throws Exception {
    var client =
        new Client(
            Map.of(
                BigInteger.ONE,
                certificate(
                    BigInteger.ONE, Instant.parse("2026-01-01T00:00:00Z"),
                    Instant.parse("2027-01-01T00:00:00Z"), "CN=Alice,OU=Engineering,O=Example")));
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public Page page(CaIdentity ca, String cursor, int limit) {
            return new Page(List.of("1"), null);
          }
        };

    var query = new CertListQuery("running", "CN=Alice,O=Example", null, null,
        new ListOptions("notBefore", 20, true, null));
    var result = new CertController(service, access, ownership)
        .listCerts(response(new HashMap<>()), query);

    assertEquals(List.of("1"), result.getData().stream().map(CertDto::getSerialNumber)
        .collect(Collectors.toList()));
  }

  @Test
  void legacyCertificateQueryReturnsAllOwnedMatchesInTheRequestedOrder() throws Exception {
    var from = Instant.parse("2026-01-01T00:00:00Z");
    var to = Instant.parse("2027-01-01T00:00:00Z");
    var three = BigInteger.valueOf(3);
    var client = new Client(Map.of(
        BigInteger.ONE, certificate(BigInteger.ONE, from, to.plusSeconds(1), "CN=C"),
        BigInteger.TWO, certificate(BigInteger.TWO, from.plusSeconds(1), to.plusSeconds(2), "CN=A"),
        three, certificate(three, from.plusSeconds(2), to, "CN=B")));
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public List<String> serials(CaIdentity ca, int limit) {
            return List.of("3", "2", "1");
          }

          @Override
          public Page page(CaIdentity ca, String cursor, int limit) {
            assertEquals(" opaque ", cursor);
            assertEquals(20, limit);
            return new Page(List.of("1"), "second-page");
          }
        };

    var headers = new HashMap<String, String>();
    var controller = new CertController(service, access, ownership);
    var result = controller.listCerts(response(headers),
        query(new ListOptions("notBefore", 20, false, null)));
    assertEquals(
        List.of("1", "2", "3"), result.getData().stream().map(CertDto::getSerialNumber)
            .collect(Collectors.toList()));
    assertNull(headers.get("X-Next-Cursor"));
    controller.listCerts(response(headers),
        query(new ListOptions("notBefore", 20, true, " opaque ")));
    assertEquals("second-page", headers.get("X-Next-Cursor"));

    var orders = Map.of(
        "NOT_BEFORE", List.of("1", "2", "3"), "notBefore-DESC", List.of("3", "2", "1"),
        "notAFTER", List.of("3", "1", "2"), "NOT_AFTER_DESC", List.of("2", "1", "3"),
        "sUbJeCt", List.of("2", "3", "1"), "SUBJECT_DESC", List.of("1", "3", "2"));
    for (var entry : orders.entrySet()) {
      var sorted = controller.listCerts(response(headers),
          query(new ListOptions(entry.getKey(), 20, false, null)));
      assertEquals(entry.getValue(), sorted.getData().stream().map(CertDto::getSerialNumber)
          .collect(Collectors.toList()), entry.getKey());
    }
  }

  @Test
  void legacyCertificateQueryRejectsHistoriesBeyondItsCapBeforeRemoteReads() throws Exception {
    var client = new Client(Map.of());
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public List<String> serials(CaIdentity ca, int limit) {
            return IntStream.rangeClosed(1, 1001).mapToObj(Integer::toHexString)
                    .collect(Collectors.toList());
          }
        };

    var controller = new CertController(service, access, ownership);
    var query = query(new ListOptions("notBefore", 20, false, null));
    var error = assertThrows(ApiException.class,
        () -> controller.listCerts(response(new HashMap<>()), query));

    assertEquals(409, error.status());
    assertEquals(0, client.certReads);
  }

  @Test
  void ownCertificateSearchCanReachPastTheFirstThousandOwnershipRecords() throws Exception {
    var serial = BigInteger.valueOf(1001);
    var client =
        new Client(
            Map.of(
                serial,
                certificate(
                    serial, Instant.parse("2026-01-01T00:00:00Z"),
                    Instant.parse("2027-01-01T00:00:00Z"))));
    var service = new CaManagementService(client.manager());
    var access =
        new AccessControl(service) {
          @Override
          public CaIdentity require(String permission, String ca, String profile) {
            return new CaIdentity(ca, "fingerprint");
          }

          @Override
          public boolean allows(String permission, CaIdentity ca, String profile) {
            return false;
          }
        };
    var ownership =
        new CertificateOwnership(null) {
          @Override
          public Page page(CaIdentity ca, String cursor, int limit) {
            assertEquals(1, limit);
            int start = cursor == null ? 1 : Integer.parseInt(cursor) + 1;
            int end = Math.min(start + 49, 1001);
            var serials = IntStream.rangeClosed(start, end)
                .mapToObj(Integer::toHexString).collect(Collectors.toList());
            return new Page(serials, end < 1001 ? Integer.toString(end) : null);
          }
        };
    var controller = new CertController(service, access, ownership);
    var found = new ArrayList<String>();
    String cursor = null;
    int pages = 0;
    do {
      var headers = new HashMap<String, String>();
      var query = query(new ListOptions("notBefore", 1, true, cursor));
      var result = controller.listCerts(response(headers), query);
      found.addAll(result.getData().stream().map(CertDto::getSerialNumber)
          .collect(Collectors.toList()));
      cursor = headers.get("X-Next-Cursor");
      pages++;
    } while (cursor != null);

    assertEquals(21, pages);
    assertEquals(List.of(serial.toString(16)), found);
  }

  private static CertListQuery query(ListOptions options) {
    return new CertListQuery("running", null, null, null, options);
  }

  private static HttpServletResponse response(Map<String, String> headers) {
    return (HttpServletResponse)
        Proxy.newProxyInstance(
            CertListValidityTest.class.getClassLoader(), new Class<?>[] {HttpServletResponse.class},
            (proxy, method, args) -> {
              if (method.getName().equals("setHeader")) {
                headers.put((String) args[0], (String) args[1]);
              }
              return null;
            });
  }

  private static CertWithRevocationInfo certificate(BigInteger serial, Instant from, Instant to)
      throws Exception {
    return certificate(serial, from, to, "CN=Test");
  }

  private static CertWithRevocationInfo certificate(
      BigInteger serial, Instant from, Instant to, String subject) throws Exception {
    var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    var cert =
        TestCertificates.issue(
            keys.getPublic(), keys.getPrivate(), subject, subject, serial, from, to, List.of());
    var info = new CertWithRevocationInfo();
    info.setCert(new CertWithDbId(cert));
    info.setCertprofile("test");
    return info;
  }

  private static class Client {
    private final Map<BigInteger, CertWithRevocationInfo> certs;
    int certReads;

    Client(Map<BigInteger, CertWithRevocationInfo> certs) {
      this.certs = certs;
    }

    CaManager manager() {
      return CaManagerTestProxy.create(
          (method, arguments) -> {
              switch (method.getName()) {
                case "getSuccessfulCaNames":
                  return getSuccessfulCaNames();
                case "getCertFormat":
                  return CertFormat.X509;
                case "getCert":
                  return getCert((String) arguments[0], (BigInteger) arguments[1]);
                default:
                  throw new UnsupportedOperationException(method.getName());
              }
          });
    }

    public Set<String> getSuccessfulCaNames() {
      return Set.of("running");
    }

    public CertWithRevocationInfo getCert(String ca, BigInteger serial) {
      certReads++;
      return certs.get(serial);
    }
  }
}
