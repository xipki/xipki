// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.c509.ocsp.C509OCSPRequest;
import org.xipki.c509.ocsp.C509OCSPRequestBuilder;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509SimpleOCSPResponse;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.util.C509Util;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.misc.NameId;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The response cache of the OCSP server ({@code ResponseCacher}) with the store type
 * {@code xipki-db}, filled by the OCSP publisher of the CA.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspResponseCacheH2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  private static OcspServer server;

  private static Responder responder;

  private static C509Cert caCert;

  private static Path cacheDbConf;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv(
        new CaH2TestEnv.Options().certFormat(CertFormat.C509).extraDatabases("ocsp"));
    caManager = env.caManager();
    caCert = env.c509CaCert();
    caManager.addPublisher(new PublisherEntry(new NameId(null, "ocsp-publisher"), "ocsp",
        "datasource=ocsp,publish.goodcerts=true"));
    caManager.addPublisherToCa("ocsp-publisher", CA);

    cacheDbConf = env.newDatabase("ocsp-cache", "ocsp-cache-init.h2.sql");
    String cacheConf = cacheDbConf.toAbsolutePath().toString().replace("\\", "/");
    server = new OcspServer(env.workDir().toString());
    server.setSecurityFactory(env.securities().securityFactory());
    server.setConfFile(OcspTestUtil.writeResponderConf(env.workDir(), env.ocspDbConf(),
        "{\"datasource\": \"ocspdb\", \"type\": \"xipki-db\", \"conf\": {}}", "notIssued",
        ",\n  \"responseCache\": {\"validity\": \"1d\", \"datasource\": {\"name\": \"cache\","
            + " \"conf\": {\"file\": \"" + cacheConf + "\"}}}").toString());
    server.init(true);
    responder = server.getResponder("responder1");
    Assert.assertNotNull("responder1", responder);
  }

  @AfterClass
  public static void shutdown() {
    if (server != null) {
      server.close();
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void responseIsCachedAndReused() throws Exception {
    BigInteger serial = issue("cache1.example.org");
    int before = cacheEntries();
    byte[] request = OcspTestUtil.request(caCert, serial, null);

    byte[] first = answer(request);
    Assert.assertEquals("one more cache entry", before + 1, cacheEntries());

    // the same response, from the cache (also the same producedAt and signature)
    Assert.assertArrayEquals(first, answer(request));
    Assert.assertEquals(before + 1, cacheEntries());
  }

  /** The cached response has the hash algorithm of the request. */
  @Test
  public void hashAlgorithm() throws Exception {
    BigInteger serial = issue("cache-hash.example.org");
    assertOwnResponses(
        request(HashAlgo.SHA256, 16, false, serial), request(HashAlgo.SHA1, 16, false, serial));
  }

  /** The cached response has the issuer hash of the request, which may be truncated. */
  @Test
  public void issuerHashLength() throws Exception {
    BigInteger serial = issue("cache-hash-length.example.org");
    assertOwnResponses(
        request(HashAlgo.SHA256, 16, false, serial), request(HashAlgo.SHA256, 20, false, serial));
  }

  /** A simple request gets a simple response, a basic request a basic response. */
  @Test
  public void responseKind() throws Exception {
    BigInteger serial = issue("cache-kind.example.org");
    assertOwnResponses(
        request(HashAlgo.SHA256, 16, true, serial), request(HashAlgo.SHA256, 16, false, serial));
  }

  /** Each request gets a response of its own, also from the cache. */
  private static void assertOwnResponses(C509OCSPRequest... requests) throws Exception {
    int before = cacheEntries();
    byte[][] responses = new byte[requests.length][];
    for (int round = 0; round < 2; round++) {
      for (int i = 0; i < requests.length; i++) {
        byte[] encoded = answer(requests[i].getEncoded());
        if (round == 0) {
          responses[i] = encoded;
        } else {
          Assert.assertArrayEquals("from the cache", responses[i], encoded);
        }

        C509OCSPRequest req = requests[i];
        C509OCSPResponse resp = C509OCSPResponse.parse(encoded);
        boolean simple = req.kind() == C509OCSPRequest.Kind.SIMPLE;
        Assert.assertEquals(
            simple ? C509OCSPResponse.Kind.SIMPLE : C509OCSPResponse.Kind.BASIC, resp.kind());
        C509HashedId respIssuerHash;
        int respHashAlgorithm;
        if (simple) {
          respIssuerHash = ((C509SimpleOCSPResponse) resp).issuerHash();
          respHashAlgorithm = ((C509SimpleOCSPResponse) resp).hashAlgorithm();
        } else {
          respIssuerHash =
              ((C509BasicOCSPResponse) resp).responses().get(0).issuerHash();
          respHashAlgorithm = ((C509BasicOCSPResponse) resp).hashAlgorithm();
        }
        Assert.assertEquals(req.hashAlgorithm(), respHashAlgorithm);
        Assert.assertEquals(
            req.getRequestedCerts().keySet().iterator().next(), respIssuerHash);
      }
    }
    Assert.assertEquals(before + requests.length, cacheEntries());
  }

  private static C509OCSPRequest request(
      HashAlgo hashAlgo, int hashLength, boolean simple, BigInteger serial) throws Exception {
    C509OCSPRequestBuilder builder = new C509OCSPRequestBuilder(
        hashAlgo.c509AlgId(), hashLength, null);
    byte[] issuer = caCert.getEncoded();
    if (simple) {
      return builder.buildSimple(issuer, serial, null);
    }
    builder.forIssuer(issuer, null).query(serial);
    return builder.buildUnsigned();
  }

  @Test
  public void responseWithNonceIsNotCached() throws Exception {
    BigInteger serial = issue("cache-nonce.example.org");
    int before = cacheEntries();
    answer(OcspTestUtil.request(caCert, serial, new byte[]{1, 2, 3, 4, 5, 6, 7, 8}));
    Assert.assertEquals("no cache entry for a request with nonce", before, cacheEntries());
  }

  private static byte[] answer(byte[] request) throws Exception {
    return server.answer(OcspType.C509, responder, request, false).response();
  }

  private static BigInteger issue(String commonName) throws Exception {
    return C509Util.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert()).serialNumber();
  }

  private static int cacheEntries() throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(cacheDbConf)) {
      props.load(in);
    }
    try (DataSourceWrapper datasource = new DataSourceFactory().createDataSource("cache-test",
        props)) {
      return datasource.getCount(null, "OCSP");
    }
  }

}
