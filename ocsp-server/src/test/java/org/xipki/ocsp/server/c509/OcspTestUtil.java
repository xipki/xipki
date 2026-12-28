// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.c509;

import org.junit.Assert;
import org.xipki.c509.ocsp.C509BasicOCSPResponse;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.c509.ocsp.C509OCSPRequestBuilder;
import org.xipki.c509.ocsp.C509OCSPResponse;
import org.xipki.c509.ocsp.C509PerIssuerOCSPResponse;
import org.xipki.c509.ocsp.C509SimpleOCSPResponse;
import org.xipki.c509.ocsp.C509SingleCertResponse;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Helpers of the OCSP server tests: configuration of a responder with one store, requests and
 * the status in the responses.
 *
 * @author Lijun Liao (xipki)
 */
public final class OcspTestUtil {

  private OcspTestUtil() {
  }

  /** The status of the certificate in the response of the responder. */
  public static C509CertStatus status(OcspServer server, Responder responder, C509Cert issuer,
                               BigInteger serial) throws Exception {
    return status(server, responder, CertVariant.ofC509(issuer), serial);
  }

  /** The status of the X.509 or C509 certificate in the response of the responder. */
  public static C509CertStatus status(OcspServer server, Responder responder, CertVariant issuer,
                               BigInteger serial) throws Exception {
    Map<BigInteger, C509CertStatus> statuses = statuses(C509OCSPResponse.parse(
        server.answer(OcspType.C509, responder, request(issuer, serial, null), false).response()));
    Assert.assertEquals(1, statuses.size());
    C509CertStatus status = statuses.get(serial);
    Assert.assertNotNull("status of " + serial, status);
    return status;
  }

  /** The statuses of a successful response, by serial number. */
  static Map<BigInteger, C509CertStatus> statuses(C509OCSPResponse resp) {
    Map<BigInteger, C509CertStatus> statuses = new LinkedHashMap<>();
    if (resp.kind() == C509OCSPResponse.Kind.SIMPLE) {
      C509SingleCertResponse answer = ((C509SimpleOCSPResponse) resp).answer();
      statuses.put(answer.serialNumber(), answer.status());
    } else {
      Assert.assertEquals(C509OCSPResponse.Kind.BASIC, resp.kind());
      for (C509PerIssuerOCSPResponse perIssuer : ((C509BasicOCSPResponse) resp).responses()) {
        for (C509SingleCertResponse answer : perIssuer.answers()) {
          statuses.put(answer.serialNumber(), answer.status());
        }
      }
    }
    return statuses;
  }

  /** Unsigned request for one certificate, with the given nonce or without nonce. */
  public static byte[] request(C509Cert issuer, BigInteger serial, byte[] nonce) throws Exception {
    return request(CertVariant.ofC509(issuer), serial, nonce);
  }

  /** Unsigned request for one X.509 or C509 certificate. */
  public static byte[] request(CertVariant issuer, BigInteger serial, byte[] nonce)
      throws Exception {
    C509OCSPRequestBuilder builder = new C509OCSPRequestBuilder(
        HashAlgo.SHA256.c509AlgId(), 16, nonce);
    builder.forIssuer(issuer.getEncoded(), null).query(serial);
    return builder.buildUnsigned().getEncoded();
  }

  /**
   * Writes the configuration of the OCSP server with the responder {@code responder1} and one
   * store.
   *
   * @param dir the directory of the file.
   * @param dbConf the configuration file of the database of the store.
   * @param source the JSON of the source of the store, e.g.
   *        {@code {"datasource": "ocspdb", "type": "xipki-db", "conf": {}}}.
   * @param unknownCertBehaviour the status of certificates unknown to the store
   *        ({@code notIssued}, {@code good}, ...).
   * @param extra additional members of the top-level JSON object, with leading comma, or "".
   */
  public static Path writeResponderConf(Path dir, Path dbConf, String source,
                                 String unknownCertBehaviour, String extra) throws Exception {
    byte[] signerKeystore = KeyUtil.generateC509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters("CHANGEIT".toCharArray())).keystore();
    return writeResponderConf(dir, dbConf, source, unknownCertBehaviour, extra,
        "\"type\": \"pkcs12\",\n"
        + "    \"key\": \"password=CHANGEIT,keystore=base64:"
        + Base64.encodeToString(signerKeystore) + "\"");
  }

  /**
   * As {@link #writeResponderConf(Path, Path, String, String, String)}, with the given members of
   * the signer {@code signer1}, e.g.
   * {@code "type": "pkcs11", "key": "module=default,slot=0,key-label=k1", "cert": {...}}.
   */
  public static Path writeResponderConf(Path dir, Path dbConf, String source,
                                        String unknownCertBehaviour, String extra,
                                        String signerMembers) throws Exception {
    String dbConfPath = dbConf.toAbsolutePath().toString().replace("\\", "/");
    String conf = "{\n"
        + "  \"master\": true,\n"
        + "  \"unknownIssuerBehaviour\": \"malformedRequest\",\n"
        + "  \"datasources\": [{\"name\": \"ocspdb\","
        + " \"conf\": {\"file\": \"" + dbConfPath + "\"}}],\n"
        + "  \"requestOptions\": [{\n"
        + "    \"name\": \"request1\",\n"
        + "    \"hashAlgorithms\": [\"SHA1\", \"SHA256\"],\n"
        + "    \"maxRequestListCount\": 10,\n"
        + "    \"maxRequestSize\": 4096,\n"
        + "    \"nonce\": {\"maxLen\": 32, \"minLen\": 4, \"occurrence\": \"optional\"},\n"
        + "    \"signatureRequired\": false,\n"
        + "    \"supportsHttpGet\": true,\n"
        + "    \"validateSignature\": false\n"
        + "  }],\n"
        + "  \"responders\": [{\n"
        + "    \"name\": \"responder1\",\n"
        + "    \"inheritCaRevocation\": true,\n"
        + "    \"mode\": \"RFC2560\",\n"
        + "    \"request\": \"request1\",\n"
        + "    \"response\": \"response1\",\n"
        + "    \"servletPaths\": [\"/\"],\n"
        + "    \"signer\": \"signer1\",\n"
        + "    \"stores\": [\"store1\"]\n"
        + "  }],\n"
        + "  \"responseOptions\": [{\"name\": \"response1\", \"embedCertsMode\": \"CERT\",\n"
        + "    \"includeRevReason\": true}],\n"
        + "  \"signers\": [{\n"
        + "    \"name\": \"signer1\",\n"
        + "    " + signerMembers + "\n"
        + "  }],\n"
        + "  \"stores\": [{\n"
        + "    \"name\": \"store1\",\n"
        + "    \"ignoreExpiredCert\": true,\n"
        + "    \"ignoreNotYetValidCert\": true,\n"
        + "    \"minNextUpdatePeriod\": \"1d\",\n"
        + "    \"unknownCertBehaviour\": \"" + unknownCertBehaviour + "\",\n"
        + "    \"updateInterval\": \"10m\",\n"
        + "    \"source\": " + source + "\n"
        + "  }]" + extra + "\n"
        + "}\n";
    Path file = Files.createTempFile(dir, "ocsp-responder", ".json");
    Files.writeString(file, conf);
    return file;
  }

  /** Opens the database with the given configuration file. */
  static DataSourceWrapper datasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(conf)) {
      props.load(in);
    }
    return new DataSourceFactory().createDataSource("ocsp-test", props);
  }

}
