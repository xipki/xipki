// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.est;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.ca.gateway.PopControl;
import org.xipki.ca.sdk.EnrollCertsRequest;
import org.xipki.ca.sdk.EnrollOrPollCertsResponse;
import org.xipki.ca.sdk.SdkClient;
import org.xipki.security.Securities;
import org.xipki.security.auth.Requestor;
import org.xipki.security.auth.RequestorAuthenticator;
import org.xipki.util.codec.Base64;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.http.HttpResponse;
import org.xipki.util.extra.http.XiHttpRequest;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

/**
 * The multipart response of the command serverkeygen of the {@link EstResponder}, without a CA.
 *
 * @author Lijun Liao (xipki)
 */
public class EstServerKeygenTest {

  @Test
  public void boundary() throws Exception {
    if (Security.getProvider("BC") == null) {
      Security.addProvider(new BouncyCastleProvider());
    }

    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair keyPair = kpGen.generateKeyPair();
    ContentSigner signer =
        new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
    X500Name name = new X500Name("CN=est.example.org");
    Instant now = Instant.now();
    byte[] cert = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(now),
        Date.from(now.plus(1, ChronoUnit.DAYS)), name, keyPair.getPublic())
        .build(signer).getEncoded();
    byte[] csr = new JcaPKCS10CertificationRequestBuilder(name, keyPair.getPublic())
        .build(signer).getEncoded();

    SdkClient sdk = new SdkClient("https://localhost/ca/", null, null) {
      @Override
      public EnrollOrPollCertsResponse enrollCerts(String ca, EnrollCertsRequest req) {
        EnrollOrPollCertsResponse resp = new EnrollOrPollCertsResponse();
        resp.setEntries(new EnrollOrPollCertsResponse.Entry[] {
            new EnrollOrPollCertsResponse.Entry(BigInteger.ONE, null, cert,
                keyPair.getPrivate().getEncoded())});
        return resp;
      }
    };

    try (Securities securities = new Securities()) {
      securities.init();
      EstResponder responder = new EstResponder(sdk, securities.securityFactory(),
          authenticator(), new PopControl(new GatewayConf.PopControlConf(null, null, null)),
          new GatewayConf.CaProfilesControl(
              List.of(new GatewayConf.CaProfileConf("default", "myca", "tls"))), null);

      // the boundary is random: several responses
      for (int i = 0; i < 20; i++) {
        HttpResponse resp =
            responder.service("/serverkeygen", csr, request(), new AuditEvent("test"));
        Assert.assertEquals(200, resp.statusCode());
        String contentType = resp.contentType();
        Assert.assertTrue(contentType, contentType.startsWith("multipart/mixed"));

        // not quoted: only the characters of a token (RFC 9110, Section 5.6.2)
        String boundary = contentType.substring(
            contentType.indexOf("boundary=") + "boundary=".length());
        Assert.assertTrue(boundary, boundary.matches("[A-Za-z0-9_-]+"));
        String body = new String(resp.body(), StandardCharsets.US_ASCII);
        Assert.assertTrue(body.contains("--" + boundary + "\r\n"));
      }
    }
  }

  /** Any user with any password is permitted. */
  private static RequestorAuthenticator authenticator() {
    Requestor.PasswordRequestor requestor = proxy(Requestor.PasswordRequestor.class, "user1");
    return (RequestorAuthenticator) Proxy.newProxyInstance(
        EstServerKeygenTest.class.getClassLoader(), new Class<?>[] {RequestorAuthenticator.class},
        (proxy, method, args) ->
            method.getName().equals("getPasswordRequestorByUser") ? requestor : null);
  }

  private static XiHttpRequest request() {
    String auth = "Basic "
        + Base64.encodeToString("user1:password1".getBytes(StandardCharsets.UTF_8));
    return (XiHttpRequest) Proxy.newProxyInstance(
        EstServerKeygenTest.class.getClassLoader(), new Class<?>[] {XiHttpRequest.class},
        (proxy, method, args) -> {
          if (!method.getName().equals("getHeader")) {
            return null;
          }
          return "Authorization".equals(args[0]) ? auth
              : "Content-Type".equals(args[0]) ? "application/pkcs10" : null;
        });
  }

  /** Returns true for all methods of type boolean, and the text for all others. */
  private static <T> T proxy(Class<T> clazz, String text) {
    return clazz.cast(Proxy.newProxyInstance(
        EstServerKeygenTest.class.getClassLoader(), new Class<?>[] {clazz},
        (proxy, method, args) -> method.getReturnType() == boolean.class ? (Object) true : text));
  }

}
