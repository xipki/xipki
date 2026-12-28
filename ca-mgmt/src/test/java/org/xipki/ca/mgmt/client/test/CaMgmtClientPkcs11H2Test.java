// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.client.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.mgmt.client.CaMgmtClient;
import org.xipki.ca.server.servlet.CaMgmtTestServer;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkcs11.wrapper.spec.PKCS11KeyPairSpec;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs11.P11Module;
import org.xipki.pkix.pkcs11.P11Slot;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;

import java.io.ByteArrayInputStream;
import java.io.InputStream;

/**
 * PKCS#11 token information via the management client ({@code getTokenInfoP11}), on the
 * in-memory HSM xihsm.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CaMgmtClientPkcs11H2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String MODULE = CaH2TestEnv.P11_MODULE;

  private static CaH2TestEnv env;

  private static CaMgmtTestServer httpServer;

  private static CaMgmtClient client;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(certFormat).pkcs11(true));
    CertVariant mgmtCert = newCert();
    httpServer = new CaMgmtTestServer(env.caManager(), mgmtCert, mgmtCert);
    client = new CaMgmtClient();
    client.init(null, httpServer.url());

    P11Module module = env.securities().p11CryptServiceFactory().getP11Module(MODULE);
    P11Slot slot = module.getSlot(module.getSlotIdForIndex(0));
    slot.generateKeyPair(KeySpec.P256,
        new PKCS11KeyPairSpec().token(true).label("client-info-key").signVerify(true));
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (httpServer != null) {
      httpServer.close();
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void tokenInfo() throws Exception {
    String modules = client.getTokenInfoP11(MODULE, null, false);
    Assert.assertTrue(modules, modules.contains("module: " + MODULE));

    String details = client.getTokenInfoP11(MODULE, 0, true);
    Assert.assertTrue(details, details.contains("client-info-key"));

    Assert.assertThrows(CaMgmtException.class,
        () -> client.getTokenInfoP11("unknown-module", null, false));
  }

  private static CertVariant newCert() throws Exception {
    char[] password = "CHANGEIT".toCharArray();
    byte[] keystore = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(password)).keystore();
    try (InputStream in = new ByteArrayInputStream(keystore)) {
      return KeypairWithCert.fromPKCS12Keystore(in, password, null, password,
              (CertVariant) null).certChain()[0];
    }
  }

}
