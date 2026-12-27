// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkcs11.xihsm.objects;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.pkcs11.wrapper.PKCS11T;
import org.xipki.pkcs11.xihsm.LoginState;
import org.xipki.pkcs11.xihsm.XiHsmVendor;
import org.xipki.pkcs11.xihsm.attr.XiAttribute;
import org.xipki.pkcs11.xihsm.attr.XiTemplate;
import org.xipki.pkcs11.xihsm.util.HsmException;
import org.xipki.pkcs11.xihsm.util.ObjectInitMethod;
import org.xipki.pkcs11.xihsm.util.Origin;

import java.math.BigInteger;

/**
 * Only the SO may change CKA_TRUSTED of a public or secret key, the user may change the other
 * attributes.
 *
 * @author Lijun Liao (xipki)
 */
public class KeyTrustedTest {

  @Test
  public void updateKey() throws Exception {
    LoginState user = login(PKCS11T.CKU_USER);
    LoginState so = login(PKCS11T.CKU_SO);
    for (boolean secret : new boolean[] {false, true}) {
      XiKey key = newKey(secret, null, ObjectInitMethod.RESTORE, true);

      // other attributes
      update(key, user, label("new"));
      assertKey(key, "new", true);

      // rejected: no attribute is changed
      Assert.assertThrows(HsmException.class,
          () -> update(key, user, label("rejected"), trusted(false)));
      assertKey(key, "new", true);

      update(key, so, trusted(false));
      assertKey(key, "new", false);
      Assert.assertThrows(HsmException.class, () -> update(key, user, trusted(true)));
      assertKey(key, "new", false);
      update(key, so, trusted(true));
      assertKey(key, "new", true);
    }
  }

  @Test
  public void createKey() throws Exception {
    LoginState user = login(PKCS11T.CKU_USER);
    LoginState so = login(PKCS11T.CKU_SO);
    for (boolean secret : new boolean[] {false, true}) {
      Assert.assertThrows(HsmException.class,
          () -> newKey(secret, user, ObjectInitMethod.NEW, true));
      assertKey(newKey(secret, user, ObjectInitMethod.NEW, false), "old", false);
      assertKey(newKey(secret, so, ObjectInitMethod.NEW, true), "old", true);
    }
  }

  private static XiAttribute label(String label) {
    return XiAttribute.ofChars(PKCS11T.CKA_LABEL, label);
  }

  private static XiAttribute trusted(boolean trusted) {
    return XiAttribute.ofBool(PKCS11T.CKA_TRUSTED, trusted);
  }

  private static void assertKey(XiKey key, String label, boolean trusted) throws Exception {
    XiTemplate attrs = key.getAllAttributes();
    Assert.assertEquals(label, attrs.removeChars(PKCS11T.CKA_LABEL));
    Assert.assertEquals(trusted, attrs.removeBool(PKCS11T.CKA_TRUSTED));
  }

  private static XiKey newKey(boolean secret, LoginState loginState,
                              ObjectInitMethod initMethod, boolean trusted) throws Exception {
    XiHsmVendor vendor = XiHsmVendor.getInstance("xihsm");
    XiTemplate attrs = new XiTemplate(label("old"), trusted(trusted));
    if (secret) {
      attrs.add(XiAttribute.ofByteArray(PKCS11T.CKA_VALUE, new byte[32]));
      return XiSecretKey.newInstance(vendor, PKCS11T.CKU_USER, Origin.CREATE_OBJECT, loginState,
          initMethod, 1, true, attrs, PKCS11T.CKK_AES, null);
    }

    attrs.add(XiAttribute.ofByteArray(PKCS11T.CKA_MODULUS, BigInteger.ONE.shiftLeft(2047)));
    attrs.add(XiAttribute.ofByteArray(PKCS11T.CKA_PUBLIC_EXPONENT, BigInteger.valueOf(65537)));
    return XiRSAPublicKey.newInstance(vendor, PKCS11T.CKU_USER, Origin.CREATE_OBJECT, loginState,
        initMethod, 1, true, attrs, null);
  }

  private static LoginState login(long userType) throws Exception {
    LoginState state = new LoginState((type, pin) -> { });
    state.login(userType, new byte[0]);
    return state;
  }

  private static void update(XiKey key, LoginState loginState, XiAttribute... attrs)
      throws HsmException {
    key.updateAttributes(loginState, ObjectInitMethod.UPDATE, new XiTemplate(attrs));
  }

}
