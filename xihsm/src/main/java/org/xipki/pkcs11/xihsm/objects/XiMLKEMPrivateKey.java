// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkcs11.xihsm.objects;

import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.xipki.pkcs11.wrapper.PKCS11T;
import org.xipki.pkcs11.xihsm.LoginState;
import org.xipki.pkcs11.xihsm.XiHsmVendor;
import org.xipki.pkcs11.xihsm.attr.XiAttribute;
import org.xipki.pkcs11.xihsm.attr.XiTemplate;
import org.xipki.pkcs11.xihsm.attr.XiTemplateChecker;
import org.xipki.pkcs11.xihsm.crypt.XiMechanism;
import org.xipki.pkcs11.xihsm.util.HsmException;
import org.xipki.pkcs11.xihsm.util.ObjectInitMethod;
import org.xipki.pkcs11.xihsm.util.Origin;
import org.xipki.pkcs11.xihsm.util.XiConstants;
import org.xipki.security.KeySpec;
import org.xipki.security.util.KeyUtil;
import org.xipki.util.codec.Args;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

/**
 * Xi MLKEMPrivate Key.
 *
 * @author Lijun Liao (xipki)
 */
public class XiMLKEMPrivateKey extends XiPrivateKey {

  private final XiConstants.P11MlkemVariant variant;

  private static final int SEED_SIZE = 64;

  /**
   * The seed d || z (64 bytes) of ML-KEM.KeyGen (PKCS#11 v3.2, CKA_SEED), may be null.
   */
  private final byte[] seed;

  private final byte[] sk;

  public XiMLKEMPrivateKey(
      XiHsmVendor vendor, long cku, Origin newObjectMethod, long handle, boolean inToken,
      Long keyGenMechanism, XiConstants.P11MlkemVariant variant, byte[] sk) {
    super(vendor, cku, newObjectMethod, handle, inToken, PKCS11T.CKK_ML_KEM, keyGenMechanism);
    this.variant = Args.notNull(variant, "variant");
    this.seed = null;
    this.sk = Args.notNull(sk, "sk");
  }

  /**
   * Constructor.
   * @param seed the seed d || z (64 bytes), may be null.
   * @param sk the decapsulation key dk of FIPS 203, may be null. Computed from the seed if null.
   * @throws HsmException if both seed and sk are null, or they do not match.
   */
  public XiMLKEMPrivateKey(
      XiHsmVendor vendor, long cku, Origin newObjectMethod, long handle, boolean inToken,
      Long keyGenMechanism, XiConstants.P11MlkemVariant variant, byte[] seed, byte[] sk)
      throws HsmException {
    super(vendor, cku, newObjectMethod, handle, inToken, PKCS11T.CKK_ML_KEM, keyGenMechanism);
    this.variant = Args.notNull(variant, "variant");

    if (seed != null) {
      if (seed.length != SEED_SIZE) {
        throw new HsmException(PKCS11T.CKR_ATTRIBUTE_VALUE_INVALID,
            "invalid length of CKA_SEED: " + seed.length);
      }

      byte[] expanded = expandSeed(variant, seed);
      if (sk == null) {
        sk = expanded;
      } else if (!Arrays.equals(expanded, sk)) {
        throw new HsmException(PKCS11T.CKR_TEMPLATE_INCONSISTENT,
            "CKA_SEED and CKA_VALUE do not match");
      }
    } else if (sk == null) {
      throw new HsmException(PKCS11T.CKR_TEMPLATE_INCOMPLETE,
          "at least one of CKA_SEED and CKA_VALUE must be present");
    }

    this.seed = seed;
    this.sk = sk;
  }

  private static byte[] expandSeed(XiConstants.P11MlkemVariant variant, byte[] seed) {
    MLKEMParameters params = variant == XiConstants.P11MlkemVariant.MLKEM512
        ? MLKEMParameters.ml_kem_512
        : variant == XiConstants.P11MlkemVariant.MLKEM768
        ? MLKEMParameters.ml_kem_768 : MLKEMParameters.ml_kem_1024;
    return new MLKEMPrivateKeyParameters(params, seed).getEncoded();
  }

  @Override
  public byte[] getEncoded() throws HsmException {
    try {
      return KeyUtil.buildPrivateKeyInfo(this.variant.getOid(), sk).getEncoded();
    } catch (IOException ex) {
      throw new HsmException(PKCS11T.CKR_GENERAL_ERROR, "error encoding " + getClass().getName(),
          ex);
    }
  }

  @Override
  protected void assertAttributesSettable(XiTemplate attrs) throws HsmException {
    XiTemplateChecker.assertMlkemPrivateKeyAttributesSettable(attrs);
  }

  @Override
  protected void doGetAttributes(List<XiAttribute> res, long[] types, boolean withAll)
      throws HsmException {
    super.doGetAttributes(res, types, withAll);
    addAttr(res, types, PKCS11T.CKA_PARAMETER_SET, variant.getCode());

    if (withAll || !isSensitive()) {
      addAttr(res, types, PKCS11T.CKA_SEED, seed);
      addAttr(res, types, PKCS11T.CKA_VALUE, sk);
    }
  }

  @Override
  public byte[] decapsulateKey(XiMechanism mechanism, byte[] encapsulatedKey)
      throws HsmException {
    KeySpec keySpec =
          variant == XiConstants.P11MlkemVariant.MLKEM512 ? KeySpec.MLKEM512
        : variant == XiConstants.P11MlkemVariant.MLKEM768 ? KeySpec.MLKEM768
        : KeySpec.MLKEM1024;
    return KeyUtil.decapsulateKey(keySpec, sk, encapsulatedKey);
  }

  public static XiMLKEMPrivateKey newInstance(
      XiHsmVendor vendor, long cku, Origin newObjectMethod, LoginState loginState,
      ObjectInitMethod initMethod, long handle, boolean inToken, XiTemplate attrs,
      Long keyGenMechanism) throws HsmException {
    long variantCode = attrs.removeNonNullLong(PKCS11T.CKA_PARAMETER_SET);
    XiConstants.P11MlkemVariant variant = XiConstants.P11MlkemVariant.ofCode(variantCode);
    // PKCS#11 v3.2: at least one of CKA_SEED and CKA_VALUE is present.
    byte[] seed = attrs.removeByteArray(PKCS11T.CKA_SEED);
    byte[] value = attrs.removeByteArray(PKCS11T.CKA_VALUE);

    XiMLKEMPrivateKey ret = new XiMLKEMPrivateKey(vendor, cku,
        newObjectMethod, handle, inToken, keyGenMechanism, variant, seed, value);
    ret.updateAttributes(loginState, initMethod, attrs);
    return ret;
  }

}
