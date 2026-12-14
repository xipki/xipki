// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkcs11.xihsm.objects;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.xipki.pkcs11.wrapper.PKCS11T;
import org.xipki.pkcs11.wrapper.params.CkParams;
import org.xipki.pkcs11.wrapper.params.NullParams;
import org.xipki.pkcs11.wrapper.params.SIGN_ADDITIONAL_CONTEXT;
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
import org.xipki.security.util.KeyUtil;
import org.xipki.util.codec.Args;

import java.io.IOException;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;
import java.util.List;

/**
 * Xi MLDSAPrivate Key.
 *
 * @author Lijun Liao (xipki)
 */
public class XiMLDSAPrivateKey extends XiPrivateKey {

  private final XiConstants.P11MldsaVariant variant;

  private static final int SEED_SIZE = 32;

  /**
   * The seed xi (32 bytes) of ML-DSA.KeyGen (PKCS#11 v3.2, CKA_SEED), may be null.
   */
  private final byte[] seed;

  private final byte[] sk;

  private final java.security.PrivateKey jceKey;

  public XiMLDSAPrivateKey(
      XiHsmVendor vendor, long cku, Origin newObjectMethod,
      long handle, boolean inToken, Long keyGenMechanism,
      XiConstants.P11MldsaVariant variant, byte[] sk) throws HsmException {
    this(vendor, cku, newObjectMethod, handle, inToken, keyGenMechanism, variant, null, sk);
  }

  /**
   * Constructor.
   * @param seed the seed xi (32 bytes), may be null.
   * @param sk the private key sk of FIPS 204, may be null. Computed from the seed if null.
   * @throws HsmException if both seed and sk are null, or they do not match.
   */
  public XiMLDSAPrivateKey(
      XiHsmVendor vendor, long cku, Origin newObjectMethod,
      long handle, boolean inToken, Long keyGenMechanism,
      XiConstants.P11MldsaVariant variant, byte[] seed, byte[] sk) throws HsmException {
    super(vendor, cku, newObjectMethod, handle, inToken, PKCS11T.CKK_ML_DSA, keyGenMechanism);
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

    try {
      this.jceKey = KeyUtil.getPrivateKey(KeyUtil.buildPrivateKeyInfo(this.variant.getOid(), sk));
    } catch (Exception e) {
      throw new HsmException(PKCS11T.CKR_GENERAL_ERROR, "error building JCE ML-DSA private key");
    }
  }

  private static byte[] expandSeed(XiConstants.P11MldsaVariant variant, byte[] seed) {
    MLDSAParameters params = variant == XiConstants.P11MldsaVariant.MLDSA44
        ? MLDSAParameters.ml_dsa_44
        : variant == XiConstants.P11MldsaVariant.MLDSA65
        ? MLDSAParameters.ml_dsa_65 : MLDSAParameters.ml_dsa_87;
    return new MLDSAPrivateKeyParameters(params, seed).getEncoded();
  }

  @Override
  public byte[] getEncoded() throws HsmException {
    try {
      return KeyUtil.buildPrivateKeyInfo(this.variant.getOid(), sk).getEncoded();
    } catch (IOException ex) {
      throw new HsmException(PKCS11T.CKR_GENERAL_ERROR,
          "error encoding " + getClass().getName(), ex);
    }
  }

  @Override
  protected void assertAttributesSettable(XiTemplate attrs) throws HsmException {
    XiTemplateChecker.assertMldsaPrivateKeyAttributesSettable(attrs);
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
  public byte[] sign(XiMechanism mechanism, byte[] data, SecureRandom random)
      throws HsmException {
    if (!isSign()) {
      throw new HsmException(PKCS11T.CKR_KEY_FUNCTION_NOT_PERMITTED, "CKA_SIGN != TRUE");
    }

    long ckm = mechanism.getCkm();
    if (ckm != PKCS11T.CKM_ML_DSA) {
      throw new HsmException(PKCS11T.CKR_MECHANISM_INVALID,
          "Invalid mechanism " + PKCS11T.ckmCodeToName(ckm));
    }

    byte[] context = null;
    CkParams params = mechanism.getParameter();
    if (params != null && !params.equals(NullParams.INSTANCE)) {
      if (!(params instanceof SIGN_ADDITIONAL_CONTEXT)) {
        throw new HsmException(PKCS11T.CKR_MECHANISM_PARAM_INVALID,
            "Mechanism.parameters is not a CK_SIGN_ADDITIONAL_CONTEXT");
      }

      SIGN_ADDITIONAL_CONTEXT sac = (SIGN_ADDITIONAL_CONTEXT) params;
      context = sac.context();
    }

    try {
      String algo = "ML-DSA";
      Signature sig = Signature.getInstance(algo, KeyUtil.providerName(algo));
      sig.initSign(jceKey);
      if (context != null) {
        KeyUtil.setContext(sig, context);
      }
      sig.update(data);
      try {
        return sig.sign();
      } catch (Exception e) {
        throw new HsmException(PKCS11T.CKR_GENERAL_ERROR, "error sign()", e);
      }
    } catch (Exception e) {
      throw new HsmException(PKCS11T.CKR_GENERAL_ERROR, "error initializing Signature instance");
    }
  }

  public static XiMLDSAPrivateKey newInstance(
      XiHsmVendor vendor, long cku, Origin newObjectMethod,
      LoginState loginState, ObjectInitMethod initMethod, long handle,
      boolean inToken, XiTemplate attrs, Long keyGenMechanism) throws HsmException {
    long variantCode = attrs.removeNonNullLong(PKCS11T.CKA_PARAMETER_SET);
    XiConstants.P11MldsaVariant variant = XiConstants.P11MldsaVariant.ofCode(variantCode);
    // PKCS#11 v3.2: at least one of CKA_SEED and CKA_VALUE is present.
    byte[] seed = attrs.removeByteArray(PKCS11T.CKA_SEED);
    byte[] value = attrs.removeByteArray(PKCS11T.CKA_VALUE);
    XiMLDSAPrivateKey ret = new XiMLDSAPrivateKey(vendor, cku, newObjectMethod,
                              handle, inToken, keyGenMechanism, variant, seed, value);
    ret.updateAttributes(loginState, initMethod, attrs);
    return ret;
  }

}
