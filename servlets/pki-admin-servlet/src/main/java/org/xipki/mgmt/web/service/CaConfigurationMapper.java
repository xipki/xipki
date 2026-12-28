// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.RevokeSuspendedControl;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.core.Routes.Request;
import org.xipki.mgmt.web.dto.CaConfigurationRequest.CaUrisRequest;
import org.xipki.mgmt.web.dto.CaConfigurationRequest;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.NameId;

import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Explicit whitelist mapping; no generic JSON-to-engine configuration pass-through.
 *
 * @author palos.chen@trustasia.com
 */
public class CaConfigurationMapper {
  public ChangeCaEntry change(String name, CaConfigurationRequest r) {
    if (r == null) {
      throw new IllegalArgumentException("Configuration required");
    }
    try {
      ChangeCaEntry c = new ChangeCaEntry(new NameId(null, name(name)));
      if (r.getStatus() != null) {
        c.setStatus(CaStatus.forName(r.getStatus().strip()));
      }
      if (r.getMaxValidity() != null) {
        c.setMaxValidity(validity(r.getMaxValidity().strip()));
      }
      if (r.getValidityMode() != null) {
        c.setValidityMode(ValidityMode.forName(r.getValidityMode().strip()));
      }
      if (r.getPermissions() != null) {
        List<String> permissions = tokens(r.getPermissions());
        int bits = new Permissions(permissions).value();
        if ((bits & ~PermissionConstants.ALL) != 0) {
          throw new IllegalArgumentException("Unsupported permission bits");
        }
        c.setPermissions(permissions);
      }
      if (r.getSerialNoLen() != null) {
        c.setSerialNoLen(r.getSerialNoLen());
      }
      if (r.getNumCrls() != null && r.getNumCrls() < 0) {
        throw new IllegalArgumentException("Invalid CRL retention");
      }
      if (r.getExpirationPeriod() != null && r.getExpirationPeriod() < 0) {
        throw new IllegalArgumentException("Invalid expiration period");
      }
      if (r.getKeepExpiredCertDays() != null && r.getKeepExpiredCertDays() < -1) {
        throw new IllegalArgumentException("Invalid retention");
      }
      c.setNumCrls(r.getNumCrls());
      c.setExpirationPeriod(r.getExpirationPeriod());
      c.setKeepExpiredCertDays(r.getKeepExpiredCertDays());
      c.setSaveCert(r.getSaveCert());
      c.setSaveKeypair(r.getSaveKeypair());
      c.setKeypairGenNames(tokens(r.getKeypairGenNames()));
      c.setCrlSignerName(Request.strip(r.getCrlSignerName()));
      if (r.getCrlControl() != null && !"NULL".equalsIgnoreCase(r.getCrlControl())) {
        new CrlControl(r.getCrlControl());
      }
      if (r.getCtlogControl() != null && !"NULL".equalsIgnoreCase(r.getCtlogControl())) {
        new CtlogControl(r.getCtlogControl());
      }
      if (r.getMtcControl() != null) {
        // the server allows only the change of the tuning parameters
        new MtcControl(r.getMtcControl());
      }
      if (r.getRevokeSuspendedControl() != null
          && !"NULL".equalsIgnoreCase(r.getRevokeSuspendedControl())) {
        new RevokeSuspendedControl(r.getRevokeSuspendedControl());
      }
      if (r.getExtraControl() != null && !"NULL".equalsIgnoreCase(r.getExtraControl())) {
        new ConfPairs(r.getExtraControl());
      }
      c.setCrlControl(r.getCrlControl());
      c.setCtlogControl(r.getCtlogControl());
      c.setMtcControl(r.getMtcControl());
      c.setRevokeSuspendedControl(r.getRevokeSuspendedControl());
      c.setExtraControl(r.getExtraControl());
      if (r.getCaUris() != null) {
        var uris = r.getCaUris();
        c.setCaUris(new CaUris(tokens(uris.getCacertUris()), tokens(uris.getOcspUris()),
            tokens(uris.getCrlUris()), tokens(uris.getDeltaCrlUris())));
      }
      if (r.getSignerType() != null || r.getSignerConf() != null || r.getKey() != null) {
        if (!Boolean.TRUE.equals(r.getReplaceSigner())) {
          throw new IllegalArgumentException("Explicit signer replacement required");
        }
        if (r.getKey() == null || r.getSignerConf() != null || r.getSignerType() != null) {
          throw new IllegalArgumentException(
              "Replace signer using uploaded material or structured PKCS11 reference");
        }
      }
      if (r.getEncodedCert() != null || r.getEncodedCertchain() != null) {
        if (!Boolean.TRUE.equals(r.getReplaceCertificates())) {
          throw new IllegalArgumentException("Explicit certificate replacement required");
        }
        if (r.getEncodedCert() != null) {
          var cert = CaKeyMaterialService.certificate(r.getEncodedCert());
          CaKeyMaterialService.requireCa(cert);
          c.setEncodedCert(cert.getEncoded());
        }
        if (r.getEncodedCertchain() != null) {
          c.setEncodedCertchain(
              CaKeyMaterialService.certificates(r.getEncodedCertchain()).stream()
                  .map(CertVariant::getEncoded)
                  .collect(Collectors.toList()));
        }
      }
      return c;
    } catch (IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CA configuration", ex);
    }
  }

  public BaseCaInfo create(String signerType, CaConfigurationRequest request, Long nextCrlNo) {
    CaConfigurationRequest r = request == null ? new CaConfigurationRequest() : request;
    if (r.getKey() != null
        || r.getSignerConf() != null
        || r.getSignerType() != null
        || r.getEncodedCert() != null
        || r.getEncodedCertchain() != null) {
      throw new IllegalArgumentException("Creation material belongs in dedicated fields");
    }
    ChangeCaEntry c = change("validation", r);
    try {
      List<String> permissions = c.permissions() == null ? List.of("all") : c.permissions();
      var b = new BaseCaInfo(signerType, new Permissions(permissions));
      b.setStatus(c.status() == null ? CaStatus.inactive : c.status());
      b.setMaxValidity(c.maxValidity() == null ? validity("365d") : c.maxValidity());
      b.setNextCrlNo(nextCrlNo == null ? 1 : nextCrlNo);
      if (b.nextCrlNo() < 1) {
        throw new IllegalArgumentException("CRL number must be positive");
      }
      if (c.serialNoLen() != null) {
        b.setSnSize(c.serialNoLen());
      }
      if (c.numCrls() != null) {
        b.setNumCrls(c.numCrls());
      }
      if (c.expirationPeriod() != null) {
        b.setExpirationPeriod(c.expirationPeriod());
      }
      if (c.keepExpiredCertDays() != null) {
        b.setKeepExpiredCertDays(c.keepExpiredCertDays());
      }
      if (c.saveCert() != null) {
        b.setSaveCert(c.saveCert());
      }
      if (c.saveKeypair() != null) {
        b.setSaveKeypair(c.saveKeypair());
      }
      if (c.validityMode() != null) {
        b.setValidityMode(c.validityMode());
      }
      b.setKeypairGenNames(c.keypairGenNames());
      b.setCrlSignerName(c.crlSignerName());
      b.setCaUris(c.caUris());
      if (c.crlControl() != null) {
        b.setCrlControl(new CrlControl(c.crlControl()));
      }
      if (c.ctlogControl() != null) {
        b.setCtlogControl(new CtlogControl(c.ctlogControl()));
      }
      if (c.mtcControl() != null) {
        b.setMtcControl(new MtcControl(c.mtcControl()));
      }
      if (c.revokeSuspendedControl() != null) {
        b.setRevokeSuspendedControl(new RevokeSuspendedControl(c.revokeSuspendedControl()));
      }
      if (c.extraControl() != null) {
        b.setExtraControl(new ConfPairs(c.extraControl()));
      }
      return b;
    } catch (IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CA configuration", ex);
    }
  }

  public CaConfigurationRequest read(CaEntry entry) {
    var b = entry.base();
    var r = new CaConfigurationRequest();
    r.setStatus(b.status().name());
    r.setMaxValidity(b.maxValidity() == null ? null : b.maxValidity().toString());
    r.setValidityMode(b.validityMode().name());
    r.setPermissions(b.permissions().toPermissionTexts());
    r.setSerialNoLen(b.snSize());
    r.setNumCrls(b.numCrls());
    r.setExpirationPeriod(b.expirationPeriod());
    r.setKeepExpiredCertDays(b.keepExpiredCertDays());
    r.setSaveCert(b.isSaveCert());
    r.setSaveKeypair(b.isSaveKeypair());
    r.setKeypairGenNames(b.keypairGenNames());
    r.setCrlSignerName(b.crlSignerName());
    r.setCrlControl(b.crlControl() == null ? null : b.crlControl().getConf());
    r.setCtlogControl(b.ctlogControl() == null ? null : b.ctlogControl().getConf());
    r.setMtcControl(b.mtcControl() == null ? null : b.mtcControl().getConf());
    r.setRevokeSuspendedControl(
        b.revokeSuspendedControl() == null ? null : b.revokeSuspendedControl().getConf());
    r.setExtraControl(b.extraControl() == null ? null : b.extraControl().getEncoded());
    if (b.caUris() != null) {
      r.setCaUris(new CaUrisRequest());
      r.getCaUris().setCacertUris(b.caUris().cacertUris());
      r.getCaUris().setOcspUris(b.caUris().ocspUris());
      r.getCaUris().setCrlUris(b.caUris().crlUris());
      r.getCaUris().setDeltaCrlUris(b.caUris().deltaCrlUris());
    }
    return r;
  }

  private static List<String> tokens(List<String> values) {
    return values == null ? null : values.stream().map(Request::strip).collect(Collectors.toList());
  }

  private static Validity validity(String s) {
    if (!s.matches("[1-9][0-9]*[ymdh]")) {
      throw new IllegalArgumentException("Invalid validity");
    }
    return Validity.getInstance(s);
  }

  public static String name(String value) {
    if (value == null || !value.matches("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")) {
      throw new IllegalArgumentException("Invalid resource name");
    }
    return value.toLowerCase(Locale.ROOT);
  }
}
