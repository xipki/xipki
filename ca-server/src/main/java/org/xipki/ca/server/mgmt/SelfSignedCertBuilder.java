// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mgmt;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.id.MtcOIDs;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.cert.C509CertificateBuilder;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.ext.C509MtcCertificationAuthority;
import org.xipki.c509.ext.C509MtcTlogPrefixURLs;
import org.xipki.c509.ext.C509SubjectKeyIdentifier;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.SubjectInfo;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.CaUtil;
import org.xipki.ca.server.IdentifiedCertprofile;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.IA5StringSeq;
import org.xipki.codec.c509.ConstSignatureAlgorithm;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.mtc.MtcCaCert;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.sign.UnsignedSigner;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.conf.Validity;
import org.xipki.util.exception.PkixException;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.RandomUtil;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.spec.InvalidKeySpecException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Self Signed Cert Builder.
 *
 * @author Lijun Liao (xipki)
 */
public class SelfSignedCertBuilder {

  private static final Logger LOG = LoggerFactory.getLogger(SelfSignedCertBuilder.class);

  private SelfSignedCertBuilder() {
  }

  /**
   * Generates a self-signed certificate.
   *
   * @param certFormat the certificate format.
   * @param securityFactory the security factory.
   * @param signerType the signer type.
   * @param signerConf the signer configuration.
   * @param certprofile the certificate profile, must be of level RootCA.
   * @param subject the requested subject.
   * @param subjectAltNames the requested subjectAltName entries, may be {@code null}.
   * @param caUris the CA URIs (for the extensions AIA, CRLDistributionPoints and
   *        FreshestCRL), may be {@code null}.
   * @param extraControl extra control of the CA, may be {@code null}.
   * @param serialNumber the serial number, may be {@code null}.
   * @param notBefore the notBefore, may be {@code null}.
   * @param notAfter the notAfter, may be {@code null}.
   * @return the generated certificate.
   * @throws OperationException if the certificate could not be generated.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public static CertVariant generateSelfSigned(
      CertFormat certFormat, SecurityFactory securityFactory, String signerType, String signerConf,
      IdentifiedCertprofile certprofile, String subject, List<String> subjectAltNames,
      CaUris caUris, ConfPairs extraControl, String serialNumber,
      Instant notBefore, Instant notAfter) throws OperationException, InvalidConfException {
    return generateSelfSigned(certFormat, securityFactory, signerType, signerConf, certprofile,
        subject, subjectAltNames, caUris, extraControl, serialNumber, notBefore, notAfter, null);
  }

  /**
   * Generates a self-signed certificate, or the certificate of a Merkle Tree CA.
   * <p>
   * The certificate of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs, section 5.2) is
   * unsigned (RFC 9925). Its subject is the trust anchor ID of the CA, its subject key
   * identifier the binary form of the trust anchor ID, its public key the key of the
   * cosigner, and it contains the critical extension MTCCertificationAuthority.
   *
   * @param certFormat the certificate format.
   * @param securityFactory the security factory.
   * @param signerType the signer type.
   * @param signerConf the signer configuration.
   * @param certprofile the certificate profile, must be of level RootCA.
   * @param subject the requested subject. For a Merkle Tree CA it must be
   *        {@code trustAnchorID=<caid>}, or blank.
   * @param subjectAltNames the requested subjectAltName entries, may be {@code null}.
   * @param caUris the CA URIs, may be {@code null}.
   * @param extraControl extra control of the CA, may be {@code null}.
   * @param serialNumber the serial number, may be {@code null}.
   * @param notBefore the notBefore, may be {@code null}.
   * @param notAfter the notAfter, may be {@code null}.
   * @param mtcControl the MTC control, {@code null} for other CAs.
   * @return the generated certificate.
   * @throws OperationException if the certificate could not be generated.
   * @throws InvalidConfException if the configuration is invalid.
   */
  public static CertVariant generateSelfSigned(
      CertFormat certFormat, SecurityFactory securityFactory, String signerType, String signerConf,
      IdentifiedCertprofile certprofile, String subject, List<String> subjectAltNames,
      CaUris caUris, ConfPairs extraControl, String serialNumber,
      Instant notBefore, Instant notAfter, MtcControl mtcControl)
      throws OperationException, InvalidConfException {
    Args.notNull(securityFactory, "securityFactory");
    Args.notBlank(signerType, "signerType");

    TrustAnchorId mtcCaId = null;
    if (mtcControl != null) {
      mtcCaId = TrustAnchorId.ofText(mtcControl.caId());
      String mtcSubject = "trustAnchorID=" + mtcCaId.text();
      if (StringUtil.isBlank(subject)) {
        subject = mtcSubject;
      } else if (!mtcCaId.toX500Name().equals(new X500Name(subject))) {
        throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE,
            "subject of a Merkle Tree CA must be " + mtcSubject);
      }
    }

    Args.notBlank(subject, "subject");

    BigInteger serialOfThisCert;
    if (StringUtil.isNotBlank(serialNumber)) {
      serialOfThisCert = StringUtil.toBigInt(serialNumber);
    } else {
      byte[] snBytes = RandomUtil.nextBytes(12);
      snBytes[0] &= 0x7F;
      serialOfThisCert = new BigInteger(1, snBytes);
    }

    if (serialOfThisCert.signum() != 1) {
      throw new IllegalArgumentException("serialNumber may not be non-positive: " + serialNumber);
    }

    CertLevel level = Args.notNull(certprofile, "certprofile").certLevel();
    if (CertLevel.RootCA != level) {
      throw new IllegalArgumentException("certprofile is not of level " + CertLevel.RootCA);
    }

    try {
      PublicCaInfo.parseSubjectAltName(certFormat, extraControl);
    } catch (PkixException ex) {
      throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE, "invalid extraControl "
          + PublicCaInfo.EXTRA_CONTROL_SAN + ": " + ex.getMessage());
    }

    if (StringUtil.orEqualsIgnoreCase(signerType, "PKCS12", "JCEKS")) {
      ConfPairs keyValues = new ConfPairs(signerConf);
      Optional.ofNullable(keyValues.value("keystore")).orElseThrow(() ->
          new InvalidConfException("required parameter 'keystore' for types " +
              "PKCS12 and JCEKS, is not specified"));
    }

    ConcurrentSigner signer;
    try {
      List<CaEntry.CaSignerConf> signerConfs = CaEntry.splitCaSignerConfs(signerConf);
      List<SignAlgo> restrictedSigAlgos = certprofile.signatureAlgorithms();

      String thisSignerConf = null;
      if (CollectionUtil.isEmpty(restrictedSigAlgos)) {
        thisSignerConf = signerConfs.get(0).conf();
      } else {
        for (SignAlgo algo : restrictedSigAlgos) {
          for (CaEntry.CaSignerConf m : signerConfs) {
            if (m.algo() == algo) {
              thisSignerConf = m.conf();
              break;
            }
          }

          if (thisSignerConf != null) {
            break;
          }
        }
      }

      if (thisSignerConf == null) {
        throw new OperationException(ErrorCode.SYSTEM_FAILURE,
            "CA does not support any signature algorithm restricted by the cert profile");
      }

      signer = securityFactory.createSigner(signerType,
                new SignerConf(thisSignerConf), (CertVariant[]) null);
    } catch (XiSecurityException | GenerationException ex) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex);
    }

    checkTlogPrefixUrls(certFormat, signer, mtcControl);
    return generateCertificate(certFormat, signer, certprofile, subject, subjectAltNames,
        caUris, extraControl, serialOfThisCert, notBefore, notAfter, mtcCaId, mtcControl);
  }

  private static CertVariant generateCertificate(
      CertFormat certFormat, ConcurrentSigner signer, IdentifiedCertprofile certprofile,
      String subject, List<String> subjectAltNames, CaUris caUris, ConfPairs extraControl,
      BigInteger serialNumber, Instant notBefore, Instant notAfter,
      TrustAnchorId mtcCaId, MtcControl mtcControl)
      throws OperationException {
    SubjectPublicKeyInfo x509PublicKeyInfo;

    try {
      SubjectPublicKeyInfo x509PkInfo = KeyUtil.createX509SubjectPublicKeyInfo(signer.publicKey());
      x509PublicKeyInfo = X509Util.toRfc3279Style(x509PkInfo);
    } catch (InvalidKeyException ex) {
      LOG.warn("building SubjectPublicKeyInfo from JCE public key", ex);
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex);
    }

    SubjectPublicKeyInfoVariant publicKeyInfo;
    try {
      publicKeyInfo = SubjectPublicKeyInfoVariant.of(certFormat, x509PublicKeyInfo);
      certprofile.checkPublicKey(publicKeyInfo);
    } catch (BadCertTemplateException | InvalidKeySpecException ex) {
      LOG.warn("certprofile.checkPublicKey", ex);
      throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE, ex);
    }

    NameVariant requestedSubject = NameVariant.of(certFormat, subject);

    ExtensionsVariant requestedExtensions = null;
    AltNameVariant requestedSan = null;
    if (CollectionUtil.isNotEmpty(subjectAltNames)) {
      try {
        requestedSan = AltNameVariant.of(certFormat, subjectAltNames);
        requestedExtensions = (certFormat == CertFormat.C509)
            ? ExtensionsVariant.ofC509(
                C509Extensions.of(C509Util.createExtnSubjectAltName(subjectAltNames, false)))
            : ExtensionsVariant.ofX509(
                new Extensions(X509Util.createExtnSubjectAltName(subjectAltNames, false)));
      } catch (PkixException | RuntimeException ex) {
        throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE,
            "invalid subjectAltNames: " + ex.getMessage());
      }
    }

    SubjectInfo subjectInfo;
    // subject
    if (mtcCaId != null) {
      // the subject of a Merkle Tree CA is fixed, not controlled by the certprofile
      subjectInfo = new SubjectInfo(certFormat == CertFormat.C509
          ? NameVariant.ofC509(mtcCaId.toC509Name())
          : NameVariant.ofX509(mtcCaId.toX500Name()), null);
    } else {
      try {
        subjectInfo = certprofile.getSubject(requestedSubject);
      } catch (BadCertTemplateException ex) {
        LOG.warn("certprofile.getSubject", ex);
        throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE, ex);
      }
    }

    notBefore = certprofile.getNotBefore(notBefore);
    if (notBefore == null) {
      notBefore = Instant.now();
    }

    Validity validity = Optional.ofNullable(certprofile.validity())
        .orElseThrow(() -> new OperationException(ErrorCode.BAD_CERT_TEMPLATE,
            "no validity specified in the profile " + certprofile.ident()));

    Instant maxNotAfter = validity.notAfter(notBefore);
    if (notAfter == null) {
      notAfter = maxNotAfter;
    } else if (notAfter.isAfter(maxNotAfter)) {
      notAfter = maxNotAfter;
    }

    if (!notAfter.isAfter(notBefore)) {
      throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE,
          "notAfter " + notAfter + " is not after notBefore " + notBefore);
    }

    NameVariant grantedSubject = subjectInfo.grantedSubject();

    try {
      byte[] ski = mtcCaId != null ? mtcCaId.binary()
          : certprofile.getSubjectKeyIdentifier(publicKeyInfo);
      // The issuer is the subject itself. Its SubjectAltName is the one specified for the root
      // CA (subjectAltNames), and goes to the extensions SubjectAltName and IssuerAltName, if
      // present in the certprofile. The SAN in the extraControl is not used here.
      ConfPairs extraControl0 = extraControl;
      if (extraControl0 != null && extraControl0.value(PublicCaInfo.EXTRA_CONTROL_SAN) != null) {
        extraControl0 = new ConfPairs(extraControl0.asMap());
        extraControl0.removePair(PublicCaInfo.EXTRA_CONTROL_SAN);
      }

      PublicCaInfo publicCaInfo = new PublicCaInfo(grantedSubject,
          grantedSubject, serialNumber, null, ski, caUris, extraControl0);

      ExtensionValues extensionTuples = certprofile.getExtensions(
          requestedSubject, grantedSubject, requestedExtensions, publicKeyInfo,
          publicCaInfo, null, notBefore, notAfter);

      // The IssuerAltName equals the granted SubjectAltName. Without SubjectAltName in the
      // certprofile (e.g. IACA of ISO/IEC 18013-5), the requested entries go only to the
      // IssuerAltName.
      ExtensionValueBundle grantedSanValue =
          extensionTuples.getExtensionValue(ExtensionID.subjectAlternativeName);
      AltNameVariant ian = grantedSanValue == null ? requestedSan
          : AltNameVariant.of(grantedSanValue.value());

      if (certFormat == CertFormat.C509) {
        C509Name c509GrantedSubject = grantedSubject.c509();
        C509CertificateBuilder certBuilder =
            C509CertificateBuilder.of(c509GrantedSubject, publicKeyInfo.c509())
                .serialNumber(serialNumber).validity(notBefore, notAfter)
                .issuerAltName(extensionTuples.issuerAltNameMode(),
                    ian == null ? null : ian.c509());

        CaUtil.addC509Extensions(extensionTuples, certBuilder, certprofile.extensionControls());
        if (mtcCaId == null) {
          C509Certificate cert = certBuilder.build(signer);
          return CertVariant.ofC509(new C509Cert(cert));
        }

        // Merkle Tree CA: the SubjectKeyIdentifier is the CA ID
        certBuilder.removeExtension(ConstExtensionId.subjectKeyIdentifier)
            .removeExtension(ConstExtensionId.mtcCertificationAuthority_SHA256)
            .extension(ConstExtensionId.subjectKeyIdentifier, false,
                new C509SubjectKeyIdentifier(mtcCaId.binary()))
            // log numbers start with 1
            .extension(ConstExtensionId.mtcCertificationAuthority_SHA256, true,
                new C509MtcCertificationAuthority(signer.c509Algorithm(),
                    C509MtcCertificationAuthority.MTC_MIN_SERIAL, mtcControl.maxSerial()));
        if (!mtcControl.tlogPrefixUrls().isEmpty()) {
          certBuilder.removeExtension(ConstExtensionId.mtcTlogPrefixURLs)
              .extension(ConstExtensionId.mtcTlogPrefixURLs, false,
                  new C509MtcTlogPrefixURLs(mtcControl.tlogPrefixUrls()));
        }
        CertVariant cert = CertVariant.ofC509(
            new C509Cert(certBuilder.build(UnsignedSigner.INSTANCE.contentSigner())));
        checkMtcCaCert(cert, mtcControl);
        return cert;
      } else {
        X500Name x509GrantedSubject = grantedSubject.x509();
        X509Certificate.V3CertBuilder certBuilder = new X509Certificate.V3CertBuilder(
            serialNumber, notBefore, notAfter, x509GrantedSubject, publicKeyInfo.x509());
        certBuilder.issuerAltName(extensionTuples.issuerAltNameMode(),
            ian == null ? null : ian.x509());

        CaUtil.addX509Extensions(extensionTuples, certBuilder, certprofile.extensionControls());

        if (mtcCaId == null) {
          X509Certificate cert = certBuilder.build(signer);
          return CertVariant.ofX509(new X509Cert(cert));
        }

        // Merkle Tree CA: the SubjectKeyIdentifier is the CA ID
        certBuilder.replaceExtension(Extension.ofSubjectKeyIdentifier(false, mtcCaId.binary()));
        // log numbers start with 1
        certBuilder.replaceExtension(Extension.ofMtcCertificationAuthority(
            new MTCCertificationAuthority(signer.x509Algorithm(),
                MTCCertificationAuthority.MTC_MIN_SERIAL, mtcControl.maxSerial())));
        if (!mtcControl.tlogPrefixUrls().isEmpty()) {
          certBuilder.replaceExtension(tlogPrefixUrlsExtension(mtcControl.tlogPrefixUrls()));
        }
        X509Certificate cert = certBuilder.build(UnsignedSigner.INSTANCE.contentSigner());
        CertVariant mtcCaCert = CertVariant.ofX509(new X509Cert(cert));
        checkMtcCaCert(mtcCaCert, mtcControl);
        return mtcCaCert;
      }
    } catch (BadCertTemplateException ex) {
      throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE, ex);
    } catch (Exception ex) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex);
    }
  } // method generateCertificate

  /**
   * Checks that the certificate of a new Merkle Tree CA can contain the CA prefix URLs, if
   * configured. The extension declares that the CA follows the C2SP profile mtc-tlog.
   */
  private static void checkTlogPrefixUrls(CertFormat certFormat, ConcurrentSigner signer,
                                          MtcControl mtcControl) throws OperationException {
    if (mtcControl == null || mtcControl.tlogPrefixUrls().isEmpty()) {
      return;
    }

    boolean mldsa44 = certFormat == CertFormat.C509
        ? signer.c509Algorithm() == ConstSignatureAlgorithm.ML_DSA_44
        : SignAlgo.MLDSA44.algorithmIdentifier().equals(signer.x509Algorithm());
    if (!mldsa44) {
      throw new OperationException(ErrorCode.BAD_CERT_TEMPLATE,
          MtcControl.KEY_TLOG_PREFIX_URLS + " requires an ML-DSA-44 key");
    }
  }

  private static Extension tlogPrefixUrlsExtension(List<String> urls) {
    return Extension.createNoParse(MtcOIDs.id_mtcTlogPrefixURLs, false,
        new IA5StringSeq(1, urls.stream().map(Asn1IA5String::new).collect(Collectors.toList())));
  }

  /**
   * Returns whether the CA certificate contains exactly the CA prefix URLs of the MTC control.
   *
   * @param caCert the certificate of a Merkle Tree CA.
   * @param mtcControl the MTC control.
   * @return whether the CA prefix URLs are the same.
   */
  public static boolean hasTlogPrefixUrls(CertVariant caCert, MtcControl mtcControl) {
    List<String> urls = mtcControl.tlogPrefixUrls();
    if (caCert.hasC509()) {
      C509MtcTlogPrefixURLs value = caCert.c509().getCert().extension(
          ConstExtensionId.mtcTlogPrefixURLs, C509MtcTlogPrefixURLs.class);
      return urls.equals(value == null ? List.of() : value.urls());
    }

    Extension extn = caCert.x509().getCert().getExtension(MtcOIDs.id_mtcTlogPrefixURLs);
    return extn == null ? urls.isEmpty() : !urls.isEmpty() && Arrays.equals(
        extn.getExtnValue().getOctets(),
        tlogPrefixUrlsExtension(urls).getExtnValue().getOctets());
  }

  /**
   * Checks that the certificate is a valid certificate of a Merkle Tree CA
   * (draft-ietf-plants-merkle-tree-certs, section 5.2).
   *
   * @param caCert the CA certificate.
   * @param mtcControl the MTC control.
   * @throws OperationException if the certificate is not valid.
   */
  public static void checkMtcCaCert(CertVariant caCert, MtcControl mtcControl)
      throws OperationException {
    TrustAnchorId caId = TrustAnchorId.ofText(mtcControl.caId());
    String prefix = "certificate of the Merkle Tree CA " + caId + ": ";

    TrustAnchorId subjectId;
    try {
      subjectId = MtcCaCert.caIdOf(caCert.subject());
    } catch (Exception ex) {
      subjectId = null;
    }

    if (!caId.equals(subjectId)) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE,
          prefix + "subject is not the trust anchor ID");
    }

    if (!Arrays.equals(caId.binary(), caCert.subjectKeyId())) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE,
          prefix + "SubjectKeyIdentifier is not the binary form of the trust anchor ID");
    }

    if (caCert.basicConstraints() < 0) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, prefix + "cA is not TRUE");
    }

    if (caCert.getExtension(ExtensionID.keyUsage) != null
        && !caCert.hasKeyusage(KeyUsage.keyCertSign)) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, prefix + "keyCertSign is not set");
    }

    MtcCaCert mtcCa;
    try {
      mtcCa = MtcCaCert.of(caCert);
    } catch (CodecException ex) {
      mtcCa = null;
    }

    if (mtcCa == null || !mtcCa.isCritical()) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE,
          prefix + "has no critical extension MTCCertificationAuthority");
    }

    if (mtcCa.maxSerial().compareTo(mtcControl.maxSerial()) < 0) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE,
          prefix + "maxSerial is less than max.serial of the MTC control");
    }
  }

}
