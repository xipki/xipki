// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.xipki.asn1.est.ChangeSubjectName;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.asn1.x500.DirectoryString;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509ChallengePassword;
import org.xipki.c509.attr.C509ChangeSubjectName;
import org.xipki.c509.attr.C509ExtensionRequest;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.csr.C509CertificationRequestBuilder;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extension;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.ext.C509KeyUsage;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.c509.registry.ConstExtendedKeyUsage;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.c509.C509SubjectPublicKey;
import org.xipki.codec.c509.id.ConstSignatureAlgorithm;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.codec.x509.id.ExtensionOIDs;
import org.xipki.codec.x509.id.XipkiOIDs;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.crypto.core.KemEncapKey;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SignAlgoMode;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.DHSigStaticKeyCertPair;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.CsrControl;
import org.xipki.pkix.sign.KemHmacSignature;
import org.xipki.pkix.sign.Signer;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.pkix.util.X509Util;
import org.xipki.shell.Completion;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.xi.Completers;
import org.xipki.util.exception.NoIdleSignerException;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.password.Passwords;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.crypto.SecretKey;

/**
 * XiPKI CSR commands.
 *
 * @author Lijun Liao (xipki)
 */
public class CsrCommands {

  abstract static class CsrGenCommand extends SecurityCommands.SecurityCommand {

    @Option(names = {"--subject-alt-name", "--san"}, description = "subjectAltName entries")
    private List<String> subjectAltNames;

    @Option(names = {"--subject-info-access", "--sia"}, description = "subjectInfoAccess entries")
    private List<String> subjectInfoAccesses;

    @Option(names = "--cert", description = "certificate file to copy subject/extensions from")
    @Completion(FilePathCompleter.class)
    private String certFile;

    @Option(names = "--cert-ext-exclude", split = ",",
        description = "extension OIDs excluded from --cert copy")
    private List<String> excludeCertExtns;

    @Option(names = "--cert-ext-include", split = ",",
        description = "extension OIDs included from --cert copy")
    private List<String> includeCertExtns;

    @Option(names = "--old-cert", description = "certificate file to update")
    @Completion(FilePathCompleter.class)
    private String oldCertFile;

    @Option(names = {"--subject", "-s"}, description = "subject in the CSR")
    private String subject;

    @Option(names = "--outform", description = "output format of the CSR")
    @Completion(Completers.OutformCompleter.class)
    private String outform = "der";

    @Option(names = {"--out", "-o"}, required = true, description = "CSR file")
    @Completion(FilePathCompleter.class)
    private String outputFilename;

    @Option(names = "--c509", description = "generate a C509 CSR instead of a PKCS#10 CSR")
    private boolean c509;

    @Option(names = {"--challenge-password", "-c"}, description = "challenge password")
    private String challengePasswordHint;

    @Option(names = "--keyusage", split = ",", description = "keyusage")
    @Completion(Completers.KeyUsageCompleter.class)
    private List<String> keyusages;

    @Option(names = "--ext-keyusage", split = ",", description = "extended keyusage")
    private List<String> extkeyusages;

    @Option(names = "--extensions-file", description = "DER-encoded Extensions file")
    @Completion(FilePathCompleter.class)
    private String extensionsFile;

    protected abstract ConcurrentSigner getSigner() throws Exception;

    protected List<CertVariant> getPeerCertificates() throws Exception {
      CsrControl control = securities().securityFactory().csrControl();
      return control == null ? null : control.peerCerts();
    }

    protected List<Extension> getAdditionalExtensions()  {
      return Collections.emptyList();
    }

    protected X500Name getSubject(String subjectText) {
      return new X500Name(Args.notBlank(subjectText, "subjectText"));
    }

    protected KemEncapKey getKemEncapKey(SubjectPublicKeyInfo myPublicKey)
        throws GenerationException {
      try {
        SecurityFactory securityFactory = securities().securityFactory();
        return securityFactory.csrControl().generateKemEncapKey(myPublicKey);
      } catch (Exception ex) {
        throw new GenerationException("error computing EncapKey: " + ex.getMessage(), ex);
      }
    }

    @Override
    public void run() {
      if (c509) {
        runC509();
      } else {
        runX509();
      }
    }

    private void runX509() {
      try {
        if (certFile != null && oldCertFile != null) {
          throw new IllegalArgumentException("maximal one of cert and old-cert is allowed");
        }

        ConcurrentSigner signer = getSigner();
        SubjectPublicKeyInfo subjectPublicKeyInfo = signer.cert() == null
            ? KeyUtil.createX509SubjectPublicKeyInfo(signer.publicKey())
            : signer.cert().x509Cert().subjectPublicKeyInfo();

        if (extkeyusages != null) {
          List<String> list = new ArrayList<>(extkeyusages.size());
          for (String usage : extkeyusages) {
            String id = getExtKeyusageOid(usage);
            if (id == null) {
              new Asn1Oid(usage);
              list.add(usage);
            } else {
              list.add(id);
            }
          }
          extkeyusages = list;
        }

        List<Extension> extensions = new LinkedList<>();
        if (CollectionUtil.isNotEmpty(subjectInfoAccesses)) {
          Extension extn = X509Util.createExtnSubjectInfoAccess(
              normalizeSubjectInfoAccesses(unescapeStructuredValues(subjectInfoAccesses)), false);
          extensions.add(extn);
        }

        if (CollectionUtil.isNotEmpty(keyusages)) {
          List<org.xipki.asn1.x509.KeyUsage> usages = new LinkedList<>();
          for (String usage : keyusages) {
            usages.add(KeyUsage.getKeyUsage(usage).asn1());
          }
          extensions.add(Extension.ofKeyUsage(false,
              new org.xipki.asn1.x509.KeyUsage(usages)));
        }

        if (CollectionUtil.isNotEmpty(extkeyusages)) {
          extensions.add(Extension.ofExtendedKeyUsage(false,
              X509Util.createExtendedUsage(textToAsn1Oids(extkeyusages))));
        }

        List<Asn1Oid> addedExtnTypes = new ArrayList<>(extensions.size());
        for (Extension extn : extensions) {
          addedExtnTypes.add(extn.getExtnId());
        }

        if (extensionsFile != null) {
          Extensions extns = Extensions.fromEncoded(IoUtil.read(extensionsFile));
          for (Asn1Oid extnId : extns.getExtensionIds()) {
            if (addedExtnTypes.contains(extnId)) {
              throw new IOException("duplicated extension " + extnId.getId());
            }
            extensions.add(extns.getExtension(extnId));
            addedExtnTypes.add(extnId);
          }
        }

        extensions.addAll(getAdditionalExtensions());
        char[] challengePassword = StringUtil.isBlank(challengePasswordHint)
            ? null : Passwords.resolvePassword(challengePasswordHint);

        if (certFile != null) {
          Certificate cert = Certificate.fromEncoded(CertUtil.toRawEncoded(IoUtil.read(certFile)));
          if (!Arrays.equals(subjectPublicKeyInfo.getEncoded(),
              cert.getSubjectPublicKeyInfo().getEncoded())) {
            throw new IOException("public key extracted from signer differs from certificate");
          }

          Extensions certExtns = cert.getTBSCertificate().getExtensions();
          List<Asn1Oid> stdExcludeOids = Arrays.asList(
              ExtensionOIDs.authorityKeyIdentifier, ExtensionOIDs.authorityInfoAccess,
              ExtensionOIDs.certificateIssuer, ExtensionOIDs.certificatePolicies,
              ExtensionOIDs.cRLDistributionPoints, ExtensionOIDs.freshestCRL,
              ExtensionOIDs.nameConstraints, ExtensionOIDs.policyMappings,
              ExtensionOIDs.policyConstraints, ExtensionOIDs.certificatePolicies,
              ExtensionOIDs.subjectInfoAccess, ExtensionOIDs.subjectDirectoryAttributes);

          for (Asn1Oid certExtnOid : certExtns.getExtensionIds()) {
            boolean add = !addedExtnTypes.contains(certExtnOid);
            if (add) {
              add = CollectionUtil.isNotEmpty(includeCertExtns)
                  ? includeCertExtns.contains(certExtnOid.getId())
                  : !stdExcludeOids.contains(certExtnOid);
            }
            if (add && CollectionUtil.isNotEmpty(excludeCertExtns)) {
              add = !excludeCertExtns.contains(certExtnOid.getId());
            }
            if (add) {
              extensions.add(certExtns.getExtension(certExtnOid));
            }
          }

          CertificationRequest csr = generateRequest(
              signer, subjectPublicKeyInfo, cert.getSubject(), challengePassword, extensions);
          saveVerbose("saved CSR to file", outputFilename, derPemEncode(
              csr.getEncoded(), outform, PemEncoder.PemLabel.CERTIFICATE_REQUEST));
          return;
        }

        boolean updateOldCert = oldCertFile != null;
        X500Name newSubjectDn = null;
        if (subject == null) {
          if (!updateOldCert) {
            CertVariant signerCert = signer.cert();
            if (signerCert == null) {
              throw new IllegalArgumentException("subject must be set");
            }
            newSubjectDn = signerCert.x509Cert().subject();
          }
        } else {
          newSubjectDn = getSubject(subject);
        }

        Extension newSubjectAltNames = null;
        if (CollectionUtil.isNotEmpty(subjectAltNames)) {
          newSubjectAltNames = X509Util.createExtnSubjectAltName(
                          unescapeStructuredValues(subjectAltNames), false);
        }

        Attribute attrChangeSubjectName = null;
        X500Name subjectDn;
        if (updateOldCert) {
          Certificate oldCert = Certificate.fromEncoded(
              CertUtil.toRawEncoded(IoUtil.read(oldCertFile)));
          subjectDn = oldCert.getSubject();
          Extension oldSan = oldCert.getTBSCertificate().getExtensions()
              .getExtension(ExtensionOIDs.subjectAlternativeName);
          if (oldSan != null) {
            extensions.add(oldSan);
          }

          if (newSubjectDn != null || newSubjectAltNames != null) {
            X500Name subject = newSubjectDn == null ? subjectDn : newSubjectDn;

            GeneralNames subjectAlt = (newSubjectAltNames != null)
                ? newSubjectAltNames.getSubjectAlternativeName()
                : (oldSan == null) ? null : oldSan.getSubjectAlternativeName();

            ChangeSubjectName change = new ChangeSubjectName(subject, subjectAlt);
            attrChangeSubjectName = Attribute.ofChangeSubjectName(change);
          }
        } else {
          subjectDn = newSubjectDn;
          if (newSubjectAltNames != null) {
            extensions.add(newSubjectAltNames);
          }
        }

        CertificationRequest csr = generateRequest(
            signer, subjectPublicKeyInfo, subjectDn, challengePassword, extensions,
            attrChangeSubjectName);
        saveVerbose("saved CSR to file", outputFilename, derPemEncode(
            csr.getEncoded(), outform, PemEncoder.PemLabel.CERTIFICATE_REQUEST));
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private CertificationRequest generateRequest(
        ConcurrentSigner signer, SubjectPublicKeyInfo subjectPublicKeyInfo, X500Name subjectDn,
        char[] challengePassword, List<Extension> extensions, Attribute... attrs)
        throws XiSecurityException {
      Args.notNull(signer, "signer");
      Args.notNull(subjectPublicKeyInfo, "subjectPublicKeyInfo");
      Args.notNull(subjectDn, "subjectDn");

      List<Attribute> attributes = new ArrayList<>(2);
      if (CollectionUtil.isNotEmpty(extensions)) {
        attributes.add(Attribute.ofExtensionRequest(new Extensions(extensions)));
      }
      if (challengePassword != null && challengePassword.length > 0) {
        attributes.add(Attribute.ofChallengePassword(
            new DirectoryString(new Asn1PrintableString(new String(challengePassword)))));
      }

      CertificationRequest.CsrBuilder csrBuilder =
          new CertificationRequest.CsrBuilder(subjectDn, subjectPublicKeyInfo);

      Signer signer0;
      try {
        for (Attribute entry : attributes) {
          csrBuilder.setAttribute(entry);
        }

        if (attrs != null) {
          for (Attribute attr : attrs) {
            if (attr != null) {
              csrBuilder.setAttribute(attr);
            }
          }
        }
      } catch (GenerationException ex) {
        throw new XiSecurityException(ex.getMessage(), ex);
      }

      try {
        signer0 = signer.borrowSigner();
      } catch (NoIdleSignerException ex) {
        throw new XiSecurityException(ex.getMessage(), ex);
      }

      try {
        return csrBuilder.build(signer0.contentSigner());
      } catch (SignatureException ex) {
        throw new XiSecurityException(ex.getMessage(), ex);
      } finally {
        signer.requiteSigner(signer0);
      }
    }

    private static List<Asn1Oid> textToAsn1Oids(List<String> oidTexts) {
      if (oidTexts == null) {
        return null;
      }
      List<Asn1Oid> ret = new ArrayList<>(oidTexts.size());
      for (String oidText : oidTexts) {
        if (oidText.isEmpty()) {
          continue;
        }
        Asn1Oid oid = new Asn1Oid(oidText);
        if (!ret.contains(oid)) {
          ret.add(oid);
        }
      }
      return ret;
    }

    private static List<String> normalizeSubjectInfoAccesses(List<String> accesses) {
      List<String> normalized = new ArrayList<>(accesses.size());
      for (String access : accesses) {
        int idx = access.indexOf('=');
        if (idx <= 0 || idx == access.length() - 1) {
          normalized.add(access);
          continue;
        }

        String method = access.substring(0, idx);
        String location = access.substring(idx + 1);
        normalized.add(escapeConfPairsToken(method) + "=" + escapeConfPairsToken(location));
      }
      return normalized;
    }

    private static List<String> unescapeStructuredValues(List<String> values) {
      List<String> ret = new ArrayList<>(values.size());
      for (String value : values) {
        ret.add(unescapeStructuredValue(value));
      }
      return ret;
    }

    private static String unescapeStructuredValue(String text) {
      StringBuilder sb = new StringBuilder(text.length());
      boolean escaped = false;
      for (int i = 0; i < text.length(); i++) {
        char ch = text.charAt(i);
        if (escaped) {
          sb.append(ch);
          escaped = false;
        } else if (ch == '\\') {
          escaped = true;
        } else {
          sb.append(ch);
        }
      }

      if (escaped) {
        sb.append('\\');
      }
      return sb.toString();
    }

    private static String escapeConfPairsToken(String text) {
      StringBuilder sb = new StringBuilder(text.length() + 8);
      for (int i = 0; i < text.length(); i++) {
        char ch = text.charAt(i);
        if (ch == '\\' || ch == ',' || ch == '=') {
          sb.append('\\');
        }
        sb.append(ch);
      }
      return sb.toString();
    }

    private static String getExtKeyusageOid(String usage) {
      switch (usage.toLowerCase()) {
        case "serverauth":
          return "1.3.6.1.5.5.7.3.1";
        case "clientauth":
          return "1.3.6.1.5.5.7.3.2";
        case "codesigning":
          return "1.3.6.1.5.5.7.3.3";
        case "emailprotection":
          return "1.3.6.1.5.5.7.3.4";
        case "timestamping":
          return "1.3.6.1.5.5.7.3.8";
        case "ocspsigning":
          return "1.3.6.1.5.5.7.3.9";
        default:
          return null;
      }
    }

    // ----- C509 (--c509) -----

    protected List<C509Extension> getAdditionalC509Extensions()  {
      return Collections.emptyList();
    }

    protected C509Name getC509Subject(String subjectText) {
      return new C509Name(Args.notBlank(subjectText, "subjectText"));
    }

    private static List<Long> strToLongExtensionIds(List<String> ids) {
      if (ids == null) {
        return null;
      }

      List<Long> r = new ArrayList<>(ids.size());
      for (String str : ids) {
        Long extnId = ConstExtensionId.code(str);
        if (extnId != null) {
          r.add(extnId);
        } else {
          throw new IllegalArgumentException("invalid extension Id " + str);
        }
      }
      return r;
    }

    private void runC509() {
      try {
        if (certFile != null && oldCertFile != null) {
          throw new IllegalArgumentException("maximal one of cert and old-cert is allowed");
        }

        ConcurrentSigner signer = getSigner();
        C509SubjectPublicKey subjectPublicKeyInfo;

        if (signer.cert() == null) {
          subjectPublicKeyInfo = KeyUtil.createC509SubjectPublicKeyInfo(
              signer.publicKey()).publicKeyInfo();
        } else {
          if (signer.cert().hasC509()) {
            subjectPublicKeyInfo = signer.cert().c509Cert().subjectPublicKeyInfo();
          } else {
            subjectPublicKeyInfo = C509SubjectPublicKey.fromSubjectPublicKeyInfo(
                signer.cert().x509Cert().subjectPublicKeyInfo());
          }
        }

        List<C509Extension> extensions = new LinkedList<>();
        if (CollectionUtil.isNotEmpty(subjectInfoAccesses)) {
          C509Extension extn = C509Util.createExtnSubjectInfoAccess(
              normalizeSubjectInfoAccesses(unescapeStructuredValues(subjectInfoAccesses)), false);
          extensions.add(extn);
        }

        if (CollectionUtil.isNotEmpty(keyusages)) {
          C509KeyUsage[] usages = new C509KeyUsage[keyusages.size()];
          int i = 0;
          for (String usage : keyusages) {
            usages[i++] = KeyUsage.getKeyUsage(usage).c509();
          }

          extensions.add(new C509Extension(ConstExtensionId.keyUsage, false,
              C509KeyUsage.of(usages)));
        }

        List<Long> exkKeyUsages = null;
        if (extkeyusages != null) {
          exkKeyUsages = new ArrayList<>(extkeyusages.size());
          for (String usage : extkeyusages) {
            Long id = getC509ExtKeyusageId(usage);
            if (id != null) {
              exkKeyUsages.add(id);
            } else {
              throw new IllegalArgumentException("invalid ext-keyusage " + usage);
            }
          }
        }

        if (CollectionUtil.isNotEmpty(exkKeyUsages)) {
          extensions.add(new C509Extension(ConstExtensionId.extKeyUsage, false,
              C509Util.createExtendedUsage(exkKeyUsages)));
        }

        List<Long> addedExtnTypes = new ArrayList<>(extensions.size());
        for (C509Extension extn : extensions) {
          addedExtnTypes.add(extn.id());
        }

        if (extensionsFile != null) {
          C509Extensions extns = C509Extensions.parse(IoUtil.read(extensionsFile));
          for (long extnId : extns.ids()) {
            if (addedExtnTypes.contains(extnId)) {
              throw new IOException("duplicated extension " + ConstExtensionId.describe(extnId));
            }
            extensions.add(extns.get(extnId));
            addedExtnTypes.add(extnId);
          }
        }

        extensions.addAll(getAdditionalC509Extensions());
        char[] challengePassword = StringUtil.isBlank(challengePasswordHint)
            ? null : Passwords.resolvePassword(challengePasswordHint);

        List<Long> includeCertExtns2 = strToLongExtensionIds(includeCertExtns);
        List<Long> excludeCertExtns2 = strToLongExtensionIds(excludeCertExtns);

        if (certFile != null) {
          C509Certificate cert = C509Certificate.parse(
              CertUtil.toRawEncoded(IoUtil.read(certFile)));
          if (!Arrays.equals(subjectPublicKeyInfo.getEncoded(),
              cert.subjectPublicKey().getEncoded())) {
            throw new IOException("public key extracted from signer differs from certificate");
          }

          C509Extensions certExtns = cert.extensions();
          List<Long> stdExcludeOids = Arrays.asList(
              ConstExtensionId.authorityKeyIdentifier, ConstExtensionId.authorityInfoAccess,
              ConstExtensionId.certificatePolicies,
              ConstExtensionId.cRLDistributionPoints,  ConstExtensionId.freshestCRL,
              ConstExtensionId.nameConstraints,   ConstExtensionId.policyMappings,
              ConstExtensionId.policyConstraints, ConstExtensionId.certificatePolicies,
              ConstExtensionId.subjectInfoAccess, ConstExtensionId.subjectDirectoryAttributes);

          for (long certExtnId : certExtns.extensionIds()) {
            boolean add = !addedExtnTypes.contains(certExtnId);
            if (add) {
              add = CollectionUtil.isNotEmpty(includeCertExtns2)
                  ? includeCertExtns2.contains(certExtnId)
                  : !stdExcludeOids.contains(certExtnId);
            }

            if (add && CollectionUtil.isNotEmpty(excludeCertExtns2)) {
              add = !excludeCertExtns2.contains(certExtnId);
            }

            if (add) {
              extensions.add(certExtns.get(certExtnId));
            }
          }

          C509CertificationRequest csr = generateC509Request(
              signer, subjectPublicKeyInfo, cert.subject(), challengePassword, extensions);
          saveVerbose("saved CSR to file", outputFilename, derPemEncode(
              csr.getEncoded(), outform, PemEncoder.PemLabel.CERTIFICATE_REQUEST));
          return;
        }

        boolean updateOldCert = oldCertFile != null;
        C509Name newSubjectDn = null;
        if (subject == null) {
          if (!updateOldCert) {
            CertVariant signerCert = signer.cert();
            if (signerCert == null || !signerCert.hasC509()) {
              throw new IllegalArgumentException("C509 subject must be set");
            }
            newSubjectDn = signerCert.c509Cert().subject();
          }
        } else {
          newSubjectDn = getC509Subject(subject);
        }

        C509Extension newSubjectAltNames = null;
        if (CollectionUtil.isNotEmpty(subjectAltNames)) {
          newSubjectAltNames = C509Util.createExtnSubjectAltName(
                          unescapeStructuredValues(subjectAltNames), false);
        }

        C509Attribute attrChangeSubjectName = null;
        C509Name subjectDn;
        if (updateOldCert) {
          C509Certificate oldCert = C509Certificate.parse(
              CertUtil.toRawEncoded(IoUtil.read(oldCertFile)));
          subjectDn = oldCert.subject();
          C509Extension oldSan = oldCert.extensions().get(ConstExtensionId.subjectAltName);
          if (oldSan != null) {
            extensions.add(oldSan);
          }

          if (newSubjectDn != null || newSubjectAltNames != null) {
            C509Name subject = newSubjectDn == null ? subjectDn : newSubjectDn;

            C509AltName subjectAlt;
            if (newSubjectAltNames != null) {
              subjectAlt = newSubjectAltNames.value(C509AltName.class);
            } else if (oldSan != null) {
              subjectAlt = oldSan.value(C509AltName.class);
            } else {
              subjectAlt = null;
            }

            C509ChangeSubjectName change = new C509ChangeSubjectName(subject, subjectAlt);
            attrChangeSubjectName = new C509Attribute(ConstAttributeType.changeSubjectName, change);
          }
        } else {
          subjectDn = newSubjectDn;
          if (newSubjectAltNames != null) {
            extensions.add(newSubjectAltNames);
          }
        }

        C509CertificationRequest csr = generateC509Request(
            signer, subjectPublicKeyInfo, subjectDn, challengePassword, extensions,
            attrChangeSubjectName);
        saveVerbose("saved CSR to file", outputFilename, derPemEncode(
            csr.getEncoded(), outform, PemEncoder.PemLabel.CERTIFICATE_REQUEST));
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private C509CertificationRequest generateC509Request(
        ConcurrentSigner signer, C509SubjectPublicKey subjectPublicKeyInfo, C509Name subjectDn,
        char[] challengePassword, List<C509Extension> extensions, C509Attribute... attrs)
        throws XiSecurityException {
      Args.notNull(signer, "signer");
      Args.notNull(subjectPublicKeyInfo, "subjectPublicKeyInfo");
      Args.notNull(subjectDn, "subjectDn");

      List<C509Attribute> attributes = new ArrayList<>(2);
      if (CollectionUtil.isNotEmpty(extensions)) {
        attributes.add(new C509Attribute(ConstAttributeType.extensionRequest,
                new C509ExtensionRequest(new C509Extensions(extensions))));
      }

      if (challengePassword != null && challengePassword.length > 0) {
        attributes.add(new C509Attribute(ConstAttributeType.challengePassword,
            new C509ChallengePassword(new String(challengePassword))));
      }

      C509CertificationRequestBuilder csrBuilder =
          C509CertificationRequestBuilder.of(subjectDn, subjectPublicKeyInfo);

      for (C509Attribute entry : attributes) {
        csrBuilder.attribute(entry);
      }

      if (attrs != null) {
        for (C509Attribute attr : attrs) {
          if (attr != null) {
            csrBuilder.attribute(attr);
          }
        }
      }

      try {
        return csrBuilder.build(signer);
      } catch (SignatureException ex) {
        throw new XiSecurityException(ex.getMessage(), ex);
      }
    }

    private static Long getC509ExtKeyusageId(String usage) {
      String lUsage = usage.toLowerCase(Locale.ROOT);
      switch (lUsage) {
        case "serverauth":
          return ConstExtendedKeyUsage.serverAuth;
        case "clientauth":
          return ConstExtendedKeyUsage.clientAuth;
        case "codesigning":
          return ConstExtendedKeyUsage.codeSigning;
        case "emailprotection":
          return ConstExtendedKeyUsage.emailProtection;
        case "timestamping":
          return ConstExtendedKeyUsage.timeStamping;
        case "ocspsigning":
          return ConstExtendedKeyUsage.OCSPSigning;
        default:
          return ConstExtendedKeyUsage.getCode(lUsage);
      }
    }
  }

  @Command(name = "csr-jce", description = "generate CSR request with JCE device",
      mixinStandardHelpOptions = true)
  static class CsrJceCommand extends CsrGenCommand {

    @Option(names = "--type", required = true, description = "JCE signer type")
    @Completion(Completers.KeystoreTypeCompleter.class)
    private String type;

    @Option(names = "--alias", required = true, description = "alias of the key in the JCE device")
    private String alias;

    @Option(names = "--algo", required = true, description = "signature algorithm")
    @Completion(Completers.SigAlgoCompleter.class)
    private String algo;

    @Override
    protected ConcurrentSigner getSigner() throws Exception {
      SecurityFactory securityFactory = securities().securityFactory();
      SignerConf conf = new SignerConf(new ConfPairs()
          .putPair("parallelism", "1")
          .putPair("alias", alias)
          .putPair("algo", SignAlgo.ofName(algo).jceName()));
      return securityFactory.createSigner(type, conf, (CertVariant) null);
    }
  }

  @Command(name = "csr-p11", description = "generate CSR request with PKCS#11 device",
      mixinStandardHelpOptions = true)
  static class CsrP11Command extends CsrGenCommand {

    @Option(names = "--slot", description = "slot index")
    private String slotIndex = "0";

    @Option(names = "--id", description = "id (hex) of the private key in the PKCS#11 device")
    private String id;

    @Option(names = "--label", description = "label of the private key in the PKCS#11 device")
    private String label;

    @Option(names = "--module", description = "name of the PKCS#11 module")
    @Completion(SecurityCompleters.P11ModuleNameCompleter.class)
    private String moduleName = "default";

    @Option(names = "--rsa-pss", description = "whether to use RSAPSS for POP")
    private Boolean rsaPss = Boolean.FALSE;

    @Override
    protected ConcurrentSigner getSigner() throws Exception {
      byte[] idBytes = id == null ? null : Hex.decode(id);
      if (idBytes == null && label == null) {
        throw new IllegalArgumentException("at least one of keyId and keyLabel may not be null");
      }

      SignerConf conf = new SignerConf().setParallelism(1).setSlot(Integer.parseInt(slotIndex));
      if (StringUtil.isNotBlank(moduleName)) {
        conf.setModule(moduleName);
      }
      if (idBytes != null) {
        conf.setKeyId(idBytes);
      }
      if (label != null) {
        conf.setKeyLabel(label);
      }
      if (Boolean.TRUE.equals(rsaPss)) {
        conf.setMode(SignAlgoMode.RSAPSS);
      }
      conf.setPeerCertificates(getPeerCertificates());
      return securities().securityFactory().createSigner("PKCS11", conf, (CertVariant) null);
    }
  }

  @Command(name = "csr-p12", description = "generate CSR with PKCS#12 keystore",
      mixinStandardHelpOptions = true)
  static class CsrP12Command extends CsrGenCommand {

    @Option(names = "--p12", required = true, description = "PKCS#12 keystore file")
    @Completion(FilePathCompleter.class)
    private String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 keystore file")
    private String passwordHint;

    @Option(names = "--rsa-pss", description = "whether to use RSAPSS for POP")
    private Boolean rsaPss = Boolean.FALSE;

    private char[] getPassword() throws IOException, GeneralSecurityException {
      return readPasswordIfNotSet("Enter the keystore password", passwordHint);
    }

    @Override
    protected ConcurrentSigner getSigner() throws GenerationException {
      try {
        SignerConf conf = new SignerConf()
            .setPassword(new String(getPassword())).setParallelism(1)
            .setKeystore("file:" + p12File);
        if (Boolean.TRUE.equals(rsaPss)) {
          conf.setMode(SignAlgoMode.RSAPSS);
        }
        conf.setPeerCertificates(getPeerCertificates());
        return securities().securityFactory().createSigner("PKCS12", conf, (CertVariant) null);
      } catch (IOException | GeneralSecurityException ex) {
        throw new GenerationException("could not read password: " + ex.getMessage(), ex);
      } catch (GenerationException ex) {
        throw ex;
      } catch (Exception ex) {
        throw new GenerationException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "validate-csr", description = "validate CSR", mixinStandardHelpOptions = true)
  static class ValidateCsrCommand extends SecurityCommands.SecurityCommand {

    @Option(names = "--csr", required = true, description = "CSR file")
    @Completion(FilePathCompleter.class)
    private String csrFile;

    @Option(names = "--keystore", description = "peer's keystore file")
    @Completion(FilePathCompleter.class)
    private String keystoreFile;

    @Option(names = "--keystore-type", description = "type of the keystore")
    @Completion(SecurityCompleters.KeystoreTypeCompleter.class)
    private String keystoreType = "PKCS12";

    @Option(names = "--keystore-password", description = "password of the keystore")
    private String keystorePasswordHint;

    @Override
    public void run() {
      byte[] encoded;
      try {
        encoded = CertUtil.toRawEncoded(IoUtil.read(csrFile));
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }

      // a DER-encoded PKCS#10 CSR starts with a SEQUENCE, a C509 CSR is CBOR
      if (encoded.length > 0 && (encoded[0] & 0xFF) == 0x30) {
        validateX509();
      } else {
        validateC509();
      }
    }

    private void validateX509() {
      try {
        byte[] encoded = CertUtil.toRawEncoded(IoUtil.read(csrFile));
        CertificationRequest csr = X509Util.parseCsr(encoded);
        Asn1Oid sigAlgOid = csr.getSignatureAlgorithm().getAlgorithm();

        boolean isKemMac = XipkiOIDs.id_alg_KEM_HMAC_SHA256.equals(sigAlgOid);
        boolean isXdh = XipkiOIDs.id_alg_dhPop_x25519.equals(sigAlgOid)
            || XipkiOIDs.id_alg_dhPop_x448.equals(sigAlgOid);

        if ((isKemMac || isXdh) && (keystoreFile == null || keystorePasswordHint == null)) {
          throw new IllegalArgumentException(
              "please specify --keystore and --keystore-password for this CSR type");
        }

        DHSigStaticKeyCertPair.X509 peerKeyAndCert = null;
        SecretKey peerMasterKey = null;

        if (isKemMac) {
          KemHmacSignature kemHmacSig = KemHmacSignature.decode(csr.signature());
          peerMasterKey = readSecretKeyFromKeystore(
              keystoreFile, kemHmacSig.id(), keystorePasswordHint);
          if (peerMasterKey == null) {
            throw new IOException("could not find peer KEM key entry to verify the CSR");
          }
        } else if (isXdh) {
          if (!StringUtil.orEqualsIgnoreCase(keystoreType, "PKCS12", "PKCS#12")) {
            throw new IllegalArgumentException("keystoreType is not PKCS12: " + keystoreType);
          }

          EcCurveEnum requiredKeyAlg = XipkiOIDs.id_alg_dhPop_x25519.equals(sigAlgOid)
              ? EcCurveEnum.X25519 : EcCurveEnum.X448;

          char[] password = Passwords.resolvePassword(keystorePasswordHint);
          File file = IoUtil.expandFilepath(new File(keystoreFile));
          try (InputStream is = Files.newInputStream(file.toPath())) {
            Pkcs12KeyStore ks = KeyUtil.loadPKCS12KeyStore(is, password);
            Set<String> aliases = ks.aliases();
            for (String alias : aliases) {
              if (!ks.isKeyEntry(alias)) {
                continue;
              }

              PrivateKeyInfo keyInfo = ks.getKey(alias);
              if (requiredKeyAlg == EcCurveEnum.ofOid(
                  keyInfo.getPrivateKeyAlgorithm().getAlgorithm())) {
                PrivateKey key = KeyInfoUtil.getPrivateKey(keyInfo);
                peerKeyAndCert = new DHSigStaticKeyCertPair.X509(key,
                                    new X509Cert(ks.getCertificate(alias)));
                break;
              }
            }
          }

          if (peerKeyAndCert == null) {
            throw new IOException("could not find peer key entry to verify the CSR");
          }
        }

        boolean valid = securities().securityFactory().verifyPop(
            CsrVariant.ofX509(csr), null, peerKeyAndCert, peerMasterKey);
        SignAlgo signAlgo = SignAlgo.ofAlgorithmIdentifier(csr.getSignatureAlgorithm());
        println("The POP is " + (valid ? "" : "in") + "valid (signature algorithm "
            + signAlgo.jceName() + ").");
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private void validateC509() {
      try {
        byte[] encoded = CertUtil.toRawEncoded(IoUtil.read(csrFile));
        C509CertificationRequest csr = C509Util.parseCsr(encoded);
        long sigAlgOid = csr.signatureAlgorithm();

        boolean isKemMac = ConstSignatureAlgorithm.SIG_KEM_HMAC_SHA256 == sigAlgOid;
        boolean isXdh = ConstSignatureAlgorithm.SIG_dhPop_x25519 == sigAlgOid
            || ConstSignatureAlgorithm.SIG_dhPop_x448 == sigAlgOid;

        if ((isKemMac || isXdh) && (keystoreFile == null || keystorePasswordHint == null)) {
          throw new IllegalArgumentException(
              "please specify --keystore and --keystore-password for this CSR type");
        }

        DHSigStaticKeyCertPair.C509 peerKeyAndCert = null;
        SecretKey peerMasterKey = null;

        if (isKemMac) {
          KemHmacSignature kemHmacSig = KemHmacSignature.decode(
              ((BytesSignatureValue) csr.signature()).value());
          peerMasterKey = readSecretKeyFromKeystore(
              keystoreFile, kemHmacSig.id(), keystorePasswordHint);
          if (peerMasterKey == null) {
            throw new IOException("could not find peer KEM key entry to verify the CSR");
          }
        } else if (isXdh) {
          if (!StringUtil.orEqualsIgnoreCase(keystoreType, "PKCS12", "PKCS#12")) {
            throw new IllegalArgumentException("keystoreType is not PKCS12: " + keystoreType);
          }

          EcCurveEnum requiredKeyAlg = ConstSignatureAlgorithm.SIG_dhPop_x25519 == sigAlgOid
              ? EcCurveEnum.X25519 : EcCurveEnum.X448;

          char[] password = Passwords.resolvePassword(keystorePasswordHint);
          File file = IoUtil.expandFilepath(new File(keystoreFile));
          try (InputStream is = Files.newInputStream(file.toPath())) {
            Pkcs12KeyStore ks = KeyUtil.loadPKCS12KeyStore(is, password);
            Set<String> aliases = ks.aliases();
            for (String alias : aliases) {
              if (!ks.isKeyEntry(alias)) {
                continue;
              }

              PrivateKeyInfo keyInfo = ks.getKey(alias);
              if (requiredKeyAlg == EcCurveEnum.ofOid(
                  keyInfo.getPrivateKeyAlgorithm().getAlgorithm())) {
                PrivateKey key = KeyInfoUtil.getPrivateKey(keyInfo);
                peerKeyAndCert = new DHSigStaticKeyCertPair.C509(key,
                                    new C509Cert(ks.getC509Certificate(alias)));
                break;
              }
            }
          }

          if (peerKeyAndCert == null) {
            throw new IOException("could not find peer key entry to verify the CSR");
          }
        }

        boolean valid = securities().securityFactory().verifyPop(
            CsrVariant.ofC509(csr), null, peerKeyAndCert, peerMasterKey);
        SignAlgo signAlgo = SignAlgo.ofC509AlgorithmIdentifier(csr.signatureAlgorithm());
        println("The POP is " + (valid ? "" : "in") + "valid (signature algorithm "
            + signAlgo.jceName() + ").");
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private SecretKey readSecretKeyFromKeystore(
        String ksFile, String alias, String passwordHint) throws Exception {
      char[] password = Passwords.resolvePassword(passwordHint);
      try (InputStream is = Files.newInputStream(
          IoUtil.expandFilepath(new File(ksFile)).toPath())) {
        KeyStore ks = KeyUtil.loadKeyStore("JCEKS", is, password);
        if (!ks.isKeyEntry(alias)) {
          return null;
        }
        return (SecretKey) ks.getKey(alias, password);
      }
    }
  }
}
