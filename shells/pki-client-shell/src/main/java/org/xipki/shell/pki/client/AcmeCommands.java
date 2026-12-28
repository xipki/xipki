// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.pki.client;

import org.xipki.acme.client.AcmeClient;
import org.xipki.acme.client.AcmeTransport;
import org.xipki.acme.client.C509AcmeClient;
import org.xipki.acme.client.CertChainWithProperties;
import org.xipki.acme.client.ChallengeHandler;
import org.xipki.acme.client.X509AcmeClient;
import org.xipki.asn1.x509.X509CertificationRequest;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.c509.csr.C509CertificationRequest;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509Extensions;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.codec.util.IoUtil;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.CertUtil;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.shell.Completion;
import org.xipki.shell.Sensitive;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.security.XiShellBaseCommand;
import org.xipki.shell.xi.Completers;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.http.SslContextConf;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.password.Passwords;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * ACME client commands: JSON ACME (RFC 8555) for X.509 certificates, and with {@code --c509}
 * CBOR ACME (draft-liao-acme-c509) for C509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeCommands {

  /** A private key with its public key. */
  private static final class KeyPairInfo {

    private final PrivateKey privateKey;

    private final PublicKey publicKey;

    private KeyPairInfo(PrivateKey privateKey, PublicKey publicKey) {
      this.privateKey = privateKey;
      this.publicKey = publicKey;
    }

  }

  abstract static class AcmeClientCommand extends XiShellBaseCommand {

    @Option(names = "--url", required = true, description = "URL of the directory, e.g. "
        + "https://localhost:8445/acme/directory (X.509) or "
        + "https://localhost:8445/cacme/directory (C509)")
    protected String url;

    @Option(names = "--c509",
        description = "CBOR ACME for C509 certificates instead of JSON ACME for X.509")
    protected boolean c509;

    @Option(names = "--p12", required = true,
        description = "PKCS#12 keystore with the account key")
    @Completion(FilePathCompleter.class)
    protected String p12File;

    @Option(names = "--password", description = "password of the PKCS#12 keystore")
    @Sensitive
    protected String passwordHint;

    @Option(names = "--ssl-trustanchor",
        description = "file with the trusted certificates of the HTTPS server")
    @Completion(FilePathCompleter.class)
    protected String sslTrustanchor;

    @Option(names = "--ssl-hostname-verifier",
        description = "hostname verifier of HTTPS: default or no_op")
    @Completion(values = {"default", "no_op"})
    protected String sslHostnameVerifier = "default";

    protected AcmeClient newClient(KeyPairInfo accountKey) throws Exception {
      AcmeTransport transport;
      if (sslTrustanchor == null) {
        transport = new AcmeTransport.HttpTransport();
      } else {
        SslContextConf sslConf = new SslContextConf(
            new FileOrBinary[]{FileOrBinary.ofFile(IoUtil.expandFilepath(sslTrustanchor))},
            sslHostnameVerifier);
        sslConf.init();
        transport = new AcmeTransport.HttpTransport(sslConf.getSslSocketFactory(),
            sslConf.getHostnameVerifier());
      }

      return c509
          ? new C509AcmeClient(url, transport, accountKey.privateKey,
              C509AcmeClient.toCoseKey(accountKey.publicKey), null)
          : new X509AcmeClient(url, transport, accountKey.privateKey, accountKey.publicKey);
    }

    /** Creates the client and finds the existing account. */
    protected AcmeClient existingAccountClient() throws Exception {
      AcmeClient client = newClient(readKey(p12File, passwordHint, "account keystore"));
      client.newAccount(null, true);
      return client;
    }

    protected KeyPairInfo readKey(String file, String pwdHint, String desc) throws Exception {
      char[] pwd = pwdHint == null
          ? readPassword("Enter the password of the " + desc)
          : Passwords.resolvePassword(pwdHint);
      Pkcs12KeyStore ks;
      try (InputStream is = Files.newInputStream(Paths.get(IoUtil.expandFilepath(file)))) {
        ks = KeyUtil.loadPKCS12KeyStore(is, pwd);
      }

      for (String alias : ks.aliases()) {
        if (ks.isKeyEntry(alias)) {
          PrivateKey privateKey = KeyInfoUtil.getPrivateKey(ks.getKey(alias));
          PublicKey publicKey = ks.getCertificate(alias).publicKey();
          return new KeyPairInfo(privateKey, publicKey);
        }
      }

      throw new IOException("no key entry is contained in the " + desc);
    }

  }

  @Command(name = "acme-enroll", description = "enroll a certificate via ACME (RFC 8555), "
      + "with --c509 a C509 certificate via CBOR ACME (draft-liao-acme-c509)",
      mixinStandardHelpOptions = true)
  static class AcmeEnrollCommand extends AcmeClientCommand {

    @Option(names = "--csr", required = true, description = "CSR with the DNS names in the "
        + "extension subjectAltName: PKCS#10, with --c509 a natively signed C509 CSR")
    @Completion(FilePathCompleter.class)
    private String csrFile;

    @Option(names = "--contact", split = ",", description = "contact of the account, "
        + "e.g. mailto:admin@example.org")
    private List<String> contacts;

    @Option(names = "--eab-kid", description = "key identifier of the external account "
        + "binding, given by the CA. Required with --eab-key")
    private String eabKid;

    @Option(names = "--eab-key", description = "MAC key (base64url) of the external account "
        + "binding, given by the CA. Required with --eab-kid")
    @Sensitive
    private String eabKey;

    @Option(names = "--challenge", description = "challenge type: http-01 or dns-01")
    @Completion(values = {"http-01", "dns-01"})
    private String challengeType = "http-01";

    @Option(names = "--webroot", description = "web root directory for http-01: the response "
        + "is written to <webroot>/.well-known/acme-challenge/<token>. Without it, the "
        + "response is printed and the command waits")
    @Completion(FilePathCompleter.class)
    private String webroot;

    @Option(names = "--dns-server", description = "address host:port of a DNS server started "
        + "by this command for dns-01, e.g. 127.0.0.1:15353: it answers the TXT records of the "
        + "challenges, the command does not wait. The ACME server must use it as resolver "
        + "(dnsResolvers), e.g. in tests and closed environments")
    private String dnsServer;

    @Option(names = "--timeout", description = "timeout in seconds of each polling")
    private int timeout = 60;

    @Option(names = "--outform", description = "output format of the certificate")
    @Completion(Completers.OutformCompleter.class)
    private String outform = "der";

    @Option(names = {"--out", "-o"}, required = true, description = "where to save the certificate")
    @Completion(FilePathCompleter.class)
    private String outputFile;

    @Option(names = "--chain-out", description = "where to save the certificate chain (PEM)")
    @Completion(FilePathCompleter.class)
    private String chainOutputFile;

    @Option(names = "--mtc-alternate", description = "Merkle Tree Certificates "
        + "(draft-ietf-plants-merkle-tree-certs): where to save the landmark-relative "
        + "certificate of the link acme-optional-alternate. The certificate chain is downloaded "
        + "with properties (application/pem-certificate-chain-with-properties, or for C509 "
        + "application/cose-c509-chain-with-properties+cbor)")
    @Completion(FilePathCompleter.class)
    private String mtcAlternateFile;

    @Option(names = "--mtc-wait", description = "seconds to wait for the landmark-relative "
        + "certificate, 0 for no waiting")
    private int mtcWait = 0;

    @Override
    public void run() {
      try {
        if (!("http-01".equals(challengeType) || "dns-01".equals(challengeType))) {
          throw new IllegalArgumentException("invalid challenge " + challengeType);
        }

        if (dnsServer != null && !"dns-01".equals(challengeType)) {
          throw new IllegalArgumentException("--dns-server requires --challenge dns-01");
        }

        byte[] csr = CertUtil.toRawEncoded(IoUtil.read(IoUtil.expandFilepath(csrFile)));
        List<String> dnsNames = c509 ? c509DnsNames(csr) : x509DnsNames(csr);

        if ((eabKid == null) != (eabKey == null)) {
          throw new IllegalArgumentException("--eab-kid and --eab-key must be set together");
        }

        AcmeClient client = newClient(readKey(p12File, passwordHint, "account keystore"));
        if (eabKid != null) {
          byte[] macKey;
          try {
            macKey = Base64.getUrlDecoder().decode(eabKey.trim().replace('+', '-')
                .replace('/', '_').replace("=", ""));
          } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("--eab-key is not base64url-encoded");
          }
          client.setExternalAccountKey(eabKid, macKey);
        }
        client.newAccount(contacts, false);
        println("account " + client.accountUrl());

        List<byte[]> chain;
        CertChainWithProperties mtcChain = null;
        try (ChallengeDnsServer server = dnsServer == null ? null
            : new ChallengeDnsServer(dnsServer)) {
          if (mtcAlternateFile == null) {
            chain = client.enrollCert(dnsNames, csr, challengeType, new ShellHandler(server),
                timeout * 1000L);
          } else {
            mtcChain = client.enrollCertWithProperties(dnsNames, csr, challengeType,
                new ShellHandler(server), timeout * 1000L);
            chain = mtcChain.certs();
          }
        }
        saveVerbose("saved certificate to file", outputFile, encodeCert(chain.get(0), outform));

        if (mtcChain != null) {
          if (mtcChain.alternateUrl() == null) {
            println("the server provides no alternate certificate");
          } else {
            // draft-ietf-plants-merkle-tree-certs, 9.1: an unavailable alternate certificate
            // does not fail the transaction.
            CertChainWithProperties alt =
                client.downloadAlternate(mtcChain.alternateUrl(), mtcWait * 1000L);
            if (alt == null) {
              println("landmark-relative certificate is not yet available, URL: "
                  + mtcChain.alternateUrl());
            } else {
              saveVerbose("saved landmark-relative certificate to file", mtcAlternateFile,
                  encodeCert(alt.certs().get(0), outform));
            }
          }
        }

        if (chainOutputFile != null) {
          saveVerbose("saved certificate chain to file", chainOutputFile,
              CertUtil.encodePemCertificates(chain.toArray(new byte[0][]),
                  c509 ? PemEncoder.PemLabel.C509_CERTIFICATE : PemEncoder.PemLabel.CERTIFICATE)
                  .getBytes(StandardCharsets.US_ASCII));
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private static List<String> x509DnsNames(byte[] csrBytes) throws Exception {
      X509CertificationRequest csr = X509CertificationRequest.fromEncoded(csrBytes);
      Extensions extns = csr.getExtensionRequest();
      Extension san = (extns == null) ? null
          : extns.getExtension(ExtensionOIDs.subjectAlternativeName);
      if (san == null) {
        throw new IllegalArgumentException("CSR has no extension subjectAltName");
      }

      List<String> ret = new ArrayList<>();
      for (GeneralName gn : san.getSubjectAlternativeName()) {
        if (gn.getTagNo() != GeneralName.tag_dNSName) {
          throw new IllegalArgumentException("CSR has a subjectAltName that is not a dNSName");
        }
        ret.add(gn.dNSName());
      }
      return ret;
    }

    private static List<String> c509DnsNames(byte[] csrBytes) throws Exception {
      C509CertificationRequest csr = C509CertificationRequest.parse(csrBytes);
      C509Extensions extns = csr.requestedExtensions();
      C509AltName san = (extns == null) ? null
          : extns.valueOf(ConstExtensionId.subjectAltName, C509AltName.class);
      if (san == null) {
        throw new IllegalArgumentException("CSR has no extension subjectAltName");
      }

      List<String> ret = new ArrayList<>(san.names().size());
      for (C509GeneralName gn : san.names()) {
        if (gn.tag() != ConstGeneralNameTag.dNSName) {
          throw new IllegalArgumentException("CSR has a subjectAltName that is not a dNSName");
        }
        ret.add(gn.text());
      }
      return ret;
    }

    private final class ShellHandler implements ChallengeHandler {

      /** The DNS server of --dns-server, or {@code null}. */
      private final ChallengeDnsServer server;

      private ShellHandler(ChallengeDnsServer server) {
        this.server = server;
      }

      @Override
      public void prepare(String type, String identifier, String token, String keyAuthorization,
                          String dns01Value) throws Exception {
        if ("dns-01".equals(type) && server != null) {
          server.addTxt("_acme-challenge." + identifier, dns01Value);
          println("serving the DNS TXT record _acme-challenge." + identifier);
        } else if ("dns-01".equals(type)) {
          println("Create the DNS TXT record: _acme-challenge." + identifier + ". TXT \""
              + dns01Value + "\"");
          readLine("Press ENTER when the record is available");
        } else if (webroot != null) {
          Path file = challengeFile(token);
          Files.createDirectories(file.getParent());
          Files.write(file, keyAuthorization.getBytes(StandardCharsets.US_ASCII));
          println("wrote the http-01 response to " + file);
        } else {
          println("Serve http://" + identifier + "/.well-known/acme-challenge/" + token
              + " with the content: " + keyAuthorization);
          readLine("Press ENTER when the file is available");
        }
      }

      @Override
      public void cleanup(String type, String identifier, String token) {
        if ("dns-01".equals(type) && server != null) {
          server.removeTxt("_acme-challenge." + identifier);
        } else if ("http-01".equals(type) && webroot != null) {
          try {
            Files.deleteIfExists(challengeFile(token));
          } catch (IOException ex) {
            println("could not delete the http-01 response: " + ex.getMessage());
          }
        }
      }

      private Path challengeFile(String token) {
        return Paths.get(IoUtil.expandFilepath(webroot), ".well-known", "acme-challenge", token);
      }

    }

  }

  @Command(name = "acme-revoke", description = "revoke a certificate via ACME, with --c509 a "
      + "C509 certificate via CBOR ACME", mixinStandardHelpOptions = true)
  static class AcmeRevokeCommand extends AcmeClientCommand {

    @Option(names = "--cert", required = true,
        description = "certificate: X.509, with --c509 C509")
    @Completion(FilePathCompleter.class)
    private String certFile;

    @Option(names = {"--reason", "-r"}, description = "CRL reason")
    @Completion(Completers.CrlReasonCompleter.class)
    private String reason;

    @Option(names = "--cert-key", description = "the keystore holds the key of the certificate "
        + "instead of the account key: the request is signed with it")
    private boolean certKey;

    @Override
    public void run() {
      try {
        Integer reasonCode = null;
        if (reason != null) {
          CrlReason crlReason = CrlReason.forNameOrText(reason);
          if (!CrlReason.PERMITTED_CLIENT_CRLREASONS.contains(crlReason)) {
            throw new IllegalArgumentException("reason " + reason + " is not permitted");
          }
          reasonCode = crlReason.code();
        }

        byte[] cert = CertUtil.toRawEncoded(IoUtil.read(IoUtil.expandFilepath(certFile)));
        if (certKey) {
          KeyPairInfo key = readKey(p12File, passwordHint, "certificate keystore");
          newClient(key).revokeCert(cert, reasonCode, key.privateKey, key.publicKey);
        } else {
          existingAccountClient().revokeCert(cert, reasonCode);
        }
        println("revoked certificate");
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

  }

  @Command(name = "acme-account-deactivate", description = "deactivate the ACME account, "
      + "with --c509 the CBOR ACME account", mixinStandardHelpOptions = true)
  static class AcmeAccountDeactivateCommand extends AcmeClientCommand {

    @Override
    public void run() {
      try {
        AcmeClient client = existingAccountClient();
        client.deactivate();
        println("deactivated account " + client.accountUrl());
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

  }

  @Command(name = "acme-key-change", description = "change the key of the ACME account, "
      + "with --c509 of the CBOR ACME account", mixinStandardHelpOptions = true)
  static class AcmeKeyChangeCommand extends AcmeClientCommand {

    @Option(names = "--new-p12", required = true,
        description = "PKCS#12 keystore with the new account key")
    @Completion(FilePathCompleter.class)
    private String newP12File;

    @Option(names = "--new-password", description = "password of the new PKCS#12 keystore")
    @Sensitive
    private String newPasswordHint;

    @Override
    public void run() {
      try {
        AcmeClient client = existingAccountClient();
        KeyPairInfo newKey = readKey(newP12File, newPasswordHint, "new account keystore");
        client.changeKey(newKey.privateKey, newKey.publicKey);
        println("changed the key of account " + client.accountUrl());
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

  }

}
