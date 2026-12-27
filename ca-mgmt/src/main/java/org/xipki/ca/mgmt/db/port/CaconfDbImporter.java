// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.xipki.ca.api.mgmt.CaConfType;
import org.xipki.ca.api.mgmt.CaProfileEntry;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaConfColumn;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.StringUtil;
import org.xipki.ca.mgmt.db.CertDbInfo;
import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.SqlUtil;
import org.xipki.pkix.util.CertUtil;

import java.io.IOException;
import java.nio.file.Paths;
import java.security.cert.CertificateException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Database importer of CA configuration.
 *
 * @author Lijun Liao (xipki)
 */
class CaconfDbImporter extends DbPorter {

  private final CaConfType.CaSystem caconf;

  CaconfDbImporter(DataSourceWrapper datasource, String srcDir, AtomicBoolean stopMe)
      throws DataAccessException, InvalidConfException {
    super(datasource, srcDir, stopMe);
    try {
      JsonMap json = JsonParser.parseMap(Paths.get(baseDir, FILENAME_CA_CONFIGURATION), false);
      caconf = CaConfType.CaSystem.parse(json);
    } catch (CodecException ex) {
      throw new InvalidConfException(ex);
    }
  }

  public CaConfType.CaSystem caConf() {
    return caconf;
  }

  public void importToDb() throws Exception {
    System.out.println("importing CA configuration to database");
    try {
      // the certificate format of the export (DBSCHEMA entry CERTFORMAT) and of the database
      String exportSource = Paths.get(baseDir, FILENAME_CA_CONFIGURATION).toString();
      assertCertFormat(DbCertFormat.detect(caconf.dbSchemas(), exportSource), exportSource);

      boolean emptyDb = datasource.getCount(connection, "SIGNER") == 0
          && datasource.getCount(connection, "REQUESTOR")   <= 1
          && datasource.getCount(connection, "PUBLISHER")   == 0
          && datasource.getCount(connection, "PROFILE")     == 0
          && datasource.getCount(connection, "KEYPAIR_GEN") <= 1;

      if (!emptyDb) {
        throw new Exception("Database for caconf is not empty");
      }

      importDbSchema(caconf.dbSchemas());
      importSigner(caconf.signers());
      importRequestor(caconf.requestors());
      importPublisher(caconf.publishers());
      importProfile(caconf.profiles());
      importKeypairGen(caconf.keypairGens());

      List<CaConfType.Ca> cas = caconf.cas();
      importCa(cas);
      importCaalias(cas);
      importCaHasRequestor(caconf);
      importCaHasPublisher(caconf);
      importCaHasCertprofile(caconf);
    } catch (Exception ex) {
      System.err.println("could not import CA configuration to database. message: " +
          ex.getMessage());
      throw ex;
    }
    System.out.println(" imported CA configuration to database");
  } // method importToDb

  private void importDbSchema(Map<String, String> entries) throws DataAccessException {
    System.out.print("    importing table DBSCHEMA ... ");

    if (entries == null) {
      System.out.println("nothing to import");
      return;
    }

    Map<String, String> currentDbSchema = datasource.getDbSchema(connection);
    Map<String, String> newDbSchema = new HashMap<>();

    boolean succ = false;
    try {
      for (Map.Entry<String, String> entry : entries.entrySet()) {
        String name = entry.getKey();
        if (currentDbSchema.containsKey(name)) {
          // do not import existing entry (with the same name)
          continue;
        }
        newDbSchema.put(name, entry.getValue());
      }

      if (!newDbSchema.isEmpty()) {
        datasource.addDbSchema(connection, newDbSchema);
      }

      succ = true;
    } finally {
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importDbSchema

  private void importSigner(List<CaConfType.Signer> signers)
      throws DataAccessException, IOException {
    System.out.print("    importing table SIGNER ... ");
    if (signers == null) {
      System.out.println("nothing to import");
      return;
    }
    final String sql = SqlUtil.buildInsertSql("SIGNER", "NAME,TYPE,CERT,CONF");

    boolean succ = false;
    PreparedStatement ps = null;
    try {
      ps = prepareStatement(sql);

      for (CaConfType.Signer signer : signers) {
        String b64Cert = (signer.cert() == null) ? null
            : Base64.encodeToString(readContent(signer.cert()));
        try {
          int idx = 1;
          ps.setString(idx++, signer.name());
          ps.setString(idx++, signer.type());
          ps.setString(idx++, b64Cert);
          ps.setString(idx, readContent(signer.conf()));

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import SIGNER with NAME=" + signer.name());
          throw translate(sql, ex);
        }
      }

      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importSigner

  private void importRequestor(List<CaConfType.Requestor> requestors)
      throws DataAccessException, IOException {
    System.out.print("    importing table REQUESTOR ... ");
    final String deleteSql = "DELETE FROM REQUESTOR WHERE NAME=?";
    final String sql = SqlUtil.buildInsertSql("REQUESTOR", "ID,NAME,TYPE,CONF");
    boolean succ = false;
    PreparedStatement ps = null;

    try {
      ps = prepareStatement(deleteSql);
      for (CaConfType.Requestor entry : requestors) {
        String name = entry.name();
        try {
          ps.setString(1, name);
          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not delete REQUESTOR with NAME=" + name);
          throw translate(deleteSql, ex);
        }
      }
    } finally {
      releaseResources(ps, null);
    }

    ps = null;

    try {
      ps = prepareStatement(sql);

      for (CaConfType.Requestor requestor : requestors) {
        try {
          ps.setInt(1, requestor.id());
          ps.setString(2, requestor.name());
          ps.setString(3, requestor.type());
          ps.setString(4, readContent(requestor.conf()));

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import REQUESTOR with NAME=" + requestor.name());
          throw translate(sql, ex);
        }
      }

      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importRequestor

  private void importPublisher(List<CaConfType.NameTypeConf> publishers)
      throws DataAccessException, IOException {
    System.out.print("    importing table PUBLISHER ... ");
    boolean succ = false;
    final String sql = SqlUtil.buildInsertSql("PUBLISHER", "ID,NAME,TYPE,CONF");
    PreparedStatement ps = null;
    try {
      ps = prepareStatement(sql);
      for (CaConfType.NameTypeConf publisher : publishers) {
        try {
          int idx = 1;
          ps.setInt(idx++, publisher.id());
          ps.setString(idx++, publisher.name());
          ps.setString(idx++, publisher.type());
          ps.setString(idx, readContent(publisher.conf()));

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import PUBLISHER with NAME=" + publisher.name());
          throw translate(sql, ex);
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importPublisher

  private void importProfile(List<CaConfType.NameTypeConf> profiles)
      throws DataAccessException, IOException {
    System.out.print("    importing table PROFILE ... ");
    boolean succ = false;
    final String sql = SqlUtil.buildInsertSql("PROFILE", "ID,NAME,TYPE,CONF");
    PreparedStatement ps = null;
    try {
      ps = prepareStatement(sql);
      for (CaConfType.NameTypeConf certprofile : profiles) {
        try {
          int idx = 1;
          ps.setInt(idx++, certprofile.id());
          ps.setString(idx++, certprofile.name());
          ps.setString(idx++, certprofile.type());
          ps.setString(idx, readContent(certprofile.conf()));

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import PROFILE with NAME=" + certprofile.name());
          throw translate(sql, ex);
        } catch (IOException ex) {
          System.err.println("could not import PROFILE with NAME=" + certprofile.name());
          throw ex;
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importProfile

  private void importKeypairGen(List<CaConfType.NameTypeConf> keypairGens)
      throws DataAccessException, IOException {
    System.out.print("    importing table KEYPAIR_GEN ... ");
    if (keypairGens == null) {
      System.out.println("nothing to import");
      return;
    }

    boolean succ = false;
    final String deleteSql = "DELETE FROM KEYPAIR_GEN WHERE NAME=?";
    final String sql = SqlUtil.buildInsertSql("KEYPAIR_GEN", "NAME,TYPE,CONF");

    PreparedStatement ps = null;
    try {
      ps = prepareStatement(deleteSql);
      for (CaConfType.NameTypeConf entry : keypairGens) {
        String name = entry.name();
        try {
          ps.setString(1, name);
          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not delete KEYPAIR_GEN with NAME=" + name);
          throw translate(deleteSql, ex);
        }
      }
    } finally {
      releaseResources(ps, null);
    }

    ps = null;
    try {
      ps = prepareStatement(sql);

      for (CaConfType.NameTypeConf entry : keypairGens) {
        String name = entry.name();
        try {
          ps.setString(1, entry.name());
          ps.setString(2, entry.type());
          ps.setString(3, readContent(entry.conf()));

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import KEYPAIR_GEN with NAME=" + name);
          throw translate(sql, ex);
        }
      }

      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importKeypairGen

  private void importCa(List<CaConfType.Ca> cas)
      throws DataAccessException, CertificateException, IOException {
    System.out.print("    importing table CA ... ");
    boolean succ = false;

    final String sql = SqlUtil.buildInsertSql("CA",
        "ID,NAME,STATUS,NEXT_CRLNO,CRL_SIGNER_NAME,SUBJECT,REV_INFO,"
            + "SIGNER_TYPE,SIGNER_CONF,CERT,CERTCHAIN,CONF");

    PreparedStatement ps = null;
    try {
      ps = prepareStatement(sql);

      for (CaConfType.Ca ca : cas) {
        CaConfType.CaInfo caInfo = ca.caInfo();

        try {
          byte[] certBytes = readContent(caInfo.cert());
          CertDbInfo cert = certFormat.parseCert(CertUtil.toRawEncoded(certBytes), maxNameLen);

          String certchainStr = null;
          if (caInfo.getCertchain() != null) {
            byte[][] certchainBytes = new byte[caInfo.getCertchain().size()][];
            for (int i = 0; i < certchainBytes.length; i++) {
              certchainBytes[i] = readContent(caInfo.getCertchain().get(i));
            }
            certchainStr = certFormat.encodePemCertificates(certchainBytes);
          }

          BaseCaInfo base = caInfo.base();

          String revInfoStr = null;
          if (base.revocationInfo() != null) {
            revInfoStr = base.revocationInfo().encode();
          }

          int idx = 1;
          ps.setInt(   idx++, ca.id());
          ps.setString(idx++, ca.name().toLowerCase());
          ps.setString(idx++, base.status().status());
          ps.setLong(  idx++, base.nextCrlNo());
          ps.setString(idx++, base.crlSignerName());
          ps.setString(idx++, cert.subjectText());
          ps.setString(idx++, revInfoStr);
          ps.setString(idx++, base.signerType());
          ps.setString(idx++, readContent(caInfo.signerConf()));
          ps.setString(idx++, Base64.encodeToString(certBytes));
          ps.setString(idx++, certchainStr);

          CaConfColumn caConfColumn = CaConfColumn.fromBaseCaInfo(ca.caInfo().base());
          ps.setString(idx,   caConfColumn.encode());

          ps.executeUpdate();
        } catch (SQLException ex) {
          System.err.println("could not import CA with NAME=" + ca.name());
          throw translate(sql, ex);
        } catch (CertificateException | IOException ex) {
          System.err.println("could not import CA with NAME=" + ca.name());
          throw ex;
        }
      }

      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importCa

  private void importCaalias(List<CaConfType.Ca> cas) throws DataAccessException {
    System.out.print("    importing table CAALIAS ... ");

    boolean succ = false;
    final String sql = SqlUtil.buildInsertSql("CAALIAS", "NAME,CA_ID");
    PreparedStatement ps = prepareStatement(sql);
    try {
      for (CaConfType.Ca ca : cas) {
        for (String alias : ca.aliases()) {
          try {
              ps.setString(1, alias);
              ps.setInt(2, ca.id());
              ps.executeUpdate();
          } catch (SQLException ex) {
            System.err.println("could not import CAALIAS with alias=" +
                alias + " for CA " + ca.name());
            throw translate(sql, ex);
          }
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importCaalias

  private void importCaHasRequestor(CaConfType.CaSystem root) throws DataAccessException {
    System.out.print("    importing table CA_HAS_REQUESTOR ... ");
    boolean succ = false;
    final String sql = SqlUtil.buildInsertSql("CA_HAS_REQUESTOR",
        "CA_ID,REQUESTOR_ID,PERMISSION,PROFILES");

    PreparedStatement ps = prepareStatement(sql);
    try {
      Map<String, Integer> requestorNameToIdMap = nameToIdMap(root.requestors());

      for (CaConfType.Ca ca : root.cas()) {
        for (CaConfType.CaHasRequestor entry : ca.requestors()) {
          String errMsg = "could not import CA_HAS_REQUESTOR for CA="
              + ca.name() + " and REQUESTOR=" + entry.requestorName();
          try {
            int idx = 1;
            ps.setInt(idx++, ca.id());
            ps.setInt(idx++, requestorNameToIdMap.get(entry.requestorName()));
            ps.setInt(idx++, entry.permissions().value());
            ps.setString(idx, StringUtil.collectionAsString(entry.profiles(), ","));

            ps.executeUpdate();
          } catch (SQLException ex) {
            System.err.println(errMsg);
            throw translate(sql, ex);
          }
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importCaHasRequestor

  private void importCaHasPublisher(CaConfType.CaSystem root) throws Exception {
    System.out.print("    importing table CA_HAS_PUBLISHER ... ");
    boolean succ = false;
    final String sql = SqlUtil.buildInsertSql("CA_HAS_PUBLISHER", "CA_ID,PUBLISHER_ID");
    PreparedStatement ps = prepareStatement(sql);
    try {
      Map<String, Integer> publisherNameToIdMap = nameToIdMap(root.publishers());

      for (CaConfType.Ca ca : root.cas()) {
        for (String publisher : ca.publishers()) {
          try {
            ps.setInt(1, ca.id());
            ps.setInt(2, publisherNameToIdMap.get(publisher));

            ps.executeUpdate();
          } catch (SQLException ex) {
            System.err.println("could not import CA_HAS_PUBLISHER with CA="
                + ca.name() + " and PUBLISHER=" + publisher);
            throw translate(sql, ex);
          }
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importCaHasPublisher

  private void importCaHasCertprofile(CaConfType.CaSystem root) throws DataAccessException {
    System.out.print("    importing table CA_HAS_PROFILE ... ");
    boolean succ = false;
    String columns = "CA_ID,PROFILE_ID,ALIASES";

    final String sql = SqlUtil.buildInsertSql("CA_HAS_PROFILE", columns);
    PreparedStatement ps = prepareStatement(sql);
    try {
      Map<String, Integer> profileNameToIdMap = nameToIdMap(root.profiles());

      for (CaConfType.Ca ca : root.cas()) {
        for (String combinedProfile : ca.profiles()) {
          try {
            CaProfileEntry entry = CaProfileEntry.decode(combinedProfile);
            ps.setInt(1, ca.id());

            ps.setInt(2, profileNameToIdMap.get(entry.profileName()));
            ps.setString(3, StringUtil.collectionAsString(entry.profileAliases(), ","));

            ps.executeUpdate();
          } catch (SQLException ex) {
            System.err.println("could not import CA_HAS_PROFILE with CA="
                + ca.name() + " and PROFILE=" + combinedProfile);
            throw translate(sql, ex);
          }
        }
      }
      succ = true;
    } finally {
      releaseResources(ps, null);
      System.out.println(succ ? "SUCCESSFUL" : "FAILED");
    }
  } // method importCaHasCertprofile

  private static Map<String, Integer> nameToIdMap(List<? extends CaConfType.IdNameConf> entries) {
    Map<String, Integer> map = new HashMap<>();
    for (CaConfType.IdNameConf entry : entries) {
      map.put(entry.name(), entry.id());
    }
    return map;
  }

}
