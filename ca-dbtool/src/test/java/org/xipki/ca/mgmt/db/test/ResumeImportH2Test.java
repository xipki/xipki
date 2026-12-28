// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.mgmt.db.port.DbPortWorker;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.crypto.core.CertFormat;
import org.xipki.util.misc.NameId;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Option --resume of the imports of the CA and OCSP databases.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class ResumeImportH2Test {

  /** Creates the import worker. */
  private interface Importer {

    DbPortWorker create(boolean resume) throws Exception;

  }

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA_CERTS =
      "SELECT ID,SN,REV,RR,RT,PID,CA_ID,RID,CERT FROM CERT ORDER BY ID";

  private static final String OCSP_CERTS =
      "SELECT SN,IID,NBEFORE,NAFTER,REV,RR,RT,RIT,HASH FROM CERT ORDER BY SN";

  private static CaH2TestEnv env;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat, "ocsp");
    CaManagerImpl caManager = env.caManager();
    caManager.addPublisher(new PublisherEntry(new NameId(null, "ocsp-publisher"), "ocsp",
        "datasource=ocsp,publish.goodcerts=true"));
    caManager.addPublisherToCa("ocsp-publisher", CaH2TestEnv.CA_NAME);
    for (int i = 0; i < 7; i++) {
      caManager.generateKeyCert(CaH2TestEnv.CA_NAME, CaH2TestEnv.PROFILE_TLS,
          "CN=resume" + i + ".example.org,O=myorg,C=DE", null, null);
    }
    caManager.generateCrlOnDemand(CaH2TestEnv.CA_NAME);
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void importCa() throws Exception {
    Path dir = exportCa("ca");
    Path caconf = env.newDatabase("caconf-resume", true);
    Path ca = env.newDatabase("ca-resume", false);
    interruptAndResume(dir, ca, env.caDbConf(), CA_CERTS,
        resume -> new DbPortWorker.ImportCaDb(DbTestUtil.FACTORY, caconf.toString(),
            ca.toString(), resume, dir.toString(), 1, DbTestUtil.PASSWORD));
    for (String table : new String[] {"PROFILE", "REQUESTOR", "CA"}) {
      String sql = "SELECT ID,NAME FROM " + table + " ORDER BY ID";
      Assert.assertEquals(DbTestUtil.rows(env.caDbConf(), sql), DbTestUtil.rows(ca, sql));
      Assert.assertEquals(DbTestUtil.rows(env.caconfDbConf(), sql),
          DbTestUtil.rows(caconf, sql));
    }
    Assert.assertEquals(1, DbTestUtil.rows(ca, "SELECT ID FROM CRL").size());
  }

  @Test
  public void importCaCertStore() throws Exception {
    Path dir = env.workDir().resolve("resume-certstore");
    DbTestUtil.run(new DbPortWorker.ExportCaCertStoreDb(DbTestUtil.FACTORY,
        env.caDbConf().toString(), dir.toString(), false, 2, 1, DbTestUtil.PASSWORD));
    Path ca = env.newDatabase("certstore-resume", false);
    interruptAndResume(dir, ca, env.caDbConf(), CA_CERTS,
        resume -> new DbPortWorker.ImportCaCertStoreDb(DbTestUtil.FACTORY, ca.toString(),
            resume, dir.toString(), 1, DbTestUtil.PASSWORD));
  }

  @Test
  public void importOcsp() throws Exception {
    Path dir = env.workDir().resolve("resume-ocsp");
    DbTestUtil.run(new DbPortWorker.ExportOcspDb(DbTestUtil.FACTORY,
        env.ocspDbConf().toString(), dir.toString(), false, 2, 1, DbTestUtil.PASSWORD));
    Path ocsp = env.newDatabase("ocsp-resume", "ocsp-init.h2.sql");
    interruptAndResume(dir, ocsp, env.ocspDbConf(), OCSP_CERTS,
        resume -> new DbPortWorker.ImportOcspDb(DbTestUtil.FACTORY, ocsp.toString(), resume,
            dir.toString(), 1, DbTestUtil.PASSWORD));
  }

  /** The first certificate of a bundle fails: the certificates of the bundles before are kept. */
  @Test
  public void importOcspFailedAtBeginOfBundle() throws Exception {
    Path dir = env.workDir().resolve("resume-ocsp-bundle");
    DbTestUtil.run(new DbPortWorker.ExportOcspDb(DbTestUtil.FACTORY,
        env.ocspDbConf().toString(), dir.toString(), false, 2, 1, DbTestUtil.PASSWORD));
    Path ocsp = env.newDatabase("ocsp-resume-bundle", "ocsp-init.h2.sql");
    interruptAndResume(dir, ocsp, env.ocspDbConf(), OCSP_CERTS, 4,
        resume -> new DbPortWorker.ImportOcspDb(DbTestUtil.FACTORY, ocsp.toString(), resume,
            dir.toString(), 1, DbTestUtil.PASSWORD));
  }

  @Test
  public void importOcspFromCa() throws Exception {
    Path dir = exportCa("ocspfromca");
    Path ocsp = env.newDatabase("ocspfromca-resume", "ocsp-init.h2.sql");
    interruptAndResume(dir, ocsp, env.ocspDbConf(), OCSP_CERTS,
        resume -> new DbPortWorker.ImportOcspFromCaDb(DbTestUtil.FACTORY, ocsp.toString(),
            "ocsp-publisher", resume, dir.toString(), 1, DbTestUtil.PASSWORD));
  }

  private static Path exportCa(String name) throws Exception {
    Path dir = env.workDir().resolve("resume-" + name);
    DbTestUtil.run(new DbPortWorker.ExportCaDb(DbTestUtil.FACTORY,
        env.caconfDbConf().toString(), env.caDbConf().toString(), dir.toString(), false, 2, 1,
        DbTestUtil.PASSWORD));
    return dir;
  }

  private static void interruptAndResume(Path dir, Path target, Path source, String certsSql,
                                         Importer importer) throws Exception {
    // the 6th certificate is not accepted: the second one in the third bundle
    interruptAndResume(dir, target, source, certsSql, 5, importer);
  }

  private static void interruptAndResume(Path dir, Path target, Path source, String certsSql,
                                         int numAccepted, Importer importer) throws Exception {
    String id = DbTestUtil.rows(target, "SELECT COUNT(*) FROM CERT").get(0);
    Assert.assertEquals("0", id);
    String maxId = DbTestUtil.rows(source, "SELECT ID FROM CERT ORDER BY ID").get(numAccepted);
    DbTestUtil.execute(target, "ALTER TABLE CERT ADD CONSTRAINT STOP CHECK (ID<" + maxId + ")");

    DbPortWorker worker = importer.create(false);
    worker.run();
    Assert.assertNotNull("import is interrupted", worker.exception());
    Assert.assertEquals(numAccepted, DbTestUtil.rows(target, "SELECT ID FROM CERT").size());
    Assert.assertTrue("the folder is kept", Files.exists(dir));

    DbTestUtil.execute(target, "ALTER TABLE CERT DROP CONSTRAINT STOP");
    DbTestUtil.run(importer.create(true));
    Assert.assertFalse("the folder is deleted", Files.exists(dir));
    Assert.assertEquals(DbTestUtil.rows(source, certsSql), DbTestUtil.rows(target, certsSql));

    // nothing to resume any more
    worker = importer.create(true);
    worker.run();
    Assert.assertNotNull(worker.exception());
  }

}
