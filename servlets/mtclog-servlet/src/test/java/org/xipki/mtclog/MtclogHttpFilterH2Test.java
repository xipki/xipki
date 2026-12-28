// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtclog;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.asn1.mtc.MTCCertificationAuthority;
import org.xipki.pkix.mtc.MtcLogEntry;
import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.mtc.TlogTiles;
import org.xipki.pkix.mtc.TlogTiles.Landmarks;
import org.xipki.pkix.mtc.TlogTiles.TileName;
import org.xipki.pkix.mtc.TlogWitness.Checkpoint;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;
import org.xipki.pkix.mtc.TlogWitness.SignedCheckpoint;
import org.xipki.pkix.sign.UnsignedSigner;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.GZIPInputStream;

/**
 * Tests of {@link MtclogHttpFilter} with the MTC schema of the distribution in an in-memory H2
 * database. All answers are compared with a tree computed by the test.
 *
 * @author Lijun Liao (xipki)
 */
public class MtclogHttpFilterH2Test {

  private static final String SQL_FILE = "assemblies/xipki-setup/src/assembly/unfiltered/shared/"
      + "xipki-mgmt-cli/xipki/sql/h2/mtc-init.h2.sql";

  private static final TrustAnchorId CA_ID = TrustAnchorId.ofText("32473.1");

  private static final String LOG1 = "/32473.1/1/";

  private static KeyPair caKeyPair;

  private static KeyPair otherKeyPair;

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  private Path dbConf;

  private DataSourceWrapper datasource;

  private final List<MtclogHttpFilter> filters = new ArrayList<>();

  private final List<byte[]> entries = new ArrayList<>();

  private final List<byte[]> leaves = new ArrayList<>();

  @BeforeClass
  public static void generateKeys() throws Exception {
    caKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
    otherKeyPair = KeyPairGenerator.getInstance("ML-DSA-44").generateKeyPair();
  }

  @Before
  public void initDb() throws Exception {
    Path root = tmp.getRoot().toPath();
    dbConf = root.resolve("etc/mtclog/database/mtc-db.properties");
    Files.createDirectories(dbConf.getParent());
    Files.writeString(dbConf, "dataSourceClassName=org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url=jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user=root\ndataSource.password=123456\n");
    datasource = newDatasource();

    Path dir = Path.of("").toAbsolutePath();
    while (!Files.exists(dir.resolve(SQL_FILE))) {
      dir = dir.getParent();
    }
    ScriptRunner.runScript(datasource, dir.resolve(SQL_FILE).toString(),
        root.resolve("create.log"), root.resolve("create-error.log"));
    execute("INSERT INTO MTC_LOG (ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE) VALUES (5,'32473.1',1,1,0)");
  }

  @After
  public void close() throws Exception {
    filters.forEach(MtclogHttpFilter::destroy);
    execute("SHUTDOWN");
    datasource.close();
  }

  private DataSourceWrapper newDatasource() throws Exception {
    return new DataSourceFactory().createDataSourceForFile("mtc", dbConf.toString(), null);
  }

  private void execute(String sql) throws Exception {
    Connection conn = datasource.getConnection();
    try (Statement st = conn.createStatement()) {
      st.execute(sql);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  private static CosignerKey key(KeyPair keyPair) throws Exception {
    return new CosignerKey(CA_ID, keyPair.getPublic(), SignAlgo.MLDSA44.algorithmIdentifier());
  }

  private MtclogHttpFilter newFilter(KeyPair keyPair) throws Exception {
    MtclogHttpFilter filter = new MtclogHttpFilter(
        new LogStore(newDatasource()), Map.of(CA_ID.text(), key(keyPair)));
    filters.add(filter);
    return filter;
  }

  private MtclogHttpFilter newFilter() throws Exception {
    return newFilter(caKeyPair);
  }

  /** Stores the entries and the tiles up to the given size, but no checkpoint, as the CA does. */
  private void storeEntries(int logId, int size) throws Exception {
    MerkleLog log = new MerkleLog((s, e) -> leaves.subList((int) s, (int) e));
    leaves.forEach(log::append);

    int start = leaves.size();
    List<byte[]> newLeaves = new ArrayList<>();
    for (int i = start; i < size; i++) {
      byte[] tbs = ("tbs " + i).getBytes(StandardCharsets.UTF_8);
      byte[] entry = i == 0 ? MtcLogEntry.ofNullEntry().encoded()
          : i % 2 == 0 ? MtcLogEntry.ofC509TbsCertEntry(null, tbs).encoded()
          : ("\0\0\0\1x509 " + i).getBytes(StandardCharsets.US_ASCII);
      entries.add(entry);
      newLeaves.add(MerkleTree.leafHash(entry));
    }

    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(
        "INSERT INTO MTC_ENTRY (LOG_ID,IDX,ETYPE,LHASH,ENTRY) VALUES (?,?,?,?,?)");
         PreparedStatement psTile = conn.prepareStatement(
             "MERGE INTO MTC_TILE (LOG_ID,TLEVEL,TIDX,HASHES) VALUES (?,?,?,?)")) {
      for (int i = start; i < size; i++) {
        ps.setInt(1, logId);
        ps.setLong(2, i);
        ps.setInt(3, entries.get(i)[3]);
        ps.setString(4, Base64.encodeToString(newLeaves.get(i - start)));
        ps.setString(5, Base64.encodeToString(entries.get(i)));
        ps.addBatch();
      }
      ps.executeBatch();

      for (MerkleLog.Tile tile : log.tilesAfter(newLeaves)) {
        psTile.setInt(1, logId);
        psTile.setInt(2, tile.level());
        psTile.setLong(3, tile.index());
        psTile.setString(4, Base64.encodeToString(tile.encoded()));
        psTile.executeUpdate();
      }
    } finally {
      datasource.returnConnection(conn);
    }
    leaves.addAll(newLeaves);
  }

  private void storeCheckpoint(int logId, int logNumber, int size, long time) throws Exception {
    byte[] root = MerkleTree.hash(leaves, 0, size);
    Signature signer = Signature.getInstance("ML-DSA-44");
    signer.initSign(caKeyPair.getPrivate());
    signer.update(new Checkpoint(CA_ID.logId(logNumber), size, root).message(CA_ID, time));
    execute("UPDATE MTC_LOG SET TREE_SIZE=" + size + ",CP_TIME=" + time + ",CP_HASH='"
        + Base64.encodeToString(root) + "',CP_SIG='" + Base64.encodeToString(signer.sign())
        + "' WHERE ID=" + logId);
  }

  private static byte[] assertOk(HttpResponse resp) {
    Assert.assertEquals(200, resp.statusCode());
    return resp.body();
  }

  private static void assertStatus(int status, HttpResponse resp) {
    Assert.assertEquals(status, resp.statusCode());
    Assert.assertNull(resp.body());
    Assert.assertEquals(List.of("no-store"), resp.headers().get("Cache-Control"));
  }

  private static void assertCheckpoint(MtclogHttpFilter filter, String path, int logNumber,
                                       int size, List<byte[]> leaves) throws Exception {
    String note = new String(assertOk(filter.get(path, false)), StandardCharsets.UTF_8);
    SignedCheckpoint cp = SignedCheckpoint.parse(note);
    Assert.assertEquals("oid/1.3.6.1.4.1.32473.1.0." + logNumber,
        note.substring(0, note.indexOf('\n')));
    Assert.assertEquals(size, cp.checkpoint().size());
    Assert.assertArrayEquals(MerkleTree.hash(leaves, 0, size), cp.checkpoint().root());
    CosignerKey key = key(caKeyPair);
    Assert.assertTrue(key.verifyCheckpoint(cp.checkpoint(), cp.signatureOf(key)));
  }

  /** Returns the hashes of a tile, computed from the leaf hashes. */
  private byte[] expectedTile(TileName tile) {
    int span = 1 << (8 * tile.level());
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (int i = 0; i < tile.width(); i++) {
      int start = (int) (tile.start() + i) * span;
      out.writeBytes(MerkleTree.hash(leaves, start, start + span));
    }
    return out.toByteArray();
  }

  @Test
  public void allResources() throws Exception {
    // Entries and tiles are ahead of the checkpoint, except for the last size.
    storeEntries(5, 65537);
    MtclogHttpFilter filter = newFilter();
    for (String r : new String[] {"checkpoint", "landmarks", "tile/0/000.p/1",
        "tile/entries/000.p/1", "tile/1/000.p/1"}) {
      assertStatus(404, filter.get(LOG1 + r, false));
    }

    int time = 1700000000;
    for (int size : new int[] {1, 255, 256, 257, 65535, 65536, 65537}) {
      storeCheckpoint(5, 1, size, ++time);
      filter = newFilter();
      assertCheckpoint(filter, LOG1 + "checkpoint", 1, size, leaves);
      Assert.assertEquals("0\n0 0\n",
          new String(assertOk(filter.get(LOG1 + "landmarks", false)), StandardCharsets.UTF_8));

      for (int level = 0; level < 4; level++) {
        int count = size >>> (8 * level);
        // the first tile, the last complete one, the partial one and the next one
        for (long index : new long[] {0, Math.max(0, count / 256 - 1), count / 256}) {
          TileName tile = TileName.ofTile(level, index, size);
          if (tile != null) {
            Assert.assertArrayEquals(tile + " of size " + size, expectedTile(tile),
                assertOk(filter.get(LOG1 + tile, false)));
          }
        }

        int width = count % 256;
        String next = String.format("tile/%d/%03d", level, count / 256);
        assertStatus(404, filter.get(LOG1 + next, false));
        if (width < 255) {
          assertStatus(404, filter.get(LOG1 + next + ".p/" + (width + 1), false));
        }
      }

      long last = (size - 1) / 256;
      TileName bundle = TileName.ofEntries(last, size);
      List<byte[]> decoded = TlogTiles.decodeEntries(
          assertOk(filter.get(LOG1 + bundle, false)), bundle.width());
      for (int i = 0; i < decoded.size(); i++) {
        Assert.assertArrayEquals(entries.get((int) bundle.start() + i), decoded.get(i));
      }
      if (bundle.width() < 255) {
        assertStatus(404, filter.get(
            LOG1 + bundle.path().replaceAll("\\.p/.*", ".p/" + (bundle.width() + 1)), false));
      }
    }

    // the partial tiles of all earlier checkpoints
    for (String name : new String[] {"tile/0/000.p/1", "tile/0/000.p/255", "tile/0/255.p/255",
        "tile/1/000.p/1", "tile/1/000.p/255"}) {
      Assert.assertArrayEquals(name, expectedTile(TileName.parse(name)),
          assertOk(filter.get(LOG1 + name, false)));
    }
  }

  @Test
  public void newCheckpoint() throws Exception {
    storeEntries(5, 10);
    storeCheckpoint(5, 1, 10, 1000);
    MtclogHttpFilter filter = newFilter();
    assertCheckpoint(filter, LOG1 + "checkpoint", 1, 10, leaves);

    storeEntries(5, 300);
    storeCheckpoint(5, 1, 300, 1001);
    Thread.sleep(1100);
    // a tile that did not exist before
    TileName tile = TileName.ofTile(0, 1, 300);
    Assert.assertArrayEquals(expectedTile(tile), assertOk(filter.get(LOG1 + tile, false)));
    assertCheckpoint(filter, LOG1 + "checkpoint", 1, 300, leaves);

    // an old backup of the database
    storeCheckpoint(5, 1, 20, 1002);
    Thread.sleep(1100);
    assertStatus(500, filter.get(LOG1 + "checkpoint", false));
  }

  @Test
  public void unknownPaths() throws Exception {
    storeEntries(5, 10);
    storeCheckpoint(5, 1, 10, 1000);
    MtclogHttpFilter filter = newFilter();
    for (String path : new String[] {null, "", "/", "/32473.1", "/32473.1/1", LOG1,
        LOG1 + "checkpoint/", "/" + LOG1 + "checkpoint", LOG1 + "tile/0/0", LOG1 + "tile/0/000",
        LOG1 + "../1/checkpoint", LOG1 + "add-checkpoint", "/32473.1/0/checkpoint",
        "/32473.1/01/checkpoint", "/32473.1/2/checkpoint", "/32473.1/99999/checkpoint",
        "/32473.2/1/checkpoint", "/32473/1/checkpoint"}) {
      assertStatus(404, filter.get(path, false));
    }
  }

  @Test
  public void inactiveLog() throws Exception {
    storeEntries(5, 3);
    storeCheckpoint(5, 1, 3, 1000);
    List<byte[]> leaves1 = new ArrayList<>(leaves);
    leaves.clear();
    entries.clear();

    execute("UPDATE MTC_LOG SET ACTIVE=0 WHERE ID=5");
    execute("INSERT INTO MTC_LOG (ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE) VALUES (6,'32473.1',2,1,0)");
    storeEntries(6, 7);
    storeCheckpoint(6, 2, 7, 1001);

    MtclogHttpFilter filter = newFilter();
    assertCheckpoint(filter, LOG1 + "checkpoint", 1, 3, leaves1);
    assertCheckpoint(filter, "/32473.1/2/checkpoint", 2, 7, leaves);
  }

  @Test
  public void landmarks() throws Exception {
    storeEntries(5, 100);
    storeCheckpoint(5, 1, 100, 1000);
    long now = Instant.now().getEpochSecond();
    for (int i = 1; i <= 5; i++) {
      // 1 to 3 have expired
      execute("INSERT INTO MTC_LANDMARK (LOG_ID,LM_NO,TREE_SIZE,EXPIRY) VALUES (5," + i + ","
          + (10 * i) + "," + (now + 3600L * i - 12000) + ")");
    }

    String doc = new String(assertOk(newFilter().get(LOG1 + "landmarks", false)),
        StandardCharsets.UTF_8);
    Assert.assertEquals("5\n50 " + (now + 6000) + "\n40 " + (now + 2400) + "\n30 "
        + (now - 1200) + "\n", doc);
    Assert.assertEquals(5, Landmarks.parse(doc, now).latest());

    execute("DELETE FROM MTC_LANDMARK WHERE LM_NO<4");
    assertStatus(500, newFilter().get(LOG1 + "landmarks", false));
    execute("DELETE FROM MTC_LANDMARK");
    execute("INSERT INTO MTC_LANDMARK (LOG_ID,LM_NO,TREE_SIZE,EXPIRY) VALUES (5,1,10,"
        + (now + 100) + ")");
    Assert.assertEquals("1\n10 " + (now + 100) + "\n0 0\n", new String(
        assertOk(newFilter().get(LOG1 + "landmarks", false)), StandardCharsets.UTF_8));
  }

  @Test
  public void damagedDatabase() throws Exception {
    storeEntries(5, 70000);
    storeCheckpoint(5, 1, 70000, 1000);

    // the CA certificate of another key
    MtclogHttpFilter wrongKey = newFilter(otherKeyPair);
    assertStatus(500, wrongKey.get(LOG1 + "checkpoint", false));
    assertStatus(500, wrongKey.get(LOG1 + "tile/0/000", false));

    execute("DELETE FROM MTC_ENTRY WHERE IDX IN (3, 511)");
    execute("DELETE FROM MTC_TILE WHERE TLEVEL=2");
    execute("UPDATE MTC_TILE SET HASHES='" + Base64.encodeToString(new byte[64])
        + "' WHERE TLEVEL=1 AND TIDX=1");
    MtclogHttpFilter filter = newFilter();
    assertOk(filter.get(LOG1 + "checkpoint", false));
    for (String r : new String[] {"tile/0/000", "tile/entries/000", "tile/0/001",
        "tile/entries/001", "tile/1/001.p/17", "tile/2/000.p/1"}) {
      assertStatus(500, filter.get(LOG1 + r, false));
    }
    assertOk(filter.get(LOG1 + "tile/0/000.p/3", false));

    execute("ALTER TABLE MTC_ENTRY RENAME TO MTC_ENTRY2");
    assertStatus(503, filter.get(LOG1 + "tile/0/002", false));
  }

  @Test
  public void http() throws Exception {
    storeEntries(5, 300);
    storeCheckpoint(5, 1, 300, 1000);
    MtclogHttpFilter filter = newFilter();

    Response cp = new Response();
    filter.doFilter(request("GET", LOG1 + "checkpoint", null), cp);
    cp.assertOk("text/plain;charset=utf-8", "public,max-age=1");

    Response tile = new Response();
    filter.doFilter(request("GET", LOG1 + "tile/0/000", "gzip"), tile);
    tile.assertOk("application/octet-stream", "public,max-age=31536000,immutable");
    Assert.assertNull("hashes are not compressed", tile.headers.get("Content-Encoding"));
    Assert.assertEquals(8192, tile.body.size());

    Response plain = new Response();
    filter.doFilter(request("GET", LOG1 + "tile/entries/000", null), plain);
    plain.assertOk("application/octet-stream", "public,max-age=31536000,immutable");
    Assert.assertEquals("Accept-Encoding", plain.headers.get("Vary"));

    Response gzip = new Response();
    filter.doFilter(request("GET", LOG1 + "tile/entries/000", "deflate, GZIP;q=0.5"), gzip);
    Assert.assertEquals("gzip", gzip.headers.get("Content-Encoding"));
    Assert.assertTrue(gzip.body.size() < plain.body.size());
    try (GZIPInputStream in =
             new GZIPInputStream(new ByteArrayInputStream(gzip.body.toByteArray()))) {
      Assert.assertArrayEquals(plain.body.toByteArray(), in.readAllBytes());
    }

    Response head = new Response();
    filter.doFilter(request("HEAD", LOG1 + "tile/entries/000", null), head);
    Assert.assertEquals(200, head.status);
    Assert.assertEquals(0, head.body.size());
    Assert.assertEquals(plain.length, head.length);
    Assert.assertEquals(plain.headers, head.headers);

    for (String method : new String[] {"POST", "PUT", "DELETE", "OPTIONS"}) {
      Response r = new Response();
      filter.doFilter(request(method, LOG1 + "checkpoint", null), r);
      Assert.assertEquals(405, r.status);
      Assert.assertEquals("GET, HEAD", r.headers.get("Allow"));
    }
  }

  @Test
  public void acceptsGzip() {
    for (String s : new String[] {"gzip", "br, gzip", "gzip;q=0.1", "gzip ; q=1", "GZIP"}) {
      Assert.assertTrue(s, MtclogHttpFilter.acceptsGzip(s));
    }
    for (String s : new String[] {null, "", "identity", "gzip;q=0", "gzip; q=0.0", "x-gzip2"}) {
      Assert.assertFalse(s, MtclogHttpFilter.acceptsGzip(s));
    }
  }

  @Test
  public void configuration() throws Exception {
    storeEntries(5, 2);
    storeCheckpoint(5, 1, 2, 1000);

    Path dir = tmp.getRoot().toPath().resolve("etc/mtclog");
    Files.write(dir.resolve("ca1.crt"), newCaCert());
    Files.write(dir.resolve("ca2.crt"), newCaCert());

    MtclogHttpFilter filter = configure("\"etc/mtclog/ca1.crt\"");
    assertCheckpoint(filter, LOG1 + "checkpoint", 1, 2, leaves);

    // no CA: the service does not need the database
    assertStatus(404, configure("").get(LOG1 + "checkpoint", false));

    Assert.assertThrows("two certificates of the same CA", InvalidConfException.class,
        () -> configure("\"etc/mtclog/ca1.crt\",\"etc/mtclog/ca2.crt\""));
    Assert.assertThrows("missing file", InvalidConfException.class,
        () -> configure("\"etc/mtclog/ca3.crt\""));
  }

  private MtclogHttpFilter configure(String caCerts) throws Exception {
    Files.writeString(tmp.getRoot().toPath().resolve("etc/mtclog/mtclog.json"),
        "{\"datasource\":{\"name\":\"mtc\",\"conf\":{\"file\":"
            + "\"etc/mtclog/database/mtc-db.properties\"}},\"caCerts\":[" + caCerts + "]}");
    MtclogHttpFilter filter = MtclogHttpFilter.ofConfFile(tmp.getRoot().getPath());
    filters.add(filter);
    return filter;
  }

  private static byte[] newCaCert() throws Exception {
    Instant now = Instant.now();
    return new X509Certificate.V3CertBuilder(BigInteger.ONE, now, now.plus(1, ChronoUnit.DAYS),
        CA_ID.toX500Name(), SubjectPublicKeyInfo.fromEncoded(caKeyPair.getPublic().getEncoded()))
        .addExtension(Extension.ofMtcCertificationAuthority(new MTCCertificationAuthority(
            SignAlgo.MLDSA44.algorithmIdentifier(), MTCCertificationAuthority.MTC_MIN_SERIAL,
            MTCCertificationAuthority.MTC_MAX_SERIAL)))
        .build(UnsignedSigner.INSTANCE.contentSigner()).getEncoded();
  }

  private static XiHttpRequest request(String method, String path, String acceptEncoding) {
    return (XiHttpRequest) Proxy.newProxyInstance(
        MtclogHttpFilterH2Test.class.getClassLoader(), new Class<?>[] {XiHttpRequest.class},
        (proxy, m, args) -> {
          switch (m.getName()) {
            case "getMethod":
              return method;
            case "getServletPath":
              return path;
            case "getHeader":
              return "Accept-Encoding".equals(args[0]) ? acceptEncoding : null;
            default:
              return null;
          }
        });
  }

  private static class Response implements XiHttpResponse {

    private int status;

    private int length;

    private String contentType;

    private final Map<String, String> headers = new HashMap<>();

    private final ByteArrayOutputStream body = new ByteArrayOutputStream();

    void assertOk(String expectedContentType, String cacheControl) {
      Assert.assertEquals(200, status);
      Assert.assertEquals(expectedContentType, contentType);
      Assert.assertEquals(cacheControl, headers.get("Cache-Control"));
      Assert.assertEquals(body.size(), length);
    }

    @Override
    public void setStatus(int sc) {
      this.status = sc;
    }

    @Override
    public void sendError(int sc) {
      this.status = sc;
    }

    @Override
    public void setContentType(String type) {
      this.contentType = type;
    }

    @Override
    public void addHeader(String name, String value) {
      Assert.assertNull("duplicate header " + name, headers.put(name, value));
    }

    @Override
    public void setHeader(String name, String value) {
      headers.put(name, value);
    }

    @Override
    public void setContentLength(int len) {
      this.length = len;
    }

    @Override
    public OutputStream getOutputStream() {
      return body;
    }

  }

}
