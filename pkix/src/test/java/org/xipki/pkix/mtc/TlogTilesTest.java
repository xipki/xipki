// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.mtc.TlogTiles.Landmark;
import org.xipki.pkix.mtc.TlogTiles.Landmarks;
import org.xipki.pkix.mtc.TlogTiles.TileName;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Tests of {@link TlogTiles}, with the examples of C2SP tlog-tiles and mtc-tlog.
 *
 * @author Lijun Liao (xipki)
 */
public class TlogTilesTest {

  private static final long NOW = 1700000000;

  @Test
  public void tileNames() {
    // example of tlog-tiles: index 1234067
    TileName t = TileName.ofTile(0, 1234067, Long.MAX_VALUE);
    Assert.assertEquals("tile/0/x001/x234/067", t.path());
    Assert.assertEquals(256, t.width());

    for (String path : new String[] {"tile/0/x001/x234/067", "tile/0/x001/x234/067.p/8",
        "tile/0/000", "tile/0/999", "tile/0/x001/000", "tile/63/000.p/1", "tile/entries/000",
        "tile/entries/x001/x234/067.p/255"}) {
      Assert.assertEquals(path, TileName.parse(path).path());
    }

    TileName e = TileName.parse("tile/entries/x001/x234/067.p/255");
    Assert.assertTrue(e.isEntries());
    Assert.assertEquals(1234067, e.index());
    Assert.assertEquals(255, e.width());
    Assert.assertEquals(1234067L * 256, e.start());
  }

  @Test
  public void invalidTileNames() {
    for (String path : new String[] {"", "tile", "tile/", "tile/0", "tile/0/", "tile/00/000",
        "tile/01/000", "tile/64/000", "tile/-1/000", "tile/x/000", "tile/0/0", "tile/0/0000",
        "tile/0/x000/001", "tile/0/001/002", "tile/0/x001", "tile/0/x001/x002", "tile/0/000/",
        "tile/0/000.p", "tile/0/000.p/", "tile/0/000.p/0", "tile/0/000.p/256",
        "tile/0/000.p/01", "tile/0/000.p/1/", "tile/0/000.p/1.p/1", "tile/0/+01", "tile/0/ 00",
        "tile//000", "/tile/0/000", "tile/entries", "tile/Entries/000",
        // more than 2^63
        "tile/0/x009/x999/x999/x999/x999/x999/999", "tile/0/x001/x000/x000/x000/x000/x000/x000/000"
        }) {
      Assert.assertNull(path, TileName.parse(path));
    }
  }

  @Test
  public void tilesOfATree() {
    // example of tlog-tiles: tree size 70,000
    Assert.assertEquals(256, TileName.ofTile(0, 272, 70000).width());
    Assert.assertEquals("tile/0/273.p/112", TileName.ofTile(0, 273, 70000).path());
    Assert.assertNull(TileName.ofTile(0, 274, 70000));
    Assert.assertEquals("tile/1/000", TileName.ofTile(1, 0, 70000).path());
    Assert.assertEquals("tile/1/001.p/17", TileName.ofTile(1, 1, 70000).path());
    Assert.assertEquals("tile/2/000.p/1", TileName.ofTile(2, 0, 70000).path());
    Assert.assertNull(TileName.ofTile(2, 1, 70000));
    Assert.assertNull(TileName.ofTile(3, 0, 70000));

    // example of tlog-tiles: tree size 256
    Assert.assertEquals("tile/0/000", TileName.ofTile(0, 0, 256).path());
    Assert.assertNull(TileName.ofTile(0, 1, 256));
    Assert.assertEquals("tile/1/000.p/1", TileName.ofTile(1, 0, 256).path());

    Assert.assertNull(TileName.ofTile(0, 0, 0));
    Assert.assertEquals("tile/entries/000.p/1", TileName.ofEntries(0, 1).path());
  }

  @Test
  public void existsIn() {
    Assert.assertTrue(TileName.parse("tile/0/273.p/112").existsIn(70000));
    // the partial tiles of smaller trees
    Assert.assertTrue(TileName.parse("tile/0/273.p/1").existsIn(70000));
    Assert.assertTrue(TileName.parse("tile/0/000.p/7").existsIn(70000));
    Assert.assertFalse(TileName.parse("tile/0/273.p/113").existsIn(70000));
    Assert.assertFalse(TileName.parse("tile/0/273").existsIn(70000));
    Assert.assertFalse(TileName.parse("tile/0/274.p/1").existsIn(70000));
    Assert.assertFalse(TileName.parse("tile/2/000.p/2").existsIn(70000));
    Assert.assertFalse(TileName.parse("tile/entries/000.p/1").existsIn(0));
    // no overflow
    Assert.assertFalse(TileName.parse("tile/63/000.p/1").existsIn(Long.MAX_VALUE));
    Assert.assertFalse(TileName.parse("tile/8/000.p/1").existsIn(Long.MAX_VALUE));
    Assert.assertTrue(TileName.parse("tile/7/000.p/127").existsIn(Long.MAX_VALUE));
    Assert.assertFalse(
        TileName.parse("tile/0/x009/x223/x372/x036/x854/x775/807").existsIn(Long.MAX_VALUE));
  }

  @Test
  public void entryBundle() throws Exception {
    byte[] large = new byte[0xFFFF];
    large[0xFFFE] = 1;
    List<byte[]> entries = Arrays.asList(new byte[0], new byte[] {1, 2, 3}, large);
    byte[] bundle = TlogTiles.encodeEntries(entries);
    Assert.assertEquals(6 + 3 + 0xFFFF, bundle.length);
    Assert.assertArrayEquals(new byte[] {0, 0, 0, 3, 1, 2, 3, -1, -1},
        Arrays.copyOf(bundle, 9));

    List<byte[]> decoded = TlogTiles.decodeEntries(bundle, 3);
    for (int i = 0; i < 3; i++) {
      Assert.assertArrayEquals(entries.get(i), decoded.get(i));
    }

    Assert.assertThrows(CodecException.class, () -> TlogTiles.decodeEntries(bundle, 2));
    Assert.assertThrows(CodecException.class, () -> TlogTiles.decodeEntries(bundle, 4));
    Assert.assertThrows(CodecException.class,
        () -> TlogTiles.decodeEntries(Arrays.copyOf(bundle, bundle.length - 1), 3));
    Assert.assertThrows(CodecException.class,
        () -> TlogTiles.decodeEntries(new byte[] {0}, 1));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> TlogTiles.encodeEntries(Collections.singletonList(new byte[0x10000])));
  }

  @Test
  public void landmarks() throws Exception {
    // the examples of mtc-tlog
    String some = "42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n"
        + "1220000 1699999000\n";
    String allActive = "3\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n0 0\n";
    String none = "0\n0 0\n";
    for (String doc : new String[] {some, allActive, none}) {
      Assert.assertEquals(doc, Landmarks.parse(doc, NOW).encode());
    }

    Landmark a = new Landmark(1234567, 1700009800);
    Landmark b = new Landmark(1230000, 1700006200);
    Landmark c = new Landmark(1225000, 1700002600);
    Landmark d = new Landmark(1220000, 1699999000);
    Landmark e = new Landmark(1210000, 1699995000);
    Assert.assertEquals(some, Landmarks.of(42, Arrays.asList(a, b, c, d, e), NOW).encode());
    Assert.assertEquals(allActive, Landmarks.of(3, Arrays.asList(a, b, c), NOW).encode());
    Assert.assertEquals(none, Landmarks.of(0, Collections.emptyList(), NOW).encode());
    // all landmarks have expired
    Assert.assertEquals("42\n1220000 1699999000\n",
        Landmarks.of(42, Arrays.asList(d, e), NOW).encode());
    // landmarks are missing in the source
    Assert.assertThrows(IllegalArgumentException.class,
        () -> Landmarks.of(4, Arrays.asList(a, b, c), NOW));
  }

  @Test
  public void invalidLandmarks() {
    for (String doc : new String[] {"", "0", "0\n", "0\n0 0", "0\n0 0\n\n", "0\n0  0\n",
        "0\n0 0 \n", " 0\n0 0\n", "00\n0 0\n", "0\r\n0 0\r\n", "0\n0 0\n0 0\n", "0\n1 0\n",
        "1\n5 1700009800\n0 1\n", "1\n5 1700009800\n1 0\n",
        // no expired landmark
        "5\n5 1700009800\n",
        // not descending
        "5\n5 1700009800\n5 1600000000\n", "5\n5 1600000000\n4 1600000001\n",
        // more than 2^48-1
        "281474976710656\n5 1600000000\n", "5\n281474976710656 1600000000\n"}) {
      Assert.assertThrows(doc, CodecException.class, () -> Landmarks.parse(doc, NOW));
    }
  }

}
