// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.misc.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.misc.LruCache;

import java.util.ArrayList;
import java.util.List;

/**
 * Tests {@link LruCache}: the eviction of the least recently used entry, resizing, removal,
 * the statistics, and the overridable sizeOf, create and entryRemoved.
 *
 * @author Lijun Liao (xipki)
 */
public class LruCacheTest {

  @Test
  public void evictsLeastRecentlyUsed() {
    LruCache<String, Integer> cache = new LruCache<>(3);
    cache.put("a", 1);
    cache.put("b", 2);
    cache.put("c", 3);
    // access "a": "b" is now the least recently used
    Assert.assertEquals(Integer.valueOf(1), cache.get("a"));
    cache.put("d", 4);

    Assert.assertNull(cache.get("b"));
    Assert.assertEquals(Integer.valueOf(1), cache.get("a"));
    Assert.assertEquals(Integer.valueOf(3), cache.get("c"));
    Assert.assertEquals(Integer.valueOf(4), cache.get("d"));
    Assert.assertEquals(3, cache.size());
    Assert.assertEquals(1, cache.evictionCount());
  }

  @Test
  public void putReplacesValue() {
    LruCache<String, Integer> cache = new LruCache<>(2);
    Assert.assertNull(cache.put("a", 1));
    Assert.assertEquals(Integer.valueOf(1), cache.put("a", 2));
    Assert.assertEquals(Integer.valueOf(2), cache.get("a"));
    Assert.assertEquals(1, cache.size());
    Assert.assertEquals(2, cache.putCount());
  }

  @Test
  public void resizeAndEvictAll() {
    LruCache<Integer, Integer> cache = new LruCache<>(5);
    for (int i = 0; i < 5; i++) {
      cache.put(i, i);
    }
    // shrinking evicts the oldest entries
    cache.resize(2);
    Assert.assertEquals(2, cache.size());
    Assert.assertEquals(2, cache.maxSize());
    Assert.assertEquals("[3, 4]", new ArrayList<>(cache.snapshot().keySet()).toString());

    cache.evictAll();
    Assert.assertEquals(0, cache.size());
    Assert.assertTrue(cache.snapshot().isEmpty());

    Assert.assertThrows(IllegalArgumentException.class, () -> cache.resize(0));
    Assert.assertThrows(IllegalArgumentException.class, () -> new LruCache<>(0));
  }

  @Test
  public void remove() {
    LruCache<String, Integer> cache = new LruCache<>(3);
    cache.put("a", 1);
    Assert.assertEquals(Integer.valueOf(1), cache.remove("a"));
    Assert.assertNull(cache.remove("a"));
    Assert.assertEquals(0, cache.size());
    Assert.assertFalse(cache.containsKey("a"));
  }

  @Test
  public void statistics() {
    LruCache<String, Integer> cache = new LruCache<>(3);
    cache.put("a", 1);
    cache.get("a");
    cache.get("a");
    cache.get("x");
    Assert.assertEquals(2, cache.hitCount());
    Assert.assertEquals(1, cache.missCount());
    Assert.assertEquals("LruCache[maxSize=3,hits=2,misses=1,hitRate=66%]", cache.toString());
    Assert.assertEquals("LruCache[maxSize=3,hits=0,misses=0,hitRate=0%]",
        new LruCache<>(3).toString());
  }

  @Test
  public void nullKeysAndValuesRejected() {
    LruCache<String, Integer> cache = new LruCache<>(3);
    Assert.assertThrows(NullPointerException.class, () -> cache.get(null));
    Assert.assertThrows(NullPointerException.class, () -> cache.put(null, 1));
    Assert.assertThrows(NullPointerException.class, () -> cache.put("a", null));
    Assert.assertThrows(NullPointerException.class, () -> cache.remove(null));
  }

  @Test
  public void sizeOfAndEntryRemoved() {
    List<String> removed = new ArrayList<>();
    // the size of an entry is the length of its value, max. 10 characters
    LruCache<String, String> cache = new LruCache<String, String>(10) {
      @Override
      protected int sizeOf(String key, String value) {
        return value.length();
      }

      @Override
      protected void entryRemoved(boolean evicted, String key, String oldValue,
                                  String newValue) {
        removed.add((evicted ? "evicted " : "removed ") + key);
      }
    };

    cache.put("a", "12345");
    cache.put("b", "1234");
    Assert.assertEquals(9, cache.size());
    // 9 + 3 > 10: "a" is evicted
    cache.put("c", "123");
    Assert.assertEquals(7, cache.size());
    Assert.assertNull(cache.get("a"));
    // replacing "b" calls entryRemoved, not evicted
    cache.put("b", "12");
    Assert.assertEquals(5, cache.size());
    cache.remove("c");
    Assert.assertEquals("[evicted a, removed b, removed c]", removed.toString());
  }

  @Test
  public void createOnMiss() {
    LruCache<Integer, String> cache = new LruCache<Integer, String>(2) {
      @Override
      protected String create(Integer key) {
        return key < 0 ? null : "v" + key;
      }
    };
    Assert.assertEquals("v1", cache.get(1));
    Assert.assertEquals(1, cache.createCount());
    Assert.assertEquals("v1", cache.get(1));
    Assert.assertEquals(1, cache.hitCount());
    // create() returns null: nothing is cached
    Assert.assertNull(cache.get(-1));
    Assert.assertEquals(1, cache.size());
    // the created entries are evicted as well
    cache.get(2);
    cache.get(3);
    Assert.assertEquals(2, cache.size());
    Assert.assertFalse(cache.containsKey(1));
  }

}
