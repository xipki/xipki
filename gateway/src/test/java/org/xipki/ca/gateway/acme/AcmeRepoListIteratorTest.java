// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.junit.Assert;
import org.junit.Test;

import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Tests {@link AcmeRepo.ListIterator}.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeRepoListIteratorTest {

  @Test
  public void testIterate() {
    Iterator<Long> it = new AcmeRepo.ListIterator<>(List.of(1L, 2L));
    Assert.assertTrue(it.hasNext());
    Assert.assertEquals(Long.valueOf(1), it.next());
    Assert.assertEquals(Long.valueOf(2), it.next());
    Assert.assertFalse(it.hasNext());
    Assert.assertThrows(NoSuchElementException.class, it::next);
    // still exhausted
    Assert.assertFalse(it.hasNext());
    Assert.assertThrows(NoSuchElementException.class, it::next);
  }

  @Test
  public void testEmpty() {
    Iterator<Long> it = new AcmeRepo.ListIterator<>(List.of());
    Assert.assertFalse(it.hasNext());
    Assert.assertThrows(NoSuchElementException.class, it::next);
  }

}
