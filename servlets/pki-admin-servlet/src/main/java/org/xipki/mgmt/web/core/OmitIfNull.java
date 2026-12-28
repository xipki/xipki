// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * {@link Json} does not write the field if its value is {@code null}. Used for fields added
 * after the JSON format has been fixed, e.g. as input of idempotency hashes: the encoding of
 * existing requests does not change.
 *
 * @author Lijun Liao (xipki)
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
public @interface OmitIfNull {
}
