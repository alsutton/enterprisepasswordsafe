/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.database;

/**
 * Hierarchy node accessibility resolution with group precedence: the rules
 * inherited from the user's groups are consulted first, and the user's own
 * rule is the fallback when no group has an explicit rule.
 *
 * <p>
 * The resolution algorithm lives in {@link HierarchyNodeAccessRuleDAO};
 * this class only selects the order.
 * </p>
 */
public final class HierarchyNodeAccessRuleDAOGroupPrecedent
	extends HierarchyNodeAccessRuleDAO {

    @Override
	protected Precedence getPrecedence() {
        return Precedence.GROUP;
    }

    //------------------------

    private static final class InstanceHolder {
        static final HierarchyNodeAccessRuleDAOGroupPrecedent INSTANCE = new HierarchyNodeAccessRuleDAOGroupPrecedent();
    }

    /**
     * The group-precedence instance. Note that calling
     * {@code HierarchyNodeAccessRuleDAOGroupPrecedent.getInstance()} on a
     * subclass without this method would silently resolve to the base
     * class's configuration-driven {@code getInstance()}.
     */
    public static HierarchyNodeAccessRuleDAOGroupPrecedent getInstance() {
        return InstanceHolder.INSTANCE;
    }
}
