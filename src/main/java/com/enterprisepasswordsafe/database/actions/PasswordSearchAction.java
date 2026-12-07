/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

package com.enterprisepasswordsafe.database.actions;

import com.enterprisepasswordsafe.database.AccessControledObject;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.derived.HierarchyNodeSummary;
import com.enterprisepasswordsafe.engine.hierarchy.Summaries;
import com.enterprisepasswordsafe.engine.users.UserClassifier;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

public class PasswordSearchAction implements NodeObjectAction {

    /**
     * Comparator ordering passwords by username (case-insensitive), falling
     * back to location and then case-sensitive username comparison. This
     * mirrors the behaviour of the Explorer screen so search results are
     * presented in a consistent order.
     */
    private static final Comparator<Password> USERNAME_COMPARATOR =
            (password0, password1) -> {
        int comparison = compareKeys(
                password0 == null ? null : password0.getUsername(),
                password1 == null ? null : password1.getUsername());
        if (comparison != 0) {
            return comparison;
        }

        return compareKeys(
                password0 == null ? null : password0.getLocation(),
                password1 == null ? null : password1.getLocation());
    };

    private static int compareKeys(String key0, String key1) {
        if (key0 == null) {
            return key1 == null ? 0 : Integer.MIN_VALUE;
        }
        if (key1 == null) {
            return Integer.MAX_VALUE;
        }

        int caseInsensitiveComparison = key0.compareToIgnoreCase(key1);
        if (caseInsensitiveComparison != 0) {
            return caseInsensitiveComparison;
        }

        return key0.compareTo(key1);
    }

    private final List<Predicate<Password>> tests;

    private final Map<String,List<Password>> results;

    private int resultCount;

    private final boolean userIsAdministrator;

    private final Summaries summaries = new Summaries();

    public PasswordSearchAction( final User theUser, final List<Predicate<Password>> testList)
            throws SQLException {
        tests = testList;
        results = new HashMap<>();
        resultCount = 0;
        userIsAdministrator = new UserClassifier().isAdministrator(theUser);
    }

    @Override
	public final void process(final HierarchyNode node, final AccessControledObject aco) {
        if (aco == null) {
            return;
        }

        Password password = (Password) aco;
        if (!userIsAdministrator && !password.isEnabled()) {
        	return;
        }

        for(Predicate<Password> test : tests) {
            if (!test.test(password)) {
                return;
            }
        }

        String nodeId = node.getNodeId();
        List<Password> theList = results.computeIfAbsent(nodeId, k -> new ArrayList<>());
        theList.add(password);

        resultCount++;
    }

    public final Map<HierarchyNodeSummary,List<Password>> getResults() {
        Map<HierarchyNodeSummary,List<Password>> expandedResults = new TreeMap<>();
        for(Map.Entry<String, List<Password>> entry : results.entrySet()) {
            try {
                HierarchyNodeSummary summary = summaries.getSummary(entry.getKey());
                List<Password> passwords = new ArrayList<>(entry.getValue());
                passwords.sort(USERNAME_COMPARATOR);
                expandedResults.put(summary, passwords);
            } catch( SQLException e ) {
                Logger.getAnonymousLogger().log(Level.SEVERE, "Problem getting summary for "+entry.getKey(), e);
            }
        }

        return expandedResults;
    }

    public final int getResultCount() {
    	return resultCount;
    }
}
