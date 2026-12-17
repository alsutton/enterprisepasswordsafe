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

package com.enterprisepasswordsafe.database;

import com.enterprisepasswordsafe.ui.web.servlets.Sitemap;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Test cases for the Sitemap servlet.
 *
 * <p>All tests share a single embedded database, so node names are made
 * unique per test run and assertions only consider the nodes created by the
 * test in question.</p>
 */
public class SitemapTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testAdminSeesWholeHierarchyInDepthFirstOrder()
            throws SQLException, GeneralSecurityException, NoSuchAlgorithmException {
        String runId = Long.toString(System.currentTimeMillis());
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode bFolder = new HierarchyNode("B Folder " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(bFolder);

        HierarchyNode aFolder = new HierarchyNode("A Folder " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(aFolder);

        HierarchyNode aSubFolder = new HierarchyNode("A Sub Folder " + runId,
                aFolder.getNodeId(), HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(aSubFolder);

        List<Sitemap.SitemapEntry> sitemap = new Sitemap().buildSitemap(getAdminUser());

        // The first entry must always be the root node.
        Assertions.assertEquals(0, sitemap.getFirst().getDepth());
        Assertions.assertEquals(HierarchyNode.ROOT_NODE_ID, sitemap.getFirst().getNode().getNodeId());

        // Our nodes must appear depth-first, in name order, at the correct
        // depths. Other nodes in the shared database are ignored.
        List<String> rendered = new ArrayList<>();
        for (Sitemap.SitemapEntry entry : sitemap) {
            if (entry.getNode().getName().endsWith(runId)) {
                rendered.add(entry.getDepth() + ":" + entry.getNode().getName());
            }
        }

        Assertions.assertEquals(List.of(
                "1:A Folder " + runId,
                "2:A Sub Folder " + runId,
                "1:B Folder " + runId),
                rendered);
    }

    @Test
    public void testUserContainerNodesAreNotIncluded()
            throws SQLException, GeneralSecurityException, NoSuchAlgorithmException {
        String runId = Long.toString(System.currentTimeMillis());
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode userContainer = new HierarchyNode("Personal Space " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.USER_CONTAINER_NODE);
        nodeDAO.store(userContainer);

        List<Sitemap.SitemapEntry> sitemap = new Sitemap().buildSitemap(getAdminUser());

        for (Sitemap.SitemapEntry entry : sitemap) {
            Assertions.assertNotEquals("Personal Space " + runId, entry.getNode().getName());
        }
    }

    @Test
    public void testNonAdminDoesNotSeeDeniedNodes()
            throws SQLException, GeneralSecurityException, NoSuchAlgorithmException {
        String runId = Long.toString(System.currentTimeMillis());

        User user = new User("sitemap-user-" + runId, "password", "Sitemap User",
                "sitemap-user@example.com");
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
        UserDAO.getInstance().write(user, adminGroup, "password");
        user.decryptAccessKey("password");

        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();

        HierarchyNode publicFolder = new HierarchyNode("Public Folder " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(publicFolder);

        HierarchyNode publicSubFolder = new HierarchyNode("Public Sub Folder " + runId,
                publicFolder.getNodeId(), HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(publicSubFolder);

        HierarchyNode secretFolder = new HierarchyNode("Secret Folder " + runId,
                HierarchyNode.ROOT_NODE_ID, HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(secretFolder);

        HierarchyNode secretSubFolder = new HierarchyNode("Secret Sub Folder " + runId,
                secretFolder.getNodeId(), HierarchyNode.CONTAINER_NODE);
        nodeDAO.store(secretSubFolder);

        // The tests share a database, so other container nodes may already be
        // present under the root. Give the user an explicit rule for every
        // folder in the hierarchy so the sitemap can be built: everything
        // except the secret folder is accessible.
        allowAllFolders(user,
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID),
                secretFolder.getNodeId());

        List<Sitemap.SitemapEntry> sitemap = new Sitemap().buildSitemap(user);

        List<String> names = new ArrayList<>();
        for (Sitemap.SitemapEntry entry : sitemap) {
            names.add(entry.getNode().getName());
        }

        Assertions.assertTrue(names.contains("Public Folder " + runId));
        Assertions.assertTrue(names.contains("Public Sub Folder " + runId));
        Assertions.assertFalse(names.contains("Secret Folder " + runId));
        Assertions.assertFalse(names.contains("Secret Sub Folder " + runId));
    }

    /**
     * Gives the user an explicit access rule for every folder in the hierarchy,
     * denying access to the folder with the given ID and allowing everything
     * else. Needed because user-level rules take precedence over the default
     * behaviour in the access rule DAO.
     */
    private void allowAllFolders(final User theUser,
                                 final HierarchyNode theNode,
                                 final String theDeniedNodeId)
            throws SQLException, GeneralSecurityException {
        HierarchyNodeDAO nodeDAO = HierarchyNodeDAO.getInstance();
        HierarchyNodeAccessRuleDAO accessRuleDAO = HierarchyNodeAccessRuleDAO.getInstance();

        for (HierarchyNode child : nodeDAO.getAllChildren(theNode)) {
            if (child.getType() == HierarchyNode.CONTAINER_NODE) {
                byte accessibility = child.getNodeId().equals(theDeniedNodeId)
                        ? HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED
                        : HierarchyNodeAccessRuleDAO.ACCESIBILITY_ALLOWED;
                accessRuleDAO.setAccessibleByUser(child, theUser, accessibility);
                allowAllFolders(theUser, child, theDeniedNodeId);
            }
        }
    }
}