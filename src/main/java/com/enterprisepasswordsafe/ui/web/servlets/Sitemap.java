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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Presents the whole password hierarchy as a sitemap so that folders can be
 * seen at a glance, no matter how deep they are. Only folders the user is
 * allowed to access are included; personal (user container) folders are
 * omitted as they are reached through the Personal view.
 */
public final class Sitemap extends HttpServlet {

    /**
     * One row of the sitemap: a hierarchy node and its depth in the tree.
     */
    public static final class SitemapEntry {

        private final int depth;

        private final HierarchyNode node;

        public SitemapEntry(final int theDepth, final HierarchyNode theNode) {
            depth = theDepth;
            node = theNode;
        }

        public int getDepth() {
            return depth;
        }

        public HierarchyNode getNode() {
            return node;
        }
    }

    @Override
    protected void doGet(final HttpServletRequest request,
                         final HttpServletResponse response)
            throws ServletException, IOException {
        User user = SecurityUtils.getRemoteUser(request);

        try {
            request.setAttribute("sitemap", buildSitemap(user));
        } catch (SQLException | GeneralSecurityException e) {
            throw new ServletException("The sitemap could not be generated.", e);
        }

        request.getRequestDispatcher("/system/sitemap.jsp").forward(request, response);
    }

    /**
     * Builds a flattened, depth-first representation of the part of the
     * hierarchy the given user is allowed to see.
     *
     * @param theUser The user to build the sitemap for.
     *
     * @return The sitemap entries, starting with the root node.
     */
    public List<SitemapEntry> buildSitemap(final User theUser)
            throws SQLException, GeneralSecurityException {
        List<SitemapEntry> entries = new ArrayList<>();

        HierarchyNode rootNode =
                HierarchyNodeDAO.getInstance().getById(HierarchyNode.ROOT_NODE_ID);
        addNodeRecursively(entries, rootNode, 0, theUser);

        return entries;
    }

    private void addNodeRecursively(final List<SitemapEntry> entries,
                                    final HierarchyNode node,
                                    final int depth,
                                    final User theUser)
            throws SQLException, GeneralSecurityException {
        entries.add(new SitemapEntry(depth, node));

        Collection<HierarchyNode> children =
                HierarchyNodeDAO.getInstance().getChildrenContainerNodesForUser(
                        node, theUser, true, null);
        List<HierarchyNode> sortedChildren = new ArrayList<>(children);
        sortedChildren.removeIf(child ->
                child.getType() == HierarchyNode.USER_CONTAINER_NODE);
        Collections.sort(sortedChildren);

        for (HierarchyNode child : sortedChildren) {
            addNodeRecursively(entries, child, depth + 1, theUser);
        }
    }

    @Override
    public String getServletInfo() {
        return "Displays the entire hierarchy the user can access as a sitemap.";
    }
}
