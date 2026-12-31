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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.Configuration;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeAccessRuleDAO;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.derived.HierarchyNodeChildren;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.users.UserPriviledgeTransitioner;
import com.enterprisepasswordsafe.ui.web.utils.ServletUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.ServletConfig;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link EditHierarchy}: node resolution and access diversion,
 * clipboard actions, and the attributes published for the editing JSP.
 *
 * <p>
 * The hierarchy and access-control paths are exercised against the embedded
 * Derby database, while the servlet request, response and session are mocked.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class EditHierarchyTests {

    private static final String EDIT_SUBNODES_JSP = "/subadmin/edit_subnodes.jsp";
    private static final String ADD_SUBNODE_JSP = "/subadmin/add_subnode.jsp";
    private static final String DIVERSION_ERROR =
            "You are not allowed access to the folder you requested. "
                    + "You have been diverted to a folder you can access.";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;
    @Mock
    ServletConfig config;
    @Mock
    ServletContext servletContext;

    private EditHierarchy servlet;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void initialiseServlet() throws ServletException {
        lenient().when(config.getServletContext()).thenReturn(servletContext);
        servlet = new EditHierarchy();
        servlet.init(config);
    }

    @AfterEach
    public void restoreConfiguration() throws SQLException {
        ConfigurationDAO configurationDAO = ConfigurationDAO.getInstance();
        configurationDAO.set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "A");
        configurationDAO.set(ConfigurationOption.HIDE_EMPTY_FOLDERS, Configuration.HIDE_EMPTY_FOLDERS_ON);
        configurationDAO.set(ConfigurationOption.DEFAULT_HIERARCHY_ACCESS_RULE, Configuration.HIERARCHY_ACCESS_ALLOW);
    }

    @Test
    public void missingNodeIdFallsBackToTheRootNode() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doGet(request, response);

        assertEquals(HierarchyNode.ROOT_NODE_ID, currentNodeIdStoredInSession());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void unknownNodeIdFallsBackToTheRootNode() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn("no-such-node");
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doGet(request, response);

        assertEquals(HierarchyNode.ROOT_NODE_ID, currentNodeIdStoredInSession());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void userContainerNodeIsRejected() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode userContainer = createNode("User container", HierarchyNode.ROOT_NODE_ID,
                HierarchyNode.USER_CONTAINER_NODE);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(userContainer.getNodeId());

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals("Access to that node is forbidden.", thrown.getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    /**
     * Regression coverage for issue #383: {@code HierarchyTools.getParentage()}
     * builds the list by repeatedly inserting at index zero, so it runs from
     * the root down to the node's immediate parent (that order feeds the
     * breadcrumb display). {@code findAccessibleAncestor} must walk the list
     * backwards and divert a denied node to its nearest accessible ancestor,
     * not to the always-accessible root at the head of the list.
     */
    @Test
    public void deniedNodeDivertsToTheNearestAccessibleAncestor() throws Exception {
        User admin = adminUser();
        User regularUser = regularUser(admin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "U");
        stubSessionUser(regularUser);
        stubForward(EDIT_SUBNODES_JSP);

        HierarchyNode top = createNode("Accessible top", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode middle = createNode("Accessible middle", top.getNodeId());
        HierarchyNode leaf = createNode("Denied leaf", middle.getNodeId());
        HierarchyNodeAccessRuleDAO.getInstance().setAccessibleByUser(leaf, regularUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(leaf.getNodeId());

        servlet.doGet(request, response);

        assertEquals(middle.getNodeId(),
                ((HierarchyNode) attribute(BaseServlet.NODE)).getNodeId());
        assertEquals(List.of(HierarchyNode.ROOT_NODE_ID, top.getNodeId()),
                nodeIds((List<HierarchyNode>) attribute(BaseServlet.NODE_PARENTAGE)));
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, DIVERSION_ERROR);
        verify(dispatcher).forward(request, response);
    }

    /**
     * When several ancestors are denied, the diversion must land on the
     * closest accessible one rather than on the root (issue #383).
     */
    @Test
    public void deniedNodeDivertsToTheClosestAccessibleAncestorWhenSeveralAreDenied() throws Exception {
        User admin = adminUser();
        User regularUser = regularUser(admin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "U");
        stubSessionUser(regularUser);
        stubForward(EDIT_SUBNODES_JSP);

        HierarchyNode top = createNode("Accessible top", HierarchyNode.ROOT_NODE_ID);
        HierarchyNode middle = createNode("Denied middle", top.getNodeId());
        HierarchyNode leaf = createNode("Denied leaf", middle.getNodeId());
        HierarchyNodeAccessRuleDAO.getInstance().setAccessibleByUser(middle, regularUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);
        HierarchyNodeAccessRuleDAO.getInstance().setAccessibleByUser(leaf, regularUser,
                HierarchyNodeAccessRuleDAO.ACCESIBILITY_DENIED);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(leaf.getNodeId());

        servlet.doGet(request, response);

        assertEquals(top.getNodeId(),
                ((HierarchyNode) attribute(BaseServlet.NODE)).getNodeId());
        assertEquals(List.of(HierarchyNode.ROOT_NODE_ID),
                nodeIds((List<HierarchyNode>) attribute(BaseServlet.NODE_PARENTAGE)));
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, DIVERSION_ERROR);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void deniedNodeWithNoAccessibleAncestorDivertsToRootWithError() throws Exception {
        User admin = adminUser();
        User regularUser = regularUser(admin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "U");
        configuration().set(ConfigurationOption.DEFAULT_HIERARCHY_ACCESS_RULE, Configuration.HIERARCHY_ACCESS_DENY);
        stubSessionUser(regularUser);
        stubForward(EDIT_SUBNODES_JSP);

        HierarchyNode deniedNode = createNode("Denied root child", HierarchyNode.ROOT_NODE_ID);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(deniedNode.getNodeId());

        servlet.doGet(request, response);

        assertEquals(HierarchyNode.ROOT_NODE_ID,
                ((HierarchyNode) attribute(BaseServlet.NODE)).getNodeId());
        assertEquals(List.of(), attribute(BaseServlet.NODE_PARENTAGE));
        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, DIVERSION_ERROR);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void userBelowMinimumLevelIsDeniedBeforeHierarchyWork() throws Exception {
        User admin = adminUser();
        User regularUser = regularUser(admin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "A");
        stubSessionUser(regularUser);

        ServletException thrown = assertThrows(ServletException.class,
                () -> servlet.doGet(request, response));

        assertEquals("There was a problem editing the hierarchy.", thrown.getMessage());
        assertTrue(thrown.getCause() instanceof GeneralSecurityException);
        assertEquals("You are not authorised to perform the requested action.",
                thrown.getCause().getMessage());
        verify(request, never()).getRequestDispatcher(anyString());
        verify(request, never()).setAttribute(eq(BaseServlet.NODE), any());
    }

    @Test
    public void addRedirectsToTheSubNodePage() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode node = createNode("Add target");
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(node.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.ADD_ACTION);
        when(request.getContextPath()).thenReturn("/eps");

        servlet.doGet(request, response);

        verify(response).sendRedirect("/eps" + ADD_SUBNODE_JSP);
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void staleUnknownNodeActionDoesNotPerformTheAction() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn("no-longer-valid");
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.COPY_ACTION);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doGet(request, response);

        // The unknown node fell back to root, so the old node ID no longer
        // matches the resolved node and the action is discarded.
        assertEquals(HierarchyNode.ROOT_NODE_ID, currentNodeIdStoredInSession());
        verify(session, never()).setAttribute(eq(BaseServlet.ACTION_PARAMETER), any());
        verify(session, never()).setAttribute(eq(BaseServlet.NODE_LIST_PARAMETER), any());
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void copyWithoutSelectionSetsAnErrorAndDoesNotStoreSelection() throws Exception {
        assertSelectionActionWithoutSelection(EditHierarchy.COPY_ACTION,
                "Copy failed, No items were selected.");
    }

    @Test
    public void cutWithoutSelectionSetsAnErrorAndDoesNotStoreSelection() throws Exception {
        assertSelectionActionWithoutSelection(EditHierarchy.CUT_ACTION,
                "Cut failed, No items were selected.");
    }

    @Test
    public void deepCopyWithoutSelectionSetsAnErrorAndDoesNotStoreSelection() throws Exception {
        assertSelectionActionWithoutSelection(EditHierarchy.DEEP_COPY_ACTION,
                "Copy failed, No items were selected.");
    }

    @Test
    public void selectionResolvesPasswordNodeIdsAndStoresSessionAttributes() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode folder = createNode("Selection folder");
        HierarchyNode sibling = createNode("Selected sibling");
        String passwordId = createObjectUnder(folder.getNodeId(), admin);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(folder.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.COPY_ACTION);
        when(request.getParameterValues(BaseServlet.NODE_LIST_PARAMETER))
                .thenReturn(new String[] { "p_" + passwordId, sibling.getNodeId() });
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doGet(request, response);

        String resolvedNodeId = HierarchyNodeDAO.getInstance()
                .getNodeIDForObject(folder.getNodeId(), passwordId);
        ArgumentCaptor<Object> nodesCaptor = ArgumentCaptor.forClass(Object.class);
        verify(session).setAttribute(eq(BaseServlet.ACTION_PARAMETER), eq(EditHierarchy.COPY_ACTION));
        verify(session).setAttribute(eq(BaseServlet.NODE_LIST_PARAMETER), nodesCaptor.capture());
        assertArrayEquals(new String[] { resolvedNodeId, sibling.getNodeId() },
                (String[]) nodesCaptor.getValue());
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The selected items have been copied.");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void pasteWithoutClipboardStateSetsAnErrorAndCleansSession() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode target = createNode("Paste target");
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(target.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.PASTE_ACTION);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "Paste failed. No items have been cut or copied.");
        verify(session).removeAttribute(BaseServlet.ACTION_PARAMETER);
        verify(session).removeAttribute(BaseServlet.NODE_LIST_PARAMETER);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void pasteCopiedNodesCreatesACopyAndCleansSession() throws Exception {
        assertPasteDispatch(EditHierarchy.COPY_ACTION, false);
    }

    @Test
    public void pasteDeepCopiedNodesCreatesTheSubtreeAndCleansSession() throws Exception {
        assertPasteDispatch(EditHierarchy.DEEP_COPY_ACTION, true);
    }

    @Test
    public void pasteCutNodesMovesTheNodeAndCleansSession() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode source = createNode("Moved source");
        HierarchyNode target = createNode("Move target");
        stubClipboard(EditHierarchy.CUT_ACTION, source.getNodeId());
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(target.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.PASTE_ACTION);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doPost(request, response);

        assertEquals(target.getNodeId(), HierarchyNodeDAO.getInstance().getById(source.getNodeId()).getParentId());
        verify(session).removeAttribute(BaseServlet.ACTION_PARAMETER);
        verify(session).removeAttribute(BaseServlet.NODE_LIST_PARAMETER);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void pasteSkipsMissingNodesAndProcessesAvailableNodes() throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode source = createNode("Partially available source");
        HierarchyNode target = createNode("Partially available target");
        stubClipboard(EditHierarchy.COPY_ACTION, source.getNodeId(), "missing-node-id");
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(target.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.PASTE_ACTION);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doPost(request, response);

        assertEquals(1, childNodesNamed(target, source.getName()).size());
        verify(session).removeAttribute(BaseServlet.ACTION_PARAMETER);
        verify(session).removeAttribute(BaseServlet.NODE_LIST_PARAMETER);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void successfulRenderPublishesNodeParentageAndFilteredChildrenThenForwards() throws Exception {
        User admin = adminUser();
        User regularUser = regularUser(admin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "U");
        stubSessionUser(regularUser);
        stubForward(EDIT_SUBNODES_JSP);

        HierarchyNode top = createNode("Render top");
        HierarchyNode folder = createNode("Render folder", top.getNodeId());
        HierarchyNode visibleChild = createNode("Visible child", folder.getNodeId());
        createNode("Empty child", folder.getNodeId());
        String passwordId = createObjectUnder(visibleChild.getNodeId(), admin);
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        UserAccessControlDAO.getInstance().create(regularUser, password, PasswordPermission.READ);
        String directPasswordId = createObjectUnder(folder.getNodeId(), admin);
        Password directPassword = PasswordDAO.getInstance().getById(admin, directPasswordId);
        UserAccessControlDAO.getInstance().create(regularUser, directPassword, PasswordPermission.READ);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(folder.getNodeId());

        servlet.doGet(request, response);

        assertEquals(folder.getNodeId(), ((HierarchyNode) attribute(BaseServlet.NODE)).getNodeId());
        assertEquals(List.of(HierarchyNode.ROOT_NODE_ID, top.getNodeId()),
                nodeIds((List<HierarchyNode>) attribute(BaseServlet.NODE_PARENTAGE)));
        HierarchyNodeChildren children = (HierarchyNodeChildren) attribute(BaseServlet.NODE_CHILDREN);
        assertEquals(List.of(visibleChild.getNodeId()), nodeIds(children.getNodes()));
        assertTrue(children.getObjects().stream().anyMatch(p -> directPasswordId.equals(p.getId())));
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void subadminWithSubadminEditLevelIncludesEmptyFolders() throws Exception {
        User admin = adminUser();
        User subadmin = regularUser(admin);
        new UserPriviledgeTransitioner().makeSubadmin(admin, subadmin);
        configuration().set(ConfigurationOption.EDIT_USER_MINIMUM_USER_LEVEL, "S");
        configuration().set(ConfigurationOption.HIDE_EMPTY_FOLDERS, Configuration.HIDE_EMPTY_FOLDERS_ON);
        stubSessionUser(subadmin);
        stubForward(EDIT_SUBNODES_JSP);

        HierarchyNode folder = createNode("Subadmin folder");
        createNode("Subadmin visible parent", folder.getNodeId());
        createNode("Subadmin empty child", folder.getNodeId());
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(folder.getNodeId());

        servlet.doGet(request, response);

        HierarchyNodeChildren children = (HierarchyNodeChildren) attribute(BaseServlet.NODE_CHILDREN);
        assertEquals(2, children.getNodes().size());
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // Helpers

    private void assertSelectionActionWithoutSelection(final String action, final String expectedError)
            throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode folder = createNode("No selection " + action);
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(folder.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(action);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doGet(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE, expectedError);
        verify(session, never()).setAttribute(eq(BaseServlet.ACTION_PARAMETER), any());
        verify(session, never()).setAttribute(eq(BaseServlet.NODE_LIST_PARAMETER), any());
        verify(dispatcher).forward(request, response);
    }

    private void assertPasteDispatch(final String clipboardAction, final boolean deepCopy)
            throws Exception {
        User admin = adminUser();
        stubSessionUser(admin);
        HierarchyNode source = createNode("Pasted source");
        if (deepCopy) {
            createNode("Pasted source child", source.getNodeId());
        }
        HierarchyNode target = createNode("Pasted target");
        stubClipboard(clipboardAction, source.getNodeId());
        when(request.getParameter(ServletUtils.NODE_ID_PARAMETER)).thenReturn(target.getNodeId());
        when(request.getParameter(BaseServlet.ACTION_PARAMETER)).thenReturn(EditHierarchy.PASTE_ACTION);
        stubForward(EDIT_SUBNODES_JSP);

        servlet.doPost(request, response);

        HierarchyNode copiedSource = onlyChildNamed(target, source.getName());
        assertEquals(1, childNodesNamed(target, source.getName()).size());
        if (deepCopy) {
            assertEquals(1, childNodesNamed(copiedSource, "Pasted source child").size());
        }
        verify(session).removeAttribute(BaseServlet.ACTION_PARAMETER);
        verify(session).removeAttribute(BaseServlet.NODE_LIST_PARAMETER);
        verify(dispatcher).forward(request, response);
    }

    private void stubSessionUser(final User user) {
        lenient().when(request.getSession()).thenReturn(session);
        lenient().when(request.getSession(true)).thenReturn(session);
        when(request.getSession(false)).thenReturn(session);
        when(session.getAttribute(LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE)).thenReturn(user);
    }

    private void stubClipboard(final String action, final String... nodeIds) {
        when(session.getAttribute(BaseServlet.ACTION_PARAMETER)).thenReturn(action);
        when(session.getAttribute(BaseServlet.NODE_LIST_PARAMETER)).thenReturn(nodeIds);
    }

    private void stubForward(final String path) throws Exception {
        when(request.getRequestDispatcher(path)).thenReturn(dispatcher);
    }

    private ConfigurationDAO configuration() {
        return ConfigurationDAO.getInstance();
    }

    private HierarchyNode createNode(final String name) throws Exception {
        return createNode(name, HierarchyNode.ROOT_NODE_ID);
    }

    private HierarchyNode createNode(final String name, final String parentId) throws Exception {
        return createNode(name, parentId, HierarchyNode.CONTAINER_NODE);
    }

    private HierarchyNode createNode(final String name, final String parentId, final int type)
            throws Exception {
        String uniqueName = name + " " + Long.toString(System.nanoTime());
        HierarchyNode node = new HierarchyNode(uniqueName, parentId, type);
        HierarchyNodeDAO.getInstance().store(node);
        return node;
    }

    private String createObjectUnder(final String parentId, final User admin) throws Exception {
        String runId = Long.toString(System.nanoTime());
        Password password = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        PasswordDAO.getInstance().storeNewPassword(password, admin);
        HierarchyNode objectNode = new HierarchyNode(password.getId(), parentId,
                HierarchyNode.OBJECT_NODE);
        HierarchyNodeDAO.getInstance().store(objectNode);
        return password.getId();
    }

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    private User regularUser(final User admin) throws Exception {
        String runId = Long.toString(System.nanoTime());
        return UserDAO.getInstance().createUser(admin, "user" + runId, "Edit Hierarchy User",
                "password", "user" + runId + "@example.com");
    }

    private String currentNodeIdStoredInSession() {
        ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
        verify(session, atLeastOnce()).setAttribute(eq(ServletUtils.NODE_ID_PARAMETER), captor.capture());
        return (String) captor.getValue();
    }

    private Object attribute(final String name) {
        ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
        verify(request, atLeastOnce()).setAttribute(eq(name), captor.capture());
        return captor.getValue();
    }

    private List<String> nodeIds(Iterable<HierarchyNode> nodes) {
        List<String> result = new ArrayList<>();
        for (HierarchyNode node : nodes) {
            result.add(node.getNodeId());
        }
        return result;
    }

    private List<HierarchyNode> childNodesNamed(final HierarchyNode parent, final String namePrefix)
            throws SQLException {
        List<HierarchyNode> result = new ArrayList<>();
        for (HierarchyNode child : HierarchyNodeDAO.getInstance().getAllChildren(parent)) {
            if (child.getName().startsWith(namePrefix)) {
                result.add(child);
            }
        }
        return result;
    }

    private HierarchyNode onlyChildNamed(final HierarchyNode parent, final String namePrefix)
            throws SQLException {
        List<HierarchyNode> children = childNodesNamed(parent, namePrefix);
        assertEquals(1, children.size());
        return children.get(0);
    }

}