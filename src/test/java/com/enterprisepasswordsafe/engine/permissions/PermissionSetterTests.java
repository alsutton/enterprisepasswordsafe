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

package com.enterprisepasswordsafe.engine.permissions;

import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.GroupAccessControlDAO;
import com.enterprisepasswordsafe.database.GroupDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserAccessControlDAO;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;

/**
 * Regression tests for {@link PermissionSetter} (issue #366): with
 * overwriteExistingPermissions=true the requested access controls must be
 * written even when a control already exists (previously the overwrite flag
 * forced the "has existing permissions" check to true and nothing was
 * written), and every control written must carry the accessor's id so the
 * DAO insert does not fail on the not-null accessor column.
 */
public class PermissionSetterTests {

    private UserDAO userDAO;
    private GroupDAO groupDAO;
    private UserAccessControlDAO userAccessControlDAO;
    private GroupAccessControlDAO groupAccessControlDAO;
    private User adminUser;
    private Group adminGroup;
    private User targetUser;
    private Group targetGroup;
    private Password password;
    private AccessControl adminAccessControl;

    private PermissionSetter setter;

    @BeforeEach
    public void setUp()
            throws Exception {
        userDAO = Mockito.mock(UserDAO.class);
        groupDAO = Mockito.mock(GroupDAO.class);
        userAccessControlDAO = Mockito.mock(UserAccessControlDAO.class);
        groupAccessControlDAO = Mockito.mock(GroupAccessControlDAO.class);
        adminUser = Mockito.mock(User.class);
        adminGroup = Mockito.mock(Group.class);
        targetUser = Mockito.mock(User.class);
        targetGroup = Mockito.mock(Group.class);
        password = Mockito.mock(Password.class);
        adminAccessControl = Mockito.mock(AccessControl.class);

        Mockito.when(userDAO.getAdminUser(adminGroup)).thenReturn(adminUser);
        Mockito.when(userDAO.getByIdDecrypted("user-id", adminGroup)).thenReturn(targetUser);
        Mockito.when(groupDAO.getByIdDecrypted("group-id", adminUser)).thenReturn(targetGroup);
        Mockito.when(targetUser.getId()).thenReturn("user-id");
        Mockito.when(targetGroup.getId()).thenReturn("group-id");
        Mockito.when(password.getId()).thenReturn("password-id");
        Mockito.when(adminAccessControl.getReadKey()).thenReturn(Mockito.mock(PublicKey.class));
        Mockito.when(adminAccessControl.getModifyKey()).thenReturn(Mockito.mock(PrivateKey.class));

        setter = new PermissionSetter(userDAO, groupDAO, userAccessControlDAO,
                groupAccessControlDAO, adminGroup);
    }

    @Test
    public void testOverwriteTrueWritesUserAccessControlEvenWhenOneExists()
            throws Exception {
        Mockito.when(userAccessControlDAO.get(targetUser, password))
                .thenReturn(Mockito.mock(UserAccessControl.class));

        setter.storeUserPermissions(adminAccessControl, password,
                Map.of("user-id", PasswordPermission.MODIFY), true);

        ArgumentCaptor<UserAccessControl> captor =
                ArgumentCaptor.forClass(UserAccessControl.class);
        Mockito.verify(userAccessControlDAO).write(Mockito.eq(targetUser), captor.capture());
        UserAccessControl written = captor.getValue();
        Assertions.assertEquals("user-id", written.getUserId(),
                "The written control must carry the accessor's id");
        Assertions.assertEquals("password-id", written.getItemId());
        Assertions.assertSame(adminAccessControl.getReadKey(), written.getReadKey());
        Assertions.assertSame(adminAccessControl.getModifyKey(), written.getModifyKey(),
                "MODIFY permission should carry the modify key");
    }

    @Test
    public void testOverwriteFalseSkipsUserAccessControlWhenOneExists()
            throws Exception {
        Mockito.when(userAccessControlDAO.get(targetUser, password))
                .thenReturn(Mockito.mock(UserAccessControl.class));

        setter.storeUserPermissions(adminAccessControl, password,
                Map.of("user-id", PasswordPermission.READ), false);

        Mockito.verify(userAccessControlDAO, Mockito.never())
                .write(Mockito.any(User.class), Mockito.any(UserAccessControl.class));
    }

    @Test
    public void testOverwriteFalseWritesUserAccessControlWhenNoneExists()
            throws Exception {
        Mockito.when(userAccessControlDAO.get(targetUser, password)).thenReturn(null);

        setter.storeUserPermissions(adminAccessControl, password,
                Map.of("user-id", PasswordPermission.READ), false);

        ArgumentCaptor<UserAccessControl> captor =
                ArgumentCaptor.forClass(UserAccessControl.class);
        Mockito.verify(userAccessControlDAO).write(Mockito.eq(targetUser), captor.capture());
        Assertions.assertEquals("user-id", captor.getValue().getUserId());
        Assertions.assertNull(captor.getValue().getModifyKey(),
                "READ permission should not store a modify key");
    }

    @Test
    public void testOverwriteTrueWritesGroupAccessControlEvenWhenOneExists()
            throws Exception {
        Mockito.when(groupAccessControlDAO.get(targetGroup, password))
                .thenReturn(Mockito.mock(GroupAccessControl.class));

        setter.storeGroupPermissions(adminAccessControl, password,
                Map.of("group-id", PasswordPermission.MODIFY), true);

        ArgumentCaptor<GroupAccessControl> captor =
                ArgumentCaptor.forClass(GroupAccessControl.class);
        Mockito.verify(groupAccessControlDAO).write(Mockito.eq(targetGroup), captor.capture());
        GroupAccessControl written = captor.getValue();
        Assertions.assertEquals("group-id", written.getGroupId(),
                "The written control must carry the accessor's id");
        Assertions.assertEquals("password-id", written.getItemId());
        Assertions.assertNotNull(written.getModifyKey(),
                "MODIFY permission should carry the modify key");
    }

    @Test
    public void testOverwriteFalseSkipsGroupAccessControlWhenOneExists()
            throws Exception {
        Mockito.when(groupAccessControlDAO.get(targetGroup, password))
                .thenReturn(Mockito.mock(GroupAccessControl.class));

        setter.storeGroupPermissions(adminAccessControl, password,
                Map.of("group-id", PasswordPermission.READ), false);

        Mockito.verify(groupAccessControlDAO, Mockito.never())
                .write(Mockito.any(Group.class), Mockito.any(GroupAccessControl.class));
    }
}
