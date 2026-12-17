/*
* Licensed to the Apache Software Foundation (ASF) under one or more
* contributor license agreements.  See the NOTICE file distributed with
* this work for additional information regarding copyright ownership.
* The ASF licenses this file to You under the Apache License, Version 2.0
* (the "License"); you may not use this file except in compliance with
* the License.  You may obtain a copy of the License at
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/
package org.apache.catalina.realm;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Role;
import org.apache.catalina.User;
import org.apache.catalina.core.StandardContext;
import org.apache.catalina.core.StandardWrapper;
import org.apache.catalina.users.MemoryUserDatabase;

/**
 * A servlet's security-role-ref is not a role alias inside the Realm. It is
 * resolved by Request.isUserInRole() only, so it must not widen what a
 * UserDatabaseRealm grants when it checks a declarative security constraint.
 * Only the role mappings of the Context apply there.
 */
public class TestUserDatabaseRealm {

    @Test
    public void testSecurityRoleRefIsNotARoleAlias() {
        MemoryUserDatabase database = new MemoryUserDatabase("test");
        Role manager = database.createRole("manager", "Manager");
        User user = database.createUser("tomcat", "tomcat", "Tomcat");
        user.addRole(manager);

        StandardContext context = new StandardContext();
        context.addRoleMapping("mapped", "manager");
        StandardWrapper wrapper = new StandardWrapper();
        wrapper.setParent(context);
        wrapper.addSecurityReference("alias", "manager");

        UserDatabaseRealm realm = new UserDatabaseRealm();
        realm.database = database;

        Assert.assertTrue(realm.hasRole(wrapper, user, "manager"));
        // The role mapping of the Context still applies
        Assert.assertTrue(realm.hasRole(wrapper, user, "mapped"));
        // The security-role-ref of the servlet does not
        Assert.assertFalse(realm.hasRole(wrapper, user, "alias"));
    }
}
