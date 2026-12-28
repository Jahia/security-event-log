package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.admin.AdminPermission;
import org.jahia.community.securityeventlog.admin.SettingsService;
import org.jahia.modules.graphql.provider.dxm.security.GraphQLRequiresPermission;

/** The queries of the module. */
@GraphQLName("SecurityEventLogQuery")
@GraphQLDescription("The queries of the Security Event Log module")
public class SecurityEventLogQuery {

    @GraphQLField
    @GraphQLName("settings")
    @GraphQLDescription("The stored settings of the module")
    @GraphQLRequiresPermission(AdminPermission.NAME)
    public GqlSettings getSettings() {
        return new GqlSettings(SettingsAccess.call(SettingsService::read));
    }
}
