package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import graphql.annotations.annotationTypes.GraphQLTypeExtension;
import org.jahia.modules.graphql.provider.dxm.DXGraphQLProvider;

/** Adds the one query field of the module. */
@GraphQLTypeExtension(DXGraphQLProvider.Query.class)
@GraphQLDescription("The queries of the Security Event Log module")
public final class SecurityEventLogQueryExtension {

    private SecurityEventLogQueryExtension() {
        // static field only
    }

    @GraphQLField
    @GraphQLName("securityEventLog")
    @GraphQLDescription("The queries of the Security Event Log module")
    public static SecurityEventLogQuery securityEventLog() {
        return new SecurityEventLogQuery();
    }
}
