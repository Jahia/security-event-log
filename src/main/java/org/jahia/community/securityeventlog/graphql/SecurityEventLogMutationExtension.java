package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import graphql.annotations.annotationTypes.GraphQLTypeExtension;
import org.jahia.modules.graphql.provider.dxm.DXGraphQLProvider;

/** Adds the one mutation field of the module. */
@GraphQLTypeExtension(DXGraphQLProvider.Mutation.class)
@GraphQLDescription("The mutations of the Security Event Log module")
public final class SecurityEventLogMutationExtension {

    private SecurityEventLogMutationExtension() {
        // static field only
    }

    @GraphQLField
    @GraphQLName("securityEventLog")
    @GraphQLDescription("The mutations of the Security Event Log module")
    public static SecurityEventLogMutation securityEventLog() {
        return new SecurityEventLogMutation();
    }
}
