package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.admin.SettingsError;

/** One value that the module refused. */
@GraphQLName("SecurityEventLogSettingsError")
@GraphQLDescription("One value that the module refused")
public class GqlSettingsError {

    private final SettingsError error;

    GqlSettingsError(SettingsError error) {
        this.error = error;
    }

    @GraphQLField
    @GraphQLName("key")
    @GraphQLDescription("The key whose value is not valid")
    public String getKey() {
        return error.getKey();
    }

    @GraphQLField
    @GraphQLName("item")
    @GraphQLDescription("The entry of a list that is not valid, or null when the whole value is refused")
    public String getItem() {
        return error.getItem();
    }
}
