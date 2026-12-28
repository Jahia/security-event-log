package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.config.Settings;

/** The limits of a key that holds a number. */
@GraphQLName("SecurityEventLogNumberLimit")
@GraphQLDescription("The smallest and the largest value of a key that holds a number")
public class GqlNumberLimit {

    private final Settings.NumberLimit limit;

    GqlNumberLimit(Settings.NumberLimit limit) {
        this.limit = limit;
    }

    @GraphQLField
    @GraphQLName("key")
    @GraphQLDescription("The name of the key")
    public String getKey() {
        return limit.getKey();
    }

    @GraphQLField
    @GraphQLName("min")
    @GraphQLDescription("The smallest value that the module accepts")
    public Integer getMin() {
        return limit.getMin();
    }

    @GraphQLField
    @GraphQLName("max")
    @GraphQLDescription("The largest value that the module accepts")
    public Integer getMax() {
        return limit.getMax();
    }
}
