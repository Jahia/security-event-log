package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.admin.SaveResult;
import org.jahia.community.securityeventlog.admin.SettingsError;

import java.util.ArrayList;
import java.util.List;

/** What a save of the settings did, as the GraphQL API gives it. */
@GraphQLName("SecurityEventLogSaveResult")
@GraphQLDescription("What a save of the settings did")
public class GqlSaveResult {

    private final SaveResult result;

    GqlSaveResult(SaveResult result) {
        this.result = result;
    }

    @GraphQLField
    @GraphQLName("saved")
    @GraphQLDescription("true when the stored settings now hold each value of the request")
    public Boolean getSaved() {
        return result.isSaved();
    }

    @GraphQLField
    @GraphQLName("changedKeys")
    @GraphQLDescription("The keys whose value changed")
    public List<String> getChangedKeys() {
        return result.getChangedKeys();
    }

    @GraphQLField
    @GraphQLName("errors")
    @GraphQLDescription("The values that the module refused. When the list is not empty, the module stored nothing.")
    public List<GqlSettingsError> getErrors() {
        List<GqlSettingsError> errors = new ArrayList<>();
        for (SettingsError error : result.getErrors()) {
            errors.add(new GqlSettingsError(error));
        }
        return errors;
    }
}
