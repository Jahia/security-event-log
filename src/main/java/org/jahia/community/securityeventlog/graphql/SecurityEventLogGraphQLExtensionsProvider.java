package org.jahia.community.securityeventlog.graphql;

import org.jahia.modules.graphql.provider.dxm.DXGraphQLExtensionsProvider;
import org.osgi.service.component.annotations.Component;

/** Tells the GraphQL provider of Jahia that this bundle extends the schema. */
@Component(service = DXGraphQLExtensionsProvider.class, immediate = true)
public class SecurityEventLogGraphQLExtensionsProvider implements DXGraphQLExtensionsProvider {
}
