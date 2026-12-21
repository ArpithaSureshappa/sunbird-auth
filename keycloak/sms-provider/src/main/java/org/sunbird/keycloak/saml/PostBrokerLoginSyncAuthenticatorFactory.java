package org.sunbird.keycloak.saml;

import java.util.Collections;
import java.util.List;

import org.keycloak.Config.Scope;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Factory for {@link PostBrokerLoginSyncAuthenticator}.
 *
 * <p>Bind this as a <b>Required</b> execution in each SAML Identity Provider's "Post Login Flow"
 * (Identity Providers &gt; [alias] &gt; Settings &gt; Post Login Flow) - a separate flow from "First
 * Broker Login" that Keycloak runs on every brokered login, including returning/already-linked users.
 * That's the only way to keep a learner's email/phone in sync with the IdP after their first login;
 * {@link CheckExistingLearnerUserAuthenticator} in "First Broker Login" never runs again once the
 * identity is linked.
 */
public class PostBrokerLoginSyncAuthenticatorFactory implements AuthenticatorFactory {

    public static final String ID = "post-broker-login-learner-sync";

    private static final PostBrokerLoginSyncAuthenticator SINGLETON = new PostBrokerLoginSyncAuthenticator();

    private static final Requirement[] REQUIREMENT_CHOICES = {
            Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED };

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getDisplayType() {
        return "Sync Learner Profile (SAML Post Login)";
    }

    @Override
    public String getReferenceCategory() {
        return "post broker login sync";
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Runs on every brokered login (including returning, already-linked users, unlike "
                + "'Check Existing Learner User' which only runs on first link). Compares the current SAML "
                + "assertion's email/phone against the learner service and calls the update API when they "
                + "differ, so profile changes from the IdP keep syncing after the first login. Never blocks "
                + "the login. Bind as Required in the Identity Provider's Post Login Flow.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public void init(Scope config) {
        // No initialization required.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-initialization required.
    }

    @Override
    public void close() {
        // No resources to release.
    }
}
