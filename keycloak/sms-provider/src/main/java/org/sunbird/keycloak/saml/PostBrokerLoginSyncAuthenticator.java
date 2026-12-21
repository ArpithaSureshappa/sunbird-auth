package org.sunbird.keycloak.saml;

import org.apache.commons.lang3.StringUtils;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.StorageId;
import org.sunbird.keycloak.storage.spi.User;
import org.sunbird.keycloak.utils.Constants;

/**
 * Runs in the Identity Provider's "Post Login Flow" - unlike {@link
 * CheckExistingLearnerUserAuthenticator}, which only ever executes the <em>first</em> time Keycloak
 * sees a given brokered identity (Keycloak skips "First Broker Login" entirely once a {@code
 * FederatedIdentityModel} link already exists), this flow runs on <em>every</em> brokered login,
 * including returning/already-linked users.
 *
 * <p>That gap matters because {@link CheckExistingLearnerUserAuthenticator}'s self-heal logic (sync
 * email/phone changes from the IdP into the learner service) is unreachable for a returning user: once
 * linked, Keycloak resolves the user straight from the existing federated-identity link via {@code
 * getUserById} and never re-runs the email/phone lookup-and-decide logic. So if the IdP later sends a
 * changed email or phone for an already-linked user, nothing updates the learner-service record on its
 * own - the user keeps logging in fine (the link is by external subject id, not email/phone), but their
 * profile data goes stale forever.
 *
 * <p>This authenticator closes that gap: it compares the current assertion's email/phone against what
 * {@link org.sunbird.keycloak.storage.spi.UserAdapter} currently reports for the already-resolved user,
 * and calls the same learner-service update API {@link CheckExistingLearnerUserAuthenticator} uses when
 * they differ. It never blocks the login - a failed or skipped sync should never stop an otherwise
 * valid returning user from signing in.
 *
 * <p>Implements {@link Authenticator} directly rather than extending {@link
 * org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator}: that base class's
 * {@code authenticate()} only knows how to read the <em>First Broker Login</em> flow's serialized
 * context note ({@code BROKERED_CONTEXT_NOTE}) and throws {@code AuthenticationFlowException: Not
 * found serialized context in clientSession} when used in Post Broker Login, which stores its context
 * under the separate {@link PostBrokerLoginConstants#PBL_BROKERED_IDENTITY_CONTEXT} note instead.
 */
public class PostBrokerLoginSyncAuthenticator implements Authenticator {

    private static final Logger logger = Logger.getLogger(PostBrokerLoginSyncAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        SerializedBrokeredIdentityContext serializedCtx =
                SerializedBrokeredIdentityContext.readFromAuthenticationSession(
                        context.getAuthenticationSession(), PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT);
        if (serializedCtx == null) {
            logger.warn(
                    "PostBrokerLoginSyncAuthenticator: no serialized brokered identity context found in the"
                            + " authentication session; skipping sync.");
            context.success();
            return;
        }
        BrokeredIdentityContext brokerContext =
                serializedCtx.deserialize(context.getSession(), context.getAuthenticationSession());

        UserModel user = context.getUser();
        if (user == null) {
            logger.warn("PostBrokerLoginSyncAuthenticator: no resolved user on context; skipping sync.");
            context.success();
            return;
        }

        String brokeredEmail = StringUtils.trimToEmpty(brokerContext.getEmail()).toLowerCase();
        String brokeredPhone =
                CheckExistingLearnerUserAuthenticator.normalizePhone(brokerContext.getUserAttribute(Constants.PHONE));

        if (StringUtils.isBlank(brokeredEmail)
                || !CheckExistingLearnerUserAuthenticator.isValidPhone(brokeredPhone)) {
            logger.infov(
                    "[SAML-SBI-TEST] PostBrokerLoginSyncAuthenticator: brokered email/phone missing or invalid"
                            + " (email=" + brokeredEmail + ", phone=" + brokeredPhone + "); skipping sync for"
                            + " userId=" + user.getId());
            context.success();
            return;
        }

        String currentEmail =
                StringUtils.trimToEmpty(user.getFirstAttribute(Constants.USER_DECRYPTED_EMAIL)).toLowerCase();
        String currentPhone =
                CheckExistingLearnerUserAuthenticator.normalizePhone(
                        user.getFirstAttribute(Constants.USER_DECRYPTED_PHONE));

        logger.infov(
                "[SAML-SBI-TEST] PostBrokerLoginSyncAuthenticator: userId=" + user.getId() + ", brokeredEmail="
                        + brokeredEmail + ", currentEmail=" + currentEmail + ", brokeredPhone=" + brokeredPhone
                        + ", currentPhone=" + currentPhone);

        boolean emailChanged = !brokeredEmail.equals(currentEmail);
        boolean phoneChanged = !brokeredPhone.equals(currentPhone);

        if (!emailChanged && !phoneChanged) {
            context.success();
            return;
        }

        String lmsUserId = StorageId.externalId(user.getId());
        String org = StringUtils.trimToEmpty(user.getFirstAttribute(Constants.ORG));

        logger.infov(
                "[SAML-SBI-TEST] PostBrokerLoginSyncAuthenticator: detected change for userId=" + lmsUserId
                        + " (emailChanged=" + emailChanged + ", phoneChanged=" + phoneChanged + "); calling update"
                        + " API.");

        User syncTarget = new User();
        syncTarget.setId(lmsUserId);
        syncTarget.setOrg(org);

        boolean updated =
                CheckExistingLearnerUserAuthenticator.updateLearnerUser(syncTarget, brokeredEmail, brokeredPhone);
        logger.infov("[SAML-SBI-TEST] PostBrokerLoginSyncAuthenticator: update API returned = " + updated);
        if (!updated) {
            logger.warn(
                    "PostBrokerLoginSyncAuthenticator: failed to sync learner-service profile for userId="
                            + lmsUserId + "; continuing login anyway.");
        }

        // Never block the login: a failed or skipped sync should never stop an otherwise valid
        // returning user from signing in. Worst case, the profile stays stale until the next login.
        context.success();
    }

    /**
     * Never reached: {@link #authenticate} always succeeds without rendering a form, so no user action
     * is ever submitted back to this authenticator.
     */
    @Override
    public void action(AuthenticationFlowContext context) {
        // No user interaction; nothing to do.
    }

    /** True by design: Post Broker Login always runs after the user is already resolved/linked. */
    @Override
    public boolean requiresUser() {
        return true;
    }

    /** Nothing to configure per user: the authenticator applies to every brokered login. */
    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // No required actions to set.
    }

    @Override
    public void close() {
        // No resources to release.
    }
}
