package org.sunbird.keycloak.lti;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;

/**
 * Additive, pass-through step for the existing browser flow: if the incoming authorize
 * request carries {@code lti_message_hint} (a param only Moodle's LTI launch ever sends),
 * stash it as a user-session note so {@link LtiProtocolMapper} can see it later when the
 * token is built. For every normal iGOT login this param is absent, the step does nothing,
 * and {@link #authenticate} always succeeds - it never blocks or alters existing login
 * behavior.
 */
public class LtiMarkerAuthenticator implements Authenticator {

    private static final Logger logger = Logger.getLogger(LtiMarkerAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        String ltiMessageHint = context.getAuthenticationSession()
                .getClientNote(LtiConstants.LTI_MESSAGE_HINT_CLIENT_NOTE);

        if (ltiMessageHint != null && !ltiMessageHint.isEmpty()) {
            // Every LTI launch requests prompt=none (silent SSO only, never an interactive
            // login) - if no user was resolved by this point (e.g. no active session cookie),
            // the request must fail with the standard prompt=none error rather than silently
            // succeeding with no user behind it. Using the single-arg failure(...) (not a
            // rendered error page) lets Keycloak's own OIDC endpoint produce the correct
            // no-UI error response for prompt=none, instead of this authenticator trying to
            // render one itself.
            if (context.getUser() == null) {
                logger.warn("LtiMarkerAuthenticator: lti_message_hint present but no authenticated user session; failing the LTI launch");
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
                return;
            }

            logger.info("LtiMarkerAuthenticator: lti_message_hint present, marking session for LTI claim injection");
            context.getAuthenticationSession().setUserSessionNote(
                    LtiConstants.LTI_MESSAGE_HINT_PARAM, ltiMessageHint);
            String redirectUri = context.getAuthenticationSession().getClientNote("redirect_uri");
            if (redirectUri != null) {
                context.getAuthenticationSession().setUserSessionNote("lti_target_link_uri", redirectUri);
            }
        } else {
            logger.infov("LtiMarkerAuthenticator: lti_message_hint absent; all client notes = {0}",
                    context.getAuthenticationSession().getClientNotes());
        }


        String redirectUri = context.getAuthenticationSession().getClientNote("redirect_uri");
        if (redirectUri != null) {
            context.getAuthenticationSession().setUserSessionNote("lti_target_link_uri", redirectUri);
        }
        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.success();
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, org.keycloak.models.RealmModel realm, org.keycloak.models.UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, org.keycloak.models.RealmModel realm, org.keycloak.models.UserModel user) {
        // no-op
    }

    @Override
    public void close() {
        // no-op, stateless
    }
}
