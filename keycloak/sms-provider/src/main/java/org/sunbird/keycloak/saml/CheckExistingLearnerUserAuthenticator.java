package org.sunbird.keycloak.saml;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.core.Response;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.commons.lang3.StringUtils;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.sunbird.keycloak.storage.spi.User;
import org.sunbird.keycloak.storage.spi.UserSearchService;
import org.sunbird.keycloak.utils.Constants;
import org.sunbird.keycloak.utils.HttpClientUtil;

/**
 * Runs first in the "first broker login" flow's user-creation-or-linking alternatives, ahead of
 * Keycloak's stock "Create User If Unique".
 *
 * <p>Keycloak's identity brokering always needs <em>some</em> {@link UserModel} to attach the SAML
 * assertion to before the flow can proceed. Left to its own devices, "Create User If Unique" creates
 * a native (JPA-backed) Keycloak user for every first-time federated login. This authenticator
 * intercepts before that ever happens, working directly off the raw {@link BrokeredIdentityContext}
 * (available before any {@code UserModel} exists):
 *
 * <ul>
 *   <li>if a learner user already exists for the assertion's email, it resolves the corresponding
 *       {@code UserServiceProvider}-backed federated user (id format {@code
 *       f:<componentId>:<lmsUserId>}, see {@code UserAdapter#getId()}), points the session at it via
 *       {@link AuthenticationFlowContext#setUser}, and calls {@link
 *       AuthenticationFlowContext#success()} - no native Keycloak user is ever created;
 *   <li>if no learner user exists yet, it provisions one directly against the V5 create API (the
 *       same call {@code CreateLearnerUserAuthenticator} used to make from "Learner Provisioning"),
 *       then resolves and points the session at the newly created federated user the same way.
 * </ul>
 *
 * <p>Because both branches resolve to a federated (non-local-storage) user before Keycloak's own
 * "Create User If Unique" ever runs, no throwaway native user is created and nothing needs to be
 * relinked or deleted afterward - for first-time signups or returning logins alike. This replaces the
 * old create-then-relink-then-delete approach in {@code CreateLearnerUserAuthenticator}/"Learner
 * Provisioning", which is no longer needed and should be removed from the flow.
 */
public class CheckExistingLearnerUserAuthenticator extends AbstractIdpAuthenticator {

    private static final Logger logger = Logger.getLogger(CheckExistingLearnerUserAuthenticator.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Override
    protected void authenticateImpl(
            AuthenticationFlowContext context,
            SerializedBrokeredIdentityContext serializedCtx,
            BrokeredIdentityContext brokerContext) {

        String email = brokerContext.getEmail();
        logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: brokered email=" + email);

        if (StringUtils.isBlank(email)) {
            logger.error(
                    "CheckExistingLearnerUserAuthenticator: SAML assertion has no email; cannot resolve or"
                            + " create a learner user.");
            handleFailure(context, Constants.ERROR_MISSING_EMAIL);
            return;
        }

        email = email.toLowerCase();

        String phone = normalizePhone(brokerContext.getUserAttribute(Constants.PHONE));
        logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: extracted phone=" + phone);

        if (StringUtils.isBlank(phone)) {
            logger.error(
                    "CheckExistingLearnerUserAuthenticator: brokered identity has no phone attribute;"
                            + " cannot resolve or create a learner user. email=" + email);
            handleFailure(context, Constants.ERROR_MISSING_PHONE);
            return;
        }

        if (!isValidPhone(phone)) {
            logger.error(
                    "CheckExistingLearnerUserAuthenticator: phone from SAML assertion is not a valid"
                            + " 10-digit number; cannot resolve or create a learner user. email=" + email);
            handleFailure(context, Constants.ERROR_INVALID_PHONE);
            return;
        }

        try {
            User emailUser = lookupUser(Constants.EMAIL, email);
            User phoneUser = lookupUser(Constants.PHONE, phone);
            String emailUserId = emailUser == null ? null : emailUser.getId();
            String phoneUserId = phoneUser == null ? null : phoneUser.getId();
            logger.infov("[SAML-SBI-TEST] lookup results: emailUserId=" + emailUserId + ", phoneUserId="
                    + phoneUserId);

            if (emailUserId != null && phoneUserId != null) {
                if (emailUserId.equals(phoneUserId)) {
                    setUserToFederatedLearner(context, email);
                } else {
                    logger.error(
                            "CheckExistingLearnerUserAuthenticator: email and phone resolve to different"
                                    + " learner accounts (emailUserId=" + emailUserId + ", phoneUserId="
                                    + phoneUserId + "); aborting for email=" + email);
                    handleConflict(context, Constants.ERROR_DUPLICATE_ACCOUNT);
                }
                return;
            }

            if (emailUserId != null) {
                // Email resolves to an existing learner, but this phone isn't on file for anyone -
                // the IdP most likely sent an updated phone number for that account. Self-heal by
                // updating the phone on file for emailUserId instead of blocking the login.
                logger.infov(
                        "CheckExistingLearnerUserAuthenticator: email resolves to an existing learner"
                                + " (userId=" + emailUserId + ") but phone=" + phone + " is not on file for"
                                + " any learner; likely an IdP-side phone change. email=" + email);
              //  handleConflict(context, Constants.ERROR_PHONE_CHANGED);
                            //    + " any learner; likely an IdP-side phone change, updating. email=" + email);
                updateAndSignIn(context, emailUser, email, phone, Constants.ERROR_PHONE_CHANGED);
                return;
            }

            if (phoneUserId != null) {
                // Phone resolves to an existing learner, but this email isn't on file for anyone -
                // the IdP most likely sent an updated email for that account. Self-heal by updating
                // the email on file for phoneUserId instead of blocking the login.
                logger.infov(
                        "CheckExistingLearnerUserAuthenticator: phone resolves to an existing learner"
                                + " (userId=" + phoneUserId + ") but email=" + email + " is not on file for"
                                + " any learner; likely an IdP-side email change.");
               //  handleConflict(context, Constants.ERROR_EMAIL_CHANGED);
                            //    + " any learner; likely an IdP-side email change, updating.");
                updateAndSignIn(context, phoneUser, email, phone, Constants.ERROR_EMAIL_CHANGED);
                return;
            }

            boolean created = createLearnerUser(brokerContext, email, phone);
            logger.infov("[SAML-SBI-TEST] createLearnerUser() returned = " + created);
            if (created) {
                setUserToFederatedLearner(context, email);
            } else {
                logger.error("CheckExistingLearnerUserAuthenticator: learner user creation failed for email="
                        + email);
                handleFailure(context, "Failed to create learner-service user.");
            }
        } catch (Exception ex) {
            logger.error(
                    "CheckExistingLearnerUserAuthenticator: exception while resolving/provisioning learner"
                            + " user for email=" + email,
                    ex);
            handleFailure(context, "Internal error while creating learner-service user.");
        }
    }

    /**
     * Never reached: {@link #authenticateImpl} always terminates the execution (success, attempted or
     * failure) without rendering a form, so no user action is ever submitted back to this
     * authenticator.
     */
    @Override
    protected void actionImpl(
            AuthenticationFlowContext context,
            SerializedBrokeredIdentityContext serializedCtx,
            BrokeredIdentityContext brokerContext) {
        // No user interaction; nothing to do.
    }

    /**
     * False by design: this authenticator runs <em>before</em> any {@link UserModel} exists - that is
     * the whole point, since it resolves or provisions the federated learner user itself instead of
     * letting "Create User If Unique" create a native one.
     */
    @Override
    public boolean requiresUser() {
        return false;
    }

    /** Nothing to configure per user: the authenticator applies to every brokered login. */
    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    /**
     * Resolve the learner-service-backed federated user for {@code email} and point the session at
     * it. Falls through to "Create User If Unique" (rather than blocking the login) if the lookup
     * table says the user exists but the federation SPI can't resolve it - e.g. a transient
     * learner-service error - so a real outage doesn't lock users out entirely.
     */
    private void setUserToFederatedLearner(AuthenticationFlowContext context, String email) {
        UserModel federatedUser = context.getSession().users().getUserByEmail(context.getRealm(), email);
        if (federatedUser == null) {
            logger.warn(
                    "CheckExistingLearnerUserAuthenticator: learner_lookup reports email=" + email
                            + " exists but UserServiceProvider could not resolve it; falling through to"
                            + " Create User If Unique.");
            context.attempted();
            return;
        }
        logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: setting session user to federated id="
                + federatedUser.getId() + " for email=" + email + "; no native Keycloak user will be created.");
        context.setUser(federatedUser);
        context.success();
    }

    /** Drop spaces, dashes and brackets; then drop a leading +<cc> or 0 trunk prefix. */
    static String normalizePhone(String phone) {
        if (StringUtils.isBlank(phone)) {
            return StringUtils.EMPTY;
        }
        String digits = phone.trim().replaceAll("[\\s\\-()]", "");
        if (digits.startsWith("+")) {
            digits = digits.substring(1);
        }
        digits = digits.replaceFirst("^0+", "");
        // A national number is 10 digits. Strip a leading country code only when what
        // remains is a plausible one (1-3 digits), so genuinely malformed values stay
        // malformed and fail validation instead of being silently truncated.
        if (digits.length() > 10 && digits.length() <= 13 && digits.matches("\\d+")) {
            digits = digits.substring(digits.length() - 10);
        }
        return digits;
    }

    /** The learner service stores plain 10-digit mobile numbers. */
    static boolean isValidPhone(String phone) {
        return StringUtils.isNotBlank(phone) && phone.matches(Constants.PHONE_REGEX);
    }

    /**
     * Resolves the learner user that already holds this email or phone, or {@code null} if none
     * does.
     *
     * <p>Delegates to the shared {@link UserSearchService#getUserByKey} lookup, which hits {@code
     * /private/user/v1/lookup} - the authoritative {@code user_lookup} uniqueness table that the
     * create API enforces against, so this can never disagree with what a create call would do.
     */
    private User lookupUser(String field, String value) {
        List<User> users = UserSearchService.getUserByKey(field, value);
        User user = users.isEmpty() ? null : users.get(0);
        logger.infov("[SAML-SBI-TEST] lookupUser() field=" + field + ", value=" + value + ", userId="
                + (user == null ? null : user.getId()));
        return user;
    }

    /**
     * Brings an existing learner's email/phone in line with what the IdP just sent, then signs the
     * user in as that (now up to date) federated learner. Used for the two single-key-mismatch cases
     * in {@link #authenticateImpl} - an existing account found by email but with a stale phone, or
     * found by phone but with a stale email - where blocking the login would just repeat this same
     * failure on every subsequent login instead of ever recovering.
     */
    private void updateAndSignIn(
            AuthenticationFlowContext context, User existingUser, String email, String phone, String failureMessage) {
        boolean updated = updateLearnerUser(existingUser, email, phone);
        logger.infov("[SAML-SBI-TEST] updateAndSignIn() updateLearnerUser() returned = " + updated);
        if (updated) {
            setUserToFederatedLearner(context, email);
        } else {
            logger.error(
                    "CheckExistingLearnerUserAuthenticator: failed to update learner-service user (userId="
                            + existingUser.getId() + ") to match the identity provider. email=" + email);
            handleFailure(context, failureMessage);
        }
    }

    /**
     * Call the V5 SAML/SSO create API to provision the learner-service user, directly off the broker context.
     *
     * <p>Every attribute the IdP sends (whatever mappers exist on its "Add mapper" screen - org, roles, group,
     * externalDesignation, or anything added in the future) is forwarded generically via {@link
     * BrokeredIdentityContext#getAttributes()}, keyed by its <em>mapped</em> user-attribute name (e.g. a mapper
     * whose "User Attribute Name" is {@code externalId} shows up under that key, not its raw SAML attribute
     * name) - adding a new mapper on the IdP is enough on its own; no code change is needed here to pick up a
     * new field. email/phone/firstName/lastName are re-applied afterward with their validated values, since
     * those need normalisation the raw attribute doesn't have; {@code org} and {@code externalId} both keep a
     * fallback (custodian-channel org, and the SAML NameID respectively) used only when the IdP has no mapper
     * supplying that field directly - a mapper's value always wins over the fallback.
     */
    private boolean createLearnerUser(BrokeredIdentityContext brokerContext, String email, String phone) {
        Map<String, Object> request = new LinkedHashMap<>();

        brokerContext.getAttributes().forEach((attributeName, values) -> {
            if (values == null || values.isEmpty()) {
                return;
            }
            Object value = (values.size() == 1 && !Constants.ROLES.equals(attributeName)) ? values.get(0) : values;
            logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: generically extracted " + attributeName + "=" + value);
            request.put(attributeName, value);
        });
        logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: generic request map=" + request);
        request.put(Constants.FIRST_NAME_KEY, buildFirstName(brokerContext));
        String lastName = StringUtils.trimToEmpty(brokerContext.getLastName());
        if (StringUtils.isNotBlank(lastName)) {
            request.put(Constants.LAST_NAME_KEY, lastName);
        }
        request.put(Constants.EMAIL, email);
        request.put(Constants.EMAIL_VERIFIED, true);
        request.put(Constants.PHONE, phone);
        request.put(Constants.PHONE_VERIFIED, true);

        // org from the assertion; falls back to the iGOT custodian org when the IdP doesn't send one.
        if (!request.containsKey(Constants.ORG) || StringUtils.isBlank(stringValue(request.get(Constants.ORG)))) {
            String custodianChannel = config(Constants.CUSTODIAN_CHANNEL, Constants.DEFAULT_CUSTODIAN_CHANNEL);
            if (StringUtils.isNotBlank(custodianChannel)) {
                request.put(Constants.ORG, custodianChannel);
            } else {
                logger.warn(
                        "CheckExistingLearnerUserAuthenticator: " + Constants.CUSTODIAN_CHANNEL
                                + " is not set, so no org can be sent; the learner service will fall"
                                + " back to its own custodian org. email=" + email);
            }
        }

        if (!request.containsKey(Constants.EXTERNALSYSTEMID) || StringUtils.isBlank(stringValue(request.get(Constants.EXTERNALSYSTEMID)))) {
            String externalId = StringUtils.trimToEmpty(brokerContext.getId());
            logger.infov("[SAML-SBI-TEST] CheckExistingLearnerUserAuthenticator: no externalId mapper; falling back to"
                    + " NameID, extracted externalId=" + externalId);
            if (StringUtils.isNotBlank(externalId)) {
                request.put(Constants.EXTERNALSYSTEMID, externalId);
            }
        }

        Map<String, Object> body = new HashMap<>();
        body.put(Constants.REQUEST, request);
        String url = System.getenv(Constants.SUNBIRD_USER_SERVICE_BASE_URL) + Constants.CREATE_USER_URI;
        logger.infov("CheckExistingLearnerUserAuthenticator: sending create request to " + url + ", body=" + body);
        String response = HttpClientUtil.post(url, writeJson(body), buildHeaders());
        logger.infov("[SAML-SBI-TEST] createLearnerUser() raw response = " + response);
        return parseSuccess(response, "createLearnerUser()");
    }

    /**
     * Calls the learner-service update API to bring an existing user's phone/email in line with what
     * the IdP just sent - the self-heal path for the "email matches but phone is stale" / "phone
     * matches but email is stale" cases in {@link #authenticateImpl}. Only the two sync fields
     * (personalDetails.mobile/primaryEmail) are touched here; everything else about the existing
     * account is left as is.
     *
     * <p>{@code x-authenticated-user-orgid} is required by the update API; it's set from the
     * existing user's own org (as returned by the same lookup that found them), falling back to the
     * iGOT custodian org the same way {@link #createLearnerUser} does if that's blank.
     */
    private boolean updateLearnerUser(User existingUser, String email, String phone) {
        Map<String, Object> personalDetails = new LinkedHashMap<>();
        personalDetails.put(Constants.MOBILE, phone);
        personalDetails.put(Constants.PRIMARY_EMAIL, email);

        Map<String, Object> profileDetails = new LinkedHashMap<>();
        profileDetails.put(Constants.PERSONAL_DETAILS, personalDetails);

        Map<String, Object> request = new LinkedHashMap<>();
        request.put(Constants.USER_ID, existingUser.getId());
        request.put(Constants.PROFILE_DETAILS, profileDetails);

        Map<String, Object> body = new HashMap<>();
        body.put(Constants.REQUEST, request);

        Map<String, String> headers = buildHeaders();
        String org = StringUtils.isNotBlank(existingUser.getOrg())
                ? existingUser.getOrg()
                : config(Constants.CUSTODIAN_CHANNEL, Constants.DEFAULT_CUSTODIAN_CHANNEL);
        if (StringUtils.isNotBlank(org)) {
            headers.put(Constants.X_AUTHENTICATED_USER_ORGID, org);
        } else {
            logger.warn(
                    "CheckExistingLearnerUserAuthenticator: no org available (existing user and "
                            + Constants.CUSTODIAN_CHANNEL + " both blank) for update of userId="
                            + existingUser.getId() + "; sending update without "
                            + Constants.X_AUTHENTICATED_USER_ORGID + ".");
        }

        String url = System.getenv(Constants.SUNBIRD_USER_SERVICE_BASE_URL) + Constants.UPDATE_USER_URI;
        logger.infov("CheckExistingLearnerUserAuthenticator: sending update request to " + url + ", body=" + body);
        String response = HttpClientUtil.patch(url, writeJson(body), headers);
        logger.infov("[SAML-SBI-TEST] updateLearnerUser() raw response = " + response);
        return parseSuccess(response, "updateLearnerUser()");
    }

    /** Shared success parsing for the create/update learner-service responses (same response shape). */
    private boolean parseSuccess(String response, String callerLabel) {
        if (StringUtils.isBlank(response)) {
            return false;
        }
        try {
            Map<String, Object> json = MAPPER.readValue(response, new TypeReference<Map<String, Object>>() {});
            String status = stringValue(asMap(json.get(Constants.PARAMS)).get(Constants.STATUS));
            String responseCode = stringValue(json.get(Constants.RESPONSE_CODE));
            boolean success = Constants.SUCCESS.equalsIgnoreCase(status) || Constants.OK.equalsIgnoreCase(responseCode);
            logger.infov("[SAML-SBI-TEST] " + callerLabel + " parsed status=" + status + ", responseCode="
                    + responseCode + ", success=" + success);
            return success;
        } catch (Exception ex) {
            logger.warn("CheckExistingLearnerUserAuthenticator: unable to parse " + callerLabel + " response: "
                    + response, ex);
            return false;
        }
    }

    private String buildFirstName(BrokeredIdentityContext brokerContext) {
        String first = StringUtils.trimToEmpty(brokerContext.getFirstName());
        if (StringUtils.isBlank(first)) {
            first = StringUtils.trimToEmpty(brokerContext.getUsername());
        }
        return first;
    }

    /** Read an env-var-backed config value, falling back to the supplied default. */
    private String config(String envVar, String defaultValue) {
        String value = StringUtils.trimToEmpty(System.getenv(envVar));
        return StringUtils.isNotBlank(value) ? value : StringUtils.trimToEmpty(defaultValue);
    }

    /** Nested object accessor that yields an empty map rather than null for a missing branch. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : Collections.emptyMap();
    }

    private static String stringValue(Object value) {
        return value == null ? StringUtils.EMPTY : String.valueOf(value);
    }

    private static String writeJson(Object body) {
        try {
            return MAPPER.writeValueAsString(body);
        } catch (Exception ex) {
            logger.error("CheckExistingLearnerUserAuthenticator: failed to serialize request body.", ex);
            return "{}";
        }
    }

    /**
     * Headers for the create call. {@code sunbird_authorization} holds a bare token; the {@code
     * Bearer} prefix is added here.
     */
    private Map<String, String> buildHeaders() {
        Map<String, String> headers = new HashMap<>();
        headers.put(Constants.CONTENT_TYPE, Constants.APPLICATION_JSON);
        String auth = System.getenv(Constants.SUNBIRD_LMS_AUTHORIZATION);
        if (StringUtils.isNotBlank(auth)) {
            headers.put(Constants.AUTHORIZATION, Constants.BEARER + " " + auth);
        } else {
            logger.warn(
                    "CheckExistingLearnerUserAuthenticator: " + Constants.SUNBIRD_LMS_AUTHORIZATION
                            + " is not set; the create call will be sent unauthenticated.");
        }
        return headers;
    }

    /**
     * Used when the brokered identity conflicts with existing learner-service data - a duplicate
     * account, or an email/phone that doesn't match what's on file for the account the other key
     * resolved to. Always blocks the login regardless of {@code sunbird_saml_fail_on_create_error}:
     * none of these cases are something a create call could resolve, so proceeding would land the
     * user on a portal with no (or the wrong) account behind it. Distinct from {@link
     * #handleFailure}, which covers missing/invalid input and internal/create errors.
     */
    private void handleConflict(AuthenticationFlowContext context, String message) {
        logger.infov("[SAML-SBI-TEST] handleConflict() invoked, message=" + message);
        Response errorPage = context.form().setError(message).createErrorPage(Response.Status.BAD_REQUEST);
        context.failure(AuthenticationFlowError.INVALID_USER, errorPage);
    }

    /**
     * Always blocks the login. {@code sunbird_saml_fail_on_create_error=false} used to mean
     * "continue anyway" back when "Learner Provisioning" ran after Keycloak had already created a
     * native user - continuing there just meant leaving that native user without a linked learner
     * account, which was already broken. Now that this authenticator runs before any user exists,
     * "continuing" would mean falling through to "Create User If Unique" and creating a native
     * Keycloak user with no learner account behind it at all - strictly worse. So this always blocks
     * regardless of that env var; it's kept only so ops can still search it out of config if desired.
     */
    private void handleFailure(AuthenticationFlowContext context, String message) {
        logger.infov("[SAML-SBI-TEST] handleFailure() invoked, message=" + message);
        Response errorPage = context.form().setError(message).createErrorPage(Response.Status.BAD_REQUEST);
        context.failure(AuthenticationFlowError.INTERNAL_ERROR, errorPage);
    }
}
