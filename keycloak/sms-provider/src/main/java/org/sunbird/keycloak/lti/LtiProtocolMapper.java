package org.sunbird.keycloak.lti;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

public class LtiProtocolMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {

    private static final Logger logger = Logger.getLogger(LtiProtocolMapper.class);
    private static final List<ProviderConfigProperty> configProperties = new ArrayList<>();
    public static final String PROVIDER_ID = "lti-claims-mapper";

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "LTI 1.3 Claims Mapper";
    }

    @Override
    public String getDisplayCategory() {
        return "Token mapper";
    }

    @Override
    public String getHelpText() {
        return "Injects LTI 1.3 claims only when the incoming authorize request carried "
                + "lti_message_hint; a no-op for every other login. Emits a resource-link launch "
                + "(message_type, target_link_uri, resource_link, roles) or, when redirect_uri "
                + "targets Moodle's deep-linking endpoint, a deep_linking_settings claim instead. "
                + "Reads everything directly from the client session - no authenticator or flow "
                + "change required.";
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession,
                             KeycloakSession keycloakSession, ClientSessionContext clientSessionCtx) {

        ClientSessionNotes notes = readClientSessionNotes(clientSessionCtx);
        logger.infov("LtiProtocolMapper: lti_message_hint client-session note = {0}", notes.ltiMessageHint());

        if (notes.ltiMessageHint() == null || notes.ltiMessageHint().isEmpty()) {
            logger.info("LtiProtocolMapper: lti_message_hint absent; not injecting LTI claims for this token");
            return;
        }

        logger.infov("LtiProtocolMapper: injecting LTI claims for lti_message_hint={0}", notes.ltiMessageHint());
        shortenSubjectIfNeeded(token);

        // lti_deployment_id never survives the Tool's login-initiation -> Platform /auth
        // redirect (not a standard OIDC Authentication Request parameter, confirmed absent from
        // real captured tokens for Moodle/Coursera/Adobe alike) - lti_message_hint is the one
        // value proven to survive, so it carries partnerCode (== deployment_id) instead, in
        // different shapes per message type:
        //   Deep Linking:    "Deeplink:{partnerCode}"           (plain prefixed string)
        //   Resource link:   JSON with a "partnerCode" key, alongside whatever other
        //                    provider-specific fields the custom claim itself needs.
        boolean isDeepLinking = notes.ltiMessageHint().startsWith("Deeplink:");
        Map<String, Object> decodedHint = isDeepLinking ? Collections.emptyMap() : tryDecodeJsonCustomClaim(notes.ltiMessageHint());
        String deploymentId = resolveDeploymentId(isDeepLinking, notes.ltiMessageHint(), decodedHint, notes.ltiDeploymentId());

        putCommonClaims(token, deploymentId, notes.redirectUri(), isDeepLinking);

        if (isDeepLinking) {
            putDeepLinkingClaims(token, deploymentId, notes.ltiMessageHint());
        } else {
            putResourceLinkClaims(token, decodedHint, deploymentId, notes.ltiMessageHint());
        }

        logger.info("LtiProtocolMapper: LTI claims injected successfully");
        logFullClaimsIfEnabled(token);
    }

    /**
     * Logs the exact claim set that will be encoded into the id_token - the closest
     * server-side equivalent to seeing the form_post response body, since this mapper never
     * sees the final rendered HTML (Keycloak's own OIDC endpoint builds that afterward, outside
     * any SPI extension point). Gated behind {@link LtiConstants#LOG_FULL_CLAIMS_ENV} because
     * this includes the token's subject and other PII - leave this unset outside a controlled
     * debugging session.
     */
    private static void logFullClaimsIfEnabled(IDToken token) {
        if (!"true".equalsIgnoreCase(System.getenv(LtiConstants.LOG_FULL_CLAIMS_ENV))) {
            return;
        }
        try {
            Map<String, Object> claimsSnapshot = new LinkedHashMap<>(token.getOtherClaims());
            claimsSnapshot.put("sub", token.getSubject());
            String claimsJson = new ObjectMapper().writeValueAsString(claimsSnapshot);
            logger.infov("LtiProtocolMapper: [DEBUG, contains PII] full id_token claim set = {0}", claimsJson);
        } catch (Exception e) {
            logger.warn("LtiProtocolMapper: failed to serialize claims for debug logging", e);
        }
    }

    private record ClientSessionNotes(String ltiMessageHint, String redirectUri, String ltiDeploymentId) {
    }

    private static ClientSessionNotes readClientSessionNotes(ClientSessionContext clientSessionCtx) {
        if (clientSessionCtx == null || clientSessionCtx.getClientSession() == null) {
            return new ClientSessionNotes(null, null, null);
        }
        var session = clientSessionCtx.getClientSession();
        return new ClientSessionNotes(
                session.getNote(LtiConstants.LTI_MESSAGE_HINT_CLIENT_NOTE),
                session.getNote("redirect_uri"),
                session.getNote(LtiConstants.LTI_DEPLOYMENT_ID_CLIENT_NOTE));
    }

    private static void shortenSubjectIfNeeded(IDToken token) {
        String originalSubject = token.getSubject();
        String shortenedSubject = shortenSubjectForLti(originalSubject);
        if (!shortenedSubject.equals(originalSubject)) {
            logger.infov("LtiProtocolMapper: sub exceeds {0} chars ({1}); shortening for LTI: {2} -> {3}",
                    LtiConstants.MAX_SUBJECT_LENGTH_FOR_LTI, originalSubject.length(), originalSubject, shortenedSubject);
            token.setSubject(shortenedSubject);
        }
    }

    private static String resolveDeploymentId(boolean isDeepLinking, String ltiMessageHint,
                                               Map<String, Object> decodedHint, String ltiDeploymentId) {
        if (isDeepLinking) {
            return ltiMessageHint.substring("Deeplink:".length());
        }
        // Removed from the map (not just read) - partnerCode is this mapper's own extraction key
        // for the deployment_id claim, not something the Tool's custom-claim processing needs to
        // see alongside its own fields.
        Object partnerCodeFromHint = decodedHint.remove("partnerCode");
        return partnerCodeFromHint != null ? String.valueOf(partnerCodeFromHint) : ltiDeploymentId;
    }

    private static void putCommonClaims(IDToken token, String deploymentId, String redirectUri, boolean isDeepLinking) {
        token.getOtherClaims().put(LtiConstants.CLAIM_VERSION, LtiConstants.LTI_VERSION);
        token.getOtherClaims().put(LtiConstants.CLAIM_DEPLOYMENT_ID, deploymentId);

        // target_link_uri is a common required claim for every LTI message type, not just
        // resource-link launches - it's simply "the URL this message was sent to."
        logger.infov("LtiProtocolMapper: redirect_uri client-session note = {0}", redirectUri);
        token.getOtherClaims().put(LtiConstants.CLAIM_TARGET_LINK_URI, redirectUri);

        String role = isDeepLinking ? LtiConstants.INSTRUCTOR_ROLE : LtiConstants.LEARNER_ROLE;
        token.getOtherClaims().put(LtiConstants.CLAIM_ROLES, Collections.singletonList(role));
    }

    private static void putDeepLinkingClaims(IDToken token, String deploymentId, String ltiMessageHint) {
        logger.infov("LtiProtocolMapper: lti_message_hint starts with Deeplink:; building LtiDeepLinkingRequest as Instructor, deploymentId={0}", deploymentId);

        token.getOtherClaims().put(LtiConstants.CLAIM_MESSAGE_TYPE, LtiConstants.MESSAGE_TYPE_DEEP_LINKING_REQUEST);

        Map<String, Object> deepLinkingSettings = new LinkedHashMap<>();
        String returnUrl = resolveDeeplinkHost() + LtiConstants.DEEP_LINK_RETURN_URL + "?partnerCode="
                + URLEncoder.encode(deploymentId, StandardCharsets.UTF_8).replace("+", "%20");
        deepLinkingSettings.put("deep_link_return_url", returnUrl);//igot return url
        deepLinkingSettings.put("accept_types", LtiConstants.ACCEPTED_DEEP_LINKING_TYPES);//"link", "file", "html",
        deepLinkingSettings.put("accept_presentation_document_targets", List.of("iframe", "window"));
        deepLinkingSettings.put("accept_multiple", true);
        deepLinkingSettings.put("data", ltiMessageHint);
        token.getOtherClaims().put(LtiConstants.CLAIM_DEEP_LINKING_SETTINGS, deepLinkingSettings);
        token.getOtherClaims().put(LtiConstants.CLAIM_CONTEXT,
                buildContextClaim(deploymentId, LtiConstants.CONTEXT_DEFAULT_NAME, LtiConstants.CONTEXT_DEFAULT_NAME));
    }

    private static Map<String, Object> buildContextClaim(String id, String label, String title) {
        Map<String, Object> context = new LinkedHashMap<>();
        context.put("id", id);
        context.put("label", label);
        context.put("title", title);
        context.put("type", List.of(LtiConstants.CONTEXT_TYPE_COURSE_SECTION));
        return context;
    }

    private static void putResourceLinkClaims(IDToken token, Map<String, Object> decodedHint, String deploymentId, String ltiMessageHint) {
        token.getOtherClaims().put(LtiConstants.CLAIM_MESSAGE_TYPE, LtiConstants.MESSAGE_TYPE_RESOURCE_LINK_REQUEST);

        // contentId identifies the specific course/content for the AGS lineitem - carried in
        // lti_message_hint, same mechanism (added by whichever service builds the launch URL,
        // e.g. cb_external_enrollment_service). partnerCode is deliberately not passed here - the
        // Platform looks it up from the content record itself via contentId, rather than
        // trusting a second, independently-forgeable URL param.
        Object contentIdFromHint = decodedHint.get("contentId");
        String contentId = contentIdFromHint != null ? String.valueOf(contentIdFromHint) : "";
        if (contentIdFromHint == null) {
            logger.warnv("LtiProtocolMapper: lti_message_hint has no contentId; AGS lineitem claim will be incomplete for deploymentId={0}", deploymentId);
        }

        String lineitemUrl = resolveHost() + LtiConstants.AGS_LINEITEM_PATH
                + "?contentId=" + URLEncoder.encode(contentId, StandardCharsets.UTF_8);

        Map<String, Object> agsEndpoint = new LinkedHashMap<>();
        agsEndpoint.put("scope", LtiConstants.AGS_SCOPES);
        agsEndpoint.put("lineitem", lineitemUrl);
        token.getOtherClaims().put(LtiConstants.CLAIM_AGS_ENDPOINT, agsEndpoint);

        Map<String, Object> resourceLink = new LinkedHashMap<>();
        resourceLink.put("id", ltiMessageHint);
        token.getOtherClaims().put(LtiConstants.CLAIM_RESOURCE_LINK, resourceLink);

        // contentId is iGOT's own stable course identifier (same one used for the AGS lineitem
        // claim above) - Coursera (the Tool) checks for this claim's presence on launch.
        // label/title are always a fixed default, not sourced from course data.
        token.getOtherClaims().put(LtiConstants.CLAIM_CONTEXT,
                buildContextClaim(contentId, LtiConstants.CONTEXT_DEFAULT_NAME, LtiConstants.CONTEXT_DEFAULT_NAME));

        Map<String, Object> custom = decodedHint.isEmpty() ? Map.of("id", ltiMessageHint) : decodedHint;
        token.getOtherClaims().put(LtiConstants.CLAIM_CUSTOM, custom);
    }

    /**
     * See {@link LtiConstants#MAX_SUBJECT_LENGTH_FOR_LTI} javadoc. Keycloak's federated-user
     * subject format is {@code f:<federation-link-uuid>:<raw-user-id>} - stripping down to the
     * part after the last colon recovers the raw user id (typically a 36-char UUID), which is
     * still stable/unique per user and comfortably under the limit. Falls back to the original
     * value unchanged if it's already short enough, or if it doesn't match the expected
     * federated shape (so a sub that's long for some other reason isn't mangled silently).
     */
    private static String shortenSubjectForLti(String originalSubject) {
        if (originalSubject == null || originalSubject.length() <= LtiConstants.MAX_SUBJECT_LENGTH_FOR_LTI) {
            return originalSubject;
        }
        int lastColon = originalSubject.lastIndexOf(':');
        if (lastColon >= 0 && lastColon < originalSubject.length() - 1) {
            String rawUserId = originalSubject.substring(lastColon + 1);
            if (rawUserId.length() <= LtiConstants.MAX_SUBJECT_LENGTH_FOR_LTI) {
                return rawUserId;
            }
        }
        return originalSubject;
    }

    /**
     * Course launch (AGS lineitem URL) host for this environment - LtiConstants.HOST, distinct
     * from the Deep Linking return host ({@link #resolveDeeplinkHost()}).
     */
    private static String resolveHost() {
        return resolveHost(System.getenv(LtiConstants.HOST), LtiConstants.HOST);
    }

    /** Deep Linking return URL host for this environment - LtiConstants.DEEPLINK_HOST. */
    private static String resolveDeeplinkHost() {
        return resolveHost(System.getenv(LtiConstants.DEEPLINK_HOST), LtiConstants.DEEPLINK_HOST);
    }

    private static String resolveHost(String host, String constantName) {
        if (host == null || host.isEmpty()) {
            logger.infov("LtiProtocolMapper: {0} not set; URLs built from it will be incomplete", constantName);
            return "";
        }
        logger.infov("LtiProtocolMapper: resolved {0}={1}", constantName, host);
        return host;
    }

    /**
     * Returns an empty (but still mutable - callers {@code .remove()} from it) map rather than
     * null when decoding fails or the hint isn't a JSON object, so every call site can treat
     * "nothing decoded" and "decoded to an empty object" the same way.
     */
    private static Map<String, Object> tryDecodeJsonCustomClaim(String ltiMessageHint) {
        try {
            String decoded = URLDecoder.decode(ltiMessageHint, StandardCharsets.UTF_8);
            JsonNode node = new ObjectMapper().readTree(decoded);
            if (node.isObject()) {
                return new ObjectMapper().convertValue(node, LinkedHashMap.class);
            }
            logger.warnv("LtiProtocolMapper: decoded lti_message_hint is not a JSON object: {0}", decoded);
        } catch (Exception e) {
            logger.warnv(e, "LtiProtocolMapper: failed to decode lti_message_hint as JSON: {0}", ltiMessageHint);
        }
        return new LinkedHashMap<>();
    }

    public static ProtocolMapperModel create(String name, boolean accessToken, boolean idToken, boolean userInfo) {
        ProtocolMapperModel mapper = new ProtocolMapperModel();
        mapper.setName(name);
        mapper.setProtocolMapper(PROVIDER_ID);
        mapper.setProtocol("openid-connect");
        Map<String, String> config = new HashMap<>();
        if (accessToken) {
            config.put("access.token.claim", "true");
        }
        if (idToken) {
            config.put("id.token.claim", "true");
        }
        if (userInfo) {
            config.put("userinfo.token.claim", "true");
        }
        mapper.setConfig(config);
        return mapper;
    }

    static {
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, LtiProtocolMapper.class);
    }
}
