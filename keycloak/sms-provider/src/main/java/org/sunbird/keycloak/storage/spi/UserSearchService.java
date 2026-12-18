package org.sunbird.keycloak.storage.spi;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;

import org.apache.commons.lang3.StringUtils;
import org.jboss.logging.Logger;
import org.sunbird.keycloak.utils.Constants;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.sunbird.keycloak.utils.HttpClientUtil;

public class UserSearchService {

  private static Logger logger = Logger.getLogger(UserSearchService.class);

  private static ObjectMapper mapper = new ObjectMapper();

  private UserSearchService() {
  }

  @SuppressWarnings({"unchecked"})
  public static List<User> getUserByKey(String key, String value) {
    Map<String, Object> userRequest = new HashMap<>();
    Map<String, Object> request = new HashMap<>();
    request.put("key",key.toLowerCase());
    request.put("value", value);
    request.put("fields", Arrays.asList("email","firstName","lastName","id","phone","userName","countryCode","status","rootorgid","roles","channel","profileDetails"));
    userRequest.put("request", request);
    logger.info("UserSearchService:getUserByKey sunbird_user_service_base_url "
        + System.getenv("sunbird_user_service_base_url"));
    String userLookupUrl = System.getenv("sunbird_user_service_base_url").isEmpty() ? "http://10.175.2.100/learner24"
        : System.getenv("sunbird_user_service_base_url") + "/private/user/v1/lookup";
    Map<String, Object> resMap = post(userRequest, userLookupUrl, System.getenv(Constants.SUNBIRD_LMS_AUTHORIZATION));
    logger.info("UserSearchService:getUserByKey responseMap " + resMap);
    Map<String, Object> result = null;
    List<Map<String, Object>> content = null;
    if (null != resMap) {
      result = (Map<String, Object>) resMap.get("result");
    }
    if (null != result) {
      content = (List<Map<String, Object>>) result.get("response");
    }
    logger.info("UserSearchService:getUserByKey keycloak_24 check: " + content);
    if (null != content) {
      List<User> userList = new ArrayList<>();
      if (!content.isEmpty()) {
        content.forEach(userMap -> {
          if (null != userMap) {
            userList.add(createUser(userMap));
          }
        });
      }
      logger.info("UserSearchService:getUserByKey keycloak_24 check userList: " + userList);
      return userList;
    }
    return Collections.emptyList();
  }

  private static User createUser(Map<String, Object> userMap) {
    User user = new User();
    user.setEmail((String) userMap.get(Constants.EMAIL));
    user.setFirstName((String) userMap.get("firstName"));
    user.setId((String) userMap.get(Constants.ID));
    user.setLastName((String) userMap.get("lastName"));
    user.setPhone((String) userMap.get(Constants.PHONE));
    user.setUsername((String) userMap.get("userName"));
    user.setCountryCode((String) userMap.get("countryCode"));
    user.setOrg((String) userMap.get("rootOrgId"));
    user.setOrgName((String) userMap.get("channel"));
    extractProfileDetails(userMap.get("profileDetails"), user);
    if ( null != userMap.get("roles") && ((List)userMap.get("roles")).size() > 0) {
      user.setRoles((List<String>) userMap.get("roles"));
    } else {
      List roles = new ArrayList();
      roles.add("");
      user.setRoles(roles);
    }
    if (null != userMap.get("status") && ((Integer) userMap.get("status")) == 0) {
      user.setEnabled(false);
    } else {
      user.setEnabled(true);
    }
    return user;
  }

  @SuppressWarnings("unchecked")
  private static void extractProfileDetails(Object profileDetailsObj, User user) {
    if (profileDetailsObj == null) {
      return;
    }

    try {
      Map<String, Object> profileDetailsMap;

      if (profileDetailsObj instanceof String) {
        if (StringUtils.isBlank((String) profileDetailsObj)) {
          return;
        }

        profileDetailsMap = mapper.readValue(
                (String) profileDetailsObj,
                new TypeReference<Map<String, Object>>() {}
        );

      } else if (profileDetailsObj instanceof Map) {
        profileDetailsMap = (Map<String, Object>) profileDetailsObj;

        if (profileDetailsMap.isEmpty()) {
          return;
        }
      } else {
        return;
      }

      // personalDetails.mobile/primaryEmail are the learner-service's own decrypted values -
      // the same fields CheckExistingLearnerUserAuthenticator syncs on login - unlike the
      // top-level email/phone on the lookup response, which come back masked/encrypted.
      Object personalDetailsObj = profileDetailsMap.get(Constants.PERSONAL_DETAILS);
      if (personalDetailsObj instanceof Map) {
        Map<String, Object> personalDetails = (Map<String, Object>) personalDetailsObj;
        user.setDecryptedEmail((String) personalDetails.get(Constants.PRIMARY_EMAIL));
        Object mobile = personalDetails.get(Constants.MOBILE);
        user.setDecryptedPhone(mobile == null ? null : String.valueOf(mobile));
      }

      Object professionalDetailsObj =
              profileDetailsMap.get(Constants.PROFESIONAL_DETAILS);

      if (!(professionalDetailsObj instanceof List)) {
        return;
      }

      List<Map<String, Object>> professionalDetails =
              (List<Map<String, Object>>) professionalDetailsObj;

      if (professionalDetails.isEmpty()) {
        return;
      }

      Map<String, Object> firstProfessionalDetail =
              professionalDetails.get(0);

      if (firstProfessionalDetail == null
              || firstProfessionalDetail.isEmpty()) {
        return;
      }

      user.setDesignation(
              (String) firstProfessionalDetail.get(Constants.DESIGNATION));

      user.setGroup(
              (String) firstProfessionalDetail.get(Constants.GROUP));

    } catch (Exception ex) {
      logger.warn(
              "UserSearchService:extractProfileDetails: failed to parse profileDetails",
              ex
      );
    }
  }

  public static Map<String, Object> post(Map<String, Object> requestBody, String uri,
      String authorizationKey) {
    try {
      logger.info("UserSearchService:post: uri = " + uri + ", body = " + requestBody);
      HttpClientUtil.getInstance();
      String authKey = Constants.BEARER + " " + authorizationKey;
      Map<String, String> headers = new HashMap<>();
      headers.put(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON);
      headers.put(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON);
      if (StringUtils.isNotBlank(authKey)) {
        headers.put(HttpHeaders.AUTHORIZATION, authKey);
      }
      String response = HttpClientUtil.post(uri, mapper.writeValueAsString(requestBody), headers);
      return mapper.readValue(response,
        new TypeReference<Map<String, Object>>() {});
    }catch (Exception ex) {
      logger.error("UserSearchService:post: Exception occurred = " + ex);
    }
    return null;
  }
}
