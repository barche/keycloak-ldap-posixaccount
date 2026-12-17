/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package be.ac.rma.hpc.mapper;

import org.jboss.logging.Logger;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.ModelException;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.ldap.LDAPStorageProvider;
import org.keycloak.storage.ldap.idm.model.LDAPObject;
import org.keycloak.storage.ldap.idm.query.internal.LDAPQuery;
import org.keycloak.storage.ldap.mappers.AbstractLDAPStorageMapper;
import org.keycloak.storage.ldap.mappers.LDAPOperationDecorator;
import org.keycloak.storage.ldap.mappers.PasswordUpdateCallback;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * @author Bart Janssens
 */
public class LdapPosixAccount
    extends AbstractLDAPStorageMapper
    implements PasswordUpdateCallback {

    private static final Logger logger = Logger.getLogger(LdapPosixAccount.class);
    public static final String LDAP_DEFAULT_HOME_BASEDIR = "/home/";
    public static final String LDAP_NEXT_UID = "ldap.next.uid";
    public static final String LDAP_HOME_BASE = "ldap.home.base";
    public static final String LDAP_SAMBASID_PREFIX = "ldap.sambasid.prefix";
    public static final String LDAP_ADD_SAMBA_SAMACCOUNT = "ldap.add.samba.samaccount";
    public static final String LDAP_DEFAULT_GID = "ldap.default.gid";
    public static final String LDAP_DEFAULT_SAMBASID_PREFIX = "S-1-5-21-1111111111-1111111111-1111111111-";
    public static final String LDAP_POSIX_UID_ATTRIBUTE_NAME = "uidNumber";
    public static final String LDAP_POSIX_GID_ATTRIBUTE_NAME = "gidNumber";
    public static final String LDAP_POSIX_HOME_ATTRIBUTE_NAME = "homeDirectory";

    public LdapPosixAccount(ComponentModel mapperModel, LDAPStorageProvider ldapProvider) {
        super(mapperModel, ldapProvider);
        ldapProvider.setUpdater(this);
    }

    @Override
    public void onImportUserFromLDAP(LDAPObject ldapUser, UserModel user, RealmModel realm, boolean isCreate) {
        // We don't do anything here, if propagation from LDAP to KeyCloak is needed then it should be done using 
        // the standard UserAttributeLDAPStorageMapper
    }

    @Override
    public void onRegisterUserToLDAP(LDAPObject ldapUser, UserModel localUser, RealmModel realm) {
        logger.debug("Adding ldap user " + ldapUser.toString());
        String uId = getUid();
        ldapUser.setSingleAttribute(LDAP_POSIX_UID_ATTRIBUTE_NAME, uId);
        String gId = mapperModel.getConfig().getFirst(LDAP_DEFAULT_GID);
        if(gId == null || gId.isEmpty())
        	gId = uId;
        if(!"0".equals(gId))
        	ldapUser.setSingleAttribute(LDAP_POSIX_GID_ATTRIBUTE_NAME, gId);
        String username = localUser.getUsername();
        String basedir = mapperModel.getConfig().getFirst(LDAP_HOME_BASE);
        if(basedir==null || basedir.isEmpty())
        	basedir = LDAP_DEFAULT_HOME_BASEDIR;
        ldapUser.setSingleAttribute(LDAP_POSIX_HOME_ATTRIBUTE_NAME, basedir + username);
        updateUid(realm);
    }

    @Override
    public Set<String> mandatoryAttributeNames() {
        Set<String> names =  new LinkedHashSet<String>();
        names.add(LDAP_POSIX_UID_ATTRIBUTE_NAME);
        return names;
    }

    @Override
    public UserModel proxy(final LDAPObject ldapUser, UserModel delegate, RealmModel realm) {
        return delegate;
    }

    @Override
    public void beforeLDAPQuery(LDAPQuery query) {
        query.addReturningLdapAttribute("uidNumber");
    }

    private String getUid() {
        return mapperModel.getConfig().getFirst(LDAP_NEXT_UID);
    }

    private String getSambaSID() {
        String prefix = mapperModel.getConfig().getFirst(LDAP_SAMBASID_PREFIX);
        if (prefix == null)
            prefix = LDAP_DEFAULT_SAMBASID_PREFIX;
        return prefix;
    }

    private void updateUid(RealmModel realm) {
        int next_uid = Integer.parseInt(getUid()) + 1;
        mapperModel.getConfig().putSingle(LDAP_NEXT_UID, String.valueOf(next_uid));
        realm.updateComponent(mapperModel);
    }

    @Override
    public LDAPOperationDecorator beforePasswordUpdate(UserModel user, LDAPObject ldapUser,
            UserCredentialModel password) {

        if (!Boolean.parseBoolean(mapperModel.getConfig().getFirst(LdapPosixAccount.LDAP_ADD_SAMBA_SAMACCOUNT))) {
            return null;
        }

        if (ldapUser.getObjectClasses().stream().anyMatch(oc -> oc.equalsIgnoreCase("sambaSamAccount"))) {
            return null;
        }

        Set<String> objectClasses = new HashSet<>(ldapUser.getObjectClasses());
        objectClasses.add("sambaSamAccount");
        ldapUser.setAttribute("objectClass", objectClasses);
        
        String uidNumber = ldapUser.getAttributeAsString("uidNumber");
        if (uidNumber == null) {
            throw new ModelException("Missing uidNumber");
        }
        String sambaSID = getSambaSID() + uidNumber;
        ldapUser.setSingleAttribute("sambaSID", sambaSID);

        ldapProvider.getLdapIdentityStore().update(ldapUser);

        return null;
    }

    @Override
    public void passwordUpdated(UserModel user, LDAPObject ldapUser, UserCredentialModel password) {
    }

    @Override
    public void passwordUpdateFailed(UserModel user, LDAPObject ldapUser, UserCredentialModel password,
            ModelException exception) throws ModelException {
    }
}
