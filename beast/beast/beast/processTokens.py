import copy
import hashlib
import struct
from types import SimpleNamespace

from . import processExecution, processThreads, state
from .DLLs.emu_helpers.handles import Handle, HandleOperationError, HandleType, getHandle
from .DLLs.emu_helpers.sim_values import emuSimVals

tokenAccessNames = {1: 'TOKEN_ASSIGN_PRIMARY', 2: 'TOKEN_DUPLICATE', 4: 'TOKEN_IMPERSONATE', 8: 'TOKEN_QUERY', 16: 'TOKEN_QUERY_SOURCE', 32: 'TOKEN_ADJUST_PRIVILEGES', 64: 'TOKEN_ADJUST_GROUPS', 128: 'TOKEN_ADJUST_DEFAULT', 256: 'TOKEN_ADJUST_SESSIONID', 0x10000: 'DELETE', 0x20000: 'READ_CONTROL', 0x40000: 'WRITE_DAC', 0x80000: 'WRITE_OWNER', 0x02000000: 'MAXIMUM_ALLOWED', 0x10000000: 'GENERIC_ALL', 0x20000000: 'GENERIC_EXECUTE', 0x40000000: 'GENERIC_WRITE', 0x80000000: 'GENERIC_READ'}
tokenGenericAccess = {0x80000000: 0x20008, 0x40000000: 0x200E0, 0x20000000: 0x20000, 0x10000000: 0xF01FF}
tokenPrivilegeNames = dict(enumerate(('SeCreateTokenPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeLockMemoryPrivilege', 'SeIncreaseQuotaPrivilege', 'SeMachineAccountPrivilege', 'SeTcbPrivilege', 'SeSecurityPrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeSystemProfilePrivilege', 'SeSystemtimePrivilege', 'SeProfileSingleProcessPrivilege', 'SeIncreaseBasePriorityPrivilege', 'SeCreatePagefilePrivilege', 'SeCreatePermanentPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeShutdownPrivilege', 'SeDebugPrivilege', 'SeAuditPrivilege', 'SeSystemEnvironmentPrivilege', 'SeChangeNotifyPrivilege', 'SeRemoteShutdownPrivilege', 'SeUndockPrivilege', 'SeSyncAgentPrivilege', 'SeEnableDelegationPrivilege', 'SeManageVolumePrivilege', 'SeImpersonatePrivilege', 'SeCreateGlobalPrivilege', 'SeTrustedCredManAccessPrivilege', 'SeRelabelPrivilege', 'SeIncreaseWorkingSetPrivilege', 'SeTimeZonePrivilege', 'SeCreateSymbolicLinkPrivilege', 'SeDelegateSessionUserImpersonatePrivilege'), 2))
tokenPrivilegeFlags = {1: 'SE_PRIVILEGE_ENABLED_BY_DEFAULT', 2: 'SE_PRIVILEGE_ENABLED', 4: 'SE_PRIVILEGE_REMOVED', 0x80000000: 'SE_PRIVILEGE_USED_FOR_ACCESS'}
tokenGroupFlags = {1: 'SE_GROUP_MANDATORY', 2: 'SE_GROUP_ENABLED_BY_DEFAULT', 4: 'SE_GROUP_ENABLED', 8: 'SE_GROUP_OWNER', 16: 'SE_GROUP_USE_FOR_DENY_ONLY', 32: 'SE_GROUP_INTEGRITY', 64: 'SE_GROUP_INTEGRITY_ENABLED', 0x20000000: 'SE_GROUP_RESOURCE', 0xC0000000: 'SE_GROUP_LOGON_ID'}
tokenInformationNames = dict(enumerate(('TokenUser', 'TokenGroups', 'TokenPrivileges', 'TokenOwner', 'TokenPrimaryGroup', 'TokenDefaultDacl', 'TokenSource', 'TokenType', 'TokenImpersonationLevel', 'TokenStatistics', 'TokenRestrictedSids', 'TokenSessionId', 'TokenGroupsAndPrivileges', 'TokenSessionReference', 'TokenSandBoxInert', 'TokenAuditPolicy', 'TokenOrigin', 'TokenElevationType', 'TokenLinkedToken', 'TokenElevation', 'TokenHasRestrictions', 'TokenAccessInformation', 'TokenVirtualizationAllowed', 'TokenVirtualizationEnabled', 'TokenIntegrityLevel', 'TokenUIAccess', 'TokenMandatoryPolicy', 'TokenLogonSid', 'TokenIsAppContainer', 'TokenCapabilities', 'TokenAppContainerSid', 'TokenAppContainerNumber'), 1))
tokenTypeNames = {1: 'TokenPrimary', 2: 'TokenImpersonation'}
tokenLevelNames = {0: 'SecurityAnonymous', 1: 'SecurityIdentification', 2: 'SecurityImpersonation', 3: 'SecurityDelegation'}
tokenRestrictFlags = {1: 'DISABLE_MAX_PRIVILEGE', 2: 'SANDBOX_INERT', 4: 'LUA_TOKEN', 8: 'WRITE_RESTRICTED'}
tokenWellKnownSids = {0: 'S-1-0-0', 1: 'S-1-1-0', 2: 'S-1-2-0', 3: 'S-1-3-0', 4: 'S-1-3-1', 5: 'S-1-3-2', 6: 'S-1-3-3', 7: 'S-1-5', 8: 'S-1-5-1', 9: 'S-1-5-2', 10: 'S-1-5-3', 11: 'S-1-5-4', 12: 'S-1-5-6', 13: 'S-1-5-7', 14: 'S-1-5-8', 15: 'S-1-5-9', 16: 'S-1-5-10', 17: 'S-1-5-11', 18: 'S-1-5-12', 19: 'S-1-5-13', 20: 'S-1-5-14', 22: 'S-1-5-18', 23: 'S-1-5-19', 24: 'S-1-5-20', 25: 'S-1-5-32', 26: 'S-1-5-32-544', 27: 'S-1-5-32-545', 28: 'S-1-5-32-546', 29: 'S-1-5-32-547', 30: 'S-1-5-32-548', 31: 'S-1-5-32-549', 32: 'S-1-5-32-550', 33: 'S-1-5-32-551', 34: 'S-1-5-32-552', 35: 'S-1-5-32-554', 36: 'S-1-5-32-555', 37: 'S-1-5-32-556', 51: 'S-1-5-64-10', 52: 'S-1-5-64-21', 53: 'S-1-5-64-14', 54: 'S-1-5-15', 55: 'S-1-5-1000', 56: 'S-1-5-32-557', 57: 'S-1-5-32-558', 58: 'S-1-5-32-559', 59: 'S-1-5-32-560', 60: 'S-1-5-32-561', 61: 'S-1-5-32-562', 62: 'S-1-5-32-568', 63: 'S-1-5-17', 64: 'S-1-5-32-569', 65: 'S-1-16-0', 66: 'S-1-16-4096', 67: 'S-1-16-8192', 68: 'S-1-16-12288', 69: 'S-1-16-16384', 70: 'S-1-5-33', 71: 'S-1-3-4', 74: 'S-1-5-22', 76: 'S-1-5-32-573', 78: 'S-1-5-32-574', 79: 'S-1-16-8448', 80: 'S-1-2-0', 81: 'S-1-2-1', 82: 'S-1-5-65-1', 83: 'S-1-15', 84: 'S-1-15-2-1', 95: 'S-1-5-32-575', 96: 'S-1-5-32-576', 97: 'S-1-5-32-577', 98: 'S-1-5-84-0-0-0-0-0', 99: 'S-1-5-32-578', 101: 'S-1-5-32-579', 102: 'S-1-5-32-580', 103: 'S-1-18-1', 104: 'S-1-18-2', 105: 'S-1-5-113', 106: 'S-1-5-114', 108: 'S-1-15-3-11', 109: 'S-1-15-3-12', 111: 'S-1-5-32-581', 112: 'S-1-5-32-582', 115: 'S-1-18-3', 116: 'S-1-18-4', 117: 'S-1-18-5', 118: 'S-1-18-6', 119: 'S-1-5-32-583', 120: 'S-1-5-32-584', 121: 'S-1-5-32-585', 85: 'S-1-15-3-1', 86: 'S-1-15-3-2', 87: 'S-1-15-3-3', 88: 'S-1-15-3-4', 89: 'S-1-15-3-5', 90: 'S-1-15-3-6', 91: 'S-1-15-3-7', 92: 'S-1-15-3-8', 93: 'S-1-15-3-9', 94: 'S-1-15-3-10'}
tokenDomainRids = {38: 500, 39: 501, 40: 502, 41: 512, 42: 513, 43: 514, 44: 515, 45: 516, 46: 517, 47: 518, 48: 519, 49: 520, 50: 553, 72: 571, 73: 572, 75: 521, 77: 498, 100: 522, 107: 525, 110: 503, 113: 526, 114: 527}
tokenWellKnownSidNames = {0: 'WinNullSid', 1: 'WinWorldSid', 2: 'WinLocalSid', 3: 'WinCreatorOwnerSid', 4: 'WinCreatorGroupSid', 5: 'WinCreatorOwnerServerSid', 6: 'WinCreatorGroupServerSid', 7: 'WinNtAuthoritySid', 8: 'WinDialupSid', 9: 'WinNetworkSid', 10: 'WinBatchSid', 11: 'WinInteractiveSid', 12: 'WinServiceSid', 13: 'WinAnonymousSid', 14: 'WinProxySid', 15: 'WinEnterpriseControllersSid', 16: 'WinSelfSid', 17: 'WinAuthenticatedUserSid', 18: 'WinRestrictedCodeSid', 19: 'WinTerminalServerSid', 20: 'WinRemoteLogonIdSid', 21: 'WinLogonIdsSid', 22: 'WinLocalSystemSid', 23: 'WinLocalServiceSid', 24: 'WinNetworkServiceSid', 25: 'WinBuiltinDomainSid', 26: 'WinBuiltinAdministratorsSid', 27: 'WinBuiltinUsersSid', 28: 'WinBuiltinGuestsSid', 29: 'WinBuiltinPowerUsersSid', 30: 'WinBuiltinAccountOperatorsSid', 31: 'WinBuiltinSystemOperatorsSid', 32: 'WinBuiltinPrintOperatorsSid', 33: 'WinBuiltinBackupOperatorsSid', 34: 'WinBuiltinReplicatorSid', 35: 'WinBuiltinPreWindows2000CompatibleAccessSid', 36: 'WinBuiltinRemoteDesktopUsersSid', 37: 'WinBuiltinNetworkConfigurationOperatorsSid', 38: 'WinAccountAdministratorSid', 39: 'WinAccountGuestSid', 40: 'WinAccountKrbtgtSid', 41: 'WinAccountDomainAdminsSid', 42: 'WinAccountDomainUsersSid', 43: 'WinAccountDomainGuestsSid', 44: 'WinAccountComputersSid', 45: 'WinAccountControllersSid', 46: 'WinAccountCertAdminsSid', 47: 'WinAccountSchemaAdminsSid', 48: 'WinAccountEnterpriseAdminsSid', 49: 'WinAccountPolicyAdminsSid', 50: 'WinAccountRasAndIasServersSid', 51: 'WinNTLMAuthenticationSid', 52: 'WinDigestAuthenticationSid', 53: 'WinSChannelAuthenticationSid', 54: 'WinThisOrganizationSid', 55: 'WinOtherOrganizationSid', 56: 'WinBuiltinIncomingForestTrustBuildersSid', 57: 'WinBuiltinPerfMonitoringUsersSid', 58: 'WinBuiltinPerfLoggingUsersSid', 59: 'WinBuiltinAuthorizationAccessSid', 60: 'WinBuiltinTerminalServerLicenseServersSid', 61: 'WinBuiltinDCOMUsersSid', 62: 'WinBuiltinIUsersSid', 63: 'WinIUserSid', 64: 'WinBuiltinCryptoOperatorsSid', 65: 'WinUntrustedLabelSid', 66: 'WinLowLabelSid', 67: 'WinMediumLabelSid', 68: 'WinHighLabelSid', 69: 'WinSystemLabelSid', 70: 'WinWriteRestrictedCodeSid', 71: 'WinCreatorOwnerRightsSid', 72: 'WinCacheablePrincipalsGroupSid', 73: 'WinNonCacheablePrincipalsGroupSid', 74: 'WinEnterpriseReadonlyControllersSid', 75: 'WinAccountReadonlyControllersSid', 76: 'WinBuiltinEventLogReadersGroup', 77: 'WinNewEnterpriseReadonlyControllersSid', 78: 'WinBuiltinCertSvcDComAccessGroup', 79: 'WinMediumPlusLabelSid', 80: 'WinLocalLogonSid', 81: 'WinConsoleLogonSid', 82: 'WinThisOrganizationCertificateSid', 83: 'WinApplicationPackageAuthoritySid', 84: 'WinBuiltinAnyPackageSid', 85: 'WinCapabilityInternetClientSid', 86: 'WinCapabilityInternetClientServerSid', 87: 'WinCapabilityPrivateNetworkClientServerSid', 88: 'WinCapabilityPicturesLibrarySid', 89: 'WinCapabilityVideosLibrarySid', 90: 'WinCapabilityMusicLibrarySid', 91: 'WinCapabilityDocumentsLibrarySid', 92: 'WinCapabilitySharedUserCertificatesSid', 93: 'WinCapabilityEnterpriseAuthenticationSid', 94: 'WinCapabilityRemovableStorageSid', 95: 'WinBuiltinRDSRemoteAccessServersSid', 96: 'WinBuiltinRDSEndpointServersSid', 97: 'WinBuiltinRDSManagementServersSid', 98: 'WinUserModeDriversSid', 99: 'WinBuiltinHyperVAdminsSid', 100: 'WinAccountCloneableControllersSid', 101: 'WinBuiltinAccessControlAssistanceOperatorsSid', 102: 'WinBuiltinRemoteManagementUsersSid', 103: 'WinAuthenticationAuthorityAssertedSid', 104: 'WinAuthenticationServiceAssertedSid', 105: 'WinLocalAccountSid', 106: 'WinLocalAccountAndAdministratorSid', 107: 'WinAccountProtectedUsersSid', 108: 'WinCapabilityAppointmentsSid', 109: 'WinCapabilityContactsSid', 110: 'WinAccountDefaultSystemManagedSid', 111: 'WinBuiltinDefaultSystemManagedGroupSid', 112: 'WinBuiltinStorageReplicaAdminsSid', 113: 'WinAccountKeyAdminsSid', 114: 'WinAccountEnterpriseKeyAdminsSid', 115: 'WinAuthenticationKeyTrustSid', 116: 'WinAuthenticationKeyPropertyMFASid', 117: 'WinAuthenticationKeyPropertyAttestationSid', 118: 'WinAuthenticationFreshKeyAuthSid', 119: 'WinBuiltinDeviceOwnersSid', 120: 'WinBuiltinUserModeHardwareOperatorsSid', 121: 'WinBuiltinOpenSSHUsersSid'}
tokenSidAliases = {'WD': 'S-1-1-0', 'CO': 'S-1-3-0', 'CG': 'S-1-3-1', 'OW': 'S-1-3-4', 'NU': 'S-1-5-2', 'IU': 'S-1-5-4', 'SU': 'S-1-5-6', 'AN': 'S-1-5-7', 'ED': 'S-1-5-9', 'PS': 'S-1-5-10', 'AU': 'S-1-5-11', 'RC': 'S-1-5-12', 'SY': 'S-1-5-18', 'LS': 'S-1-5-19', 'NS': 'S-1-5-20', 'BA': 'S-1-5-32-544', 'BU': 'S-1-5-32-545', 'BG': 'S-1-5-32-546', 'PU': 'S-1-5-32-547', 'AO': 'S-1-5-32-548', 'SO': 'S-1-5-32-549', 'PO': 'S-1-5-32-550', 'BO': 'S-1-5-32-551', 'RE': 'S-1-5-32-552', 'RU': 'S-1-5-32-554', 'RD': 'S-1-5-32-555', 'NO': 'S-1-5-32-556', 'LW': 'S-1-16-4096', 'ME': 'S-1-16-8192', 'MP': 'S-1-16-8448', 'HI': 'S-1-16-12288', 'SI': 'S-1-16-16384', 'AC': 'S-1-15-2-1'}


def tokenBytes(uc, em, address, size):
    processThreads.checkThreadBuffer(uc, em, address, size, 1)
    return bytes(uc.mem_read(address, size))


def tokenNumber(uc, em, address, size=4):
    return int.from_bytes(tokenBytes(uc, em, address, size), 'little')


def tokenWrite(uc, em, address, data):
    processThreads.checkThreadBuffer(uc, em, address, len(data))
    uc.mem_write(address, data)


def tokenString(uc, em, address, wide=False):
    if not address:
        return ''
    width, result = 2 if wide else 1, bytearray()
    for offset in range(0, 0x10000, width):
        value = tokenBytes(uc, em, address + offset, width)
        if not any(value):
            return result.decode('utf-16-le' if wide else 'cp1252')
        result.extend(value)
    raise HandleOperationError(0xC000000D, 'unterminated token API string', 87)


def sidBytes(value):
    if isinstance(value, (bytes, bytearray)):
        result = bytes(value)
        if len(result) >= 8 and result[0] == 1 and result[1] <= 15 and len(result) == 8 + result[1] * 4:
            return result
    elif isinstance(value, str):
        value = tokenSidAliases.get(value.upper(), value)
        parts = value.split('-')
        try:
            authority = int(parts[2], 16 if parts[2].lower().startswith('0x') else 10)
            subAuthorities = [int(part, 10) for part in parts[3:]]
            if parts[0].upper() == 'S' and parts[1] == '1' and 0 <= authority < 1 << 48 and len(subAuthorities) <= 15 and all(0 <= part <= 0xFFFFFFFF for part in subAuthorities):
                return bytes((1, len(subAuthorities))) + authority.to_bytes(6, 'big') + b''.join(part.to_bytes(4, 'little') for part in subAuthorities)
        except (ValueError, IndexError, OverflowError):
            pass
    raise HandleOperationError(0xC0000078, 'invalid SID', 1337)


def readTokenSid(uc, em, address):
    header = tokenBytes(uc, em, address, 8)
    if header[0] != 1 or header[1] > 15:
        raise HandleOperationError(0xC0000078, 'invalid SID revision or subauthority count', 1337)
    return sidBytes(tokenBytes(uc, em, address, 8 + header[1] * 4))


def sidText(value):
    value = sidBytes(value)
    authority = int.from_bytes(value[2:8], 'big')
    return 'S-1-' + (str(authority) if authority <= 0xFFFFFFFF else '0x' + format(authority, '012x')) + ''.join('-' + str(int.from_bytes(value[index:index + 4], 'little')) for index in range(8, len(value), 4))


def nextTokenId():
    value = getattr(state, 'tokenNextId', 0x10000)
    state.tokenNextId = value + 1
    return value


def localUserSid(user, domain):
    rid = 500 if user.casefold() == 'administrator' else 1000 + int.from_bytes(hashlib.sha256((domain.casefold() + '\\' + user.casefold()).encode()).digest()[:4], 'little') % 0x100000
    return sidBytes('S-1-5-18' if user.casefold() == 'system' else 'S-1-5-21-111111111-222222222-333333333-' + str(rid))


def normalizeToken(data, processId=0):
    if data.get('tokenModelVersion') == 1:
        return data
    user = data.get('user', emuSimVals.user_name)
    domain = data.get('domain', emuSimVals.netBiosName)
    elevated = bool(data.get('elevated', user.casefold() in ('administrator', 'system')))
    userSid = sidBytes(data['userSid']) if data.get('userSid') else localUserSid(user, domain)
    groups = [(sidBytes('S-1-1-0'), 7), (sidBytes('S-1-5-11'), 7), (sidBytes('S-1-5-4'), 7), (sidBytes('S-1-5-32-545'), 7), (sidBytes('S-1-5-32-544'), 15 if elevated else 16)]
    privileges = {key: 3 if key in (23, 29, 30) else 0 for key in (5, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 22, 23, 24, 25, 28, 29, 30, 33, 34, 35)} if elevated else {19: 0, 23: 3, 33: 0, 34: 0}
    authenticationId = data.get('authenticationId', 0x3E7 if user.casefold() == 'system' else 0x1000)
    groups.extend([(sidBytes('S-1-5-5-' + str(authenticationId >> 32) + '-' + str(authenticationId & 0xFFFFFFFF)), 0xC0000007), (sidBytes(data.get('integritySid', 'S-1-16-12288' if elevated else 'S-1-16-8192')), 0x60)])
    groups = [(sidBytes(sid), int(attributes)) for sid, attributes in data.get('groups', groups)]
    privileges = {next((number for number, name in tokenPrivilegeNames.items() if name.casefold() == key.casefold()), -1) if isinstance(key, str) else int(key): int(value) for key, value in data.get('privileges', privileges).items()}
    if -1 in privileges:
        raise HandleOperationError(0xC0000060, 'unknown configured token privilege', 1313)
    identity = nextTokenId()
    defaults = {'kind': 'token', 'tokenType': 1, 'impersonationLevel': 2, 'identityProcessId': processId, 'user': user, 'domain': domain, 'userSid': userSid, 'userAttributes': 0, 'groups': groups, 'privileges': privileges, 'owner': userSid, 'primaryGroup': sidBytes('S-1-5-32-545'), 'restrictedSids': [], 'hasRestrictions': False, 'authenticationId': 0x3E7 if user.casefold() == 'system' else 0x1000, 'tokenId': identity, 'modifiedId': identity, 'sessionId': 1, 'sourceName': b'BEAST   ', 'sourceId': 0x1000, 'originId': authenticationId if data.get('explicitLogon') else 0, 'elevationType': 1, 'elevated': elevated, 'virtualizationAllowed': not elevated, 'virtualizationEnabled': False, 'integritySid': sidBytes('S-1-16-12288' if elevated else 'S-1-16-8192'), 'uiAccess': False, 'mandatoryPolicy': 1, 'sandboxInert': False, 'writeRestricted': False, 'appContainerSid': None, 'capabilities': [], 'tokenModelVersion': 1}
    defaults.update(data)
    defaults.update(userSid=userSid, groups=groups, privileges=privileges, tokenModelVersion=1)
    for key in ('owner', 'primaryGroup', 'integritySid'):
        defaults[key] = sidBytes(defaults[key])
    defaults['restrictedSids'] = [(sidBytes(sid), int(attributes)) for sid, attributes in defaults['restrictedSids']]
    for key in ('deviceGroups', 'restrictedDeviceGroups'):
        if key in defaults:
            defaults[key] = [(sidBytes(sid), int(flags)) for sid, flags in defaults[key]]
    defaults['capabilities'] = [(sidBytes(sid), int(attributes)) for sid, attributes in defaults['capabilities']]
    defaults['appContainerSid'] = sidBytes(defaults['appContainerSid']) if defaults['appContainerSid'] is not None else None
    defaults['sourceName'] = defaults['sourceName'].encode('ascii') if isinstance(defaults['sourceName'], str) else bytes(defaults['sourceName'])
    if 'defaultDacl' not in defaults:
        entries = [struct.pack('<BBHI', 0, 0, 8 + len(sid), 0x10000000) + sid for sid in (userSid, sidBytes('S-1-5-18'))]
        defaults['defaultDacl'] = struct.pack('<BBHHH', 2, 0, 8 + sum(map(len, entries)), len(entries), 0) + b''.join(entries)
    data.clear()
    data.update(defaults)
    return data


def processToken(process):
    if not hasattr(process, 'primaryToken'):
        data = copy.deepcopy(getattr(state, 'processTokenDefaults', {}))
        profiles = getattr(state, 'processTokenProfiles', {})
        processId = process.processInfo.getProcessID()
        profile = profiles.get(processId, profiles.get(process.processInfo.name, {})) if hasattr(process.processInfo, 'name') else profiles.get(processId, {})
        data.update(copy.deepcopy(profile))
        process.primaryToken = data
    return normalizeToken(process.primaryToken, process.processInfo.getProcessID())


def effectiveToken(uc, em):
    thread = processExecution.ensureInitialThread(uc, em)
    return getattr(thread, 'impersonationToken', None) or processToken(em.process)


def tokenAccessMask(access):
    access &= 0xFFFFFFFF
    if access & 0x02000000:
        access = access & ~0x02000000 | 0xF01FF
    for generic, specific in tokenGenericAccess.items():
        if access & generic:
            access = access & ~generic | specific
    if access & ~0xF01FF:
        raise HandleOperationError(0xC0000022, 'invalid token access mask', 5)
    return access


def tokenHandle(value, access=0):
    process = state.processes.get(emuSimVals.currentProcess)
    mask = (1 << process.em.arch) - 1 if process is not None else 0xFFFFFFFFFFFFFFFF
    if value & mask in (mask - 3, mask - 4, mask - 5):
        if access & ~0x18:
            raise HandleOperationError(0xC0000022, 'token pseudo handles permit query access only', 5)
        thread = process.threads.get(emuSimVals.currentThread)
        data = getattr(thread, 'impersonationToken', None) if value & mask != mask - 3 else processToken(process)
        if data is None and value & mask == mask - 5:
            data = processToken(process)
        if data is None:
            raise HandleOperationError(0xC000007C, 'thread has no impersonation token', 1008)
        return SimpleNamespace(data=data, grantedAccess=0x18)
    handle = getHandle(value)
    if handle.type != HandleType.DuplicateToken or not isinstance(handle.data, dict) or handle.data.get('kind') != 'token':
        raise HandleOperationError(0xC0000024, 'handle does not refer to an access token', 6)
    if handle.grantedAccess & access != access:
        raise HandleOperationError(0xC0000022, 'token handle lacks required access', 5)
    normalizeToken(handle.data)
    return handle


def newTokenHandle(data, access, inherit=False):
    access = tokenAccessMask(access)
    handle = Handle(HandleType.DuplicateToken, data=normalizeToken(data), name='Access token', path='')
    handle.grantedAccess, handle.validAccess, handle.inherit = access, 0xF01FF, bool(inherit)
    handle.genericAccess, handle.accessNames = dict(tokenGenericAccess), tokenAccessNames
    return handle


def cloneToken(data, tokenType=None, level=None, effectiveOnly=False):
    normalizeToken(data)
    data = copy.deepcopy(data.snapshotForDuplicate() if hasattr(data, 'snapshotForDuplicate') else data)
    tokenType = data['tokenType'] if tokenType is None else tokenType
    level = data['impersonationLevel'] if level is None else level
    if tokenType not in (1, 2) or level not in (0, 1, 2, 3):
        raise HandleOperationError(0xC000000D, 'invalid token type or impersonation level', 87)
    if data['tokenType'] == 2 and (level > data['impersonationLevel'] or tokenType == 1 and data['impersonationLevel'] < 2):
        raise HandleOperationError(0xC00000A5, 'cannot increase the impersonation level of a token', 1346)
    data.update(tokenType=tokenType, impersonationLevel=level, tokenId=nextTokenId())
    data['modifiedId'] = data['tokenId']
    if effectiveOnly:
        data['groups'] = [(sid, flags) for sid, flags in data['groups'] if flags & (4 | 16)]
        data['privileges'] = {luid: flags for luid, flags in data['privileges'].items() if flags & 2}
    return data


def publishToken(uc, em, data, access, output, inherit=False):
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    handle = newTokenHandle(data, access, inherit)
    try:
        uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        handle.forceHandleRelease()
        raise
    return 1


def openProcessToken(uc, em, processHandle, access, output, attributes=0):
    from .DLLs.hookAPIs import checkVirtualProcess
    if attributes & ~2:
        raise HandleOperationError(0xC000000D, 'invalid token handle attributes', 87)
    processId = checkVirtualProcess(em, processHandle, 0x1000)
    process = state.processes.get(processId)
    if process is None:
        process = state.prepareProcessMemory(processId, em)
    return publishToken(uc, em, processToken(process), access, output, attributes & 2)


def openThreadToken(uc, em, threadHandle, access, openAsSelf, output, attributes=0):
    if attributes & ~2:
        raise HandleOperationError(0xC000000D, 'invalid token handle attributes', 87)
    processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, threadHandle, 0x800)
    data = getattr(thread, 'impersonationToken', None)
    if data is None:
        raise HandleOperationError(0xC000007C, 'thread is not impersonating', 1008)
    if data['impersonationLevel'] == 0:
        raise HandleOperationError(0xC00000A6, 'cannot open an anonymous token', 1347)
    caller = effectiveToken(uc, em)
    if not openAsSelf and caller['tokenType'] == 2 and caller['impersonationLevel'] < 2:
        raise HandleOperationError(0xC00000A5, 'OpenAsSelf is required at identification level', 1346)
    return publishToken(uc, em, data, access, output, attributes & 2)


def duplicateToken(uc, em, original, access, attributes, level, tokenType, output, native=False, effectiveOnly=False):
    handle = tokenHandle(original, 2)
    inherit = False
    if attributes:
        width = em.arch // 8
        data = tokenBytes(uc, em, attributes, width * (6 if native else 3))
        if int.from_bytes(data[:4], 'little') != len(data):
            raise HandleOperationError(0xC000000D, 'invalid token attributes length', 87)
        if native:
            flags = int.from_bytes(data[width * 3:width * 3 + 4], 'little')
            if flags & ~0x42 or any(int.from_bytes(data[width * index:width * (index + 1)], 'little') for index in (1, 2, 4)):
                raise HandleOperationError(0xC00000BB, 'named tokens and explicit security descriptors are not modeled', 50)
            inherit = bool(flags & 2)
            quality = int.from_bytes(data[width * 5:width * 6], 'little')
            if quality:
                qualityData = tokenBytes(uc, em, quality, 12)
                if int.from_bytes(qualityData[:4], 'little') != 12 or qualityData[8] > 1 or qualityData[9] > 1:
                    raise HandleOperationError(0xC000000D, 'invalid SECURITY_QUALITY_OF_SERVICE', 87)
                level = int.from_bytes(qualityData[4:8], 'little')
        else:
            if int.from_bytes(data[width:width * 2], 'little'):
                raise HandleOperationError(0xC00000BB, 'explicit token security descriptors are not modeled', 50)
            inherit = bool(int.from_bytes(data[width * 2:width * 2 + 4], 'little'))
    data = cloneToken(handle.data, tokenType, level, effectiveOnly)
    return publishToken(uc, em, data, handle.grantedAccess if access == 0 else access, output, inherit)


def packTokenGroups(groups, width, address=0, header=True):
    start = width if header else 0
    data = bytearray(start + len(groups) * width * 2)
    if header:
        struct.pack_into('<I', data, 0, len(groups))
    for index, (sid, flags) in enumerate(groups):
        offset = start + index * width * 2
        data[offset:offset + width] = (address + len(data)).to_bytes(width, 'little')
        struct.pack_into('<I', data, offset + width, flags)
        data.extend(sidBytes(sid))
    return bytes(data)


def packTokenPrivileges(privileges, header=True):
    entries = list(privileges.items()) if isinstance(privileges, dict) else list(privileges)
    return (struct.pack('<I', len(entries)) if header else b'') + b''.join(struct.pack('<QI', luid, flags) for luid, flags in entries)


def readTokenPrivileges(uc, em, address, count=None):
    if count is None:
        count, address = tokenNumber(uc, em, address), address + 4
    if count > 1024:
        raise HandleOperationError(0xC000000D, 'excessive privilege count', 87)
    data = tokenBytes(uc, em, address, count * 12) if count else b''
    return [struct.unpack_from('<QI', data, index * 12) for index in range(count)]


def readTokenGroups(uc, em, address, count=None):
    width = em.arch // 8
    if count is None:
        count, address = tokenNumber(uc, em, address), address + width
    if count > 1024:
        raise HandleOperationError(0xC000000D, 'excessive SID count', 87)
    data = tokenBytes(uc, em, address, count * width * 2) if count else b''
    return [(readTokenSid(uc, em, int.from_bytes(data[index * width * 2:(index * 2 + 1) * width], 'little')), int.from_bytes(data[(index * 2 + 1) * width:(index * 2 + 1) * width + 4], 'little')) for index in range(count)]


def tokenInformation(data, informationClass, width, address=0):
    if informationClass in (33, 34, 35, 36):
        from .DLLs.emu_helpers.emuSubsystems import TokenAttributeBuffer
        key = ('userClaims', 'deviceClaims', 'restrictedUserClaims', 'restrictedDeviceClaims')[informationClass-33]
        return TokenAttributeBuffer(width, address, claims=True).pack(data.get(key, {}).items())
    if informationClass in (37, 38):
        key = 'deviceGroups' if informationClass == 37 else 'restrictedDeviceGroups'
        return packTokenGroups(data.get(key, []), width, address)
    if informationClass in (1, 25):
        return packTokenGroups([(data['userSid'], data['userAttributes'])] if informationClass == 1 else [(data['integritySid'], 0x60)], width, address, False)
    if informationClass in (2, 11, 28, 30):
        groups = data['groups'] if informationClass in (2, 28) else data['restrictedSids'] if informationClass == 11 else data['capabilities']
        return packTokenGroups([(sid, flags) for sid, flags in groups if flags & 0xC0000000 == 0xC0000000] if informationClass == 28 else groups, width, address)
    if informationClass == 3:
        return packTokenPrivileges(data['privileges'])
    if informationClass in (4, 5, 6, 31):
        payload = data[{4: 'owner', 5: 'primaryGroup', 6: 'defaultDacl', 31: 'appContainerSid'}[informationClass]]
        return (address + width if payload else 0).to_bytes(width, 'little') + (payload or b'')
    if informationClass == 7:
        return bytes(data['sourceName'])[:8].ljust(8, b'\x00') + struct.pack('<Q', data['sourceId'])
    if informationClass == 9 and data['tokenType'] != 2:
        raise HandleOperationError(0xC0000003, 'a primary token has no impersonation level', 87)
    scalarKeys = {8: 'tokenType', 9: 'impersonationLevel', 12: 'sessionId', 15: 'sandboxInert', 18: 'elevationType', 20: 'elevated', 21: 'hasRestrictions', 23: 'virtualizationAllowed', 24: 'virtualizationEnabled', 26: 'uiAccess', 27: 'mandatoryPolicy'}
    if informationClass in scalarKeys:
        return struct.pack('<I', int(data[scalarKeys[informationClass]]))
    if informationClass in (29, 32):
        return struct.pack('<I', int(bool(data['appContainerSid'])) if informationClass == 29 else data.get('appContainerNumber', 0))
    if informationClass == 10:
        return struct.pack('<QQqIIIIIIQ', data['tokenId'], data['authenticationId'], 0x7FFFFFFFFFFFFFFF, data['tokenType'], data['impersonationLevel'], len(data['defaultDacl'] or b''), 0, len(data['groups']), len(data['privileges']), data['modifiedId'])
    if informationClass == 17:
        return struct.pack('<Q', data['originId'])
    if informationClass == 39:
        from .DLLs.emu_helpers.emuSubsystems import TokenAttributeBuffer
        return TokenAttributeBuffer(width, address).pack(list(data.get('securityAttributes', {}).items()))
    if informationClass == 13:
        groups = [(data['userSid'], data['userAttributes'])] + data['groups']
        result = bytearray(56 if width == 8 else 44)
        for index, entries in enumerate((groups, data['restrictedSids'], list(data['privileges'].items()))):
            offset = index * (16 if width == 8 else 12)
            result.extend(bytes((-len(result)) % (width if index < 2 else 4)))
            payload = packTokenGroups(entries, width, address + len(result), False) if index < 2 else packTokenPrivileges(entries, False)
            struct.pack_into('<II', result, offset, len(entries), len(payload))
            result[offset + 8:offset + 8 + width] = (address + len(result) if entries else 0).to_bytes(width, 'little')
            result.extend(payload)
        struct.pack_into('<Q', result, 48 if width == 8 else 36, data['authenticationId'])
        return bytes(result)
    raise HandleOperationError(0xC0000003, 'unsupported token information class ' + str(informationClass), 87)


def queryToken(uc, em, value, informationClass, output, length, returnLength):
    data = tokenHandle(value, 16 if informationClass == 7 else 8).data
    if informationClass == 19:
        linked = data.get('linkedToken')
        if linked is None:
            raise HandleOperationError(0xC000005F, 'token has no linked logon token', 1312)
        tokenWrite(uc, em, returnLength, (em.arch // 8).to_bytes(4, 'little'))
        if length < em.arch // 8:
            raise HandleOperationError(0xC0000023, 'linked token buffer is too small', 122)
        return publishToken(uc, em, linked, 0x18, output)
    result = tokenInformation(data, informationClass, em.arch // 8, output)
    processThreads.checkThreadBuffer(uc, em, returnLength, 4)
    uc.mem_write(returnLength, len(result).to_bytes(4, 'little'))
    if length < len(result):
        raise HandleOperationError(0xC0000023, 'token information buffer is too small', 122)
    tokenWrite(uc, em, output, result)
    return 1


def tokenPrivilegeEnabled(data, privilege):
    return bool(data['privileges'].get(privilege, 0) & 2)


def requireTokenPrivilege(uc, em, privilege):
    if not tokenPrivilegeEnabled(effectiveToken(uc, em), privilege):
        raise HandleOperationError(0xC0000061, tokenPrivilegeNames[privilege] + ' is not enabled', 1314)


def setTokenInformation(uc, em, value, informationClass, address, length):
    data = tokenHandle(value, 0x100 if informationClass == 12 else 0x80).data
    width = em.arch // 8
    sizes = {4: width, 5: width, 6: width, 12: 4, 17: 8, 23: 4, 24: 4, 25: width * 2, 26: 4, 27: 4}
    if informationClass not in sizes:
        raise HandleOperationError(0xC0000003, 'token information class is not writable', 87)
    if length < sizes[informationClass]:
        raise HandleOperationError(0xC0000004, 'token information input is too small', 24)
    raw = tokenBytes(uc, em, address, sizes[informationClass])
    key, result = None, None
    if informationClass in (4, 5):
        result = readTokenSid(uc, em, int.from_bytes(raw, 'little'))
        valid = result == data['userSid'] or any(sid == result and (informationClass == 5 or flags & 8) for sid, flags in data['groups'])
        if not valid:
            raise HandleOperationError(0xC000005A if informationClass == 4 else 0xC000005B, 'SID is not eligible as token owner or primary group', 1307 if informationClass == 4 else 1308)
        key = 'owner' if informationClass == 4 else 'primaryGroup'
    elif informationClass == 6:
        pointer = int.from_bytes(raw, 'little')
        key, result = 'defaultDacl', readTokenAcl(uc, em, pointer) if pointer else None
    elif informationClass == 25:
        result = readTokenSid(uc, em, int.from_bytes(raw[:width], 'little'))
        flags = int.from_bytes(raw[width:width + 4], 'little')
        if len(result) != 12 or int.from_bytes(result[2:8], 'big') != 16 or not flags & 32 or flags & ~0x60:
            raise HandleOperationError(0xC000000D, 'invalid integrity label', 87)
        if int.from_bytes(result[8:], 'little') > int.from_bytes(data['integritySid'][8:], 'little'):
            requireTokenPrivilege(uc, em, 7)
        key = 'integritySid'
    else:
        result = int.from_bytes(raw, 'little')
        key = {12: 'sessionId', 17: 'originId', 23: 'virtualizationAllowed', 24: 'virtualizationEnabled', 26: 'uiAccess', 27: 'mandatoryPolicy'}[informationClass]
        if informationClass in (12, 17, 23) or informationClass == 26 and result:
            requireTokenPrivilege(uc, em, 7)
        if informationClass in (23, 24, 26) and result not in (0, 1) or informationClass == 27 and result & ~3:
            raise HandleOperationError(0xC000000D, 'invalid token information flags', 87)
        if informationClass == 24 and result and not data['virtualizationAllowed']:
            raise HandleOperationError(0xC000000D, 'virtualization is not allowed for this token', 87)
        if informationClass == 17 and data['originId']:
            return 1
    if key == 'integritySid':
        data['groups'] = [(result if flags & 32 else sid, flags) for sid, flags in data['groups']]
    data[key], data['modifiedId'] = result, nextTokenId()
    return 1


def readTokenAcl(uc, em, address):
    header = tokenBytes(uc, em, address, 8)
    revision, reserved, size, count, reserved2 = struct.unpack('<BBHHH', header)
    if revision not in (2, 4) or size < 8:
        raise HandleOperationError(0xC0000077, 'invalid ACL header', 1336)
    data, position = tokenBytes(uc, em, address, size), 8
    for index in range(count):
        if position + 4 > size:
            raise HandleOperationError(0xC0000077, 'ACL entry exceeds the ACL buffer', 1336)
        entrySize = int.from_bytes(data[position + 2:position + 4], 'little')
        if entrySize < 4 or entrySize % 4 or position + entrySize > size:
            raise HandleOperationError(0xC0000077, 'invalid ACE size', 1336)
        position += entrySize
    return data


def adjustTokenPrivileges(uc, em, value, disableAll, newState, bufferLength, previousState, returnLength, native=False):
    data = tokenHandle(value, 0x20 | (8 if previousState else 0)).data
    requested = list(data['privileges'].items()) if disableAll else readTokenPrivileges(uc, em, newState)
    updated, previous, missing = dict(data['privileges']), [], False
    for luid, attributes in requested:
        if luid not in updated:
            missing = True
            continue
        old = updated[luid]
        attributes = 0 if disableAll else attributes
        if attributes & 4:
            del updated[luid]
        else:
            new = old & ~2 | attributes & 2
            if new != old:
                previous.append((luid, old))
                updated[luid] = new
    previousData = packTokenPrivileges(previous)
    if previousState:
        processThreads.checkThreadBuffer(uc, em, returnLength, 4)
        uc.mem_write(returnLength, len(previousData).to_bytes(4, 'little'))
        if bufferLength < len(previousData):
            raise HandleOperationError(0xC0000023, 'previous privilege state buffer is too small', 122)
        tokenWrite(uc, em, previousState, previousData)
    if updated != data['privileges']:
        data['privileges'], data['modifiedId'] = updated, nextTokenId()
    if not native:
        emuSimVals.setLastErrorCode(1300 if missing else 0)
    return 0x106 if native and missing else 1


def adjustTokenGroups(uc, em, value, resetToDefault, newState, bufferLength, previousState, returnLength, native=False):
    data = tokenHandle(value, 0x40 | (8 if previousState else 0)).data
    requested = [(sid, 4 if flags & 2 else 0) for sid, flags in data['groups']] if resetToDefault else readTokenGroups(uc, em, newState)
    updated, previous, missing = list(data['groups']), [], False
    for sid, flags in requested:
        index = next((index for index, item in enumerate(updated) if item[0] == sid), None)
        if index is None:
            missing = True
            continue
        old = updated[index][1]
        enabled = flags & 4
        if old & 16:
            if enabled:
                raise HandleOperationError(0xC000000D, 'deny-only group cannot be enabled', 87)
            continue
        if old & 1 and not enabled:
            raise HandleOperationError(0xC000005D, 'mandatory group cannot be disabled', 1310)
        new = old & ~4 | enabled
        if new != old:
            previous.append((sid, old))
            updated[index] = (sid, new)
    previousData = packTokenGroups(previous, em.arch // 8, previousState)
    if previousState:
        processThreads.checkThreadBuffer(uc, em, returnLength, 4)
        uc.mem_write(returnLength, len(previousData).to_bytes(4, 'little'))
        if bufferLength < len(previousData):
            raise HandleOperationError(0xC0000023, 'previous group state buffer is too small', 122)
        tokenWrite(uc, em, previousState, previousData)
    if updated != data['groups']:
        data['groups'], data['modifiedId'] = updated, nextTokenId()
    if not native:
        emuSimVals.setLastErrorCode(1300 if missing else 0)
    return 0x106 if native and missing else 1


def membershipToken(uc, em, value):
    data = tokenHandle(value, 8).data if value else effectiveToken(uc, em)
    if value and data['tokenType'] != 2:
        raise HandleOperationError(0xC000005C, 'CheckTokenMembership requires an impersonation token', 1309)
    if data['tokenType'] == 2 and data['impersonationLevel'] < 1:
        raise HandleOperationError(0xC00000A5, 'anonymous token cannot be checked for membership', 1346)
    return data


def tokenIsMember(data, sid):
    member = sid == data['userSid'] and not data['userAttributes'] & 16 or any(item == sid and flags & 4 and not flags & 16 for item, flags in data['groups'])
    if data['restrictedSids']:
        member = member and any(item == sid for item, flags in data['restrictedSids'])
    return bool(member)


def checkTokenMembership(uc, em, value, sidAddress, output):
    data = membershipToken(uc, em, value)
    member = tokenIsMember(data, readTokenSid(uc, em, sidAddress))
    tokenWrite(uc, em, output, int(member).to_bytes(4, 'little'))
    return 1


def privilegeCheck(uc, em, value, required, output, native=False):
    data = tokenHandle(value, 8).data
    if data['tokenType'] == 2 and data['impersonationLevel'] < 1:
        raise HandleOperationError(0xC00000A5, 'anonymous token cannot be checked for privileges', 1346)
    count, control = struct.unpack('<II', tokenBytes(uc, em, required, 8))
    entries = readTokenPrivileges(uc, em, required + 8, count)
    if control & ~1:
        raise HandleOperationError(0xC000000D, 'invalid PRIVILEGE_SET control', 87)
    enabled = [tokenPrivilegeEnabled(data, luid) for luid, flags in entries]
    result = all(enabled) if control & 1 else any(enabled)
    updated = struct.pack('<II', count, control) + packTokenPrivileges([(luid, flags | 0x80000000 if used else flags & ~0x80000000) for (luid, flags), used in zip(entries, enabled)], False)
    processThreads.checkThreadBuffer(uc, em, required, len(updated))
    processThreads.checkThreadBuffer(uc, em, output, 1 if native else 4)
    uc.mem_write(required, updated)
    uc.mem_write(output, int(result).to_bytes(1 if native else 4, 'little'))
    return 1


def restrictToken(uc, em, value, flags, disabledCount, disabled, deleteCount, deleted, restrictedCount, restricted, output, extended=None):
    handle = tokenHandle(value, 2)
    if flags & ~15:
        raise HandleOperationError(0xC000000D, 'invalid restricted token flags', 87)
    disabledSids = {sid for sid, attributes in readTokenGroups(uc, em, disabled, disabledCount)}
    deletedPrivileges = readTokenPrivileges(uc, em, deleted, deleteCount) if not flags & 1 else []
    restrictedSids = readTokenGroups(uc, em, restricted, restrictedCount)
    if any(attributes for sid, attributes in restrictedSids):
        raise HandleOperationError(0xC000000D, 'restricting SID attributes must be zero', 87)
    data = cloneToken(handle.data)
    data['groups'] = [(sid, attributes & ~6 | 16 if sid in disabledSids else attributes) for sid, attributes in data['groups']]
    if data['userSid'] in disabledSids:
        data['userAttributes'] = data['userAttributes'] & ~6 | 16
    deletedLuids = {luid for luid, attributes in deletedPrivileges}
    data['privileges'] = {luid: attributes for luid, attributes in data['privileges'].items() if luid == 23} if flags & 1 else {luid: attributes for luid, attributes in data['privileges'].items() if luid not in deletedLuids}
    if restrictedCount:
        existing = {sid for sid, attributes in data['restrictedSids']}
        data['restrictedSids'] = [(sid, 7) for sid, attributes in restrictedSids if not existing or sid in existing]
    data['hasRestrictions'] = True
    data['sandboxInert'] = bool(flags & 2) or data['sandboxInert']
    data['writeRestricted'] = bool(flags & 8) or data['writeRestricted']
    if flags & 4:
        admin = sidBytes('S-1-5-32-544')
        data['groups'] = [(sid, attributes & ~6 | 16 if sid == admin else attributes) for sid, attributes in data['groups']]
        data['privileges'] = {luid: attributes for luid, attributes in data['privileges'].items() if luid in (19, 23, 33, 34)}
        data.update(elevated=False, uiAccess=False, owner=data['userSid'])
        if int.from_bytes(data['integritySid'][8:], 'little') > 8192:
            data['integritySid'] = sidBytes('S-1-16-8192')
    if extended:
        data.update(extended)
    return publishToken(uc, em, data, handle.grantedAccess, output)


def nativeFilterToken(uc, em, value, flags, disabled, deleted, restricted, output, extended=None):
    width = em.arch // 8
    return restrictToken(uc, em, value, flags, tokenNumber(uc, em, disabled) if disabled else 0, disabled + width if disabled else 0, tokenNumber(uc, em, deleted) if deleted else 0, deleted + 4 if deleted else 0, tokenNumber(uc, em, restricted) if restricted else 0, restricted + width if restricted else 0, output, extended)


def setThreadToken(uc, em, threadPointer, value):
    thread = processExecution.ensureInitialThread(uc, em)
    if threadPointer:
        thread = processThreads.getProcessThread(uc, em, tokenNumber(uc, em, threadPointer, em.arch // 8), 0x80)
    data = tokenHandle(value, 4).data if value else None
    if data is not None and data['tokenType'] != 2:
        raise HandleOperationError(0xC00000A8, 'SetThreadToken requires an impersonation token', 1349)
    if data is not None and data['impersonationLevel'] >= 2 and data['userSid'] != processToken(em.process)['userSid'] and not data.get('explicitLogon'):
        requireTokenPrivilege(uc, em, 29)
    thread.impersonationToken = data
    return 1


def impersonateLoggedOnUser(uc, em, value):
    data = tokenHandle(value, 8).data
    tokenHandle(value, 2 if data['tokenType'] == 1 else 4)
    if data['tokenType'] == 2 and data['impersonationLevel'] < 2:
        raise HandleOperationError(0xC00000A5, 'ImpersonateLoggedOnUser requires SecurityImpersonation or SecurityDelegation', 1346)
    if data['userSid'] != processToken(em.process)['userSid'] and not data.get('explicitLogon'):
        requireTokenPrivilege(uc, em, 29)
    processExecution.ensureInitialThread(uc, em).impersonationToken = cloneToken(data, 2, 2) if data['tokenType'] == 1 else data
    return 1


def impersonateSelf(uc, em, level):
    processExecution.ensureInitialThread(uc, em).impersonationToken = cloneToken(processToken(em.process), 2, level)
    return 1


def revertToken(uc, em):
    processExecution.ensureInitialThread(uc, em).impersonationToken = None
    return 1


def nativeSetThreadToken(uc, em, threadHandle, informationClass, address, length):
    if informationClass != 5:
        raise HandleOperationError(0xC0000003, 'thread information class is not modeled by the token subsystem', 87)
    if length != em.arch // 8:
        raise HandleOperationError(0xC0000004, 'invalid ThreadImpersonationToken length', 24)
    processExecution.ensureInitialThread(uc, em)
    thread = processThreads.getProcessThread(uc, em, threadHandle, 0x80)
    value = tokenNumber(uc, em, address, em.arch // 8)
    data = tokenHandle(value, 4).data if value else None
    if data is not None and data['tokenType'] != 2:
        raise HandleOperationError(0xC00000A8, 'thread requires an impersonation token', 1349)
    if data is not None and data['impersonationLevel'] >= 2 and data['userSid'] != processToken(em.process)['userSid'] and not data.get('explicitLogon'):
        requireTokenPrivilege(uc, em, 29)
    thread.impersonationToken = data
    return 1


def rtlAdjustPrivilege(uc, em, privilege, enable, currentThread, previous):
    thread = processExecution.ensureInitialThread(uc, em)
    data = getattr(thread, 'impersonationToken', None) if currentThread else processToken(em.process)
    if data is None:
        raise HandleOperationError(0xC000007C, 'thread has no impersonation token', 1008)
    if privilege not in data['privileges']:
        raise HandleOperationError(0xC0000061, 'privilege is not assigned to the token', 1314)
    old = data['privileges'][privilege]
    tokenWrite(uc, em, previous, bytes((bool(old & 2),)))
    data['privileges'][privilege] = old & ~2 | (2 if enable else 0)
    if old != data['privileges'][privilege]:
        data['modifiedId'] = nextTokenId()
    return 1


def validateTokenSystem(uc, em, pointer, wide):
    system = tokenString(uc, em, pointer, wide).lstrip('\\')
    if system and system.casefold() not in ('.', 'localhost', emuSimVals.computer_name.casefold()):
        raise HandleOperationError(0xC00000BE, 'remote account systems are not configured', 1722)


def lookupPrivilegeValue(uc, em, system, name, output, wide):
    validateTokenSystem(uc, em, system, wide)
    text = tokenString(uc, em, name, wide)
    luid = next((luid for luid, value in tokenPrivilegeNames.items() if value.casefold() == text.casefold()), None)
    if luid is None:
        raise HandleOperationError(0xC0000060, 'unknown privilege name', 1313)
    tokenWrite(uc, em, output, struct.pack('<Q', luid))
    return 1


def lookupPrivilegeName(uc, em, system, luidPointer, output, lengthPointer, wide):
    validateTokenSystem(uc, em, system, wide)
    luid = tokenNumber(uc, em, luidPointer, 8)
    name = tokenPrivilegeNames.get(luid)
    if name is None:
        raise HandleOperationError(0xC0000060, 'unknown privilege LUID', 1313)
    capacity = tokenNumber(uc, em, lengthPointer)
    processThreads.checkThreadBuffer(uc, em, lengthPointer, 4)
    if not output or capacity < len(name) + 1:
        uc.mem_write(lengthPointer, (len(name) + 1).to_bytes(4, 'little'))
        raise HandleOperationError(0xC0000023, 'privilege name buffer is too small', 122)
    tokenWrite(uc, em, output, (name + '\x00').encode('utf-16-le' if wide else 'cp1252'))
    uc.mem_write(lengthPointer, len(name).to_bytes(4, 'little'))
    return 1


def allocateTokenBuffer(uc, em, data):
    address = em.crt.malloc(uc, len(data), em.process.maps, emuSimVals, label='Token API buffer')
    try:
        uc.mem_write(address, data)
        if not hasattr(em.process, 'tokenAllocations'):
            em.process.tokenAllocations = {}
        em.process.tokenAllocations[address] = len(data)
        return address
    except BaseException:
        em.crt.free(address)
        raise


def freeTokenBuffer(uc, em, address, required=False):
    allocations = getattr(em.process, 'tokenAllocations', {})
    if not address:
        return 0
    if address not in allocations:
        if required:
            raise HandleOperationError(0xC000000D, 'SID allocation is not owned by the calling process', 87)
        return 0
    if not allocations[address]:
        raise HandleOperationError(0xC000000D, 'token API buffer was already freed', 87)
    em.crt.free(address)
    allocations[address] = 0
    return 0


def convertSid(uc, em, inputPointer, outputPointer, wide=False, fromString=False):
    result = sidBytes(tokenString(uc, em, inputPointer, wide)) if fromString else (sidText(readTokenSid(uc, em, inputPointer)) + '\x00').encode('utf-16-le' if wide else 'cp1252')
    processThreads.checkThreadBuffer(uc, em, outputPointer, em.arch // 8)
    address = allocateTokenBuffer(uc, em, result)
    try:
        uc.mem_write(outputPointer, address.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        freeTokenBuffer(uc, em, address, True)
        raise
    return 1


def allocateSid(uc, em, authorityPointer, count, subAuthorities, output):
    if count > 8:
        raise HandleOperationError(0xC0000078, 'AllocateAndInitializeSid accepts at most eight subauthorities', 1337)
    data = bytes((1, count)) + tokenBytes(uc, em, authorityPointer, 6) + b''.join((value & 0xFFFFFFFF).to_bytes(4, 'little') for value in subAuthorities[:count])
    processThreads.checkThreadBuffer(uc, em, output, em.arch // 8)
    address = allocateTokenBuffer(uc, em, data)
    try:
        uc.mem_write(output, address.to_bytes(em.arch // 8, 'little'))
    except BaseException:
        freeTokenBuffer(uc, em, address, True)
        raise
    return 1


def initializeSid(uc, em, address, authority, count):
    if count > 15:
        raise HandleOperationError(0xC0000078, 'invalid SID subauthority count', 1337)
    tokenWrite(uc, em, address, bytes((1, count)) + tokenBytes(uc, em, authority, 6) + bytes(count * 4))
    return 1


def copySid(uc, em, length, destination, source):
    data = readTokenSid(uc, em, source)
    if length < len(data):
        raise HandleOperationError(0xC0000023, 'SID destination is too small', 122)
    tokenWrite(uc, em, destination, data)
    return 1


def sidComponent(uc, em, address, index, kind):
    data = readTokenSid(uc, em, address)
    if kind == 'count':
        return address + 1
    if kind == 'authority':
        return address + 2
    if index >= data[1]:
        raise HandleOperationError(0xC000000D, 'SID subauthority index is out of range', 87)
    return address + 8 + index * 4


def wellKnownSid(uc, em, kind, domain=0):
    if kind in tokenDomainRids:
        data = readTokenSid(uc, em, domain)
        if data[1] >= 15:
            raise HandleOperationError(0xC0000078, 'domain SID has too many subauthorities', 1337)
        return bytes((1, data[1] + 1)) + data[2:] + tokenDomainRids[kind].to_bytes(4, 'little')
    if kind not in tokenWellKnownSids:
        raise HandleOperationError(0xC000000D, 'unsupported well-known SID type', 87)
    return sidBytes(tokenWellKnownSids[kind])


def createWellKnownSid(uc, em, kind, domain, output, lengthPointer):
    result = wellKnownSid(uc, em, kind, domain)
    capacity = tokenNumber(uc, em, lengthPointer)
    tokenWrite(uc, em, lengthPointer, len(result).to_bytes(4, 'little'))
    if not output or capacity < len(result):
        raise HandleOperationError(0xC0000023, 'well-known SID buffer is too small', 122)
    tokenWrite(uc, em, output, result)
    return 1


def isWellKnownSid(uc, em, address, kind):
    data = readTokenSid(uc, em, address)
    if kind in tokenDomainRids:
        return int(len(data) == 28 and data[:8] == b'\x01\x05\x00\x00\x00\x00\x00\x05' and int.from_bytes(data[8:12], 'little') == 21 and int.from_bytes(data[-4:], 'little') == tokenDomainRids[kind])
    return int(data == wellKnownSid(uc, em, kind))


def localAccountTokens():
    for (domain,user), account in getattr(state,'processLogonAccounts',{}).items():
        profile=dict(account.get('token',{}))
        profile.setdefault('user',account.get('netUser',{}).get('name') or user)
        profile.setdefault('domain',domain)
        yield normalizeToken(profile)


def tokenAccounts(em, localUsers=None):
    accounts = [('Everyone', '', sidBytes('S-1-1-0'), 5), ('SYSTEM', 'NT AUTHORITY', sidBytes('S-1-5-18'), 5), ('LOCAL SERVICE', 'NT AUTHORITY', sidBytes('S-1-5-19'), 5), ('NETWORK SERVICE', 'NT AUTHORITY', sidBytes('S-1-5-20'), 5), ('Authenticated Users', 'NT AUTHORITY', sidBytes('S-1-5-11'), 5), ('INTERACTIVE', 'NT AUTHORITY', sidBytes('S-1-5-4'), 5), ('Administrators', 'BUILTIN', sidBytes('S-1-5-32-544'), 4), ('Users', 'BUILTIN', sidBytes('S-1-5-32-545'), 4), ('Guests', 'BUILTIN', sidBytes('S-1-5-32-546'), 4)]
    data = processToken(em.process)
    accounts.append((data['user'], data['domain'], data['userSid'], 1))
    if localUsers is None:
        localUsers = localAccountTokens()
    for profile in localUsers:
        if profile['userSid'] != data['userSid']:
            accounts.append((profile['user'],profile['domain'],profile['userSid'],1))
    known={entry[2] for entry in accounts}
    for group in getattr(state,'networkManagementProfile',{}).get('localGroups',()):
        sid=sidBytes(group['sid'])
        if sid not in known:
            accounts.append((group['name'],group.get('domain',emuSimVals.computer_name),sid,4))
            known.add(sid)
    return accounts


def lookupAccountName(uc, em, system, account, sidOutput, sidLength, domainOutput, domainLength, useOutput, wide):
    validateTokenSystem(uc, em, system, wide)
    text = tokenString(uc, em, account, wide)
    entries = tokenAccounts(em)
    match = next((item for item in entries if text.casefold() in (item[0].casefold(), (item[1] + '\\' + item[0]).casefold())), None)
    if match is None:
        raise HandleOperationError(0xC0000073, 'account name has no simulated SID mapping', 1332)
    name, domain, sid, use = match
    sidCapacity, domainCapacity = tokenNumber(uc, em, sidLength), tokenNumber(uc, em, domainLength)
    processThreads.checkThreadBuffer(uc, em, sidLength, 4)
    processThreads.checkThreadBuffer(uc, em, domainLength, 4)
    if not sidOutput or sidCapacity < len(sid) or not domainOutput or domainCapacity < len(domain) + 1:
        uc.mem_write(sidLength, len(sid).to_bytes(4, 'little'))
        uc.mem_write(domainLength, (len(domain) + 1).to_bytes(4, 'little'))
        raise HandleOperationError(0xC0000023, 'account SID or domain buffer is too small', 122)
    domainBytes = (domain + '\x00').encode('utf-16-le' if wide else 'cp1252')
    processThreads.checkThreadBuffer(uc, em, sidOutput, len(sid))
    processThreads.checkThreadBuffer(uc, em, domainOutput, len(domainBytes))
    processThreads.checkThreadBuffer(uc, em, useOutput, 4)
    for address, data in ((sidOutput, sid), (domainOutput, domainBytes), (sidLength, len(sid).to_bytes(4, 'little')), (domainLength, len(domain).to_bytes(4, 'little')), (useOutput, use.to_bytes(4, 'little'))):
        uc.mem_write(address, data)
    return 1


def lookupAccountSid(uc, em, system, sidAddress, nameOutput, nameLength, domainOutput, domainLength, useOutput, wide):
    validateTokenSystem(uc, em, system, wide)
    sid = readTokenSid(uc, em, sidAddress)
    match = next((item for item in tokenAccounts(em) if item[2] == sid), None)
    if match is None:
        raise HandleOperationError(0xC0000073, 'SID has no simulated account mapping', 1332)
    name, domain, sid, use = match
    nameCapacity, domainCapacity = tokenNumber(uc, em, nameLength), tokenNumber(uc, em, domainLength)
    processThreads.checkThreadBuffer(uc, em, nameLength, 4)
    processThreads.checkThreadBuffer(uc, em, domainLength, 4)
    if not nameOutput or nameCapacity < len(name) + 1 or not domainOutput or domainCapacity < len(domain) + 1:
        uc.mem_write(nameLength, (len(name) + 1).to_bytes(4, 'little'))
        uc.mem_write(domainLength, (len(domain) + 1).to_bytes(4, 'little'))
        raise HandleOperationError(0xC0000023, 'account name or domain buffer is too small', 122)
    nameBytes, domainBytes = (name + '\x00').encode('utf-16-le' if wide else 'cp1252'), (domain + '\x00').encode('utf-16-le' if wide else 'cp1252')
    processThreads.checkThreadBuffer(uc, em, nameOutput, len(nameBytes))
    processThreads.checkThreadBuffer(uc, em, domainOutput, len(domainBytes))
    processThreads.checkThreadBuffer(uc, em, useOutput, 4)
    for address, data in ((nameOutput, nameBytes), (domainOutput, domainBytes), (nameLength, len(name).to_bytes(4, 'little')), (domainLength, len(domain).to_bytes(4, 'little')), (useOutput, use.to_bytes(4, 'little'))):
        uc.mem_write(address, data)
    return 1


def logonToken(uc, em, userPointer, domainPointer, passwordPointer, logonType, provider, output, wide):
    user, domain, password = tokenString(uc, em, userPointer, wide), tokenString(uc, em, domainPointer, wide), tokenString(uc, em, passwordPointer, wide)
    if logonType not in (2, 3, 4, 5, 7, 8, 9) or provider not in (0, 1, 2, 3) or logonType == 9 and provider not in (0, 3):
        raise HandleOperationError(0xC000000D, 'invalid logon type or provider', 87)
    if not user:
        raise HandleOperationError(0xC000006D, 'empty logon username', 1326)
    if domain == '.':
        domain = emuSimVals.computer_name
    if logonType == 9:
        data = cloneToken(processToken(em.process), 1)
        data.update(networkIdentity={'user': user, 'domain': domain}, logonMode='netCredentialsOnly')
    else:
        account = getattr(state, 'processLogonAccounts', {}).get((domain.casefold(), user.casefold()))
        if not isinstance(account, dict) or account.get('password') != password:
            raise HandleOperationError(0xC000006D, 'no matching simulated logon account', 1326)
        if account.get('disabled'):
            raise HandleOperationError(0xC0000072, 'simulated account is disabled', 1331)
        if logonType not in account.get('logonTypes', (2, 3, 4, 5, 7, 8)):
            raise HandleOperationError(0xC000015B, 'configured account does not permit this logon type', 1385)
        data = copy.deepcopy(account.get('token', {}))
        data.update(user=user, domain=domain, logonMode='configuredSimulation', explicitLogon=True, logonType=logonType, authenticationId=nextTokenId(), tokenType=2 if logonType == 3 else 1, impersonationLevel=2)
        normalizeToken(data)
    return publishToken(uc, em, data, 0xF01FF, output)


def tokenFlagText(value, mapping):
    remaining, parts = int(value), []
    for flag, name in mapping.items():
        if flag and remaining & flag == flag:
            parts.append(name)
            remaining &= ~flag
    if remaining:
        parts.append(hex(remaining))
    return ' | '.join(parts) if parts else '0'


def tokenStructLog(address, fields):
    return ([kind for kind, name, value in fields], [name for kind, name, value in fields], [value for kind, name, value in fields], hex(address))


def sidLog(data, address=0):
    data = sidBytes(data)
    return tokenStructLog(address, [('BYTE', 'Revision', data[0]), ('BYTE', 'SubAuthorityCount', data[1]), ('SID_IDENTIFIER_AUTHORITY', 'IdentifierAuthority', int.from_bytes(data[2:8], 'big')), ('DWORD[]', 'SubAuthority', [int.from_bytes(data[index:index + 4], 'little') for index in range(8, len(data), 4)]), ('SID_STRING', 'SID', sidText(data))])


def privilegeLog(luid, flags=None, address=0):
    fields = [('DWORD', 'LowPart', hex(luid & 0xFFFFFFFF)), ('LONG', 'HighPart', int.from_bytes((luid >> 32).to_bytes(4, 'little'), 'little', signed=True)), ('PRIVILEGE_NAME', 'Privilege', tokenPrivilegeNames.get(luid, 'Unknown privilege'))]
    if flags is not None:
        fields.append(('DWORD', 'Attributes', tokenFlagText(flags, tokenPrivilegeFlags)))
    return tokenStructLog(address, fields)


def tokenPrivilegesLog(uc, em, address, count=None, privilegeSet=False):
    control = tokenNumber(uc, em, address + 4) if privilegeSet else None
    entries = readTokenPrivileges(uc, em, address + 8, tokenNumber(uc, em, address)) if privilegeSet else readTokenPrivileges(uc, em, address, count)
    fields = [('DWORD', 'PrivilegeCount', len(entries))]
    if control is not None:
        fields.append(('DWORD', 'Control', tokenFlagText(control, {1: 'PRIVILEGE_SET_ALL_NECESSARY'})))
    fields.append(('LUID_AND_ATTRIBUTES[]', 'Privileges', [privilegeLog(luid, flags)[:3] for luid, flags in entries]))
    return tokenStructLog(address, fields)


def tokenGroupsLog(uc, em, address, count=None):
    entries = readTokenGroups(uc, em, address, count)
    return tokenStructLog(address, [('DWORD', 'GroupCount', len(entries)), ('SID_AND_ATTRIBUTES[]', 'Groups', [tokenStructLog(0, [('SID', 'Sid', sidLog(sid)[:3]), ('DWORD', 'Attributes', tokenFlagText(flags, tokenGroupFlags))])[:3] for sid, flags in entries])])


def tokenAclLog(uc, em, address):
    if not address:
        return 'NULL DACL'
    data = readTokenAcl(uc, em, address)
    revision, reserved, size, count, reserved2 = struct.unpack('<BBHHH', data[:8])
    entries, position = [], 8
    for index in range(count):
        kind, flags, length = struct.unpack_from('<BBH', data, position)
        fields = [('BYTE', 'AceType', {0: 'ACCESS_ALLOWED_ACE_TYPE', 1: 'ACCESS_DENIED_ACE_TYPE', 2: 'SYSTEM_AUDIT_ACE_TYPE', 17: 'SYSTEM_MANDATORY_LABEL_ACE_TYPE'}.get(kind, hex(kind))), ('BYTE', 'AceFlags', tokenFlagText(flags, {1: 'OBJECT_INHERIT_ACE', 2: 'CONTAINER_INHERIT_ACE', 4: 'NO_PROPAGATE_INHERIT_ACE', 8: 'INHERIT_ONLY_ACE', 16: 'INHERITED_ACE', 64: 'SUCCESSFUL_ACCESS_ACE_FLAG', 128: 'FAILED_ACCESS_ACE_FLAG'})), ('WORD', 'AceSize', length)]
        if kind in (0, 1, 2, 17) and length >= 16:
            fields.extend([('ACCESS_MASK', 'Mask', hex(int.from_bytes(data[position + 4:position + 8], 'little'))), ('SID', 'Sid', sidLog(data[position + 8:position + length])[:3])])
        else:
            fields.append(('BYTE[]', 'Data', data[position + 4:position + length].hex()))
        entries.append(tokenStructLog(address + position, fields)[:3])
        position += length
    return tokenStructLog(address, [('BYTE', 'AclRevision', revision), ('WORD', 'AclSize', size), ('WORD', 'AceCount', count), ('ACE[]', 'Aces', entries)])


def tokenInformationLog(uc, em, address, informationClass):
    width = em.arch // 8
    if informationClass in (1, 25):
        pointer, flags = tokenNumber(uc, em, address, width), tokenNumber(uc, em, address + width)
        return tokenStructLog(address, [('SID', 'Sid', sidLog(readTokenSid(uc, em, pointer), pointer)[:3]), ('DWORD', 'Attributes', tokenFlagText(flags, tokenGroupFlags))])
    if informationClass in (33, 34, 35, 36):
        return tokenStructLog(address, [('ULONG', 'AttributeCount', tokenNumber(uc, em, address + 4))])
    if informationClass in (2, 11, 28, 30, 37, 38):
        return tokenGroupsLog(uc, em, address)
    if informationClass == 3:
        return tokenPrivilegesLog(uc, em, address)
    if informationClass in (4, 5, 6, 31):
        pointer = tokenNumber(uc, em, address, width)
        value = tokenAclLog(uc, em, pointer) if informationClass == 6 else sidLog(readTokenSid(uc, em, pointer), pointer) if pointer else 'NULL'
        return tokenStructLog(address, [('ACL' if informationClass == 6 else 'SID', {4: 'Owner', 5: 'PrimaryGroup', 6: 'DefaultDacl', 31: 'TokenAppContainer'}[informationClass], value[:3] if isinstance(value, tuple) else value)])
    if informationClass == 19:
        return tokenStructLog(address, [('HANDLE', 'LinkedToken', hex(tokenNumber(uc, em, address, width)))])
    if informationClass == 7:
        return tokenStructLog(address, [('CHAR[8]', 'SourceName', tokenBytes(uc, em, address, 8).decode('ascii', errors='replace')), ('LUID', 'SourceIdentifier', hex(tokenNumber(uc, em, address + 8, 8)))])
    if informationClass == 10:
        values = struct.unpack('<QQqIIIIIIQ', tokenBytes(uc, em, address, 56))
        fields = list(zip(('LUID', 'LUID', 'LARGE_INTEGER', 'TOKEN_TYPE', 'SECURITY_IMPERSONATION_LEVEL', 'DWORD', 'DWORD', 'DWORD', 'DWORD', 'LUID'), ('TokenId', 'AuthenticationId', 'ExpirationTime', 'TokenType', 'ImpersonationLevel', 'DynamicCharged', 'DynamicAvailable', 'GroupCount', 'PrivilegeCount', 'ModifiedId'), values))
        fields[3], fields[4] = ('TOKEN_TYPE', 'TokenType', tokenTypeNames.get(values[3], hex(values[3]))), ('SECURITY_IMPERSONATION_LEVEL', 'ImpersonationLevel', tokenLevelNames.get(values[4], hex(values[4])))
        return tokenStructLog(address, fields)
    if informationClass == 13:
        fields = []
        for index, name in enumerate(('Sids', 'RestrictedSids', 'Privileges')):
            offset = index * (16 if width == 8 else 12)
            count, length = struct.unpack('<II', tokenBytes(uc, em, address + offset, 8))
            pointer = tokenNumber(uc, em, address + offset + 8, width)
            fields.extend([('DWORD', name + 'Count', count), ('DWORD', name + 'Length', length), ('LUID_AND_ATTRIBUTES[]' if index == 2 else 'SID_AND_ATTRIBUTES[]', name, (tokenPrivilegesLog(uc, em, pointer, count) if index == 2 else tokenGroupsLog(uc, em, pointer, count))[:3])])
        fields.append(('LUID', 'AuthenticationId', hex(tokenNumber(uc, em, address + (48 if width == 8 else 36), 8))))
        return tokenStructLog(address, fields)
    value = tokenNumber(uc, em, address, 8 if informationClass == 17 else 4)
    display = tokenTypeNames.get(value, hex(value)) if informationClass == 8 else tokenLevelNames.get(value, hex(value)) if informationClass == 9 else {1: 'TokenElevationTypeDefault', 2: 'TokenElevationTypeFull', 3: 'TokenElevationTypeLimited'}.get(value, hex(value)) if informationClass == 18 else tokenFlagText(value, {1: 'TOKEN_MANDATORY_POLICY_NO_WRITE_UP', 2: 'TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN'}) if informationClass == 27 else value
    return tokenStructLog(address, [('LUID' if informationClass == 17 else 'DWORD', tokenInformationNames.get(informationClass, 'Value'), display)])


def tokenArgumentLog(uc, em, kind, name, value, arguments, names):
    from . import processNative
    if name == 'lpszPassword':
        return '<redacted>'
    if kind in ('ACCESS_MASK',) or name in ('DesiredAccess', 'dwDesiredAccess'):
        return tokenFlagText(value, tokenAccessNames)
    if kind == 'TOKEN_INFORMATION_CLASS':
        return tokenInformationNames.get(value, hex(value))
    if kind == 'WELL_KNOWN_SID_TYPE':
        return tokenWellKnownSidNames.get(value, hex(value))
    if kind == 'TOKEN_TYPE':
        return tokenTypeNames.get(value, hex(value))
    if kind == 'SECURITY_IMPERSONATION_LEVEL':
        return tokenLevelNames.get(value, hex(value))
    if kind in ('BOOL', 'BOOLEAN'):
        return 'TRUE' if value else 'FALSE'
    if name == 'Flags':
        return tokenFlagText(value, tokenRestrictFlags)
    if name == 'HandleAttributes':
        return tokenFlagText(value, {2: 'OBJ_INHERIT'})
    if kind == 'THREADINFOCLASS':
        return 'ThreadImpersonationToken' if value == 5 else hex(value)
    if name == 'dwLogonType':
        return {2: 'LOGON32_LOGON_INTERACTIVE', 3: 'LOGON32_LOGON_NETWORK', 4: 'LOGON32_LOGON_BATCH', 5: 'LOGON32_LOGON_SERVICE', 7: 'LOGON32_LOGON_UNLOCK', 8: 'LOGON32_LOGON_NETWORK_CLEARTEXT', 9: 'LOGON32_LOGON_NEW_CREDENTIALS'}.get(value, hex(value))
    if name == 'dwLogonProvider':
        return {0: 'LOGON32_PROVIDER_DEFAULT', 1: 'LOGON32_PROVIDER_WINNT35', 2: 'LOGON32_PROVIDER_WINNT40', 3: 'LOGON32_PROVIDER_WINNT50'}.get(value, hex(value))
    if name == 'Privilege':
        return tokenPrivilegeNames.get(value, hex(value))
    if kind in ('DWORD', 'ULONG', 'BYTE', 'UCHAR'):
        return value
    if not value:
        return 'NULL'
    if kind in ('LPCWSTR', 'LPWSTR', 'LPCSTR', 'LPSTR'):
        return tokenString(uc, em, value, kind.endswith('WSTR'))
    if kind == 'HANDLE':
        return tokenHandleLog(em, value, name)
    if kind in ('PHANDLE', 'PBOOLEAN', 'PBOOL', 'PDWORD', 'PULONG', 'LPDWORD', 'PSID_NAME_USE'):
        number = tokenNumber(uc, em, value, em.arch // 8 if kind == 'PHANDLE' else 1 if kind == 'PBOOLEAN' else 4)
        display = tokenHandleLog(em, number, name) if kind == 'PHANDLE' else 'TRUE' if number and kind in ('PBOOL', 'PBOOLEAN') else 'FALSE' if not number and kind in ('PBOOL', 'PBOOLEAN') else number
        if kind == 'PSID_NAME_USE':
            display = {1: 'SidTypeUser', 2: 'SidTypeGroup', 3: 'SidTypeDomain', 4: 'SidTypeAlias', 5: 'SidTypeWellKnownGroup', 6: 'SidTypeDeletedAccount', 7: 'SidTypeInvalid', 8: 'SidTypeUnknown', 9: 'SidTypeComputer', 10: 'SidTypeLabel', 11: 'SidTypeLogonSession'}.get(number, str(number))
        return tokenStructLog(value, [(kind[1:], name, display)])
    if kind == 'PLUID':
        return privilegeLog(tokenNumber(uc, em, value, 8), address=value)
    if kind == 'PTOKEN_PRIVILEGES':
        return tokenPrivilegesLog(uc, em, value)
    if kind == 'PPRIVILEGE_SET':
        return tokenPrivilegesLog(uc, em, value, privilegeSet=True)
    if kind == 'PTOKEN_GROUPS':
        return tokenGroupsLog(uc, em, value)
    if kind == 'PSID':
        return sidLog(readTokenSid(uc, em, value), value)
    if kind == 'PSID_IDENTIFIER_AUTHORITY':
        return tokenStructLog(value, [('BYTE[6]', 'Value', tokenBytes(uc, em, value, 6).hex())])
    if kind in ('LPSECURITY_ATTRIBUTES', 'POBJECT_ATTRIBUTES'):
        return tokenAttributesLog(uc, em, value, kind == 'POBJECT_ATTRIBUTES')
    if kind == 'PSID_AND_ATTRIBUTES':
        countName = 'DisableSidCount' if name == 'SidsToDisable' else 'RestrictedSidCount'
        return tokenGroupsLog(uc, em, value, arguments[names.index(countName)])
    if kind == 'PLUID_AND_ATTRIBUTES':
        return tokenPrivilegesLog(uc, em, value, arguments[names.index('DeletePrivilegeCount')])
    if name == 'TokenInformation':
        return tokenInformationLog(uc, em, value, arguments[names.index('TokenInformationClass')])
    if name == 'ThreadInformation' and arguments[names.index('ThreadInformationClass')] == 5:
        return tokenStructLog(value, [('HANDLE', 'Token', hex(tokenNumber(uc, em, value, em.arch // 8)))])
    if kind in ('PSID*', 'LPSTR*', 'LPWSTR*'):
        pointer = tokenNumber(uc, em, value, em.arch // 8)
        display = sidLog(readTokenSid(uc, em, pointer), pointer)[:3] if kind == 'PSID*' and pointer else tokenString(uc, em, pointer, kind == 'LPWSTR*') if pointer else 'NULL'
        return tokenStructLog(value, [(kind[:-1], name, display)])
    return hex(value)


def tokenLogArguments(uc, em, types, names, arguments, outputIndexes=()):
    values = []
    for index, (kind, name, value) in enumerate(zip(types, names, arguments)):
        if index in outputIndexes:
            values.append(hex(value))
            continue
        try:
            values.append(tokenArgumentLog(uc, em, kind, name, value, arguments, names))
        except Exception as error:
            values.append(hex(value) + ' <unreadable: ' + str(error) + '>')
    return values


def tokenLogOutputs(uc, em, types, names, arguments, values, outputIndexes, succeeded):
    if not succeeded:
        return values
    for index in outputIndexes:
        if not arguments[index]:
            continue
        try:
            values[index] = tokenArgumentLog(uc, em, types[index], names[index], arguments[index], arguments, names)
        except Exception as error:
            values[index] = hex(arguments[index]) + ' <unreadable: ' + str(error) + '>'
    return values


def sidOperation(uc, em, arguments, operation):
    if operation == 'lengthRequired':
        return 8 + (arguments[0] & 0xFF) * 4
    first = readTokenSid(uc, em, arguments[0])
    if operation == 'valid':
        return 1
    if operation == 'length':
        return len(first)
    second = readTokenSid(uc, em, arguments[1])
    return int(first == second) if operation == 'equal' else int(first[1] > 0 and first[1] == second[1] and first[:-4] == second[:-4])


def isTokenRestricted(value):
    return int(bool(tokenHandle(value, 8).data['restrictedSids']))


def tokenArguments(types, values):
    widths = {'BYTE': 8, 'UCHAR': 8, 'BOOLEAN': 8, 'BOOL': 32, 'DWORD': 32, 'ULONG': 32, 'ACCESS_MASK': 32, 'TOKEN_TYPE': 32, 'TOKEN_INFORMATION_CLASS': 32, 'SECURITY_IMPERSONATION_LEVEL': 32, 'WELL_KNOWN_SID_TYPE': 32, 'THREADINFOCLASS': 32}
    return [value & ((1 << widths[kind]) - 1) if kind in widths else value for kind, value in zip(types, values)]


def tokenSecurityLog(uc, em, address):
    header = tokenBytes(uc, em, address, 4)
    revision, control = header[0], int.from_bytes(header[2:4], 'little')
    width = 4 if control & 0x8000 else em.arch // 8
    start = 4 if control & 0x8000 else width
    fields = [('BYTE', 'Revision', revision), ('WORD', 'Control', tokenFlagText(control, {1: 'SE_OWNER_DEFAULTED', 2: 'SE_GROUP_DEFAULTED', 4: 'SE_DACL_PRESENT', 8: 'SE_DACL_DEFAULTED', 16: 'SE_SACL_PRESENT', 32: 'SE_SACL_DEFAULTED', 0x100: 'SE_DACL_AUTO_INHERIT_REQ', 0x200: 'SE_SACL_AUTO_INHERIT_REQ', 0x400: 'SE_DACL_AUTO_INHERITED', 0x800: 'SE_SACL_AUTO_INHERITED', 0x1000: 'SE_DACL_PROTECTED', 0x2000: 'SE_SACL_PROTECTED', 0x4000: 'SE_RM_CONTROL_VALID', 0x8000: 'SE_SELF_RELATIVE'}))]
    for index, name in enumerate(('Owner', 'Group', 'Sacl', 'Dacl')):
        pointer = tokenNumber(uc, em, address + start + index * width, width)
        pointer = address + pointer if pointer and control & 0x8000 else pointer
        value = sidLog(readTokenSid(uc, em, pointer), pointer) if pointer and index < 2 else tokenAclLog(uc, em, pointer) if pointer else 'NULL'
        fields.append(('PSID' if index < 2 else 'PACL', name, value[:3] if isinstance(value, tuple) else value))
    return tokenStructLog(address, fields)


def tokenAttributesLog(uc, em, address, native=False):
    from . import processNative
    width = em.arch // 8
    if not native:
        descriptor = tokenNumber(uc, em, address + width, width)
        return tokenStructLog(address, [('DWORD', 'nLength', tokenNumber(uc, em, address)), ('SECURITY_DESCRIPTOR', 'lpSecurityDescriptor', tokenSecurityLog(uc, em, descriptor)[:3] if descriptor else 'NULL'), ('BOOL', 'bInheritHandle', bool(tokenNumber(uc, em, address + width * 2)))])
    result = processNative.creationObjectLog(uc, em, address)
    descriptor = tokenNumber(uc, em, address + width * 4, width)
    quality = tokenNumber(uc, em, address + width * 5, width)
    if descriptor:
        result[2][result[1].index('SecurityDescriptor')] = tokenSecurityLog(uc, em, descriptor)[:3]
    if quality:
        raw = tokenBytes(uc, em, quality, 12)
        fields = [('DWORD', 'Length', int.from_bytes(raw[:4], 'little')), ('SECURITY_IMPERSONATION_LEVEL', 'ImpersonationLevel', tokenLevelNames.get(int.from_bytes(raw[4:8], 'little'), hex(int.from_bytes(raw[4:8], 'little')))), ('SECURITY_CONTEXT_TRACKING_MODE', 'ContextTrackingMode', 'SECURITY_DYNAMIC_TRACKING' if raw[8] else 'SECURITY_STATIC_TRACKING'), ('BOOLEAN', 'EffectiveOnly', bool(raw[9]))]
        result[2][result[1].index('SecurityQualityOfService')] = tokenStructLog(quality, fields)[:3]
    return result


def tokenHandleLog(em, value, name):
    mask = (1 << em.arch) - 1
    pseudo = {mask: 'CurrentProcess', mask - 1: 'CurrentThread', mask - 3: 'CurrentProcessToken', mask - 4: 'CurrentThreadToken', mask - 5: 'CurrentThreadEffectiveToken'}
    if value & mask in pseudo:
        return hex(value) + ' (' + pseudo[value & mask] + ')'
    try:
        handle = getHandle(value)
    except HandleOperationError:
        return hex(value)
    if handle.type == HandleType.DuplicateToken and isinstance(handle.data, dict):
        data = handle.data
        return hex(value) + ' (' + tokenTypeNames.get(data.get('tokenType'), 'AccessToken') + ', ' + data.get('domain', '') + '\\' + data.get('user', '') + ')'
    return hex(value) + ' (' + handle.name + ')'


def defaultObjectSecurity(owner, entries):
    owner = sidBytes(owner)
    aces = [struct.pack('<BBHI', 0, 0, 8 + len(sidBytes(sid)), access) + sidBytes(sid) for sid, access in entries]
    return {'owner': owner, 'group': sidBytes('S-1-5-18'), 'dacl': struct.pack('<BBHHH', 2, 0, 8 + sum(map(len, aces)), len(aces), 0) + b''.join(aces), 'sacl': None, 'control': 0x8004}

def readObjectSecurity(uc, em, address):
    header = tokenBytes(uc, em, address, 4)
    if header[0] != 1 or header[1] and not int.from_bytes(header[2:4], 'little') & 0x4000:
        raise HandleOperationError(0xC0000079, 'invalid security descriptor header', 1338)
    control = int.from_bytes(header[2:4], 'little')
    width = 4 if control & 0x8000 else em.arch // 8
    offset = 4 if width == 4 else 8
    pointers = [tokenNumber(uc, em, address + offset + index * width, width) for index in range(4)]
    if control & 0x8000:
        if any(value and value < 20 for value in pointers):
            raise HandleOperationError(0xC0000079, 'invalid relative security descriptor offset', 1338)
        pointers = [address + value if value else 0 for value in pointers]
    result = {'rmControl': header[1], 'control': control | 0x8000, 'owner': None, 'group': None, 'sacl': None, 'dacl': None}
    for name, pointer in zip(('owner', 'group', 'sacl', 'dacl'), pointers):
        if pointer and (name not in ('sacl', 'dacl') or control & (16 if name == 'sacl' else 4)):
            result[name] = readTokenSid(uc, em, pointer) if name in ('owner', 'group') else readTokenAcl(uc, em, pointer)
    return result

def packObjectSecurity(security, information=15):
    result = bytearray(20)
    control = security.get('control', 0x8004) | 0x8000
    if not information & 4:
        control &= ~4
    if not information & 8:
        control &= ~16
    struct.pack_into('<BBH', result, 0, 1, security.get('rmControl', 0) if control & 0x4000 else 0, control)
    for index, (name, flag) in enumerate((('owner', 1), ('group', 2), ('sacl', 8), ('dacl', 4))):
        value = security.get(name) if information & flag else None
        if value is not None:
            result.extend(bytes((-len(result)) % 4))
            struct.pack_into('<I', result, 4 + index * 4, len(result))
            result.extend(value)
    return bytes(result)

def mapObjectAccess(access, mapping, valid):
    access &= 0xFFFFFFFF
    for generic, specific in mapping.items():
        if access & generic:
            access = access & ~generic | specific
    if access & ~(valid | 0x03000000):
        raise HandleOperationError(0xC0000022, 'unsupported object access rights', 5)
    return access

def expandGenericAccess(access, mapping):
    explicit = access & 0x0fffffff
    for bit, specific in mapping.items():
        if access & bit:
            explicit |= specific & 0x0fffffff
    return explicit


def readAccessMapping(uc, em, pointer):
    values = struct.unpack('<4I', tokenBytes(uc,em,pointer,16))
    return dict(zip((0x80000000,0x40000000,0x20000000,0x10000000),values))


def mapGuestMask(uc, em, pointer, mapping):
    mask = tokenNumber(uc,em,pointer)
    tokenWrite(uc,em,pointer,struct.pack('<I',expandGenericAccess(mask,readAccessMapping(uc,em,mapping))))
    return 0


def tokenDaclAccess(data, security, desired, mapping, valid):
    acl = security.get('dacl') if security.get('control',4)&4 else None
    owner = security.get('owner')
    isOwner = owner == data['userSid'] or any(sid==owner and flags&12==12 and not flags&16 for sid,flags in data['groups'])
    ownerAce = False
    if isOwner and acl:
        position=8
        ownerSid=sidBytes('OW')
        for _ in range(int.from_bytes(acl[4:6],'little')):
            kind,flags,size=struct.unpack_from('<BBH',acl,position)
            if kind in (0,1) and not flags&8 and acl[position+8:position+size]==ownerSid:
                ownerAce=True
                break
            position+=size
    granted = evaluateObjectAcl(data,acl,desired,mapping,valid,owner=isOwner)
    if data['restrictedSids']:
        checked = desired & ((mapping.get(0x40000000,0)&~0x20000)|0xd0000) if data.get('writeRestricted') else desired
        limited = evaluateObjectAcl(data,acl,checked,mapping,valid,restricted=True)
        granted &= ~checked | limited
    if isOwner and not ownerAce:
        granted |= desired & 0x60000
    if data.get('appContainerSid'):
        packageGroups = [(data['appContainerSid'], 7), (sidBytes('AC'), 7)] + data['capabilities']
        granted &= evaluateObjectAcl(data, acl, desired, mapping, valid, groups=packageGroups)
    return granted


def guestAccessCheck(uc, em, descriptor, token, desired, mappingPointer, privileges, lengthPointer, grantedPointer, statusPointer, native=False, projections=None):
    desired &= 0xffffffff
    if desired & 0xf0000000:
        raise HandleOperationError(0xc00000e6,'map generic access rights before AccessCheck',1360)
    data=tokenHandle(token,8).data
    if data['tokenType']!=2:
        raise HandleOperationError(0xc000005c,'AccessCheck requires an impersonation token',1309)
    if data['impersonationLevel']<1:
        raise HandleOperationError(0xc00000a5,'anonymous token cannot perform AccessCheck',1346)
    sd=readObjectSecurity(uc,em,descriptor)
    if not sd['owner'] or not sd['group']:
        raise HandleOperationError(0xc0000079,'AccessCheck requires descriptor owner and group',1338)
    mapping=readAccessMapping(uc,em,mappingPointer)
    capacity=tokenNumber(uc,em,lengthPointer)
    for address in (lengthPointer,grantedPointer,statusPointer):
        processThreads.checkThreadBuffer(uc,em,address,4)
    maximum=bool(desired & 0x02000000)
    explicit=desired & ~0x02000000
    securityRight=explicit & 0x01000000
    valid=0x00ffffff
    wanted=explicit & valid
    if maximum:
        wanted |= valid if sd.get('dacl') is not None else mapping[0x10000000]&valid
        wanted |= 0x60000 if sd['owner']==data['userSid'] or any(s==sd['owner'] and f&28==12 for s,f in data['groups']) else 0
    if sd.get('dacl') and projections is None:
        pos=8
        for _ in range(int.from_bytes(sd['dacl'][4:6],'little')):
            kind,flags,size=struct.unpack_from('<BBH',sd['dacl'],pos)
            if kind not in (0,1) and not flags&8:
                raise HandleOperationError(0xc00000bb,'unsupported discretionary ACE in AccessCheck',50)
            pos+=size
    if sd.get('sacl'):
        pos=8
        for _ in range(int.from_bytes(sd['sacl'][4:6],'little')):
            kind,flags,size=struct.unpack_from('<BBH',sd['sacl'],pos)
            if kind not in (2,3) and not flags&8:
                raise HandleOperationError(0xc00000bb,'unsupported system access policy in AccessCheck',50)
            pos+=size
    if projections is None:
        granted = tokenDaclAccess(data, sd, wanted, mapping, valid)
    else:
        granted = wanted
        for acl in projections(sd['dacl']):
            granted &= tokenDaclAccess(data, dict(sd, dacl=acl), wanted, mapping, valid)
    used=[]
    denied=0
    if securityRight:
        if tokenPrivilegeEnabled(data,8):
            used.append(8)
            granted|=securityRight
        else:
            denied=1314
    if explicit & 0x80000 and tokenPrivilegeEnabled(data,9):
        granted |= 0x80000
        used.append(9)
    privData=struct.pack('<II',len(used),0)+b''.join(struct.pack('<QI',luid,0x80000000) for luid in used)
    required=max(20,len(privData))
    if capacity<required:
        tokenWrite(uc,em,lengthPointer,struct.pack('<I',required))
        raise HandleOperationError(0xc0000023,'privilege set buffer too small',122)
    processThreads.checkThreadBuffer(uc,em,privileges,required)
    if not denied and (explicit & ~granted or maximum and not granted):
        denied=5
    tokenWrite(uc,em,privileges,privData)
    tokenWrite(uc,em,lengthPointer,struct.pack('<I',required))
    tokenWrite(uc,em,grantedPointer,struct.pack('<I',0 if denied else granted))
    if native:
        decision = {0: 0, 5: 0xC0000022, 1314: 0xC0000061}[denied]
        tokenWrite(uc, em, statusPointer, struct.pack('<I', decision))
        return 0
    tokenWrite(uc,em,statusPointer,struct.pack('<I',int(not denied)))
    if denied:
        from . import processThreadState
        processThreadState.setManagedLastError(uc,em,denied)
    return 1


def evaluateObjectAcl(data, acl, requested, mapping, valid, restricted=False, owner=False, groups=None):
    if acl is None:
        return requested
    if groups is None:
        groups = data['restrictedSids'] if restricted else [(data['userSid'], 16 if data['userAttributes']&16 else 7)] + data['groups']
    allowedSids = {sid for sid, flags in groups if flags & 4 and not flags & 16}
    deniedSids = {sid for sid, flags in groups if flags & 20}
    if owner:
        allowedSids.add(sidBytes('OW'))
        deniedSids.add(sidBytes('OW'))
    granted, denied, position = 0, 0, 8
    for index in range(int.from_bytes(acl[4:6], 'little')):
        kind, flags, length = struct.unpack_from('<BBH', acl, position)
        if not flags & 8:
            if kind not in (0, 1, 2, 3, 17):
                raise HandleOperationError(0xC00000BB, 'conditional and object-specific ACE evaluation is unavailable', 50)
            if kind in (0, 1):
                if length < 16:
                    raise HandleOperationError(0xC0000077, 'truncated access control entry', 1336)
                mask = mapObjectAccess(int.from_bytes(acl[position + 4:position + 8], 'little'), mapping, valid) & valid
                sid = sidBytes(acl[position + 8:position + length])
                if kind == 1 and sid in deniedSids:
                    denied |= mask & ~granted
                elif kind == 0 and sid in allowedSids:
                    granted |= mask & ~denied
        position += length
    return granted & requested

def checkObjectAccess(uc, em, security, requested, mapping, valid):
    requested = mapObjectAccess(requested, mapping, valid)
    data = effectiveToken(uc, em)
    maximum = bool(requested & 0x02000000)
    explicit = requested & ~0x02000000
    desired = valid if maximum else explicit & valid
    granted = tokenDaclAccess(data,security,desired,mapping,valid)
    if tokenPrivilegeEnabled(data, 9):
        granted |= desired & 0x80000
    if explicit & 0x01000000:
        requireTokenPrivilege(uc, em, 8)
        granted |= 0x01000000
    if explicit & ~granted:
        raise HandleOperationError(0xC0000022, 'object security descriptor denies the requested access', 5)
    return granted

def mergeObjectSecurity(uc, em, original, supplied, information):
    if not information or information & ~0xF000000F:
        raise HandleOperationError(0xC000000D, 'unsupported security information flags', 87)
    result = dict(original)
    for name, flag in (('owner', 1), ('group', 2), ('dacl', 4), ('sacl', 8)):
        if information & flag:
            result[name] = supplied[name]
            if name in ('owner', 'group') and supplied[name] is None:
                raise HandleOperationError(0xC0000079, 'owner and group cannot be NULL', 1338)
    if information & 1:
        data = effectiveToken(uc, em)
        eligible = {data['userSid']} | {sid for sid, flags in data['groups'] if flags & 8 and flags & 4}
        if result['owner'] not in eligible and not tokenPrivilegeEnabled(data, 18):
            raise HandleOperationError(0xC000005A, 'owner SID is not eligible for assignment', 1307)
    for flag, present in ((4, 4), (8, 16)):
        if information & flag:
            result['control'] = result['control'] & ~present | supplied['control'] & present
    for flag, protected, enabled in ((0x80000000, 0x1000, True), (0x20000000, 0x1000, False), (0x40000000, 0x2000, True), (0x10000000, 0x2000, False)):
        if information & flag:
            result['control'] = result['control'] | protected if enabled else result['control'] & ~protected
    return result
