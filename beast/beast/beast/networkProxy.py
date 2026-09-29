import base64
import copy
import ctypes
import datetime
import fnmatch
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
from beast.beast import processTokens, state


def proxyError(code, message):
    from beast.beast.DLLs.hookAPIs import WinHttpError
    raise WinHttpError(code, message)


def proxyEnvironment(em):
    from beast.beast.DLLs import hookAPIs as api
    network = api.getNetworkState(em)
    owner, visited = getattr(em, 'process', None), set()
    while owner is not None and id(owner) not in visited:
        visited.add(id(owner))
        source = getattr(getattr(owner, 'loader', None), 'sourceProcess', None)
        if source is None or source is owner:
            break
        owner = source
    shared = api.getNetworkState(owner.em) if owner is not None else network
    if shared is not network:
        network['proxyEnvironment'] = proxyEnvironment(owner.em)
    if 'proxyEnvironment' not in network:
        config = copy.deepcopy(getattr(state, 'networkProxyConfig', {}))
        network['proxyEnvironment'] = {'config': config, 'default': proxyConfiguration(config.get('default', {}).get('access', 1), config.get('default', {}).get('proxy'), config.get('default', {}).get('bypass')), 'discoveries': {}, 'cache': {}, 'results': {}, 'routes': []}
    return network['proxyEnvironment']


def proxyConfiguration(access, proxy=None, bypass=None):
    access &= 0xFFFFFFFF
    if access not in (1, 3) or access == 1 and (proxy or bypass) or access == 3 and not proxy:
        proxyError(87, 'proxy configuration requires DIRECT or a nonempty named proxy')
    for value in (proxy, bypass):
        if value is not None and (not isinstance(value, str) or len(value) > 32768 or any(ord(char) < 32 for char in value)):
            proxyError(87, 'invalid proxy configuration string')
    if access == 3:
        for item in re.split(r'[;\s]+', proxy.strip()):
            if not item:
                continue
            scheme, separator, endpoint = item.partition('=')
            if separator and scheme.lower() not in ('http', 'https', 'ftp', 'socks'):
                proxyError(87, 'invalid proxy protocol selector')
            proxyEndpoint(endpoint if separator else item)
    return {'access': access, 'proxy': proxy or None, 'bypass': bypass or None}


def proxyEndpoint(value):
    if value.upper() == 'DIRECT':
        return None
    try:
        parsed = urllib.parse.urlsplit(value if '://' in value else 'http://' + value)
        if parsed.scheme not in ('http', 'https', 'socks', 'socks4', 'socks5') or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.path not in ('', '/') or parsed.query or parsed.fragment or any(char.isspace() for char in value):
            raise ValueError('invalid proxy endpoint')
        port = parsed.port or (443 if parsed.scheme == 'https' else 1080 if parsed.scheme.startswith('socks') else 80)
        if not 1 <= port <= 65535:
            raise ValueError('invalid proxy port')
        return {'scheme': parsed.scheme, 'host': parsed.hostname.encode('idna').decode('ascii').lower(), 'port': port}
    except (ValueError, UnicodeError):
        proxyError(87, 'invalid proxy endpoint ' + str(value))


def proxyUser(uc, em):
    token = processTokens.effectiveToken(uc, em)
    identity = processTokens.sidText(token['userSid'])
    config = proxyEnvironment(em)['config']
    profiles = config.get('users', {})
    account = str(token.get('domain', '')) + '\\' + str(token.get('user', ''))
    profile = next((value for key, value in profiles.items() if str(key).casefold() in (identity.casefold(), account.casefold())), config.get('userDefault', {}))
    if profile is None:
        proxyError(2, 'no proxy profile exists for the effective user')
    result = {'identity': identity, 'autoDetect': False, 'autoConfigUrl': None, 'proxy': None, 'bypass': None}
    result.update(copy.deepcopy(profile))
    proxyConfiguration(3 if result['proxy'] else 1, result['proxy'], result['bypass'])
    if result['autoConfigUrl']:
        proxyUrl(result['autoConfigUrl'])
    return result


def proxyUrl(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ('http', 'https'):
            proxyError(12006, 'only HTTP and HTTPS proxy URLs are supported')
        if not parsed.hostname or parsed.username is not None or parsed.password is not None or any(ord(char) < 33 for char in url):
            raise ValueError('invalid URL')
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError('invalid port')
        return parsed
    except (ValueError, TypeError):
        proxyError(12005, 'invalid proxy or target URL')


def proxyStructure(em, kind):
    pointer = ctypes.c_uint64 if em.arch == 64 else ctypes.c_uint32
    fields = [('dwAccessType', ctypes.c_uint32), ('lpszProxy', pointer), ('lpszProxyBypass', pointer)]
    if kind == 'user':
        fields = [('fAutoDetect', ctypes.c_uint32), ('lpszAutoConfigUrl', pointer), ('lpszProxy', pointer), ('lpszProxyBypass', pointer)]
    elif kind == 'auto':
        fields = [('dwFlags', ctypes.c_uint32), ('dwAutoDetectFlags', ctypes.c_uint32), ('lpszAutoConfigUrl', pointer), ('lpvReserved', pointer), ('dwReserved', ctypes.c_uint32), ('fAutoLogonIfChallenged', ctypes.c_uint32)]
    return type('WinHttpProxyStructure' + kind + str(em.arch), (ctypes.LittleEndianStructure,), {'_fields_': fields})


def proxyStructureLog(uc, em, address, kind):
    if not address:
        return 'NULL'
    from beast.beast.DLLs import hookAPIs as api
    layout = proxyStructure(em, kind)
    value = layout.from_buffer_copy(processTokens.tokenBytes(uc, em, address, ctypes.sizeof(layout)))
    fields = []
    for name, fieldType in layout._fields_:
        number = getattr(value, name)
        shown = hex(number)
        if name.startswith('lpsz'):
            shown = hex(number) + ': ' + repr(processTokens.tokenString(uc, em, number, True)) if number else 'NULL'
        elif name == 'dwAccessType':
            shown = api.winHttpAccessNames.get(number, hex(number))
        elif name == 'dwFlags':
            shown = api.winHttpFlags(number, {1: 'WINHTTP_AUTOPROXY_AUTO_DETECT', 2: 'WINHTTP_AUTOPROXY_CONFIG_URL', 4: 'WINHTTP_AUTOPROXY_HOST_KEEPCASE', 8: 'WINHTTP_AUTOPROXY_HOST_LOWERCASE', 0x10000: 'WINHTTP_AUTOPROXY_RUN_INPROCESS', 0x20000: 'WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY', 0x40000: 'WINHTTP_AUTOPROXY_NO_DIRECTACCESS', 0x80000: 'WINHTTP_AUTOPROXY_NO_CACHE_CLIENT', 0x100000: 'WINHTTP_AUTOPROXY_NO_CACHE_SVC'})
        elif name == 'dwAutoDetectFlags':
            shown = api.winHttpFlags(number, {1: 'WINHTTP_AUTO_DETECT_TYPE_DHCP', 2: 'WINHTTP_AUTO_DETECT_TYPE_DNS_A'})
        elif name.startswith('f'):
            shown = 'TRUE' if number else 'FALSE'
        fields.append(('LPWSTR' if name.startswith('lpsz') else 'LPVOID' if name == 'lpvReserved' else 'BOOL' if name.startswith('f') else 'DWORD', name, shown))
    return processTokens.tokenStructLog(address, fields)


def proxyRead(uc, em, address):
    layout = proxyStructure(em, 'proxy')
    value = layout.from_buffer_copy(processTokens.tokenBytes(uc, em, address, ctypes.sizeof(layout)))
    return proxyConfiguration(value.dwAccessType, processTokens.tokenString(uc, em, value.lpszProxy, True) if value.lpszProxy else None, processTokens.tokenString(uc, em, value.lpszProxyBypass, True) if value.lpszProxyBypass else None)


def proxyPublish(uc, em, address, data, kind='proxy'):
    layout = proxyStructure(em, kind)
    processTokens.tokenBytes(uc, em, address, ctypes.sizeof(layout))
    from beast.beast import processThreads
    processThreads.checkThreadBuffer(uc, em, address, ctypes.sizeof(layout))
    value, allocations = layout(), []
    try:
        if kind == 'user':
            value.fAutoDetect = bool(data['autoDetect'])
        else:
            value.dwAccessType = data['access']
        for name, key in (('lpszAutoConfigUrl', 'autoConfigUrl'), ('lpszProxy', 'proxy'), ('lpszProxyBypass', 'bypass')):
            if hasattr(value, name) and data.get(key):
                payload = data[key].encode('utf-16le') + b'\0\0'
                pointer = em.crt.globalAllocate(uc, em, 0, len(payload), 'WinHTTP ' + name)
                allocations.append(pointer)
                uc.mem_write(pointer, payload)
                setattr(value, name, pointer)
        uc.mem_write(address, bytes(value))
    except BaseException:
        for pointer in allocations:
            em.crt.globalRelease(pointer)
        raise
    return 1


def proxyNativeDhcp():
    if os.name != 'nt':
        return None
    library = ctypes.WinDLL('winhttp', use_last_error=True)
    detect = library.WinHttpDetectAutoProxyConfigUrl
    detect.argtypes, detect.restype = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_int
    address = ctypes.c_void_p()
    if not detect(1, ctypes.byref(address)):
        return None
    try:
        return ctypes.wstring_at(address.value) if address.value else None
    finally:
        release = ctypes.WinDLL('kernel32').GlobalFree
        release.argtypes, release.restype = [ctypes.c_void_p], ctypes.c_void_p
        release(address)


def proxyDiscover(em, flags, identity='', cache=None, noCache=False):
    from beast.beast.DLLs import hookAPIs as api
    if not flags or flags & ~3:
        proxyError(87, 'invalid proxy discovery protocol flags')
    network, environment = api.getNetworkState(em), proxyEnvironment(em)
    if network['mode'] == 'offline':
        proxyError(12180, 'proxy discovery is disabled in offline mode')
    discovery = environment['config'].get('discovery', {})
    key = (identity, flags, tuple(network['localAddresses']), json.dumps(discovery, sort_keys=True))
    cache = environment['discoveries'] if cache is None else cache
    if not noCache and key in cache:
        return cache[key]
    url = discovery.get('dhcpUrl') if flags & 1 else None
    if not url and flags & 1 and network['mode'] == 'live':
        url = proxyNativeDhcp()
    if not url and flags & 2:
        suffixes = discovery.get('dnsSuffixes', [])
        localName = network['localName']
        if not suffixes and '.' in localName:
            suffixes = [localName.split('.', 1)[1]]
        if not suffixes and network['mode'] == 'live':
            localName = socket.getfqdn()
            suffixes = [localName.split('.', 1)[1]] if '.' in localName else []
        candidates = list(dict.fromkeys(['wpad.' + suffix.strip('.') for suffix in suffixes] + ['wpad']))
        for host in candidates:
            explicit = discovery.get('dnsUrls', {}).get(host)
            if explicit:
                url = explicit
                break
            if network['mode'] == 'simulated' and host not in network['dnsProfile']:
                continue
            try:
                if api.resolverQuery(em, host, 1):
                    url = 'http://' + host + '/wpad.dat'
                    break
            except api.ResolverFailure:
                continue
    if not url:
        proxyError(12180, 'no DHCP or DNS PAC URL was discovered')
    proxyUrl(url)
    if not noCache:
        cache.clear()
        cache[key] = url
    return url


def proxyPacDownload(em, session, url, logon):
    from beast.beast.DLLs import hookAPIs as api
    proxyUrl(url)
    network = session['network']
    if network['mode'] == 'offline':
        proxyError(12167, 'PAC download is disabled in offline mode')
    config = proxyEnvironment(em)['config']
    limit = min(0x1000000, max(1, int(config.get('pacMaxBytes', 0x100000))))
    try:
        if network['mode'] == 'simulated':
            current = url
            for index in range(6):
                fixture = api.winHttpFixture({'network': network}, 'GET', current)
                status = fixture.get('status', 200)
                if status in (401, 407):
                    if not logon or not fixture.get('authenticatedBody'):
                        proxyError(12015, 'PAC server requires unavailable credentials')
                    fixture = dict(fixture, body=fixture['authenticatedBody'], status=200)
                    status = 200
                location = next((value for name, value in fixture.get('headers', []) if name.lower() == 'location'), None)
                if status in (301, 302, 303, 307, 308) and location:
                    current = urllib.parse.urljoin(current, location)
                    proxyUrl(current)
                    continue
                if status != 200:
                    proxyError(12167, 'PAC download returned HTTP ' + str(status))
                body = fixture.get('body', b'')
                break
            else:
                proxyError(12167, 'PAC redirect limit reached')
        else:
            direct = {'agent': session.get('agent', 'BEAST PAC'), 'offline': False, 'network': network, 'cookies': api.http.cookiejar.CookieJar(), 'downloadLimit': limit}
            options = {2: session.get('options', {}).get(3, 10000), 5: session.get('options', {}).get(5, 10000), 6: session.get('options', {}).get(6, 10000)}
            transport = api.openInternetTransport(direct, url, [], 0x80000, 'GET', 0, options, time.monotonic() + min(30.0, api.internetDownloadTimeout))
            result = api.completeInternetTransfer(transport, b'')
            if result['status'] in (401, 407):
                proxyError(12015, 'PAC authentication requires an available modeled authentication provider')
            if result['status'] != 200:
                proxyError(12167, 'PAC download returned HTTP ' + str(result['status']))
            body = result['body']
    except (api.InternetOperationError, api.WinHttpError) as error:
        if error.code == 12015:
            raise
        proxyError(12167, 'PAC download failed: ' + str(error))
    if not isinstance(body, bytes) or not body or len(body) > limit:
        proxyError(12167, 'PAC data is empty, invalid or exceeds its byte limit')
    try:
        script = body.decode('utf-16') if body.startswith((b'\xff\xfe', b'\xfe\xff')) else body.decode('utf-8-sig')
    except UnicodeError:
        script = body.decode('cp1252')
    api.logUrl(url, 'WinHTTP PAC')
    return script


def pacRange(value, start, end):
    return start <= value <= end if start <= end else value >= start or value <= end


def pacDateRange(now, arguments):
    months = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC']
    args = arguments[:-1] if arguments and arguments[-1] == 'GMT' else arguments
    count = len(args)
    if count in (1, 2):
        first, last = args[0], args[-1]
        if isinstance(first, str):
            return pacRange(now.month, months.index(first) + 1, months.index(last) + 1)
        return pacRange(now.year if first > 31 else now.day, int(first), int(last))
    if count == 4 and isinstance(args[0], str):
        return pacRange((now.year, now.month), (int(args[1]), months.index(args[0]) + 1), (int(args[3]), months.index(args[2]) + 1))
    if count == 4:
        return pacRange((now.month, now.day), (months.index(args[1]) + 1, int(args[0])), (months.index(args[3]) + 1, int(args[2])))
    if count == 6:
        return pacRange((now.year, now.month, now.day), (int(args[2]), months.index(args[1]) + 1, int(args[0])), (int(args[5]), months.index(args[4]) + 1, int(args[3])))
    raise ValueError('invalid dateRange arguments')


def pacResolve(em, host, extended=False):
    from beast.beast.DLLs import hookAPIs as api
    try:
        address = ipaddress.ip_address(host)
        return str(address) if extended or address.version == 4 else None
    except ValueError:
        pass
    values = []
    for recordType in ((1, 28) if extended else (1,)):
        try:
            values.extend(str(ipaddress.ip_address(record[3])) for record in api.resolverQuery(em, host, recordType) if record[1] == recordType)
        except api.ResolverFailure:
            pass
    return ';'.join(dict.fromkeys(values)) if extended else next(iter(values), None)


def pacHostCall(em, name, args, now):
    from beast.beast.DLLs import hookAPIs as api
    if name in ('dnsResolve', 'dnsResolveEx'):
        return pacResolve(em, str(args[0]), name.endswith('Ex'))
    if name in ('myIpAddress', 'myIpAddressEx'):
        addresses = api.getNetworkState(em)['localAddresses']
        return ';'.join(addresses) if name.endswith('Ex') else next((address for address in addresses if ipaddress.ip_address(address).version == 4 and not ipaddress.ip_address(address).is_loopback), '127.0.0.1')
    if name == 'isInNet':
        address = pacResolve(em, str(args[0]))
        return bool(address and ipaddress.IPv4Address(address) in ipaddress.IPv4Network(str(args[1]) + '/' + str(args[2]), strict=False))
    if name == 'isInNetEx':
        network = ipaddress.ip_network(args[1], strict=False)
        return any(ipaddress.ip_address(value) in network for value in str(args[0]).split(';') if value)
    if name == 'sortIpAddressList':
        addresses = list(dict.fromkeys(str(ipaddress.ip_address(value)) for value in str(args[0]).split(';') if value))
        localVersions = {ipaddress.ip_address(value).version for value in api.getNetworkState(em)['localAddresses']}
        return ';'.join(sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version not in localVersions, not ipaddress.ip_address(value).is_loopback, ipaddress.ip_address(value).version != 6, int(ipaddress.ip_address(value)))))
    if name == 'weekdayRange':
        values = args[:-1] if args and args[-1] == 'GMT' else args
        weekdays = ['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT']
        if len(values) not in (1, 2):
            raise ValueError('invalid weekdayRange arguments')
        return pacRange((now.weekday() + 1) % 7, weekdays.index(values[0]), weekdays.index(values[-1]))
    if name == 'dateRange':
        return pacDateRange(now, args)
    if name == 'timeRange':
        values = args[:-1] if args and args[-1] == 'GMT' else args
        if len(values) == 1:
            return now.hour == int(values[0])
        if len(values) == 2:
            return pacRange(now.hour, int(values[0]), int(values[1]))
        if len(values) == 4:
            return pacRange(now.hour * 60 + now.minute, int(values[0]) * 60 + int(values[1]), int(values[2]) * 60 + int(values[3]))
        if len(values) == 6:
            return pacRange(now.hour * 3600 + now.minute * 60 + now.second, int(values[0]) * 3600 + int(values[1]) * 60 + int(values[2]), int(values[3]) * 3600 + int(values[4]) * 60 + int(values[5]))
        raise ValueError('invalid timeRange arguments')
    raise ValueError('unknown PAC host helper')


def pacHelpers():
    source = 'var __pacNeed = null; function __pacCall(name, args) { var key = JSON.stringify([name, Array.from(args)]); if (Object.prototype.hasOwnProperty.call(__pacValues,key)) return __pacValues[key]; __pacNeed = [name,Array.from(args)]; throw new Error("BEAST PAC helper"); } '
    source += 'function isPlainHostName(host) { return String(host).indexOf(".") === -1; } function dnsDomainIs(host, domain) { host=String(host); domain=String(domain); return host.slice(-domain.length)===domain; } function localHostOrDomainIs(host, hostdom) { return host===hostdom || isPlainHostName(host) && hostdom.indexOf(host+".")===0; } function dnsDomainLevels(host) { return (String(host).match(/\\./g)||[]).length; } '
    source += 'function shExpMatch(text, pattern) { var expression="^"; for(var c of String(pattern)) expression += c==="*"?".*":c==="?"?".":"\\\\^$+.|()[]{}".indexOf(c)>=0?"\\\\"+c:c; return new RegExp(expression+"$").test(String(text)); } function isResolvable(host) { return dnsResolve(host)!==null; } function isResolvableEx(host) { return dnsResolveEx(host)!==""; } function alert(message) {} function getClientVersion() { return "1.0"; } '
    for name in ('dnsResolve', 'dnsResolveEx', 'myIpAddress', 'myIpAddressEx', 'isInNet', 'isInNetEx', 'sortIpAddressList', 'weekdayRange', 'dateRange', 'timeRange'):
        source += 'function ' + name + '() { return __pacCall(' + json.dumps(name) + ',arguments); } '
    source += 'var __nativeDate=Date; Date=function(...args) { if(!new.target) return new __nativeDate(__pacNow).toUTCString(); return Reflect.construct(__nativeDate,args.length?args:[__pacNow]); }; Date.prototype=__nativeDate.prototype; Date.UTC=__nativeDate.UTC; Date.parse=__nativeDate.parse; Date.now=()=>__pacNow; Date.prototype.getTimezoneOffset=()=>0; for(var name of ["Date","Day","FullYear","Hours","Milliseconds","Minutes","Month","Seconds"]) Date.prototype["get"+name]=Date.prototype["getUTC"+name]; var __pacRandom=123456789; Math.random=function() { __pacRandom=(Math.imul(__pacRandom,1664525)+1013904223)>>>0; return __pacRandom/4294967296; }; '
    return source


def proxyEvaluate(em, script, url, flags=0):
    try:
        from py_mini_racer import MiniRacer
    except ImportError:
        proxyError(12178, 'PAC evaluation requires the mini-racer Python package')
    parsed = proxyUrl(url)
    host = parsed.hostname
    if not flags & 8:
        host = parsed.netloc.rsplit('@', 1)[-1]
        host = host[1:host.index(']')] if host.startswith('[') else host.split(':')[0]
    values = {}
    milliseconds = (em.currentFileTime() - 116444736000000000) // 10000
    now = datetime.datetime.fromtimestamp(milliseconds / 1000, datetime.timezone.utc)
    config = proxyEnvironment(em)['config']
    budget = min(10.0, max(0.05, float(config.get('pacTimeoutSeconds', 2.0))))
    deadline = time.monotonic() + budget
    memory = min(0x10000000, max(0x800000, int(config.get('pacMemoryBytes', 0x2000000))))
    try:
        for attempt in range(65):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proxyError(12166, 'PAC execution exceeded its time limit')
            with MiniRacer() as runtime:
                runtime.set_hard_memory_limit(memory)
                runtime.eval('var __pacValues=' + json.dumps(values) + '; var __pacNow=' + str(milliseconds) + '; ' + pacHelpers(), timeout_sec=remaining)
                source = 'try { ' + script + '\n; var __pacResult = FindProxyForURL(' + json.dumps(url) + ',' + json.dumps(host) + '); JSON.stringify({result:__pacResult,need:__pacNeed}); } catch(error) { if(__pacNeed) JSON.stringify({need:__pacNeed}); else throw error; }'
                reply = json.loads(runtime.eval(source, timeout_sec=max(0.001, deadline - time.monotonic())))
            needed = reply.get('need')
            if needed is None:
                if not isinstance(reply.get('result'), str) or len(reply['result']) > 32768:
                    proxyError(12166, 'FindProxyForURL must return a proxy string')
                return proxyPacResult(reply['result'], flags)
            if not isinstance(needed, list) or len(needed) != 2 or not isinstance(needed[1], list):
                proxyError(12166, 'invalid PAC helper arguments')
            key = json.dumps(needed, separators=(',', ':'), ensure_ascii=False)
            values[key] = pacHostCall(em, needed[0], needed[1], now)
    except Exception as error:
        from beast.beast.DLLs.hookAPIs import WinHttpError
        if isinstance(error, WinHttpError):
            raise
        proxyError(12166, 'PAC script execution failed: ' + str(error)[:256])
    proxyError(12166, 'PAC helper call limit exceeded')


def proxyPacResult(result, flags=0):
    routes = []
    for item in result.split(';'):
        fields = item.strip().split()
        if not fields:
            continue
        kind = fields[0].upper()
        if kind == 'DIRECT' and len(fields) == 1:
            routes.append(None)
        elif kind in ('PROXY', 'HTTP', 'HTTPS', 'SOCKS', 'SOCKS4', 'SOCKS5') and len(fields) == 2:
            if kind.startswith('SOCKS'):
                continue
            try:
                endpoint = proxyEndpoint(('https://' if kind == 'HTTPS' else '') + fields[1])
            except Exception:
                proxyError(12166, 'PAC returned an invalid proxy endpoint')
            routes.append(endpoint)
        else:
            proxyError(12166, 'PAC returned an invalid proxy directive')
    if not routes:
        proxyError(12180, 'PAC supplied no usable HTTP proxy or direct route')
    first = routes[0]
    names = [proxyEndpointText(route) for route in routes if route is not None]
    return {'access': 3 if first else 1, 'proxy': ';'.join(names) if first else None, 'bypass': None, 'routes': routes}


def proxyEndpointText(endpoint):
    host = '[' + endpoint['host'] + ']' if ':' in endpoint['host'] else endpoint['host']
    return ('https://' if endpoint['scheme'] == 'https' else '') + host + ':' + str(endpoint['port'])


def proxyForUrl(em, session, url, options, identity=''):
    proxyUrl(url)
    flags = options.get('flags', 0)
    detect = options.get('detect', 0)
    pacUrl = options.get('url')
    if not flags & 3 or flags & ~0x1F000F or flags & 12 == 12 or flags & 0x30000 == 0x30000 or bool(flags & 2) != bool(pacUrl) or flags & 1 and (not detect or detect & ~3) or not flags & 1 and detect:
        proxyError(87, 'invalid automatic proxy flags or options')
    if flags & 0x20000:
        proxyError(50, 'out-of-process PAC service execution is not modeled')
    environment = proxyEnvironment(em)
    noClient, noService = bool(flags & 0x80000), bool(flags & 0x100000 or flags & 0x10000 or options.get('logon'))
    client = session.setdefault('pacCache', {})
    if flags & 1:
        try:
            pacUrl = proxyDiscover(em, detect, identity, session.setdefault('pacDiscovery', {}))
        except Exception as error:
            from beast.beast.DLLs.hookAPIs import WinHttpError
            if not isinstance(error, WinHttpError) or error.code != 12180 or not flags & 2:
                raise
    key = (identity, pacUrl, tuple(session['network']['localAddresses']), bool(options.get('logon')))
    script = client.get(key)
    if script is None and not noService:
        script = environment['cache'].get(key)
    if script is None:
        script = proxyPacDownload(em, session, pacUrl, bool(options.get('logon')))
    client.clear()
    client[key] = script
    if not noService:
        environment['cache'].clear()
        environment['cache'][key] = script
    resultKey = (key, url, flags & 12)
    now = em.currentFileTime()
    results = session.setdefault('pacResults', {})
    cached = None if noClient else results.get(resultKey)
    if cached is None and not noService:
        cached = environment['results'].get(resultKey)
    if cached is not None and cached[0] > now:
        return copy.deepcopy(cached[1])
    result = proxyEvaluate(em, script, url, flags)
    expires = now + max(0, min(3600, int(environment['config'].get('pacResultCacheSeconds', 300)))) * 10000000
    for cache in (results, environment['results'] if not noService else {}):
        if len(cache) >= 256:
            cache.pop(next(iter(cache)))
        cache[resultKey] = (expires, copy.deepcopy(result))
    return result


def proxyBypass(url, bypass):
    parsed = proxyUrl(url)
    host = parsed.hostname.lower()
    authority = host + ':' + str(parsed.port or (443 if parsed.scheme == 'https' else 80))
    for entry in re.split(r'[;\s]+', bypass or ''):
        entry = entry.lower()
        if entry == '<local>' and '.' not in host and ':' not in host:
            return True
        if entry and (fnmatch.fnmatchcase(host, entry) or fnmatch.fnmatchcase(authority, entry) or fnmatch.fnmatchcase(parsed.scheme + '://' + authority, entry)):
            return True
    return False


def proxyRoutes(em, request, url):
    config = request.get('proxy', {'access': 1, 'proxy': None, 'bypass': None})
    if config['access'] == 4:
        user = request['session']['proxyUser']
        flags = (1 if user['autoDetect'] else 0) | (2 if user['autoConfigUrl'] else 0)
        if flags:
            try:
                resolved = proxyForUrl(em, request['session'], url, {'flags': flags, 'detect': 3 if user['autoDetect'] else 0, 'url': user['autoConfigUrl'], 'logon': True}, user['identity'])
                return resolved['routes']
            except Exception as error:
                from beast.beast.DLLs.hookAPIs import WinHttpError
                if not isinstance(error, WinHttpError) or error.code not in (12167, 12180):
                    raise
        config = proxyConfiguration(3, user['proxy'], user['bypass']) if user['proxy'] else proxyEnvironment(em)['default']
    if config['access'] == 1 or proxyBypass(url, config.get('bypass')):
        return [None]
    parsed, generic, selected = proxyUrl(url), [], []
    for item in re.split(r'[;\s]+', config['proxy'].strip()):
        if not item:
            continue
        protocol, separator, endpoint = item.partition('=')
        if not separator:
            generic.append(proxyEndpoint(item))
        elif protocol.lower() == parsed.scheme:
            selected.append(proxyEndpoint(endpoint))
    routes = selected or generic or [None]
    return routes if request.get('proxy', {}).get('access') == 4 else routes[:1]


def proxyChoose(em, request, url):
    environment = proxyEnvironment(em)
    routes = proxyRoutes(em, request, url)
    selected, failure = None, 12029
    for route in routes:
        if route is not None and route['scheme'].startswith('socks'):
            failure = 50
            continue
        if request['network']['mode'] != 'simulated' or route is None:
            selected = route
            break
        fixture = environment['config'].get('simulatedProxies', {}).get(proxyEndpointText(route))
        if fixture is not None and not fixture.get('error'):
            selected = route
            break
        failure = fixture.get('error', 12029) if fixture is not None else 12029
    else:
        proxyError(failure, 'no configured proxy endpoint is reachable')
    request['selectedProxy'] = selected
    return selected


def proxyRecord(em, request, url, route, method):
    history = proxyEnvironment(em)['routes']
    history.append({'url': url, 'method': method, 'proxy': proxyEndpointText(route) if route else None, 'tunnel': bool(route and proxyUrl(url).scheme == 'https')})
    if len(history) > 4096:
        del history[:-4096]


def proxyAuthorization(request):
    user, password = request.get('proxyUsername'), request.get('proxyPassword', '')
    if user is None:
        return None
    return 'Basic ' + base64.b64encode((user + ':' + password).encode('utf-8')).decode('ascii')


def proxyFixture(em, request, method, url):
    from beast.beast.DLLs import hookAPIs as api
    route = proxyChoose(em, request, url)
    proxyRecord(em, request, url, route, method)
    if route is not None:
        proxy = proxyEnvironment(em)['config']['simulatedProxies'][proxyEndpointText(route)]
        fixture = proxy.get('responses', {}).get((method, url))
        expected = fixture.get('basicCredentials', proxy.get('basicCredentials')) if fixture is not None else proxy.get('basicCredentials')
        if expected is not None and [request.get('proxyUsername'), request.get('proxyPassword', '')] != list(expected):
            return {'status': 407, 'headers': [('Proxy-Authenticate', 'Basic realm="BEAST proxy"')], 'body': b''}
        fixture = proxy.get('responses', {}).get((method, url))
        if fixture is not None:
            return fixture
    return api.winHttpFixture(request, method, url)


def proxyLiveConnection(em, request, url, timeout, security, context=None):
    from beast.beast.DLLs import hookAPIs as api
    parsed = proxyUrl(url)
    failure = None
    for route in proxyRoutes(em, request, url):
        connection = None
        try:
            if route and route['scheme'] != 'http':
                proxyError(50, 'TLS-to-proxy and SOCKS transports are not modeled')
            if parsed.scheme == 'https':
                context = ssl.create_default_context()
                if security & 0x1000:
                    context.check_hostname = False
                connection = http.client.HTTPSConnection(route['host'] if route else parsed.hostname, route['port'] if route else parsed.port or 443, timeout=timeout, context=context)
                if route:
                    authorization = proxyAuthorization(request)
                    connection.set_tunnel(parsed.hostname, parsed.port or 443, headers={'Proxy-Authorization': authorization} if authorization else {})
            else:
                connection = http.client.HTTPConnection(route['host'] if route else parsed.hostname, route['port'] if route else parsed.port or 80, timeout=timeout)
            connection.connect()
            request['selectedProxy'] = route
            proxyRecord(em, request, url, route, request['method'])
            return connection, route
        except (OSError, http.client.HTTPException) as error:
            if connection is not None:
                connection.close()
            failure = error
    if failure is not None:
        raise api.InternetOperationError(api.internetNetworkError(failure), str(failure)) from failure
    proxyError(12029, 'no usable proxy route')
