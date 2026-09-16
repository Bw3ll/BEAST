# BEAST Networking and Internet API Support

## Network modes

- **Live (`live`):** BEAST uses the host network for real connections and DNS resolution, returning actual response data or network errors. Actual downloads, etc., will be made
- **Simulated (`simulated`):** This mode simulates using BEAST's configured DNS records, network services, and response data without making real network connections.
- **Offline (`offline`):** This generally blocks network operations with real-world API errors while allowing local operations such as URL parsing, numeric address conversion, and handle cleanup.


Simulated downloads contain actual file bytes. You can provide a specific file of your choosing in `named artifacts`, where `evil.exe` matches requests for that filename on any domain, but not requests for `evil2.exe`. For more general replacements, put one file of each type in `Generics\Our Generics`--any name will do. A JPEG there can answer requests for any `.jpg` or `.jpeg` filename, and other common aliases are spported. Explicitly configured responses (i.e. specific files you supply, if any) take priority; when no replacement exists, BEAST uses a generic. There are also built-in executable placeholders, which are just a few bytes, not runnable programs, although you can supply your own executable. For security purposes, we do not supply a sample executable. Downloaded files keep the destination names requested by the malware and are available in the simulated filesystem for the malware to use. File name artifacts and hashes recorded.

## WinINet

### Sessions, transfers, and options

- `InternetOpenA`, `InternetOpenW`
- `InternetOpenUrlA`, `InternetOpenUrlW`
- `InternetConnectA`, `InternetConnectW`
- `InternetCloseHandle`
- `InternetReadFile`
- `InternetReadFileExA`, `InternetReadFileExW`
- `InternetWriteFile`
- `InternetQueryDataAvailable`
- `InternetQueryOptionA`, `InternetQueryOptionW`
- `InternetSetOptionA`, `InternetSetOptionW`

### HTTP requests and responses

- `HttpOpenRequestA`, `HttpOpenRequestW`
- `HttpAddRequestHeadersA`, `HttpAddRequestHeadersW`
- `HttpSendRequestA`, `HttpSendRequestW`
- `HttpSendRequestExA`, `HttpSendRequestExW`
- `HttpEndRequestA`, `HttpEndRequestW`
- `HttpQueryInfoA`, `HttpQueryInfoW`

### URL handling, connectivity, and cookies

- `InternetCrackUrlA`, `InternetCrackUrlW`
- `InternetCombineUrlA`, `InternetCombineUrlW`
- `InternetGetConnectedState`
- `InternetGetConnectedStateExA`, `InternetGetConnectedStateExW`
- `InternetGetLastResponseInfoA`, `InternetGetLastResponseInfoW`
- `InternetGetCookieA`, `InternetGetCookieW`
- `InternetGetCookieExA`, `InternetGetCookieExW`
- `InternetSetCookieA`, `InternetSetCookieW`
- `InternetSetCookieExA`, `InternetSetCookieExW`

### FTP

- `FtpOpenFileA`, `FtpOpenFileW`
- `FtpGetFileA`, `FtpGetFileW`
- `FtpPutFileA`, `FtpPutFileW`

FTP also may use `InternetConnectA/W`, `InternetReadFile`, `InternetWriteFile`, `InternetQueryDataAvailable`, and `InternetCloseHandle` -- all of which are listed above.

## URLMON

- `URLDownloadToFileA`, `URLDownloadToFileW`
- `URLDownloadToCacheFileA`, `URLDownloadToCacheFileW`
- `URLOpenBlockingStreamA`, `URLOpenBlockingStreamW`
- `URLOpenStreamA`, `URLOpenStreamW`

## WinHTTP

- `WinHttpOpen`
- `WinHttpConnect`
- `WinHttpOpenRequest`
- `WinHttpAddRequestHeaders`
- `WinHttpSendRequest`
- `WinHttpWriteData`
- `WinHttpReceiveResponse`
- `WinHttpQueryHeaders`
- `WinHttpQueryDataAvailable`
- `WinHttpReadData`
- `WinHttpSetOption`
- `WinHttpQueryOption`
- `WinHttpSetTimeouts`
- `WinHttpCloseHandle`

## Winsock

### Initialization, sockets, and connections

- `WSAStartup`
- `WSACleanup`
- `WSAGetLastError`
- `WSASetLastError`
- `socket`
- `WSASocketA`, `WSASocketW`
- `bind`
- `connect`
- `listen`
- `accept`
- `shutdown`
- `closesocket`
- `getsockname`
- `getpeername`

### Transfers, readiness, and options

- `send`
- `recv`
- `sendto`
- `recvfrom`
- `WSASend`
- `WSARecv`
- `WSASendTo`
- `WSARecvFrom`
- `ioctlsocket`
- `select`
- `__WSAFDIsSet`
- `setsockopt`
- `getsockopt`

### Byte utilities used by networking tests

- `ntohl`
- `ntohs`

### Hostname and address resolution

- `gethostname`
- `gethostbyname`
- `gethostbyaddr`
- `getaddrinfo`, `GetAddrInfoW`
- `freeaddrinfo`, `FreeAddrInfoW`
- `getnameinfo`, `GetNameInfoW`

## DNS

- `DnsQuery_A`
- `DnsQuery_W`
- `DnsQuery_UTF8`
- `DnsRecordListFree`
- `DnsFree`

Supported DNS record types: A, AAAA, CNAME, PTR, and TXT.
