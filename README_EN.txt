ASTERLINK XP — Network Utility
Project version: 1.0 (source code / pre-release build)
Target OS: Windows XP SP3 x86

CONTENTS
----------
AsterLinkXP.c New Win32 client source code.
AsterLinkXP.rc Application resources (icon and manifest).
AsterLinkXP.manifest Windows XP Manifest / Common Controls.
resource.h Resource identifiers.
asterlink.ico Program icon (variants from 16 to 256 px).
asterlink_header.bmp Horizontal logo for the Win32 window.
assets\ Source PNGs of the logo and icon.
xray.exe Third-party build of Xray-core 26.1.23 for Windows XP.
cacert.pem Root certificates for verifying TLS signatures.
CheckSystem.bat Additional check using Windows tools.
build_xp_mingw.bat x86 build with MinGW-w64.
legacy\ Original XPVPN as a backup working version.

WHAT IS IMPLEMENTED IN THE SOURCE CODE
--------------------------
- Main window with sections: Connection, Diagnostics, Settings, About.
- Import VLESS links and HTTPS subscriptions.
- Server list, save last link and list.
- Xray configuration with REALITY fingerprint chrome.
- Check local HTTP proxy readiness before enabling it.
- Test HTTP CONNECT to example.com before enabling the system proxy.
- Diagnostics of Windows version, DNS, TCP internet access, NTP/UTC,
time zone, Xray startup, config.json check, TCP availability
of the selected server, and request through the local proxy. - Autostart, minimized startup, and log details settings.
- Restore default system proxy settings upon normal exit.

IMPORTANT - BUILD STATUS
--------------------
AsterLinkXP.exe is built with MinGW-w64 (i686, msvcrt, static linking).
Only PE file parsing has been tested. The program has NOT been run on Windows XP or in an emulator. Please test it on your XP system before daily use.
If the program crashes and internet access is lost in your browser, disable the proxy: Internet Options - Connections - Network Settings.

FIRST USE
--------------------
1. Do not delete legacy\XPVPN_legacy.exe: this is a backup of an older, tested version.
2. Unzip the entire working folder; do not run the EXE directly from the ZIP. 3. Before connecting, check that the date, time, and time zone are correct.
4. Paste the VLESS or HTTPS subscription link and refresh the list.
5. In diagnostics, first check the network and Xray. The NTP check uses
pool.ntp.org over UDP/123; if UDP/123 is blocked, the result will be [?],
not a statement that the clock is incorrect.

LIMITATIONS
-----------
- This is a system HTTP proxy, not a full-fledged VPN/TUN for all traffic.
Programs that ignore system proxy settings can access it directly.
- TCP check of the remote port does not prove a successful VLESS/REALITY handshake.
For this, HTTP CONNECT is used through a running Xray.
- Diagnostic HTTP CONNECT checks the availability of example.com:443.
- Actual compatibility of the new interface must be tested on Windows XP SP3.
- Xray is taken from a third-party project, not from the official Xray release.

PRIVACY
------------------
When downloading a subscription, the application generates an hwid.txt file with a random, constant installation ID (not a serial number or physical computer fingerprint) and sends it to the subscription server in the x-hwid header. OS information and the client name are also sent. The link.txt, servers.txt, config.json, and log files may contain server addresses and access keys. Do not publish or forward them in their entirety. If the link or keys are leaked, ask your subscription provider to replace them.

KERNEL CORE
-----------
Xray-core 26.1.23, third-party XP build:
https://github.com/ihidao/V2Ray-core_Xray-core_for_XP/releases/tag/v20261207
Check the license and binary source separately.