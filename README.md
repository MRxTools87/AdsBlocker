# Chrome AdBlock Ultimate

Android VPN DNS filter intended for Google Chrome only (`com.android.chrome`).

## Build
Push this project to GitHub, then open **Actions → Android Build → Run workflow**.
Download the `Chrome-AdBlock-Ultimate-debug` artifact.

## Important limitations
- Filtering is DNS-based. Chrome Secure DNS / DNS-over-HTTPS can bypass the local DNS filter; disable Secure DNS in Chrome for best coverage.
- This project routes only the virtual DNS endpoint through the VPN and uses `addAllowedApplication("com.android.chrome")`; other apps are excluded.
- The blocklist is a hostname list. URL paths are not valid DNS hostnames.
- Some listed domains are shared by ads and normal site features. Blocking broad parent domains can break site functionality.
- Initial implementation handles IPv4 UDP DNS. It does not inspect encrypted HTTPS traffic or TCP-based DNS.
