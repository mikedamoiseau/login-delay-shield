=== Login Delay Shield ===
Contributors: michael.damoiseau
Donate link: http://damoiseau.me/
Tags: security,login,brute-force,lockout,xmlrpc
Requires PHP: 7.4
Requires at least: 5.3
Tested up to: 7.2
Version: 2.7.2
Stable tag: 2.7.2
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html

Login Delay Shield slows down brute-force attacks by adding a configurable delay to failed login attempts while keeping successful logins instant.

== Description ==

WordPress is one of the most widely used content management systems on the internet, making it a frequent target for bots and hackers attempting brute-force attacks.

A brute-force attack works by systematically trying passwords until finding the correct one. Login Delay Shield defends against this by adding a configurable delay after each failed login attempt. Since successful logins are never delayed, legitimate users experience no slowdown. This approach is particularly effective against bots that send thousands of login requests, as each failed attempt forces the attacker to wait before trying the next password.

**Features:**

* **Distributed attack detection** — spot credential-stuffing that rotates IPs, which per-IP lockouts miss.
* **Security Setup Wizard** — Choose Conservative, Balanced, or Aggressive protection profiles from the settings page
* **Login delay** — Fixed or random delay on failed login attempts (1-10 seconds)
* **Progressive delay** — Delay increases with each consecutive failed attempt from the same IP
* **IP lockout** — Temporarily block IP addresses after too many failed attempts
* **Username-aware lockout strategy** — Choose `IP only` or `IP + username` to reduce false positives on shared networks
* **Login feedback** — Shows remaining attempts before lockout and a lockout countdown when blocked
* **IP whitelist** — Bypass all security measures for trusted IPs (supports CIDR notation)
* **Email notifications** — Receive alerts when failed login thresholds are reached
* **Failed login log** — Track all failed attempts with a dashboard widget showing recent activity, 7-day trends, and top targeted usernames
* **fail2ban logging (optional)** — Write fail2ban-compatible failed-login and lockout lines to a safe log file
* **XML-RPC protection** — Apply delays to XML-RPC authentication or block it entirely
* **Password reset protection** — Apply delays, lockouts, and logging to password reset submissions without revealing account existence
* **Custom login URL** — Move the login page to a custom URL to reduce automated bot traffic targeting `/wp-login.php`
* **Challenge mode (optional)** — After repeated failed sign-ins, the login form asks for a self-hosted verification step before the password is checked: a math question, a one-time code emailed to the account owner, or an in-browser proof-of-work. No third-party CAPTCHA
* **Country blocking (optional)** — Block login authentication from selected country codes. Ships no GeoIP database, but reads the country your server or CDN already worked out (Cloudflare's `CF-IPCountry`, a server GeoIP module, or an `X-Country-Code` proxy header); developers can supply it themselves through the `wldelay_resolve_country_code` filter
* **Emergency recovery URL (optional)** — Generate a secret link that clears the lockout for your own IP, so you can get back in even with no admin, shell, or file access
* **Log retention** — Automatic cleanup of old log entries (configurable retention period)
* **Accessible admin interface** — WCAG 2.1 compliant with keyboard navigation and screen reader support
* **Multilingual** — Translated into 18 languages including French, German, Spanish, Japanese, Chinese, Arabic, and more
* Lightweight and compatible with other security plugins

**Free means free**

Login Delay Shield has no ads, no upsells, no premium tier, and no account or API key requirement. Every admin notice is dismissible, and the plugin never nags you to upgrade — there is nothing to upgrade to.

**You can always get back in**

A security plugin that locks out its own administrator is worse than no security at all. Login Delay Shield is built so an admin can always recover access:

* Whitelisted IPs (including CIDR ranges) bypass every delay and lockout
* The Active Lockouts manager on the settings page lists current lockouts with a one-click Unlock for each, plus an "Unlock Current IP" action
* The optional Emergency Recovery URL — a secret link you save in advance — clears your own IP lockout even when you have no admin, shell, or file access
* WP-CLI recovery commands: `wp wp-login-delay unlock-ip <ip>` and `wp wp-login-delay flush-lockouts`
* Lockouts are always temporary (24 hours maximum) — there are no permanent bans

*This plugin is not a complete security solution — dedicated security plugins offer more comprehensive protection.* However, Login Delay Shield adds an effective layer of defense that works alongside your existing security measures without conflict.

*Note: This plugin was formerly known as "WP Login Delay".*

== Installation ==

1. Upload the `wp-login-delay` folder to the `/wp-content/plugins/` directory
1. Activate the plugin through the 'Plugins' menu in WordPress
1. That's it, Login Delay Shield is installed and working

== Frequently Asked Questions ==

= How does this plugin protect my site? =

When a bot attempts a brute-force attack, it tries thousands of passwords as fast as possible. By adding a delay (even just 1 second) after each failed attempt, the attack becomes impractical. A one-second delay is barely noticeable to legitimate users but makes a huge difference when multiplied across thousands of attempts.

= Where are the plugin settings? =

Go to `Settings` > `Login Delay Shield`

= What are protection profiles? =

Protection profiles are guided presets in the Security Setup Wizard. Applying a profile updates the main delay, progressive delay, lockout, email alert, and authentication endpoint settings, while still leaving every individual control editable.

= What is progressive delay? =

Progressive delay increases the wait time with each consecutive failed attempt from the same IP address. For example, the first failure might delay 1 second, the second failure 2 seconds, and so on. This makes repeated attacks increasingly slow.

= How does IP lockout work? =

After a configurable number of failed attempts (default: 10), login attempts are temporarily blocked. You can choose whether attempts are counted by `IP only` or by `IP + username` (recommended for shared office/mobile IPs). Lockout duration is configurable (default: 60 minutes).

= What are the "attempts remaining" and countdown messages? =

When lockout is enabled, failed logins show how many attempts remain before temporary lockout. If lockout is triggered, the error message includes a countdown (for example, "try again in 2 minutes") so users know when to retry.

= How do I whitelist my own IP? =

Enable the IP whitelist feature and add your IP address (or a range using CIDR notation like `192.168.1.0/24`). Whitelisted IPs bypass all delays and lockouts, ensuring you never lock yourself out.

= What happens if I lock myself out? =

You can always get back in. Lockouts are temporary by design (24 hours maximum — there are no permanent bans), so waiting always works. To recover immediately:

* If another administrator can log in, the Active Lockouts manager on the settings page shows every current lockout with a one-click Unlock, and an "Unlock Current IP" action.
* If you set up the optional Emergency Recovery URL in advance, open that saved link and confirm — it clears your own IP lockout with no admin, shell, or file access needed. See the next question.
* With shell access, use WP-CLI: `wp wp-login-delay unlock-ip <ip>` or `wp wp-login-delay flush-lockouts`.
* With only FTP access, add `define( 'WLDELAY_SAFE_MODE', true );` to `wp-config.php` — this safe mode disables all delays and lockouts until you remove the line (a warning shows in the admin while it is active).
* To avoid lockouts entirely, whitelist your own IP (CIDR ranges supported) — whitelisted IPs bypass all delays and lockouts.

= What is the Emergency Recovery URL? =

It is an optional, off-by-default secret link you generate in advance from the settings page (Settings > Login Delay Shield). Save it somewhere safe and off your site — it is shown once on screen, emailed to your admin address, and offered as a `.txt` download. If you are ever locked out with no admin login, no shell, and no file access, open the link and confirm: it clears the login lockout for your current IP only. It never logs you in (you still sign in normally afterwards) and never disables protection.

Because anyone who holds the link can clear their own lockout, treat it like a password. The plugin stores only a hash in its long-term settings, but the freshly generated URL may exist briefly in transient storage so it can be shown and downloaded once. Opening the link asks for a confirmation click before doing anything, attempts are rate-limited and recorded in the audit log, and the plugin reminds you to regenerate it after 90 days (regenerating invalidates the previous link immediately).

= Is there a premium version? Will I see ads or upsells? =

No. Login Delay Shield is completely free: no ads, no upsells, no premium tier, no account, and no API keys. Every admin notice is dismissible.

= What if my custom login URL stops working? =

Some plugins that move the login page can lock you out behind a 404 with no way back. Login Delay Shield ships an emergency bypass: add `define( 'WLDELAY_DISABLE_CUSTOM_LOGIN', true );` to `wp-config.php` and the standard `wp-login.php` works again immediately — no need to disable the plugin. The custom slug also uses raw path matching, so it keeps working even with stale rewrite rules or plain permalinks.

= I use Cloudflare (or another proxy/CDN) — do I need to configure anything? =

Yes: enable "Trust proxy headers" under Advanced settings. Behind a proxy or CDN, every visitor reaches your server from the proxy's IP address — without this setting, one attacker's failed logins would count against everyone and could lock out all users. With it enabled, the plugin reads the visitor's real IP from `CF-Connecting-IP` (accepted only when the connection actually comes from Cloudflare's published IP ranges, so it cannot be spoofed), `X-Sucuri-ClientIP`, `Client-IP`, `X-Real-IP`, or `X-Forwarded-For`. The settings page shows a warning when it detects a proxy while this setting is off — and the reverse warning if it is on without a proxy in front, since that would allow IP spoofing.

= Should I block XML-RPC? =

If you don't use the WordPress mobile app or remote publishing tools like Windows Live Writer, blocking XML-RPC authentication removes a common attack vector. You can also choose to just apply delays without blocking it entirely.

= Should I protect password reset requests? =

Yes, for most sites. Attackers can abuse password reset forms to probe accounts or create noise during credential attacks. Password reset protection applies the same delay and lockout behavior used for login attempts, logs the source as `password-reset`, and keeps messages generic so the form does not reveal whether a username or email exists.

= How does challenge mode work? =

Challenge mode is off by default. Once an IP (or, with the `IP + username` strategy, an IP and account) reaches the failed sign-in threshold you set, the login form shows one extra verification step, which must be completed before the password is checked, so a correct password is never confirmed to someone who has not passed it. Choose one type:

* **Question / math** — a simple sum. Needs no email and no JavaScript.
* **Email code** — a 6-digit code sent to the account's email address. Up to five codes are sent per IP and per account every 10 minutes, and each code allows five wrong answers.
* **Proof of work** — the browser solves a short computation. It needs JavaScript and HTTPS (browsers only offer the required cryptography on secure pages); on a plain-HTTP site the math question is shown instead.

Sign-ins that cannot show a form — XML-RPC, REST, and application passwords — are refused while a challenge is required. Whitelisted IPs and safe mode bypass challenge mode.

= How does country blocking work? =

Country blocking rejects login authentication from ISO 3166-1 alpha-2 country codes you list (for example RU, CN, KP). It is off by default. The plugin ships **no** GeoIP database and performs no network lookup — it reads a country your server or CDN has already determined:

* Cloudflare's `CF-IPCountry` header, used when "Trust proxy headers" is enabled **and** the connection really comes from a Cloudflare edge IP. Checked first, because behind Cloudflare a server GeoIP module sees the edge server's address rather than the visitor's.
* A server GeoIP module (Apache mod_geoip, MaxMind, nginx GeoIP), which sets `GEOIP_COUNTRY_CODE`. Used without "Trust proxy headers", because only the server can set it. Behind any other reverse proxy, make sure the module looks up the forwarded client address, or it will report the proxy's country.
* A generic `X-Country-Code` proxy header, used when "Trust proxy headers" is enabled.

If none of those is available, country blocking does nothing until a developer supplies the country by hooking the `wldelay_resolve_country_code` filter, which always takes precedence over the built-in detection (built-in detection is only consulted when the filter returns nothing). Blocked-country logins are rejected across wp-login, XML-RPC, and REST application-password authentication. Whitelisted IPs and safe mode always bypass it.

Header-based detection is only as trustworthy as your proxy setup: with "Trust proxy headers" enabled, any visitor able to reach your server directly (bypassing the CDN) could send a country header of their choosing. Restrict direct access to your origin if you rely on it.

= How do email notifications work? =

When enabled, the plugin tracks failed login attempts per IP address. Once the threshold is reached (default: 5 attempts), an email is sent to alert you. The counter resets after one hour of no failed attempts from that IP.

= Where can I see failed login attempts? =

A dashboard widget shows the 10 most recent failed login attempts, including the time, username attempted, IP address, and source. It also includes a lightweight 7-day trends panel with daily totals, top sources, top IPs, and top targeted usernames. The widget is only visible to administrators (`manage_options`). Note: because the log records whatever was typed into the username field, a user who accidentally types their password there will have it shown in the widget and stored in the log — treat the log as sensitive.

= How do I use fail2ban logging? =

Enable fail2ban logging under `Settings` > `Login Delay Shield` > `Login Log`. If the log path is empty, Login Delay Shield writes to `login-delay-shield-fail2ban/login-delay-shield-fail2ban.log` in a plugin-owned temporary directory outside the WordPress uploads tree and adds basic `.htaccess`/`index.html` protections. Custom paths are restricted to the protected default directory by default; use the `wldelay_fail2ban_allowed_log_dirs` filter only for server-protected directories. If a custom path is rejected, logging is disabled instead of silently writing somewhere else. If lockout-event logging is enabled, an attempt that triggers a lockout may produce both a `failed login` line and a `lockout` line, so tune your jail's `maxretry` accordingly. The log is rotated to a single `.log.1` backup once it reaches 5 MB so it cannot grow without bound; adjust or disable this with the `wldelay_fail2ban_max_log_bytes` filter (return `0` to rely on system logrotate instead).

Log lines include an ISO-8601 timestamp, stable prefix, and fields such as:

`2026-05-04T12:00:00+00:00 Login Delay Shield: failed login source=wp-login ip=203.0.113.10 username=admin`

A fail2ban filter can match the IP with the exact canonical failregex:

`failregex = ^\s*\S+ Login Delay Shield: (?:failed login|lockout) source=\S+ ip=<HOST> username=\S+$`

The **Download fail2ban config** button on the settings page generates the exact filter and jail files — prefer it over copying by hand.

= Is the admin interface accessible? =

Yes! Login Delay Shield follows WCAG 2.1 accessibility guidelines. All settings are fully keyboard navigable, screen reader compatible, and include proper ARIA attributes. Collapsible sections can be toggled with Enter or Space keys, tooltips appear on focus (not just hover), and all dynamic changes are announced to assistive technologies.

= Does this plugin work better with an object cache? =

For high-traffic sites or sites experiencing frequent attacks, we recommend using a persistent object cache like Redis or Memcached.

The plugin uses WordPress transients to track failed login attempts and lockouts per IP address. By default, transients are stored in the database. During a distributed brute-force attack (many IPs), this can create additional database queries.

With an object cache installed:

* Transient reads/writes go to memory instead of the database
* Much faster performance under attack conditions
* Reduced database load

Popular object cache plugins: Redis Object Cache, W3 Total Cache, LiteSpeed Cache.

Most managed WordPress hosts (WP Engine, Kinsta, Flywheel) include object caching by default.

= What languages are supported? =

Login Delay Shield is translated into 18 languages:

* English (default)
* Arabic (العربية)
* Chinese Simplified (简体中文)
* Czech (Čeština)
* Dutch (Nederlands)
* French (Français)
* German (Deutsch)
* Indonesian (Bahasa Indonesia)
* Italian (Italiano)
* Japanese (日本語)
* Korean (한국어)
* Polish (Polski)
* Portuguese - Brazil (Português do Brasil)
* Russian (Русский)
* Spanish (Español)
* Swedish (Svenska)
* Thai (ไทย)
* Turkish (Türkçe)
* Vietnamese (Tiếng Việt)

The plugin automatically uses your site's language setting. Want to help translate into another language? Visit [translate.wordpress.org](https://translate.wordpress.org/).

== Screenshots ==

1. Settings page with Security Setup Wizard and delay configuration options.
2. Email notification and IP lockout settings.
3. IP whitelist and XML-RPC protection settings.
4. Dashboard widget showing recent failed login attempts.

== Contribute ==

Found a bug or want to suggest an improvement? Open a thread in the [support forum](https://wordpress.org/support/plugin/wp-login-delay/) on WordPress.org.

Want to help translate the plugin into your language? Visit [translate.wordpress.org](https://translate.wordpress.org/projects/wp-plugins/wp-login-delay/).

== Changelog ==

= 2.7.2 =
* Fix: the settings page no longer scrolls sideways. Tooltip bubbles near the screen edge open toward the other side of their icon, and the card layout fits narrow screens and tablets.
* Fix: on WordPress versions before 5.6, the security score ring now updates when you toggle a feature, not just the number.
* Hardening: settings page output is now escaped at the point where it is printed, and database queries are written directly into prepared statements. This clears every WordPress Plugin Check error; behaviour is unchanged.
* Requires WordPress 5.3 or later. The previous listing (3.5.1) was out of date: the plugin already needed WordPress 4.6 or newer.

= 2.7.1 =
* Tested with WordPress 7.2.
* Fix: the Emergency Recovery URL card header now tells screen readers it is expanded, matching what is shown. Before, it announced the opposite state on every toggle.
* Fix: the security score on the settings page no longer triggers a jQuery Migrate deprecation warning, so it is ready for jQuery 4.

= 2.7.0 =
* New: Challenge mode is now active. After a configurable number of failed sign-ins from an IP, the login form presents a self-hosted challenge — a math question, an emailed one-time code, or an in-browser proof-of-work — that must be solved before credentials are checked, so password validity never leaks. Non-interactive logins (XML-RPC, REST, application passwords) are blocked outright. No third-party CAPTCHA. Developers can register custom challenge providers via the `wldelay_challenge_providers` filter.
* Fix: failed sign-ins on the standard login form now correctly count and apply the configured delay, so IP lockout, email alerts, progressive delay, and challenge mode trigger as intended (previously the counter and delay could be skipped for wp-login attempts).
* Fix: with XML-RPC protection on (delay mode), failed XML-RPC sign-ins now count toward lockout and apply the delay too; previously they were only logged, so an XML-RPC-only brute force never reached the lockout threshold.
* Fix: with the `IP + username` lockout strategy, a failed sign-in is now counted under the same (lowercased) username every check uses, so typing the username with different capitalisation no longer avoids the lockout.
* New: country blocking now works without writing any code. It reads the country your server or CDN already determined — Cloudflare's `CF-IPCountry` (only when "Trust proxy headers" is on and the request really comes from a Cloudflare edge), a server GeoIP module (`GEOIP_COUNTRY_CODE`), or a generic `X-Country-Code` proxy header (when "Trust proxy headers" is on). The settings page now shows which country is detected for your own request, so you can tell at a glance whether detection works on your host. A resolver supplied through the `wldelay_resolve_country_code` filter still takes precedence, and still receives an empty value, so it can never be handed a visitor-supplied header.
* Fix (security): country blocking could be bypassed by a sign-in with valid credentials, because WordPress re-checks the credentials after the block runs and overwrote the rejection. The block is now re-asserted after the username is resolved and before the password is verified, and again after every other authenticator has run, so it also holds for XML-RPC application passwords.
* Fix: a blocked country (and any other plugin block, such as an active lockout) is no longer counted as a failed sign-in on the REST and application-password paths, so blocked requests can no longer drive a legitimate visitor into lockout.
* Fix: HTTP Basic authentication on a normal page (for example an htpasswd-protected staging site) is no longer mistaken for an application-password sign-in, which counted every login-page view as a failed attempt and logged blocked sign-ins twice.
* Fix: the lockout message on the login page no longer shows a frozen "You can try again in 59 seconds" next to the live countdown; once the countdown starts it is the only time shown (without JavaScript the static time remains).
* The Country Blocking and Challenge Mode settings cards now have "Learn more" links to the user guide, like the other cards.

= 2.6.0 =
* New: Emergency Recovery URL — an opt-in secret URL to clear your own IP lockout when locked out with no admin or server access. Stores only a hash of the token, requires a confirm click, is rate-limited, and is fully audited.
* New: Country blocking (optional, off by default) — block login authentication from selected ISO country codes. Ships no GeoIP database; a developer supplies the visitor country via the `wldelay_resolve_country_code` filter. Whitelisted IPs and safe mode bypass it. Also enforced on the REST application-password path.

= 2.5.0 =
Distributed attack detection.

**New Features:**
* Distributed-attack (botnet) detection — alerts when one username is targeted from many IP addresses, the credential-stuffing pattern that per-IP lockouts cannot see. Detection is on by default and never blocks: you get an audit-log entry, a dashboard warning, and (when email alerts are enabled) an email with the targeted username and sample IPs. Threshold and detection window are configurable.
* Downloadable fail2ban configuration — one click generates the filter and jail config matching your current log path and format.
* Settings coherence warnings — the settings page now flags contradictory combinations (empty whitelist, unwritable fail2ban path, alert thresholds that can never fire) without blocking the save.
* "Learn more" documentation links — each settings card links to the matching section of the online user guide. The base URL is filterable (`wldelay_help_base_url`) and can be disabled.

**Improvements:**
* All login-protection entry points now share one failure-processing pipeline, eliminating drift between wp-login, XML-RPC, REST, application-password, and password-reset handling.
* fail2ban log lines are buffered and written once per request instead of one write per attempt — less disk I/O under brute-force load.
* Login-log statistics and CSV export on the settings page are rate-limited per administrator to one expensive query per minute.

**Fixes:**
* Corrected the text domain to match the WordPress.org plugin slug so bundled and community translations load reliably.
* Settings page layout fixes: profile cards no longer overflow their column, the two-column widgets size evenly on desktop, profile checkmarks align with their bullets, and the "Apply selected profile" button now works.

= 2.4.1 =
Packaging fix.

**Maintenance:**
* The wordpress.org package no longer includes development files (test suite, Docker setup, build scripts, composer manifest). These were never loaded or executed by WordPress, but they inflated the download since 2.2.4. Added a `.distignore` so automated deploys ship only runtime files.
* Fixed the packaging validation script omitting `uninstall.php`; the uninstall cleanup routine itself always shipped correctly.

= 2.4.0 =
Lockout-proof recovery and proxy/CDN awareness.

**New Features:**
* Proxy/CDN-aware IP detection — new supported headers behind the "Trust proxy headers" setting: `CF-Connecting-IP` (accepted only when the connection comes from Cloudflare's published IP ranges, so it cannot be spoofed), `X-Sucuri-ClientIP`, and `X-Real-IP`.
* Proxy configuration health check on the settings page — warns when the site appears to be behind a proxy or CDN while header trust is disabled (mass-lockout risk), and when trust is enabled without a proxy in front (spoofing risk).
* `WLDELAY_SAFE_MODE` emergency constant — define it as true in wp-config.php to disable all delays and lockouts while you recover access. A persistent admin warning shows while it is active.
* Custom Login URL self-check — when the feature is enabled or the slug changes, the plugin verifies the new URL responds and automatically disables the feature if it would return a 404, instead of stranding everyone behind a dead login page.
* The new custom login URL is emailed to the site admin as a recovery aid (disable with the `wldelay_send_custom_login_email` filter).

**Security:**
* All proxy header values are now validated as IP addresses; garbage values fall back to the connection IP instead of poisoning lockout keys.

**Improvements:**
* The Custom Login URL settings card now documents the `WLDELAY_DISABLE_CUSTOM_LOGIN` emergency bypass and prompts you to bookmark the new URL before enabling.
* New FAQ entries: self-lockout recovery, Cloudflare/proxy configuration, custom login URL recovery, and ads/premium policy (there are none — and now the readme says so).

= 2.3.4 =
fail2ban logging hardening.

**Improvements:**
* The fail2ban log is now rotated to a single `.log.1` backup once it reaches 5 MB, preventing unbounded growth on installs without external log rotation. Configure or disable via the new `wldelay_fail2ban_max_log_bytes` filter.
* Web-server protection files (`.htaccess`, `index.html`, `index.php`) are now written to every fail2ban log directory, including custom directories added via the `wldelay_fail2ban_allowed_log_dirs` filter.

**Maintenance:**
* Added an uninstall routine that removes plugin options, the failed-login log table, registered transients, and the plugin-owned fail2ban log directory when the plugin is deleted (multisite-aware). Custom fail2ban log paths are left untouched.

= 2.3.3 =
Security Setup Wizard.

**New Features:**
* Added a Security Setup Wizard with Conservative, Balanced, and Aggressive protection profiles. Applying a profile configures delay, progressive delay, lockout, email alerts, and authentication endpoint settings in one step while keeping every individual control editable.

**Bug Fixes:**
* Protection profiles no longer overwrite the log retention period, preventing unintended deletion of existing failed-login logs.
* The current-profile badge now reflects the actual stored configuration and shows "Custom" after manual edits.
* Pressing Enter in a settings field no longer applies a profile over manual edits; the Save Changes button now handles implicit form submission.

**Security:**
* The Aggressive profile counts lockouts by IP rather than IP + username, closing a password-spray gap where a single IP could try multiple usernames without locking out.

= 2.3.2 =
Password reset protection.

**New Features:**
* Added optional password reset protection that applies delay, lockout, whitelist bypass, and telemetry logging to password reset submissions.
* Added password reset attempts as a distinct telemetry source (`password-reset`).
* Added password reset protection to the settings page, feature summary, and Security Health Score.

**Security:**
* Password reset throttling uses isolated counters and lockouts so reset-form abuse cannot lock a user out of normal login.
* Password reset attempts do not trigger failed-login email alerts.

**Improvements:**
* Admin recovery tools now clear password-reset-specific throttling keys.

= 2.3.1 =
Patch release with CI fixes and new telemetry feature.

**New Features:**
* Added "Top target pairs" card to telemetry — ranks the most common IP + username combinations from failed login attempts for faster incident triage.

**Bug Fixes:**
* Fixed unit tests failing in CI due to unmocked `get_option()` calls in fail2ban and sanitization test suites.
* Fixed `wp plugin check` failing in CI because the plugin-check plugin was not activated before use.

= 2.3.0 =
Performance, UX, architecture, and CI improvements.

**New Features:**
* Security Health Score — 0-100 score card on the settings page showing protection posture with "next recommended" guidance.
* "What's New" banner — dismissible notice after plugin upgrade highlighting new features.
* Referral card — "Leave a review" and "Get support" links in the dashboard widget.
* Contextual help links — tooltip system now supports optional "Learn more" URLs linking to documentation.
* Pluggable username normalization — `wldelay_normalize_username` filter hook for LDAP, email-as-login, and SSO backends.
* CI/CD test pipeline — GitHub Actions workflow running PHPUnit and wp plugin check on every push and PR.

**Performance:**
* Whitelist IP validation optimization — exact IPs checked via O(1) hash lookup; CIDR ranges iterated only on miss. Cached per-request.
* Telemetry pagination drift detection — snapshot hash warns when data changes between pages during active attacks.

= 2.2.4 =
Top targeted usernames in login telemetry and hardening.

**New Features:**
* Added "Top usernames" card to the telemetry summary — ranks the most-targeted usernames by failed login attempts with description text for admin context.

**Improvements:**
* Added database index on the `username` column for faster GROUP BY queries at scale.
* Username aggregation excludes NULL, empty, and whitespace-only values using parameterized TRIM filter.
* Expanded PHPDoc return types for `wldelay_get_login_log_summary()` with full nested array structures.
* Updated readme feature list and FAQ to mention top targeted usernames.

= 2.2.3 =
Complete Custom Login URL runtime, Trend Analytics queries, and bug fixes.

**New Features:**
* Custom Login URL runtime — custom slug now fully functional with login, logout, lost password, and password reset all routed through the custom URL.
* Custom Login URL admin UI — settings card with enable/disable toggle, slug input, status badge, and tooltip help.
* Trend Analytics query functions — `wldelay_get_top_ips()`, `wldelay_get_top_usernames()`, and `wldelay_get_daily_attempts()` for dashboard trend data.

**Bug Fixes:**
* Fixed double `wp_unslash()` on login username that could corrupt usernames with literal backslashes.
* Fixed `wp_login_url` filter name (was `wp_login_url`, should be `login_url`) preventing URL rewriting.
* Fixed canonical redirect leaking custom login slug via 302 when `/wp-login.php` is accessed through the front controller.
* Fixed `login_init` blocking internal WordPress paths (e.g. `/wp/wp-login.php`) used for legitimate auth redirects.

**Improvements:**
* Expanded reserved slug list with `wp-json`, `wp-content`, `wp-includes`, `wp-signup`, `wp-activate`, `xmlrpc`, `feed`, `robots`, `sitemap`.
* Replaced production `wldelay_unlock_current_ip_should_exit` filter with `WP_TESTS_DOMAIN` constant check — no longer exposes a testability surface in production.
* Wrapped Custom Login URL section titles in `esc_html__()` for i18n completeness.
* Added Custom Login URL to the protection features summary box.
* Added Playwright end-to-end tests for full Custom Login URL verification.

= 2.2.2 =
Micro-hardening — input sanitization, i18n completeness, and code documentation.

**Improvements:**
* Added `wp_unslash()` before `sanitize_user()` in login username extraction to correctly handle WordPress magic-quote slashes.
* Wrapped email notification subject and body in `__()` for full i18n/l10n support.
* Added detailed inline comments explaining the IPv6 CIDR binary mask bit-shift logic.

= 2.2.1 =
Code housekeeping — JavaScript extraction and admin UI consistency.

**Improvements:**
* Extracted all inline JavaScript from the settings page view into a standalone `admin.js` file, loaded via `wp_enqueue_script()`.
* Used `wp_localize_script()` to pass PHP-side translatable strings to JavaScript (Enabled/Disabled badge labels).
* Standardized `<label>` association across all settings field callbacks.
* Removed unused `data-section` attributes from settings card elements.

= 2.2.0 =
Adds Custom Login URL — the last major unimplemented roadmap feature.

**New Features:**
* Custom Login URL — optionally move the WordPress login page to a configurable slug (e.g., `/my-login`). When enabled, direct access to `wp-login.php` is blocked and all auth flows (login, logout, lost password, password reset) are routed through the custom slug.
* Emergency recovery bypass — define `WLDELAY_DISABLE_CUSTOM_LOGIN` in `wp-config.php` to restore access to `wp-login.php` without disabling the plugin.
* WP-CLI, cron, and REST API contexts are automatically excluded from custom login routing.
* All WordPress URL generation functions (`wp_login_url`, `logout_url`, `lostpassword_url`) and password-reset emails are transparently updated to use the custom slug.

**Improvements:**
* New settings card for Custom Login URL in the admin UI, following existing WCAG 2.1 AA accessibility patterns.
* Custom Login URL feature appears in the protection status summary box.
* Rewrite rules are automatically flushed when the slug or enabled state changes.

= 2.1.6 =
Small release focused on dashboard observability, admin polish, and release metadata improvements.

**New Features:**
* Added a lightweight failed-login trends panel to the dashboard widget with 7-day activity, top sources, and top IPs.

**Improvements:**
* Updated the dashboard widget cache to store both recent attempts and trend snapshots while remaining backward-compatible with the previous cache format.
* Updated the WordPress.org listing metadata, including a more accurate minimum PHP version and refreshed tags.
* Extracted admin inline JavaScript into a dedicated file for easier maintenance.
* Standardized settings checkbox rendering for a more consistent admin UI.
* Added input unslashing before username normalization for safer WordPress-style request handling.

= 2.1.5 =
Patch release focused on safer defaults for migrated/legacy installs.

**Improvements:**
* Hardened REST and application-password protection toggles when related option keys are missing.
* Preserves behavior for sites with explicitly saved toggle values while avoiding unintended strict defaults on legacy option states.

= 2.1.4 =
Adds 2FA health check notice and code quality improvements.

**New Features:**
* 2FA health check notice on the settings page — detects common 2FA plugins (Two-Factor, WP 2FA, miniOrange, Google Authenticator) and reminds administrators to verify coverage.
* Extensible `wldelay_2fa_providers` filter hook for adding custom 2FA provider detection.

**Improvements:**
* CSV export now uses the dedicated request filter reader for consistency and safer parameter handling.
* Renamed 2FA notice CSS class to `wldelay-health-notice` for clearer semantics.
* Removed `1=1` WHERE sentinel from query builder in favour of conditional clause construction.
* Hardened `wldelay_2fa_providers` filter callback with type validation to guard against malformed return values.

= 2.1.3 =
Adds telemetry log filters and hardens the CSV export.

**New Features:**
* Telemetry log filters — filter failed login attempts by source, IP, username, and date range.
* Filtered CSV export — export only the subset of log entries matching the active filters.

**Improvements:**
* CSV export now streams results in batches to prevent memory exhaustion on large log tables.
* Added database index on the `source` column for faster filtered queries.
* Hardened query builder to always use `$wpdb->prepare()` for defense-in-depth.
* Restricted request parameter reading to expected `wldelay_log_*` keys only.

= 2.1.2 =
Feature and bugfix release.

**New Features:**
* CSV export for the failed login log — download attempts as a CSV file directly from the dashboard widget.
* Optional REST API and application-password authentication protection toggles.

**Bug Fixes:**
* Fixed REST protection staying active even when application passwords are unavailable.
* Lockout flush recovery now correctly clears failure counters alongside lockout transients.

**Improvements:**
* Stabilized integration test suite and improved CSV export test reliability.

= 2.1.1 =
Patch release focused on lockout recovery tooling.

**New Features:**
* Added an admin recovery action: **Unlock Current IP** button in settings (nonce + capability protected).
* Added WP-CLI recovery commands:
  * `wp wp-login-delay unlock-ip <ip>`
  * `wp wp-login-delay flush-lockouts`
* Added optional protection toggles for REST API and application-password authentication paths.

**Improvements:**
* Added integration tests covering lockout recovery helpers and unlock URL generation.
* Failed-attempt logs now include dedicated source values for REST (`rest`) and application-password (`application-password`) auth failures.

= 2.1.0 =
Minor release focused on smarter throttling and lockout behavior.

**New Security Feature:**
* Username-aware throttling and lockout strategy — choose between `IP only` and `IP + username` to reduce false positives on shared networks.
* Login feedback messages — show remaining attempts before lockout and a lockout countdown when blocked.

**Improvements:**
* Added lockout strategy control to the admin settings UI.
* Progressive delay now continues tracking failed attempts when enabled, even if email notifications and lockout are disabled.
* Expanded test coverage for strategy sanitization and username-isolated lockout behavior.

= 2.0.0 =
Major release with comprehensive security features and modern admin interface.

**New Security Features:**
* Progressive delay — increases wait time with each consecutive failed attempt from the same IP
* IP lockout — temporarily blocks IP addresses after configurable number of failures
* IP whitelist — bypass all security for trusted IPs with CIDR notation support (e.g., 192.168.1.0/24)
* XML-RPC protection — apply delays to XML-RPC authentication or block it entirely
* Email notifications — alerts when failed login thresholds are reached, with rate limiting to prevent inbox flooding
* Failed login log — database-backed logging with dashboard widget showing recent activity
* Configurable log retention — automatic cleanup of old entries (1-365 days or keep forever)

**Improved Delay System:**
* Delays now only apply to failed logins — successful logins are always instant
* Configurable random delay range — set custom min/max values (1-10 seconds)
* Smart delay — successful logins bypass all delays for seamless user experience

**Admin Interface:**
* Completely redesigned settings page with collapsible sections
* Real-time status badges showing which features are active
* Protection summary box for quick security overview
* WCAG 2.1 Level AA accessible — full keyboard navigation and screen reader support

**Internationalization:**
* Translated into 18 languages: Arabic, Chinese (Simplified), Czech, Dutch, French, German, Indonesian, Italian, Japanese, Korean, Polish, Portuguese (Brazil), Russian, Spanish, Swedish, Thai, Turkish, and Vietnamese

**Performance & Reliability:**
* Batched log cleanup for large tables — prevents database locks
* Improved proxy header handling with proper whitespace trimming
* Options caching for reduced database queries
* Compatible with object caches (Redis, Memcached) for high-traffic sites

**Other Improvements:**
* Renamed from "WP Login Delay" to "Login Delay Shield"
* WordPress 6.9 compatibility
* PHP 8.x compatibility
* Comprehensive test suite

= 1.5 =
* Added support until WordPress  5.7.2
* Remove the word WordPress from the plugin name

= 1.4 =
* Added setting to use a random delay between 1 and 5 seconds

= 1.3.1 =
* Added support until WordPress 4.8.2

= 1.3 =
* Wrong SVN commands to push plugin update to WordPress repository

= 1.2 =
* Fixed the invalid header issue after installation

= 1.1 =
* Updated the readme file for Wordpress 3.8
* Renamed a function of the plugin to avoid conflict with WooCommerce plugin
* Added a setting under "Settings > Login Delay Shield" to set the delay time in seconds (the default value is one second)

= 1.0 =
* First version of the plugin

== Upgrade Notice ==

= 2.7.2 =
Settings page layout fixes and code hardening (output escaping, prepared queries). Now requires WordPress 5.3 or later.

= 2.7.1 =
Tested with WordPress 7.2. Two small admin fixes: an accessibility fix for the Emergency Recovery URL card and a jQuery 4 readiness fix. No behavior change.

= 2.7.0 =
Security fixes: country blocking could be bypassed by a sign-in with valid credentials, and failed sign-ins on the standard login form were not counted toward lockout or delayed. Also adds optional challenge mode and zero-config country detection. Recommended for all users.

= 2.4.0 =
Adds proxy/CDN-aware IP detection (Cloudflare, Sucuri, nginx), a WLDELAY_SAFE_MODE emergency constant, and a Custom Login URL self-check that prevents 404 lockouts. No behavior change unless you enable the features.

= 2.2.0 =
Adds Custom Login URL feature: move the login page to a custom URL and block direct access to `wp-login.php`. Disabled by default — no behavior change on upgrade.

= 2.1.5 =
Hardens default handling for missing REST/application-password option keys on migrated or legacy installs.

= 2.1.4 =
Adds 2FA health check notice on the settings page and extensible provider detection via filter hook.

= 2.1.3 =
Adds telemetry log filters, filtered CSV export, and batched streaming for large exports.

= 2.1.2 =
Adds CSV export for the failed login log, REST API and application-password auth protection, and fixes lockout recovery clearing failure counters.

= 2.1.1 =
Adds emergency lockout recovery tools: admin **Unlock Current IP** action and WP-CLI commands to unlock a specific IP or flush all lockouts.

= 2.1.0 =
Adds username-aware throttling/lockout (`IP + username`), login feedback messages (remaining attempts + lockout countdown), and improves failed-attempt tracking for progressive delay mode.

= 2.0.0 =
Major update with progressive delays, IP lockout, whitelist, XML-RPC protection, email alerts, failed login logging, and 18 language translations. Fully accessible admin interface.

= 1.3.1 =
Code is still the same, only the supported version of WordPress has been updated in the documentation.
