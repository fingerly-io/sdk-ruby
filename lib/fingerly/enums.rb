# frozen_string_literal: true

# Named constants for the closed string sets the API sends.
#
# Every constant is the frozen wire string itself, so it compares equal to the
# field it names (+event.suspect_level == Fingerly::SuspectLevel::HIGH+) and
# the fields stay plain strings. A value the server adds after this SDK was
# released still arrives unchanged; it is only missing from +ALL+.
#
# Each module's +ALL+ is a frozen array of its values, in the order listed.
module Fingerly
  # Signal and signal group identifiers.
  #
  # A fired signal names its detector, such as +vpn_public+, in
  # {EventFiredSignal#signal}; the keys of {EventSignals} are groups, such as
  # +vpn+. Many groups share their detector's name (such as +device_farm+), so
  # each identifier is here once.
  #
  # Inside +module Fingerly+, this constant shadows Ruby's own +::Signal+.
  module Signal
    # Detectors every platform can produce.
    HIGH_ACTIVITY = "high_activity"
    TAMPERING = "tampering"
    DEVICE_FARM = "device_farm"
    DEVELOPER_TOOLS = "developer_tools"
    GEO_MISMATCH = "geo_mismatch"
    DEVICE_INCONSISTENT = "device_inconsistent"

    # Detectors derived from the address a submission arrived from.
    TOR = "tor"
    PROXY = "proxy"
    RESIDENTIAL_PROXY = "residential_proxy"
    RESIDENTIAL_PROXY_LOW_CONFIDENCE = "residential_proxy_low_confidence"
    RESIDENTIAL_PROXY_MEDIUM_CONFIDENCE = "residential_proxy_medium_confidence"
    RESIDENTIAL_PROXY_HIGH_CONFIDENCE = "residential_proxy_high_confidence"
    VPN_PUBLIC = "vpn_public"
    VPN_RELAY = "vpn_relay"
    VPN_MOBILE = "vpn_mobile"
    VPN_OS_MISMATCH = "vpn_os_mismatch"
    VPN_LOW_CONFIDENCE = "vpn_low_confidence"
    VPN_MEDIUM_CONFIDENCE = "vpn_medium_confidence"
    VPN_HIGH_CONFIDENCE = "vpn_high_confidence"
    IP_BLOCKLIST_EMAIL_SPAM = "ip_blocklist_email_spam"
    IP_BLOCKLIST_ATTACK_SOURCE = "ip_blocklist_attack_source"
    IP_ABUSER = "ip_abuser"
    DATACENTER_IP = "datacenter_ip"
    BOGON_IP = "bogon_ip"
    ANYCAST_IP = "anycast_ip"

    # Detectors only a browser can produce.
    INCOGNITO = "incognito"
    PRIVATE_RECURRENCE = "private_recurrence"
    BAD_BOT = "bad_bot"
    AI_SPOOFED = "ai_spoofed"
    AUTOMATION = "automation"
    FETCH_METADATA_MISSING = "fetch_metadata_missing"
    WEB_TICKET_MISSING = "web_ticket_missing"
    WEB_TICKET_INVALID = "web_ticket_invalid"
    ANTIDETECT_BROWSER = "antidetect_browser"
    VIRTUAL_MACHINE = "virtual_machine"
    FINGERPRINT_SUPPRESSED = "fingerprint_suppressed"
    IDENTITY_OBFUSCATED = "identity_obfuscated"
    PRIVACY_SETTINGS = "privacy_settings"
    EMBEDDED_WEB_VIEW = "embedded_web_view"
    REMOTE_CONTROL = "remote_control"

    # Detectors only a native application can produce.
    EMULATOR = "emulator"
    ROOT_APPS = "root_apps"
    BOOTLOADER_UNLOCKED = "bootloader_unlocked"
    APP_CLONER = "app_cloner"
    JAILBREAK = "jailbreak"
    SIMULATOR = "simulator"
    INSTRUMENTATION = "instrumentation"
    MITM_ATTACK = "mitm_attack"
    ACTIVE_CALL = "active_call"
    ATTESTATION_MISSING = "attestation_missing"
    ATTESTATION_DOWNGRADE = "attestation_downgrade"
    REPEATED_REINSTALL = "repeated_reinstall"
    DEVICE_ACTIVITY_HIGH = "device_activity_high"
    DEVICE_ACTIVITY_VERY_HIGH = "device_activity_very_high"
    PLAY_DEVICE_INTEGRITY_FAILED = "play_device_integrity_failed"
    PLAY_APP_UNRECOGNIZED = "play_app_unrecognized"
    ATTESTATION_FAILED = "attestation_failed"
    REPORT_INCOMPLETE = "report_incomplete"
    PROBE_ERRORS = "probe_errors"
    CUSTOM_ROOT_CA = "custom_root_ca"
    SECONDARY_USER_PROFILE = "secondary_user_profile"
    PRIVATE_PROFILE = "private_profile"

    # Signal groups whose name is not also a detector's.
    DATACENTER_PROXY = "datacenter_proxy"
    VPN = "vpn"
    IP_BLOCKLIST = "ip_blocklist"
    IP_REPUTATION = "ip_reputation"
    NETWORK_ANOMALY = "network_anomaly"
    LOCATION_SPOOFING = "location_spoofing"
    IOS_SIMULATOR = "ios_simulator"
    ANDROID_EMULATOR = "android_emulator"
    JAILBROKEN_DEVICE = "jailbroken_device"
    ROOTED_DEVICE = "rooted_device"
    CLONED_APP = "cloned_app"
    INSTRUMENTATION_DETECTED = "instrumentation_detected"
    BROWSER_TAMPERING = "browser_tampering"
    BOT = "bot"
    INCOGNITO_MODE = "incognito_mode"

    ALL = [
      HIGH_ACTIVITY, TAMPERING, DEVICE_FARM, DEVELOPER_TOOLS, GEO_MISMATCH, DEVICE_INCONSISTENT,
      TOR, PROXY, RESIDENTIAL_PROXY, RESIDENTIAL_PROXY_LOW_CONFIDENCE,
      RESIDENTIAL_PROXY_MEDIUM_CONFIDENCE, RESIDENTIAL_PROXY_HIGH_CONFIDENCE, VPN_PUBLIC,
      VPN_RELAY, VPN_MOBILE, VPN_OS_MISMATCH, VPN_LOW_CONFIDENCE, VPN_MEDIUM_CONFIDENCE,
      VPN_HIGH_CONFIDENCE, IP_BLOCKLIST_EMAIL_SPAM, IP_BLOCKLIST_ATTACK_SOURCE, IP_ABUSER,
      DATACENTER_IP, BOGON_IP, ANYCAST_IP, INCOGNITO, PRIVATE_RECURRENCE, BAD_BOT, AI_SPOOFED,
      AUTOMATION, FETCH_METADATA_MISSING, WEB_TICKET_MISSING, WEB_TICKET_INVALID,
      ANTIDETECT_BROWSER, VIRTUAL_MACHINE, FINGERPRINT_SUPPRESSED, IDENTITY_OBFUSCATED,
      PRIVACY_SETTINGS, EMBEDDED_WEB_VIEW, REMOTE_CONTROL, EMULATOR, ROOT_APPS,
      BOOTLOADER_UNLOCKED, APP_CLONER, JAILBREAK, SIMULATOR, INSTRUMENTATION, MITM_ATTACK,
      ACTIVE_CALL,
      ATTESTATION_MISSING, ATTESTATION_DOWNGRADE, REPEATED_REINSTALL, DEVICE_ACTIVITY_HIGH,
      DEVICE_ACTIVITY_VERY_HIGH, PLAY_DEVICE_INTEGRITY_FAILED, PLAY_APP_UNRECOGNIZED,
      ATTESTATION_FAILED, REPORT_INCOMPLETE, PROBE_ERRORS, CUSTOM_ROOT_CA, SECONDARY_USER_PROFILE,
      PRIVATE_PROFILE, DATACENTER_PROXY, VPN, IP_BLOCKLIST, IP_REPUTATION, NETWORK_ANOMALY,
      LOCATION_SPOOFING, IOS_SIMULATOR, ANDROID_EMULATOR, JAILBROKEN_DEVICE, ROOTED_DEVICE,
      CLONED_APP, INSTRUMENTATION_DETECTED, BROWSER_TAMPERING, BOT, INCOGNITO_MODE
    ].freeze
  end

  # An event's score, banded: {EventRisk#level}.
  module SuspectLevel
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    ALL = [LOW, MEDIUM, HIGH].freeze
  end

  # How sure a detection is: {EventFiredSignal#confidence} and
  # {EventSignalGroup#confidence}.
  module Confidence
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    ALL = [LOW, MEDIUM, HIGH].freeze
  end

  # What one signal group answered on an event: {EventSignalGroup#result}.
  # +NOT_FOUND+
  # means checked and not found; it does not mean proven absent.
  module CheckResult
    FOUND = "found"
    NOT_FOUND = "not_found"
    NOT_CHECKED = "not_checked"

    ALL = [FOUND, NOT_FOUND, NOT_CHECKED].freeze
  end

  # Why a group was not checked on an event: {EventSignalGroup#reason}, set
  # only when the result is {CheckResult::NOT_CHECKED}. The API can add reasons, so keep an
  # +else+ branch.
  module CheckReason
    # The check needs the visitor's request history, and none could be read.
    NO_HISTORY = "no_history"
    # The check needs the project's learned baseline, which is not active yet.
    LEARNING = "learning"
    # What the check needs is not in this event's report.
    NOT_IN_REPORT = "not_in_report"
    # Fingerly does not run the check on this platform yet.
    NOT_SUPPORTED = "not_supported"

    ALL = [NO_HISTORY, LEARNING, NOT_IN_REPORT, NOT_SUPPORTED].freeze
  end

  # The server's verdict on a native event's hardware evidence: the archived
  # document's +attestation.state+.
  module AttestationState
    ATTESTED = "attested"
    NOT_ATTESTED = "not_attested"
    FAILED = "failed"

    ALL = [ATTESTED, NOT_ATTESTED, FAILED].freeze
  end

  # The detail behind {AttestationState}: the archived document's
  # +attestation.status+.
  module AttestationStatus
    VERIFIED = "verified"
    INDETERMINATE = "indeterminate"
    INVALID = "invalid"
    ABSENT = "absent"
    UNCONFIGURED = "unconfigured"

    ALL = [VERIFIED, INDETERMINATE, INVALID, ABSENT, UNCONFIGURED].freeze
  end

  # Why a native app sent no attestation: the archived document's
  # +attestation.attest_skipped+. Diagnostic only; it never lowers the score.
  module AttestSkippedReason
    # The challenge offered no attestation: on iOS the SDK key has no Apple app
    # ID for App Attest, on Android the app's transport returned no challenge
    # offer.
    NOT_OFFERED = "not_offered"
    # The device cannot make an attested key: App Attest is not supported on
    # the iOS device, or Android is older than 7.0 (API 24).
    UNSUPPORTED = "unsupported"
    # No usable challenge ticket: the challenge request failed, or on Android
    # the ticket it returned was malformed.
    CHALLENGE_UNAVAILABLE = "challenge_unavailable"
    # The platform key store failed to create, attest or sign with the key, or
    # on Android the stored key record could not be read.
    KEY_ERROR = "key_error"
    # Attestation did not finish in time: a key store call ran past its budget,
    # or another identification held the attestation step too long.
    TIMEOUT = "timeout"
    # The server rejected a new key from this install (on iOS, also when it
    # asked for a replacement), and the SDK is waiting out a backoff before it
    # registers another.
    BACKOFF = "backoff"
    # The report has no usable install ID, or on iOS the stored key record could
    # not be read or saved.
    INSTALL_UNAVAILABLE = "install_unavailable"

    ALL = [
      NOT_OFFERED, UNSUPPORTED, CHALLENGE_UNAVAILABLE, KEY_ERROR, TIMEOUT, BACKOFF,
      INSTALL_UNAVAILABLE
    ].freeze
  end

  # Why +fingerly.events.verify+ refused an event: {EventVerification#reason}.
  # +OK+ is the +""+ of an event that passed; the failures follow in the order
  # the checks run.
  module VerifyReason
    OK = ""
    NOT_FOUND = "not_found"
    TOO_OLD = "too_old"
    TAG_MISMATCH = "tag_mismatch"
    UNIDENTIFIABLE = "unidentifiable"
    UNSCORED = "unscored"
    ALREADY_CONSUMED = "already_consumed"

    ALL = [OK, NOT_FOUND, TOO_OLD, TAG_MISMATCH, UNIDENTIFIABLE, UNSCORED, ALREADY_CONSUMED].freeze
  end

  # A webhook delivery's {WebhookEvent#type}. +WEBHOOK_TEST+ is sent to one
  # endpoint on request and cannot be subscribed to.
  module WebhookEventType
    IDENTIFICATION_COMPLETED = "identification.completed"
    IDENTIFICATION_REFUSED = "identification.refused"
    VISITOR_SUSPECT = "visitor.suspect"
    BILLING_STATUS_CHANGED = "billing.status_changed"
    USAGE_DAILY_SETTLED = "usage.daily_settled"
    WEBHOOK_TEST = "webhook.test"

    ALL = [
      IDENTIFICATION_COMPLETED, IDENTIFICATION_REFUSED, VISITOR_SUSPECT, BILLING_STATUS_CHANGED,
      USAGE_DAILY_SETTLED, WEBHOOK_TEST
    ].freeze
  end

  # A webhook delivery's {WebhookEvent#environment}.
  module WebhookEnvironment
    LIVE = "live"
    TEST = "test"

    ALL = [LIVE, TEST].freeze
  end

  # An event's +state+: enriched, or unavailable when the network lookup
  # could not run. +PENDING+ is accepted and not yet written; an event read
  # answers it as a pending error rather than as an event.
  module EventState
    PENDING = "pending"
    ENRICHED = "enriched"
    UNAVAILABLE = "unavailable"

    ALL = [PENDING, ENRICHED, UNAVAILABLE].freeze
  end

  # Why an event is {EventState::UNAVAILABLE}: {EventObject#state_reason}, nil
  # when the event is enriched. The API can add reasons, so keep an +else+
  # branch.
  module StateReason
    # No IP database is configured.
    NO_IP_DATABASE = "no-ip-database"
    # The client's address could not be used for a lookup.
    CLIENT_ADDRESS_UNUSABLE = "client-address-unusable"
    # The IP database was not loaded yet.
    IP_DATABASE_NOT_LOADED = "ip-database-not-loaded"
    # The address's record in the IP database could not be read.
    IP_DATABASE_RECORD_UNREADABLE = "ip-database-record-unreadable"
    # No lookup is configured for this deployment.
    NO_ENRICHER_CONFIGURED = "no-enricher-configured"
    # Any other reason.
    UNKNOWN = "unknown"

    ALL = [
      NO_IP_DATABASE, CLIENT_ADDRESS_UNUSABLE, IP_DATABASE_NOT_LOADED,
      IP_DATABASE_RECORD_UNREADABLE, NO_ENRICHER_CONFIGURED, UNKNOWN
    ].freeze
  end

  # The environment an event was recorded in: {EventObject#environment}.
  module Environment
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"

    ALL = [PRODUCTION, STAGING, DEVELOPMENT].freeze
  end

  # The scoring profile an event was scored under: {EventDevice#platform}.
  # {EventSdk#platform} is what the SDK called itself and is not limited to these.
  module Platform
    WEB = "web"
    ANDROID = "android"
    IOS = "ios"

    ALL = [WEB, ANDROID, IOS].freeze
  end

  # The kind of anonymizing network an event's address belongs to:
  # {EventNetwork#anonymity}. +NONE+ is an ordinary address; the field is nil
  # when the address could not be classified.
  module Anonymity
    TOR = "tor"
    RELAY = "relay"
    VPN = "vpn"
    PROXY = "proxy"
    HOSTING = "hosting"
    NONE = "none"

    ALL = [TOR, RELAY, VPN, PROXY, HOSTING, NONE].freeze
  end

  # What the fingerprint was taken on: {EventDevice#kind}.
  module DeviceKind
    DESKTOP = "desktop"
    MOBILE = "mobile"
    TABLET = "tablet"
    SERVER = "server"

    ALL = [DESKTOP, MOBILE, TABLET, SERVER].freeze
  end

  # What is behind a submission: {EventVisitor#kind} and
  # {AgentSighting#visitor_kind}.
  module VisitorKind
    HUMAN = "human"
    AI_BOT = "ai_bot"
    AUTOMATION = "automation"
    SEARCH_CRAWLER = "search_crawler"
    # Only in an agent sightings answer: a request the server could not use;
    # ttl 0, never remembered.
    UNKNOWN = "unknown"

    ALL = [HUMAN, AI_BOT, AUTOMATION, SEARCH_CRAWLER, UNKNOWN].freeze
  end

  # What an AI agent's operator says its traffic is for: {AiAgent}'s
  # +purpose+. The API can add values, so keep an +else+ branch.
  module AiPurpose
    # Collecting content to train models.
    TRAINING = "training"
    # Indexing for an AI answer or search product.
    SEARCH = "search"
    # Reading a page a person asked an assistant to read.
    USER_FETCH = "user_fetch"
    # Driving a browser on a person's behalf.
    AGENT = "agent"

    ALL = [TRAINING, SEARCH, USER_FETCH, AGENT].freeze
  end

  # The AI agents the API names: {AiAgent}'s +id+ and +events.list(ai_agent:)+.
  # An identifier never changes once published, even when the agent is
  # renamed; {AiAgent#name} is the display text. It names a claim, so a
  # decision to let one agent in also checks
  # +verification.result == AiVerificationResult::PASS+. The API can add
  # values, so keep an +else+ branch.
  module AiAgentId
    # OpenAI's GPTBot.
    GPTBOT = "gptbot"
    # OpenAI's OAI-SearchBot.
    OAI_SEARCHBOT = "oai-searchbot"
    # OpenAI's ChatGPT-User.
    CHATGPT_USER = "chatgpt-user"
    # OpenAI's ChatGPT agent.
    CHATGPT_AGENT = "chatgpt-agent"
    # Anthropic's Claude-Agent.
    CLAUDE_AGENT = "claude-agent"
    # Anthropic's Claude-User.
    CLAUDE_USER = "claude-user"
    # Anthropic's Claude-SearchBot.
    CLAUDE_SEARCHBOT = "claude-searchbot"
    # Anthropic's ClaudeBot.
    CLAUDEBOT = "claudebot"
    # Anthropic's Claude-Web.
    CLAUDE_WEB = "claude-web"
    # Anthropic's Anthropic-AI.
    ANTHROPIC_AI = "anthropic-ai"
    # Google's Google-Agent.
    GOOGLE_AGENT = "google-agent"
    # Google's Google-NotebookLM.
    GOOGLE_NOTEBOOKLM = "google-notebooklm"
    # Google's Gemini-Deep-Research.
    GEMINI_DEEP_RESEARCH = "gemini-deep-research"
    # Google's Google-CloudVertexBot.
    GOOGLE_CLOUDVERTEXBOT = "google-cloudvertexbot"
    # Perplexity's Perplexity-User.
    PERPLEXITY_USER = "perplexity-user"
    # Perplexity's PerplexityBot.
    PERPLEXITYBOT = "perplexitybot"
    # Meta's Meta-ExternalFetcher.
    META_EXTERNALFETCHER = "meta-externalfetcher"
    # Meta's Meta-ExternalAgent.
    META_EXTERNALAGENT = "meta-externalagent"
    # Meta's Meta-WebIndexer.
    META_WEBINDEXER = "meta-webindexer"
    # Amazon's Amzn-User.
    AMZN_USER = "amzn-user"
    # Amazon's Amzn-SearchBot.
    AMZN_SEARCHBOT = "amzn-searchbot"
    # Amazon's Amazonbot.
    AMAZONBOT = "amazonbot"
    # Mistral AI's MistralAI-User.
    MISTRALAI_USER = "mistralai-user"
    # DuckDuckGo's DuckAssistBot.
    DUCKASSISTBOT = "duckassistbot"
    # ByteDance's Bytespider.
    BYTESPIDER = "bytespider"
    # Common Crawl's CCBot.
    CCBOT = "ccbot"
    # You.com's YouBot.
    YOUBOT = "youbot"
    # Diffbot.
    DIFFBOT = "diffbot"
    # Cohere's Cohere-AI.
    COHERE_AI = "cohere-ai"
    # Timpi's Timpibot.
    TIMPIBOT = "timpibot"
    # Webz.io's Omgili.
    OMGILI = "omgili"
    # ImageSift's ImagesiftBot.
    IMAGESIFTBOT = "imagesiftbot"
    # Allen Institute for AI's AI2Bot.
    AI2BOT = "ai2bot"
    # Browserbase, the hosted browser platform.
    BROWSERBASE = "browserbase"
    # Anchor Browser, the hosted browser platform.
    ANCHOR_BROWSER = "anchor-browser"

    ALL = [
      GPTBOT, OAI_SEARCHBOT, CHATGPT_USER, CHATGPT_AGENT, CLAUDE_AGENT,
      CLAUDE_USER, CLAUDE_SEARCHBOT, CLAUDEBOT, CLAUDE_WEB, ANTHROPIC_AI,
      GOOGLE_AGENT, GOOGLE_NOTEBOOKLM, GEMINI_DEEP_RESEARCH,
      GOOGLE_CLOUDVERTEXBOT, PERPLEXITY_USER, PERPLEXITYBOT,
      META_EXTERNALFETCHER, META_EXTERNALAGENT, META_WEBINDEXER, AMZN_USER,
      AMZN_SEARCHBOT, AMAZONBOT, MISTRALAI_USER, DUCKASSISTBOT, BYTESPIDER,
      CCBOT, YOUBOT, DIFFBOT, COHERE_AI, TIMPIBOT, OMGILI, IMAGESIFTBOT,
      AI2BOT, BROWSERBASE, ANCHOR_BROWSER
    ].freeze
  end

  # The companies that operate AI agents: {AiAgent}'s +provider+ and
  # +events.list(ai_provider:)+. {AiAgent#provider_name} is the display text.
  # The API can add values, so keep an +else+ branch.
  module AiProvider
    # OpenAI.
    OPENAI = "openai"
    # Anthropic.
    ANTHROPIC = "anthropic"
    # Google.
    GOOGLE = "google"
    # Perplexity.
    PERPLEXITY = "perplexity"
    # Meta.
    META = "meta"
    # Amazon.
    AMAZON = "amazon"
    # Mistral AI.
    MISTRAL_AI = "mistral-ai"
    # DuckDuckGo.
    DUCKDUCKGO = "duckduckgo"
    # ByteDance.
    BYTEDANCE = "bytedance"
    # Common Crawl.
    COMMON_CRAWL = "common-crawl"
    # You.com.
    YOU_COM = "you-com"
    # Diffbot.
    DIFFBOT = "diffbot"
    # Cohere.
    COHERE = "cohere"
    # Timpi.
    TIMPI = "timpi"
    # Webz.io.
    WEBZ_IO = "webz-io"
    # ImageSift.
    IMAGESIFT = "imagesift"
    # Allen Institute for AI.
    ALLEN_INSTITUTE_FOR_AI = "allen-institute-for-ai"
    # Browserbase.
    BROWSERBASE = "browserbase"
    # Anchor Browser.
    ANCHOR_BROWSER = "anchor-browser"

    ALL = [
      OPENAI, ANTHROPIC, GOOGLE, PERPLEXITY, META, AMAZON, MISTRAL_AI,
      DUCKDUCKGO, BYTEDANCE, COMMON_CRAWL, YOU_COM, DIFFBOT, COHERE, TIMPI,
      WEBZ_IO, IMAGESIFT, ALLEN_INSTITUTE_FOR_AI, BROWSERBASE, ANCHOR_BROWSER
    ].freeze
  end

  # Where an AI agent runs: {AiAgent}'s +runtime+. The API can add values, so
  # keep an +else+ branch.
  module AiRuntime
    # The operator's own infrastructure.
    PROVIDER_CLOUD = "provider_cloud"
    # A third party's cloud browser.
    HOSTED_BROWSER = "hosted_browser"
    # A person's own browser.
    USER_DEVICE = "user_device"

    ALL = [PROVIDER_CLOUD, HOSTED_BROWSER, USER_DEVICE].freeze
  end

  # Which check confirmed an AI agent's claimed identity: {AiVerification}'s
  # +method+. The API can add values, so keep an +else+ branch.
  module AiVerificationMethod
    # Confirmed by the +signature+ check.
    SIGNATURE = "signature"
    # Confirmed by the +ip_list+ check.
    IP_LIST = "ip_list"
    # Confirmed by the +reverse_dns+ check.
    REVERSE_DNS = "reverse_dns"
    # Not confirmed.
    NONE = "none"

    ALL = [SIGNATURE, IP_LIST, REVERSE_DNS, NONE].freeze
  end

  # Whether an AI agent's claimed identity was confirmed: {AiVerification}'s
  # +result+. The API can add values, so keep an +else+ branch.
  module AiVerificationResult
    # Confirmed to come from the operator it names.
    PASS = "pass"
    # The name is borrowed: the request did not come from that operator.
    FAIL = "fail"
    # It could not be confirmed; the name is only the client's claim.
    NOT_ATTEMPTED = "not_attempted"

    ALL = [PASS, FAIL, NOT_ATTEMPTED].freeze
  end

  # The browsers {EventDeviceAgent#name} can name. That field also names apps,
  # crawlers, AI agents and tools, so it is not a closed set: compare with
  # these and let any other value through.
  module Browser
    # Brave.
    BRAVE = "Brave"
    # Chrome, and a browser that names itself nowhere, such as Vivaldi by default.
    CHROME = "Chrome"
    # DuckDuckGo.
    DUCKDUCKGO = "DuckDuckGo"
    # Edge.
    EDGE = "Edge"
    # Firefox, and Tor Browser on Android, which presents itself as Firefox.
    FIREFOX = "Firefox"
    # Opera.
    OPERA = "Opera"
    # Safari.
    SAFARI = "Safari"
    # Samsung Internet.
    SAMSUNG_INTERNET = "Samsung Internet"
    # Tor Browser. Its version is that of the Firefox it is built on.
    TOR_BROWSER = "Tor Browser"

    # Vivaldi, when its user lets it name itself.
    VIVALDI = "Vivaldi"
    # Yandex Browser.
    YANDEX_BROWSER = "Yandex Browser"

    ALL = [
      BRAVE, CHROME, DUCKDUCKGO, EDGE, FIREFOX, OPERA, SAFARI, SAMSUNG_INTERNET, TOR_BROWSER,
      VIVALDI, YANDEX_BROWSER
    ].freeze
  end

  # The operating systems {EventDevice#os} can name, without a release.
  module OperatingSystem
    # Android.
    ANDROID = "Android"
    # ChromeOS.
    CHROMEOS = "ChromeOS"
    # iOS and iPadOS.
    IOS = "iOS"
    # Linux.
    LINUX = "Linux"
    # macOS. An iPad asking for desktop sites also says macOS.
    MACOS = "macOS"
    # Windows.
    WINDOWS = "Windows"

    ALL = [ANDROID, CHROMEOS, IOS, LINUX, MACOS, WINDOWS].freeze
  end

  # The SDKs {EventSdk#platform} can name. It is finer than the scoring
  # profile in {EventDevice#platform}: a Flutter app on iOS is scored as iOS.
  module SdkPlatform
    # The browser SDK, and the framework packages built on it.
    WEB = "web"
    # The iOS SDK.
    IOS = "ios"
    # The Android SDK.
    ANDROID = "android"
    # React Native on iOS.
    REACT_NATIVE_IOS = "react-native-ios"
    # React Native on Android.
    REACT_NATIVE_ANDROID = "react-native-android"
    # Flutter on iOS.
    FLUTTER_IOS = "flutter-ios"
    # Flutter on Android.
    FLUTTER_ANDROID = "flutter-android"
    # Lynx on iOS.
    LYNX_IOS = "lynx-ios"
    # Lynx on Android.
    LYNX_ANDROID = "lynx-android"

    ALL = [
      WEB, IOS, ANDROID, REACT_NATIVE_IOS, REACT_NATIVE_ANDROID, FLUTTER_IOS, FLUTTER_ANDROID,
      LYNX_IOS, LYNX_ANDROID
    ].freeze
  end

  # Which risk profile scored an event: the +source+ of an archived document's
  # +risk+.
  module RiskSource
    # The SDK key's own profile.
    KEY = "key"
    # The organization's profile.
    ORGANIZATION = "organization"
    # The weights the platform ships with.
    DEFAULT = "default"

    ALL = [KEY, ORGANIZATION, DEFAULT].freeze
  end

  # Why identify requests were refused: the +reason+ of an
  # +identification.refused+ webhook.
  module RefusalReason
    # The key has expired.
    EXPIRED_KEY = "expired_key"
    # The key was revoked.
    REVOKED_KEY = "revoked_key"
    # The site is not among the key's allowed origins.
    ORIGIN_NOT_ALLOWED = "origin_not_allowed"
    # A secret key was sent from a mobile app.
    SECRET_KEY_IN_APP = "secret_key_in_app"
    # The production key names no app for the platform.
    APP_NOT_CONFIGURED = "app_not_configured"
    # The app is not among the key's allowed apps.
    APP_NOT_ALLOWED = "app_not_allowed"
    # The organization is suspended or closed.
    ORGANIZATION_SUSPENDED = "organization_suspended"
    # Billing is blocked.
    BILLING_BLOCKED = "billing_blocked"
    # The organization is out of credit.
    NO_CREDIT = "no_credit"
    # A rate limit was exceeded; +scope+ says which.
    RATE_LIMITED = "rate_limited"

    ALL = [
      EXPIRED_KEY, REVOKED_KEY, ORIGIN_NOT_ALLOWED, SECRET_KEY_IN_APP, APP_NOT_CONFIGURED,
      APP_NOT_ALLOWED, ORGANIZATION_SUSPENDED, BILLING_BLOCKED, NO_CREDIT, RATE_LIMITED
    ].freeze
  end

  # Which limit refused a request: {APIError}'s +rate_limit_scope+, and the
  # +scope+ of an +identification.refused+ webhook for +rate_limited+.
  module RateLimitScope
    # The key's own limit.
    KEY = "key"
    # The organization's limit.
    ORGANIZATION = "organization"
    # The organization's limit on staging and development traffic together.
    ORGANIZATION_NONPRODUCTION = "organization_nonproduction"
    # The share of the organization's limit that is kept for production.
    ORGANIZATION_RESERVE = "organization_reserve"
    # The project's share of the organization's limit.
    PROJECT_SHARE = "project_share"
    # One visitor address sending too fast with a public key.
    ADDRESS = "address"
    # The organization's daily allowance, renewed at the next UTC day. Only
    # agent sightings have one.
    DAILY = "daily"

    ALL = [
      KEY, ORGANIZATION, ORGANIZATION_NONPRODUCTION, ORGANIZATION_RESERVE, PROJECT_SHARE,
      ADDRESS, DAILY
    ].freeze
  end

  # An organization's billing status: +previous_status+ and +current_status+
  # of a +billing.status_changed+ webhook.
  module BillingStatus
    # No payment method on file. Traffic is paid from credit.
    FREE = "free"
    # A payment method is on file.
    ACTIVE = "active"
    # A payment failed. Traffic is still accepted.
    PAST_DUE = "past_due"
    # Identify requests are refused.
    BLOCKED = "blocked"

    ALL = [FREE, ACTIVE, PAST_DUE, BLOCKED].freeze
  end
end
