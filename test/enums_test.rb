# frozen_string_literal: true

require "test_helper"

# The named constants are the server's own wire strings. Each expected list
# below is copied from the server's definitions, so a typo, a dropped value
# or an invented one fails here rather than in a customer's comparison.
class EnumsTest < Minitest::Test
  EXPECTED = {
    Fingerly::Signal => %w[
      high_activity tampering device_farm developer_tools geo_mismatch device_inconsistent
      tor proxy residential_proxy residential_proxy_low_confidence
      residential_proxy_medium_confidence residential_proxy_high_confidence
      vpn_public vpn_relay vpn_mobile vpn_os_mismatch
      vpn_low_confidence vpn_medium_confidence vpn_high_confidence
      ip_blocklist_email_spam ip_blocklist_attack_source ip_abuser datacenter_ip bogon_ip
      anycast_ip
      incognito private_recurrence bad_bot ai_spoofed automation fetch_metadata_missing
      web_ticket_missing
      web_ticket_invalid antidetect_browser virtual_machine fingerprint_suppressed
      identity_obfuscated privacy_settings embedded_web_view remote_control
      emulator root_apps bootloader_unlocked app_cloner jailbreak simulator instrumentation
      mitm_attack active_call
      attestation_missing attestation_downgrade repeated_reinstall device_activity_high
      device_activity_very_high play_device_integrity_failed play_app_unrecognized
      attestation_failed report_incomplete probe_errors custom_root_ca secondary_user_profile
      private_profile
      datacenter_proxy vpn ip_blocklist ip_reputation network_anomaly location_spoofing
      ios_simulator android_emulator jailbroken_device rooted_device cloned_app
      instrumentation_detected browser_tampering bot incognito_mode
    ],
    Fingerly::SuspectLevel => %w[low medium high],
    Fingerly::Confidence => %w[low medium high],
    Fingerly::CheckResult => %w[found not_found not_checked],
    Fingerly::CheckReason => %w[no_history learning not_in_report not_supported],
    Fingerly::AttestationState => %w[attested not_attested failed],
    Fingerly::AttestationStatus => %w[verified indeterminate invalid absent unconfigured],
    Fingerly::AttestSkippedReason => %w[
      not_offered unsupported challenge_unavailable key_error timeout backoff
      install_unavailable
    ],
    Fingerly::VerifyReason => [""] + %w[
      not_found too_old tag_mismatch unidentifiable unscored already_consumed
    ],
    Fingerly::WebhookEventType => %w[
      identification.completed identification.refused visitor.suspect
      billing.status_changed usage.daily_settled webhook.test
    ],
    Fingerly::WebhookEnvironment => %w[live test],
    Fingerly::EventState => %w[enriched unavailable],
    Fingerly::StateReason => %w[
      no-ip-database client-address-unusable ip-database-not-loaded
      ip-database-record-unreadable no-enricher-configured unknown
    ],
    Fingerly::Environment => %w[production staging development],
    Fingerly::Platform => %w[web android ios],
    Fingerly::Anonymity => %w[tor relay vpn proxy hosting none],
    Fingerly::DeviceKind => %w[desktop mobile tablet server],
    Fingerly::VisitorKind => %w[human ai_bot automation search_crawler unknown],
    Fingerly::AiPurpose => %w[training search user_fetch agent],
    Fingerly::AiAgentId => %w[
      gptbot oai-searchbot chatgpt-user chatgpt-agent claude-agent claude-user
      claude-searchbot claudebot claude-web anthropic-ai google-agent
      google-notebooklm gemini-deep-research google-cloudvertexbot
      perplexity-user perplexitybot meta-externalfetcher meta-externalagent
      meta-webindexer amzn-user amzn-searchbot amazonbot mistralai-user
      duckassistbot bytespider ccbot youbot diffbot cohere-ai timpibot omgili
      imagesiftbot ai2bot browserbase anchor-browser
    ],
    Fingerly::AiProvider => %w[
      openai anthropic google perplexity meta amazon mistral-ai duckduckgo
      bytedance common-crawl you-com diffbot cohere timpi webz-io imagesift
      allen-institute-for-ai browserbase anchor-browser
    ],
    Fingerly::AiRuntime => %w[provider_cloud hosted_browser user_device],
    Fingerly::AiVerificationMethod => %w[signature ip_list reverse_dns none],
    Fingerly::AiVerificationResult => %w[pass fail not_attempted],
    Fingerly::Browser => [
      "Brave", "Chrome", "DuckDuckGo", "Edge", "Firefox", "Opera", "Safari",
      "Samsung Internet", "Tor Browser", "Vivaldi", "Yandex Browser"
    ],
    Fingerly::OperatingSystem => %w[
      Android ChromeOS iOS Linux macOS Windows
    ],
    Fingerly::SdkPlatform => %w[
      web ios android react-native-ios react-native-android flutter-ios
      flutter-android lynx-ios lynx-android
    ],
    Fingerly::RiskSource => %w[
      key organization default
    ],
    Fingerly::RefusalReason => %w[
      expired_key revoked_key origin_not_allowed secret_key_in_app
      app_not_configured app_not_allowed organization_suspended billing_blocked
      no_credit rate_limited
    ],
    Fingerly::RateLimitScope => %w[
      key organization organization_nonproduction organization_reserve
      project_share address daily
    ],
    Fingerly::BillingStatus => %w[
      free active past_due blocked
    ]
  }.freeze

  def test_every_module_lists_exactly_the_server_values_in_order
    EXPECTED.each do |mod, values|
      assert_equal values, mod::ALL, "#{mod}::ALL"
    end
  end

  # The contract declares the AI agent and provider sets as enums, so the
  # constants are checked against the server's document as well as the lists
  # above: an agent the server adds turns this red until it has a constant.
  def test_ai_agent_and_provider_sets_match_the_contract
    openapi = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
    ai = openapi.dig("components", "schemas", "AIAgentOut", "properties")
    parameters = openapi.dig("paths", "/api/v1/events", "get", "parameters")
                        .to_h { |parameter| [parameter["name"], parameter.dig("schema", "enum")] }

    assert_equal ai.dig("id", "enum"), Fingerly::AiAgentId::ALL
    assert_equal ai.dig("provider", "enum"), Fingerly::AiProvider::ALL
    assert_equal parameters.fetch("ai_agent"), Fingerly::AiAgentId::ALL
    assert_equal parameters.fetch("ai_provider"), Fingerly::AiProvider::ALL
  end

  def test_all_holds_every_constant_once
    EXPECTED.each_key do |mod|
      declared = (mod.constants - [:ALL]).map { |name| mod.const_get(name) }

      assert_equal declared.sort, mod::ALL.sort, "#{mod}::ALL misses a constant"
      assert_equal mod::ALL.uniq, mod::ALL, "#{mod}::ALL repeats a value"
    end
  end

  # The name is the value, upper-cased with dots, hyphens and spaces as underscores, so a reader
  # can write the constant for any wire string they see.
  def test_each_name_spells_its_value
    EXPECTED.each_key do |mod|
      (mod.constants - %i[ALL OK]).each do |name|
        assert_equal name.to_s, mod.const_get(name).upcase.tr(".\\- ", "_"), "#{mod}::#{name}"
      end
    end
  end

  def test_values_and_lists_are_frozen_strings
    EXPECTED.each_key do |mod|
      assert_predicate mod::ALL, :frozen?, "#{mod}::ALL"
      mod::ALL.each do |value|
        assert_instance_of String, value
        assert_predicate value, :frozen?, "#{mod} #{value}"
      end
    end
  end

  def test_constants_compare_equal_to_decoded_fields
    event = Fingerly::EventObject.new(Fixtures.body("event_android"))
    vpn = event.signals.vpn

    assert_equal Fingerly::SuspectLevel::HIGH, event.risk.level
    assert_equal Fingerly::EventState::ENRICHED, event.state
    assert_equal Fingerly::Platform::ANDROID, event.device.platform
    assert_equal Fingerly::SdkPlatform::REACT_NATIVE_ANDROID, event.sdk.platform
    assert_equal Fingerly::Anonymity::TOR, event.network.anonymity
    assert_equal Fingerly::Signal::VPN_PUBLIC, vpn.fired.first.signal
    assert_equal Fingerly::Confidence::MEDIUM, vpn.confidence
    assert_equal Fingerly::CheckResult::FOUND, vpn.result
  end

  # The contract's closed sets on the event object are covered by the
  # constants, so a value the server adds turns this red.
  def test_event_object_enums_match_the_contract
    schemas = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
                  .dig("components", "schemas")
    enum = ->(schema, key) { schemas.dig(schema, "properties", key, "enum").compact }

    assert_equal Fingerly::StateReason::ALL, enum.call("EventObject", "state_reason")
    assert_equal Fingerly::Anonymity::ALL, enum.call("EventNetwork", "anonymity")
    assert_equal Fingerly::Environment::ALL, enum.call("EventObject", "environment")
    assert_equal Fingerly::EventState::ALL, enum.call("EventObject", "state")
    assert_equal Fingerly::Platform::ALL, enum.call("EventDevice", "platform")
    assert_equal Fingerly::DeviceKind::ALL, enum.call("EventDevice", "kind")
    assert_equal Fingerly::OperatingSystem::ALL, enum.call("EventDevice", "os")
    assert_equal Fingerly::SuspectLevel::ALL, enum.call("EventRisk", "level")
    assert_empty enum.call("EventFiredSignal", "signal") - Fingerly::Signal::ALL
    assert_equal Fingerly::RefusalReason::ALL.sort, enum.call("Refusal", "reason").sort
  end

  def test_an_unknown_value_arrives_unchanged
    body = Fixtures.event
    body["signals"]["bot"]["fired"] = [{ "signal" => "a_signal_added_later", "weight" => 1,
                                         "confidence" => nil }]
    signal = Fingerly::EventObject.new(body).signals.bot.fired.first.signal

    assert_equal "a_signal_added_later", signal
    refute_includes Fingerly::Signal::ALL, signal
  end

  def test_the_model_constants_are_the_same_strings
    assert_equal "", Fingerly::VerifyReason::OK
    assert_equal Fingerly::VerifyReason::ALL - [""], Fingerly::EventVerification::REASONS
    assert_same Fingerly::VerifyReason::TOO_OLD, Fingerly::EventVerification::TOO_OLD
    assert_equal [Fingerly::WebhookEventType::IDENTIFICATION_COMPLETED,
                  Fingerly::WebhookEventType::VISITOR_SUSPECT], Fingerly::WebhookEvent::EVENT_TYPES
  end
end
