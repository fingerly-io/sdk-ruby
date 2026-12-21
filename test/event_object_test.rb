# frozen_string_literal: true

require "test_helper"

# The event object's parts, read from the server's own fixtures.
class EventObjectTest < Minitest::Test
  def event(name)
    Fingerly::EventObject.new(Fixtures.body(name))
  end

  def test_reads_a_found_group_and_the_signals_that_fired
    signals = event("event_android").signals

    assert_instance_of Fingerly::EventSignals, signals
    vpn = signals.vpn

    assert_predicate vpn, :found?
    assert_equal Fingerly::CheckResult::FOUND, vpn.result
    assert_equal Fingerly::Confidence::MEDIUM, vpn.confidence
    assert_nil vpn.reason
    refute_predicate vpn, :partial?
    assert_equal [Fingerly::Signal::VPN_PUBLIC, Fingerly::Signal::VPN_MOBILE],
                 vpn.fired.map(&:signal)
    assert_equal [10, 6], vpn.fired.map(&:weight)
    assert_equal [Fingerly::Confidence::MEDIUM, Fingerly::Confidence::LOW],
                 vpn.fired.map(&:confidence)
  end

  def test_reads_the_instrumentation_group_and_signal
    signals = event("event_android").signals
    group = signals.instrumentation_detected

    assert_equal Fingerly::CheckResult::FOUND, group.result
    assert_equal [Fingerly::Signal::INSTRUMENTATION], group.fired.map(&:signal)
    assert_same group, signals[Fingerly::Signal::INSTRUMENTATION_DETECTED]
  end

  def test_a_group_not_run_on_the_platform_is_not_checked
    entry = event("event_web").signals.rooted_device

    assert_equal Fingerly::CheckResult::NOT_CHECKED, entry.result
    assert_equal Fingerly::CheckReason::NOT_SUPPORTED, entry.reason
    assert_empty entry.fired
    refute_predicate entry, :found?
  end

  def test_a_group_the_event_did_not_record_is_nil
    signals = event("event_outside_platform").signals

    assert_nil signals.ios_simulator
    assert_nil signals[Fingerly::Signal::IOS_SIMULATOR]
    assert_includes signals.to_h.keys, Fingerly::Signal::IOS_SIMULATOR
  end

  def test_each_reaches_every_group_in_catalogue_order
    signals = event("event_web").signals

    assert_equal Fingerly::EventSignals::GROUPS, signals.map(&:first)
    assert_empty signals.others
  end

  # The readers are the server's group catalogue, no more and no fewer, and
  # each is a Signal constant.
  def test_the_group_readers_are_the_servers_groups
    groups = Fixtures.document.fetch("groups")

    assert_equal 36, groups.size
    assert_equal groups, Fingerly::EventSignals::GROUPS, "catalogue order"
    assert_empty Fingerly::EventSignals::GROUPS - Fingerly::Signal::ALL

    openapi = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))

    assert_equal openapi.dig("components", "schemas", "EventSignals", "properties").keys.sort,
                 groups.sort
  end

  # The contract's group and signal enums are covered by the constants.
  def test_the_group_enums_match_the_contract
    schemas = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
                  .dig("components", "schemas")
    group = schemas.dig("EventSignalGroup", "properties")

    assert_equal Fingerly::CheckResult::ALL, group.dig("result", "enum")
    assert_equal Fingerly::Confidence::ALL, group.dig("confidence", "enum").compact
    assert_equal Fingerly::CheckReason::ALL, group.dig("reason", "enum").compact
  end

  def test_reads_the_visitor
    visitor = event("event_web").visitor

    assert_equal "X9pL2mRc7KvT4bQw8NdF", visitor.id
    assert_equal Fingerly::VisitorKind::HUMAN, visitor.kind
    assert_predicate visitor, :identifiable?
    refute_predicate visitor, :new?
    assert_equal 96, visitor.confidence
    assert_equal Time.utc(2026, 9, 2, 18, 7, 51.204r), visitor.first_seen_at
    assert_equal Time.utc(2026, 9, 16, 9, 39, 58.731r), visitor.last_seen_at
    assert_nil visitor.ai
  end

  def test_an_unidentifiable_visitor_has_no_id
    visitor = event("event_unidentifiable").visitor

    refute_predicate visitor, :identifiable?
    assert_nil visitor.id
    assert_equal 0, visitor.confidence
    assert_nil visitor.first_seen_at
    assert_equal Fingerly::AiAgentId::CHATGPT_USER, visitor.ai.id
    assert_equal Fingerly::AiVerificationResult::PASS, visitor.ai.verification.result
  end

  def test_reads_the_risk_device_and_sdk
    event = event("event_web")
    device = event.device

    assert_equal [12, Fingerly::SuspectLevel::LOW, 40],
                 [event.risk.score, event.risk.level, event.risk.threshold]
    assert_equal Fingerly::Platform::WEB, device.platform
    assert_equal Fingerly::DeviceKind::DESKTOP, device.kind
    assert_equal Fingerly::OperatingSystem::MACOS, device.os
    assert_equal Fingerly::Browser::CHROME, device.agent.name
    assert_equal Fingerly::SdkPlatform::WEB, event.sdk.platform
  end

  def test_reads_the_network_velocity_and_page
    event = event("event_web")

    assert_equal Fingerly::Anonymity::NONE, event.network.anonymity
    assert_equal 64_502, event.network.asn.number
    assert_equal "DE", event.network.location.country_code
    assert_equal 3, event.velocity.minutes_5.events
    assert_equal 310, event.velocity.hours_24.ip_events
    assert_equal "shop.example.com", event.page.host
  end

  def test_an_unscored_event_has_no_risk_and_no_signals
    event = event("event_unscored")

    refute_predicate event, :scored?
    assert_nil event.risk
    assert_nil event.signals
  end

  def test_an_unavailable_event_says_why
    event = event("event_unavailable")

    assert_equal Fingerly::EventState::UNAVAILABLE, event.state
    assert_equal Fingerly::StateReason::IP_DATABASE_NOT_LOADED, event.state_reason
    assert_equal "203.0.113.0/24", event.network.ip_network
    assert_nil event.network.asn
    assert_nil event.network.location
    assert_nil event.network.anonymity
  end

  def test_the_nulls_of_each_fixture_read_as_nil
    assert_nil event("event_no_page").page
    assert_nil event("event_not_counted").velocity
    assert_nil event("event_before_threshold").risk.threshold
    assert_nil event("event_no_address").network
    assert_nil event("event_no_address").velocity.minutes_5.ip_events
    assert(event("event_before_checks").signals.to_h.values.all?(&:nil?))
  end

  def test_an_unknown_reason_survives
    body = Fixtures.event
    body["signals"]["vpn"] = { "result" => "not_checked", "confidence" => nil, "partial" => false,
                               "reason" => "a_reason_added_later", "fired" => [] }
    vpn = Fingerly::EventObject.new(body).signals.vpn

    assert_equal "a_reason_added_later", vpn.reason
    refute_includes Fingerly::CheckReason::ALL, vpn.reason
  end

  def test_everything_read_is_frozen
    event = event("event_android")

    [event, event.visitor, event.risk, event.signals, event.signals.vpn, event.signals.vpn.fired,
     event.signals.vpn.fired.first, event.signals.others, event.signals.to_h, event.device,
     event.device.agent, event.sdk, event.network, event.network.asn, event.network.location,
     event.velocity, event.velocity.hours_1, event.page].each do |value|
      assert_predicate value, :frozen?, value.class.name
    end
  end

  def test_inspect_never_prints_the_raw_object
    event = event("event_web")

    refute_includes event.network.inspect, "raw"
    assert_includes event.network.inspect, "203.0.113.0/24"
    assert_includes event.inspect, event.request_id
  end
end
