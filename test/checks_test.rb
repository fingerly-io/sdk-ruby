# frozen_string_literal: true

require "test_helper"

# An event's checks, visitor times, velocity counts and per-signal triggers,
# read from the server's own fixtures.
class ChecksTest < Minitest::Test
  def fixture(name)
    found = Fixtures.document.fetch("responses").find { |item| item["name"] == name }

    found || flunk("no fixture named #{name}")
  end

  def checks_event
    Fingerly::Event.new(fixture("event_checks").fetch("body"))
  end

  def test_reads_the_found_and_not_found_checks
    checks = checks_event.checks

    assert_instance_of Fingerly::Checks, checks

    assert_equal Fingerly::CheckResult::NOT_FOUND, checks.tor.result
    assert_nil checks.tor.reason
    assert_nil checks.tor.confidence
    refute_predicate checks.tor, :partial?

    assert_equal Fingerly::CheckResult::NOT_FOUND, checks.residential_proxy.result
    assert_predicate checks.residential_proxy, :partial?

    assert_equal Fingerly::CheckResult::FOUND, checks.vpn.result
    assert_equal Fingerly::Confidence::HIGH, checks.vpn.confidence
    assert_nil checks.vpn.reason
    refute_predicate checks.vpn, :partial?
  end

  def test_reads_each_not_checked_reason
    checks = checks_event.checks

    {
      device_farm: Fingerly::CheckReason::NO_HISTORY,
      browser_tampering: Fingerly::CheckReason::NOT_IN_REPORT,
      developer_tools: Fingerly::CheckReason::NOT_SUPPORTED,
      high_activity: Fingerly::CheckReason::LEARNING
    }.each do |group, reason|
      check = checks.public_send(group)

      assert_equal Fingerly::CheckResult::NOT_CHECKED, check.result, group
      assert_equal reason, check.reason, group
      assert_nil check.confidence, group
      refute_predicate check, :partial?, group
    end
  end

  def test_reaches_the_present_groups_by_key_and_in_order
    checks = checks_event.checks

    # A group the event has no entry for is nil, not a made-up answer.
    assert_nil checks.rooted_device
    assert_empty checks.others
    assert_equal %w[tor browser_tampering developer_tools device_farm residential_proxy
                    high_activity vpn], checks.map(&:first)
    assert_same checks.vpn, checks[Fingerly::Signal::VPN]
  end

  def test_reads_the_visitor_times_and_every_velocity_window
    event = checks_event

    assert_equal Time.utc(2026, 9, 15, 8, 30, 0.123r), event.visitor.first_seen_at
    assert_equal Time.utc(2026, 9, 17, 11, 0, 0), event.visitor.last_seen_at

    events = event.velocity.events

    assert_equal [1, 3, 12], [events.minutes_5, events.hours_1, events.hours_24]
    ip_events = event.velocity.ip_events

    assert_equal [2, 7, 40], [ip_events.minutes_5, ip_events.hours_1, ip_events.hours_24]
    networks = event.velocity.distinct_networks

    assert_equal [1, 2, 3], [networks.minutes_5, networks.hours_1, networks.hours_24]
    countries = event.velocity.distinct_countries

    assert_equal [1, 1, 2], [countries.minutes_5, countries.hours_1, countries.hours_24]
  end

  def test_velocity_without_distinct_windows_reads_them_as_absent
    window = { "minutes_5" => 1, "hours_1" => 2, "hours_24" => 3 }
    event = Fingerly::Event.new(
      { "request_id" => "r", "occurred_at" => "2026-01-02T03:04:05Z",
        "velocity" => { "events" => window, "ip_events" => window } }
    )

    assert_equal 3, event.velocity.events.hours_24
    assert_equal 3, event.velocity.ip_events.hours_24
    assert_nil event.velocity.distinct_networks
    assert_nil event.velocity.distinct_countries
  end

  def test_reads_one_trigger_per_signal_with_its_group
    triggers = checks_event.triggers

    assert_equal [Fingerly::Signal::VPN_PUBLIC, Fingerly::Signal::VPN_MOBILE],
                 triggers.map(&:signal)
    assert_equal [Fingerly::Signal::VPN, Fingerly::Signal::VPN], triggers.map(&:group)
    assert_equal [20, 10], triggers.map(&:weight)
    assert_equal [Fingerly::Confidence::HIGH, Fingerly::Confidence::MEDIUM],
                 triggers.map(&:confidence)
  end

  # The readers are the server's group catalogue, no more and no fewer, and
  # each is a Signal constant.
  def test_the_group_readers_are_the_servers_groups
    groups = Fixtures.document.fetch("groups")

    assert_equal 36, groups.size
    assert_equal groups.sort, Fingerly::Checks::GROUPS.sort
    assert_equal groups, Fingerly::Checks::GROUPS, "catalogue order"
    assert_empty Fingerly::Checks::GROUPS - Fingerly::Signal::ALL

    openapi = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))

    assert_equal openapi.dig("components", "schemas", "ChecksOut", "properties").keys.sort,
                 Fingerly::Checks::GROUPS.sort

    checks = Fingerly::Checks.new(groups.to_h { |group| [group, { "result" => "not_found" }] })

    groups.each do |group|
      assert_equal Fingerly::CheckResult::NOT_FOUND, checks.public_send(group).result, group
    end
    assert_empty checks.others
  end

  # The contract's trigger and check enums are covered by the constants.
  def test_the_trigger_and_check_enums_match_the_contract
    schemas = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
                  .dig("components", "schemas")
    trigger = schemas.dig("EventTriggerOut", "properties")
    check = schemas.dig("CheckOut", "properties")

    assert_empty trigger.dig("signal", "enum") - Fingerly::Signal::ALL
    assert_equal Fingerly::Checks::GROUPS, trigger.dig("group", "enum")
    assert_equal Fingerly::CheckResult::ALL, check.dig("result", "enum")
    assert_equal Fingerly::Confidence::ALL, check.dig("confidence", "enum")
  end

  def test_an_unknown_group_and_an_unknown_reason_survive
    checks = Fingerly::Checks.new(
      "a_group_added_later" => { "result" => "found", "confidence" => "low" },
      "vpn" => { "result" => "not_checked", "reason" => "a_reason_added_later" }
    )

    assert_equal "a_reason_added_later", checks.vpn.reason
    refute_includes Fingerly::CheckReason::ALL, checks.vpn.reason

    later = checks.others.fetch("a_group_added_later")

    assert_equal Fingerly::CheckResult::FOUND, later.result
    assert_equal Fingerly::Confidence::LOW, later.confidence
    assert_same later, checks["a_group_added_later"]
    assert_equal %w[vpn a_group_added_later], checks.to_h.keys
    refute_respond_to checks, :a_group_added_later
  end

  def test_an_event_without_the_new_fields_reads_them_as_nil
    event = Fingerly::Event.new(fixture("event").fetch("body"))

    assert_nil event.checks
    assert_nil event.visitor
    assert_nil event.velocity
  end

  def test_values_of_another_shape_read_as_absent
    checks = { "vpn" => "found", "tor" => { "result" => 1 }, "bot" => { "result" => "found" } }
    window = { "minutes_5" => -1, "hours_1" => "2" }
    event = Fingerly::Event.new(
      { "request_id" => "r", "occurred_at" => "2026-01-02T03:04:05Z", "checks" => checks,
        "visitor" => { "first_seen_at" => "yesterday", "last_seen_at" => "2026-01-01T00:00:00Z" },
        "velocity" => { "events" => "many", "ip_events" => window },
        "triggers" => [{ "signal" => "vpn_public", "group" => 7, "weight" => 1 }] }
    )

    assert_nil event.checks.vpn
    assert_nil event.checks.tor
    assert_equal Fingerly::CheckResult::FOUND, event.checks.bot.result
    assert_nil event.visitor
    assert_nil event.velocity.events
    ip_events = event.velocity.ip_events

    assert_equal [0, 0, 0], [ip_events.minutes_5, ip_events.hours_1, ip_events.hours_24]
    assert_nil event.triggers.first.group
  end

  def test_optional_parts_of_the_new_fields_may_be_absent
    lean = Fingerly::Event.new(
      { "request_id" => "r", "occurred_at" => "2026-01-02T03:04:05Z",
        "visitor" => { "first_seen_at" => "2026-01-01T00:00:00.000Z" }, "velocity" => {} }
    )

    assert_equal Time.utc(2026, 1, 1), lean.visitor.first_seen_at
    assert_nil lean.visitor.last_seen_at
    assert_nil lean.velocity.events
    assert_nil lean.velocity.ip_events
    assert_nil lean.velocity.distinct_networks
    assert_nil lean.velocity.distinct_countries
  end

  def test_everything_read_is_frozen
    event = checks_event

    [event.checks, event.checks.vpn, event.checks.others, event.checks.to_h, event.visitor,
     event.velocity, event.velocity.events, event.velocity.distinct_networks,
     event.triggers.first].each do |value|
      assert_predicate value, :frozen?, value.class.name
    end
  end
end
