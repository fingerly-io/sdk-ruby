# frozen_string_literal: true

require "test_helper"
require "digest"
require "rack"
require "rack/lint"
require "rack/mock_request"
require "logger"

# Every recorded response and delivery, read through the public API.
#
# These are the tests that would fail if the server changed a field name or a
# signing rule, rather than if this SDK changed its mind about one.
class ContractTest < Minitest::Test
  SECRET_KEY = "fly_sk_production_contract"
  PROXY_KEY = "fly_px_production_contract"
  PUBLIC_KEY = "fly_pk_production_contract"

  # Each schema the fixtures use, and the test below that reads it.
  READ_BY = {
    "EventReadOut" => :test_reads_every_event_read_fixture,
    "EventListOut" => :test_reads_every_event_list_fixture,
    "EventObject" => :test_reads_every_event_object_fixture,
    "WebhookEnvelope" => :test_parses_every_webhook_fixture,
    "IdentifyBackendOut" => :test_reads_the_event_of_every_backend_identify_fixture,
    "IdentifyOut" => :test_the_proxy_relays_every_client_identify_fixture,
    "IdentifyLegacyFlat" => :test_the_proxy_relays_every_client_identify_fixture,
    "AgentSightingsOut" => :test_reads_the_agent_sightings_fixture,
    "ErrorResponse" => :test_maps_every_error_fixture
  }.freeze

  def test_snapshot_matches_its_manifest
    manifest = JSON.parse(File.read(File.join(Fixtures::DIR, "manifest.json")))
    files = manifest.fetch("files")

    refute_empty files
    files.each do |name, expected|
      actual = Digest::SHA256.hexdigest(File.binread(File.join(Fixtures::DIR, name)))

      assert_equal expected, actual, "#{name} is stale"
    end
  end

  def test_the_snapshot_is_fixture_schema_two
    assert_equal 2, Fixtures.document.fetch("schema")
  end

  # A fixture of a schema no test reads fails here, so a new one cannot be
  # skipped by accident.
  def test_every_fixture_has_a_test_that_reads_it
    schemas = Fixtures.document.fetch("responses").map { |item| item.fetch("schema") }.uniq

    assert_empty schemas - READ_BY.keys, "fixtures no test reads"
    READ_BY.each_value { |name| assert_respond_to self, name }
  end

  def test_reads_every_event_read_fixture
    fixtures = Fixtures.responses("EventReadOut")

    refute_empty fixtures
    fixtures.each do |fixture|
      want = fixture.fetch("body")
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), JSON.generate(want))) do |api|
        read = client(api).events.get("id")
        label = fixture["name"]

        assert_instance_of Fingerly::EventRead, read, label
        assert_equal want, read.raw, label
        assert_equal want["has_document"], read.has_document?, label
        assert_time want["consumed_at"], read.consumed_at, label
        assert_value want["document"], read.document, label
        assert_event want.fetch("event"), read.event, label
      end
    end
  end

  def test_reads_every_event_list_fixture
    fixtures = Fixtures.responses("EventListOut")

    refute_empty fixtures
    fixtures.each do |fixture|
      want = fixture.fetch("body")
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), JSON.generate(want))) do |api|
        list = client(api).events.list
        label = fixture["name"]

        assert_instance_of Fingerly::EventList, list, label
        assert_equal want["page"], list.page, label
        assert_equal want["page_size"], list.page_size, label
        assert_equal want.fetch("rows").size, list.rows.size, label
        want.fetch("rows").zip(list.rows).each { |row, event| assert_event row, event, label }
      end
    end
  end

  def test_reads_every_event_object_fixture
    fixtures = Fixtures.responses("EventObject")

    refute_empty fixtures
    fixtures.each do |fixture|
      assert_event fixture.fetch("body"), Fingerly::EventObject.new(fixture.fetch("body")),
                   fixture["name"]
    end
  end

  def test_parses_every_webhook_fixture
    fixtures = Fixtures.responses("WebhookEnvelope")

    refute_empty fixtures
    fixtures.each do |fixture|
      want = fixture.fetch("body")
      delivery = Fingerly::Webhooks.parse(JSON.generate(want))
      label = fixture["name"]

      assert_fields want, delivery, %w[id type version organization_id environment], label
      assert_equal Time.iso8601(want["created_at"]), delivery.created_at, label
      if delivery.type == Fingerly::WebhookEventType::IDENTIFICATION_REFUSED
        assert_refusal want.fetch("data"), delivery.data, label
      else
        assert_includes Fingerly::WebhookEvent::EVENT_TYPES, delivery.type, label
        assert_event want.fetch("data"), delivery.data, label
      end
    end
  end

  # A backend identify answer is not something this SDK calls, but the event
  # inside it is the same event object.
  def test_reads_the_event_of_every_backend_identify_fixture
    fixtures = Fixtures.responses("IdentifyBackendOut")

    refute_empty fixtures
    fixtures.each do |fixture|
      event = fixture.dig("body", "event")
      if event.nil?
        assert fixture.dig("body", "duplicate"), "#{fixture["name"]}: only a replay has no event"
      else
        assert_event event, Fingerly::EventObject.new(event), fixture["name"]
      end
    end
  end

  # The client contract is the browser's to read: the proxy relays it byte
  # for byte, whatever its shape.
  def test_the_proxy_relays_every_client_identify_fixture
    fixtures = Fixtures.responses("IdentifyOut") + Fixtures.responses("IdentifyLegacyFlat")

    refute_empty fixtures
    fixtures.each do |fixture|
      body = JSON.generate(fixture.fetch("body"))
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
        response = proxy_post(api)

        assert_equal fixture.fetch("status"), response.status, fixture["name"]
        assert_equal body, response.body, fixture["name"]
      end
    end
  end

  def test_reads_unknown_keys_groups_and_values
    want = Fixtures.response("forward_compat").fetch("body")
    event = Fingerly::EventObject.new(want)

    assert_equal({ "added" => "later" }, event.raw["future_key"])
    assert_equal "future_kind", event.visitor.kind
    assert_equal Fingerly::Anonymity::NONE, event.network.anonymity

    future = event.signals.others.fetch("future_group")

    assert_instance_of Fingerly::EventSignalGroup, future
    assert_same future, event.signals["future_group"]
    assert_equal Fingerly::CheckResult::FOUND, future.result
    assert_equal ["future_signal"], future.fired.map(&:signal)
    assert_includes event.signals.to_h.keys, "future_group"
    refute_includes Fingerly::EventSignals::GROUPS, "future_group"
  end

  def test_the_groups_are_the_servers_in_its_order
    assert_equal Fingerly::EventSignals::GROUPS, Fixtures.document.fetch("groups")
  end

  def test_reads_the_refused_webhook_fixture
    delivery = Fingerly::Webhooks.parse(JSON.generate(Fixtures.body("webhook_refused")))
    refusal = delivery.data

    assert_instance_of Fingerly::Refusal, refusal
    assert_equal Fingerly::RefusalReason::RATE_LIMITED, refusal.reason
    assert_equal Fingerly::RateLimitScope::KEY, refusal.scope
    assert_equal 429, refusal.status
    assert_equal 1, refusal.retry_after_seconds
    assert_equal 2, refusal.suppressed
  end

  def test_reads_the_agent_sightings_fixture
    want = Fixtures.response("agent_sightings").fetch("body")
    report = agent_sightings_report

    assert_equal want["rules_version"], report.rules_version
    %w[ttl visitor_kind agent].each do |field|
      assert_equal(want["items"].map { |item| item[field] }, report.items.map(&field.to_sym))
    end
  end

  def test_reads_the_ai_agent_of_each_agent_sighting
    human, crawler, fetcher, signed, search = agent_sightings_report.items

    assert_nil human.ai
    assert_equal Fingerly::AiAgentId::GPTBOT, crawler.ai.id
    assert_equal Fingerly::AiProvider::OPENAI, crawler.ai.provider
    assert_equal Fingerly::AiAgentId::CHATGPT_AGENT, signed.ai.id
    assert_equal Fingerly::AiPurpose::TRAINING, crawler.ai.purpose
    assert_equal Fingerly::AiVerificationMethod::IP_LIST, crawler.ai.verification.method
    assert_equal Fingerly::AiVerificationResult::PASS, crawler.ai.verification.result
    assert_equal Fingerly::AiVerificationResult::FAIL, fetcher.ai.verification.result
    assert_equal 0, signed.ttl
    assert_equal Fingerly::AiVerificationMethod::SIGNATURE, signed.ai.verification.method
    assert_equal Fingerly::VisitorKind::SEARCH_CRAWLER, search.visitor_kind
    assert_nil search.ai
  end

  def test_reproduces_every_agent_sightings_key_vector
    vectors = JSON.parse(File.read(File.join(Fixtures::DIR, "agent-sightings-vectors.json")))

    refute_empty vectors.fetch("vectors")
    vectors.fetch("vectors").each do |vector|
      assert_equal vector.fetch("canonical_ip"),
                   Fingerly::AgentSightings.canonical_ip(vector.fetch("client_ip")), vector["name"]
      key = Fingerly::AgentSightings.key(
        user_agent: vector.fetch("user_agent"), client_ip: vector.fetch("client_ip"),
        signature_agent: vector.fetch("signature_agent"), signed: vector.fetch("signed")
      )

      assert_equal vector.fetch("key"), key, vector["name"]
    end
  end

  def test_maps_every_error_fixture
    fixtures = Fixtures.responses("ErrorResponse")

    refute_empty fixtures
    fixtures.each do |fixture|
      body = JSON.generate(fixture.fetch("body"))
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
        error = assert_raises(Fingerly::APIError, fixture["name"]) do
          client(api).events.get("id")
        end
        want = fixture.fetch("body")

        assert_equal fixture.fetch("status"), error.status, fixture["name"]
        assert_equal want.dig("error", "code"), error.code, fixture["name"]
        assert_equal want["request_id"], error.request_id, fixture["name"]
      end
    end
  end

  def test_verifies_every_webhook_fixture
    fixtures = Fixtures.webhooks

    refute_empty fixtures
    fixtures.each do |fixture|
      # Each is verified at the instant it was signed.
      signed_at = Time.at(Integer(fixture.fetch("timestamp"), 10))
      verified = Fingerly::Webhooks.verify(
        secret: fixture.fetch("secret"),
        payload: fixture.fetch("payload"),
        timestamp: fixture.fetch("timestamp"),
        signature: fixture.fetch("signature"),
        now: signed_at
      )

      assert_equal fixture.fetch("valid"), verified, fixture["name"]
    end
  end

  def test_refuses_a_recorded_delivery_past_the_replay_window
    stale = Fixtures.webhooks.first
    signed_at = Time.at(Integer(stale.fetch("timestamp"), 10))

    refute Fingerly::Webhooks.verify(
      secret: stale.fetch("secret"),
      payload: stale.fetch("payload"),
      timestamp: stale.fetch("timestamp"),
      signature: stale.fetch("signature"),
      now: signed_at + 301
    )
  end

  def test_openapi_describes_the_grouped_event
    openapi = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
    paths = openapi.fetch("paths")
    schemas = openapi.dig("components", "schemas")

    assert paths.key?("/api/v1/ingest")
    refute(paths.keys.any? { |route| route.include?("supplement") })
    refute schemas.dig("IdentifyOut", "properties").key?("deferred_token")
    assert_equal %w[consumed_at document event has_document],
                 schemas.dig("EventReadOut", "required").sort
    assert_equal Fingerly::StateReason::ALL,
                 schemas.dig("EventObject", "properties", "state_reason", "enum").compact
    assert_equal Fingerly::Anonymity::ALL,
                 schemas.dig("EventNetwork", "properties", "anonymity", "enum").compact
  end

  private

  def assert_event(want, event, label)
    assert_instance_of Fingerly::EventObject, event, label
    assert_equal want, event.raw, label
    assert_fields want, event, %w[request_id project_id environment origin tag state state_reason],
                  label
    assert_equal Time.iso8601(want.fetch("occurred_at")), event.occurred_at, label
    assert_equal !want.fetch("risk").nil?, event.scored?, label
    assert_part want.fetch("page"), event.page, %w[host path], label
    assert_visitor want.fetch("visitor"), event.visitor, label
    assert_part want.fetch("risk"), event.risk, %w[score level threshold], label
    assert_signals want.fetch("signals"), event.signals, label
    assert_device want.fetch("device"), event.device, label
    assert_part want.fetch("sdk"), event.sdk, %w[platform version key_id], label
    assert_network want.fetch("network"), event.network, label
    assert_velocity want.fetch("velocity"), event.velocity, label
  end

  def assert_visitor(want, visitor, label)
    assert_fields want, visitor, %w[id kind identifiable is_new confidence], label
    assert_equal want["identifiable"], visitor.identifiable?, label
    assert_equal want["is_new"], visitor.new?, label
    assert_time want["first_seen_at"], visitor.first_seen_at, label
    assert_time want["last_seen_at"], visitor.last_seen_at, label
    ai = want.fetch("ai")
    return assert_nil(visitor.ai, label) if ai.nil?

    assert_fields ai, visitor.ai, %w[id name provider provider_name purpose runtime declared], label
    assert_fields ai.fetch("verification"), visitor.ai.verification, %w[method result], label
  end

  def assert_signals(want, signals, label)
    return assert_nil(signals, label) if want.nil?

    assert_empty want.keys - signals.to_h.keys, label
    assert_equal want.keys - Fingerly::EventSignals::GROUPS, signals.others.keys, label
    want.each do |group, entry|
      got = signals[group]
      if Fingerly::EventSignals::GROUPS.include?(group)
        assert_same got, signals.public_send(group), label
      end
      next assert_nil(got, "#{label} #{group}") if entry.nil?

      assert_fields entry, got, %w[result confidence partial reason], "#{label} #{group}"
      assert_equal entry["result"] == Fingerly::CheckResult::FOUND, got.found?, label
      assert_equal entry.fetch("fired").size, got.fired.size, label
      entry.fetch("fired").zip(got.fired).each do |fired, signal|
        assert_fields fired, signal, %w[signal weight confidence], "#{label} #{group}"
      end
    end
  end

  def assert_device(want, device, label)
    assert_fields want, device, %w[platform kind os], label
    assert_part want.fetch("agent"), device.agent, %w[name version], label
  end

  def assert_network(want, network, label)
    return assert_nil(network, label) if want.nil?

    assert_fields want, network, %w[ip_network anonymity], label
    assert_part want.fetch("asn"), network.asn, %w[number name], label
    assert_part want.fetch("location"), network.location, %w[country_code country_name], label
  end

  def assert_velocity(want, velocity, label)
    return assert_nil(velocity, label) if want.nil?

    %w[minutes_5 hours_1 hours_24].each do |window|
      assert_part want.fetch(window), velocity.public_send(window),
                  %w[events ip_events distinct_networks distinct_countries], "#{label} #{window}"
    end
  end

  def assert_refusal(want, refusal, label)
    assert_instance_of Fingerly::Refusal, refusal, label
    assert_equal want, refusal.raw, label
    assert_fields want, refusal, %w[
      request_id sdk_key_id project_id reason status retry_after_seconds scope suppressed
    ], label
  end

  # An object that is nil exactly when its JSON is null, with these fields.
  def assert_part(want, part, keys, label)
    return assert_nil(part, label) if want.nil?

    refute_nil part, label
    assert_equal want, part.raw, label
    assert_fields want, part, keys, label
  end

  def assert_fields(want, object, keys, label)
    keys.each do |key|
      assert_value want.fetch(key), object.public_send(key), "#{label} #{key}"
    end
  end

  def assert_value(want, got, label)
    want.nil? ? assert_nil(got, label) : assert_equal(want, got, label)
  end

  def assert_time(want, got, label)
    want.nil? ? assert_nil(got, label) : assert_equal(Time.iso8601(want), got, label)
  end

  def client(api)
    Fingerly::Client.new(secret_key: SECRET_KEY, endpoint: api.origin,
                         allow_insecure_loopback: true)
  end

  def proxy_post(api)
    proxy = Fingerly::Proxy.new(proxy_key: PROXY_KEY, path: "/k7x2qm4a", upstream: api.origin,
                                allow_insecure_loopback: true, logger: Logger.new(File::NULL),
                                client_ip: ->(_r) { "203.0.113.7" })
    Rack::MockRequest.new(Rack::Lint.new(proxy))
                     .post("/k7x2qm4a", input: "{}", "CONTENT_TYPE" => "application/json",
                                        "HTTP_X_API_KEY" => PUBLIC_KEY,
                                        "HTTP_ORIGIN" => "https://shop.example")
  end

  # The agent_sightings fixture, read through a real report.
  def agent_sightings_report
    fixture = Fixtures.response("agent_sightings")
    items = fixture.dig("body", "items").map do
      Fingerly::AgentSightingInput.new(user_agent: "x", client_ip: "203.0.113.7")
    end
    body = JSON.generate(fixture.fetch("body"))
    FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
      return client(api).agents.report_sightings(items)
    end
  end
end
