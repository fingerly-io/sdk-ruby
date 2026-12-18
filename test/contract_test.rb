# frozen_string_literal: true

require "test_helper"
require "digest"

# Every recorded response and delivery, read through the public API.
#
# These are the tests that would fail if the server changed a field name or a
# signing rule, rather than if this SDK changed its mind about one.
class ContractTest < Minitest::Test
  SECRET_KEY = "fly_sk_production_contract"

  def test_snapshot_matches_its_manifest
    manifest = JSON.parse(File.read(File.join(Fixtures::DIR, "manifest.json")))
    files = manifest.fetch("files")

    refute_empty files
    files.each do |name, expected|
      actual = Digest::SHA256.hexdigest(File.binread(File.join(Fixtures::DIR, name)))

      assert_equal expected, actual, "#{name} is stale"
    end
  end

  def test_reads_every_event_fixture
    fixtures = Fixtures.responses("SDKEventOut")

    refute_empty fixtures
    fixtures.each do |fixture|
      body = JSON.generate(fixture.fetch("body"))
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
        event = client(api).events.get("id")
        want = fixture.fetch("body")

        assert_equal want["request_id"], event.request_id, fixture["name"]
        assert_equal want["visitor_id"], event.visitor_id, fixture["name"]
        assert_equal want["project_id"], event.project_id, fixture["name"]
        assert_kind_of Time, event.occurred_at

        # A fixture without a score must not decode as zero.
        if want["suspect_score"].nil?
          refute_predicate event, :scored?, "#{fixture["name"]} decoded as scored"
          assert_nil event.suspect_score
        else
          assert_predicate event, :scored?
          assert_equal want["suspect_score"], event.suspect_score, fixture["name"]
        end
      end
    end
  end

  # ai is absent on every row that is not an AI agent.
  def test_every_event_fixture_reads_its_visitor_kind_and_ai
    Fixtures.responses("SDKEventOut").each do |fixture|
      want = fixture.fetch("body")
      event = Fingerly::Event.new(want)

      if want["visitor_kind"].nil?
        assert_nil event.visitor_kind, fixture["name"]
      else
        assert_equal want["visitor_kind"], event.visitor_kind, fixture["name"]
      end

      assert_equal want["ai"].is_a?(Hash), !event.ai.nil?, fixture["name"]
    end
  end

  def test_reads_the_ai_agent_fixture
    fixture = named_response("ai_agent")
    body = JSON.generate(fixture.fetch("body"))
    FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
      event = client(api).events.get("id")
      ai = event.ai

      assert_equal Fingerly::VisitorKind::AI_BOT, event.visitor_kind
      assert_instance_of Fingerly::AiAgent, ai
      assert_equal Fingerly::AiAgentId::CHATGPT_USER, ai.id
      assert_equal "ChatGPT-User", ai.name
      assert_equal Fingerly::AiProvider::OPENAI, ai.provider
      assert_equal "OpenAI", ai.provider_name
      assert_equal Fingerly::AiPurpose::USER_FETCH, ai.purpose
      assert_equal Fingerly::AiRuntime::PROVIDER_CLOUD, ai.runtime
      assert_predicate ai, :declared?
      assert_equal Fingerly::AiVerificationMethod::NONE, ai.verification.method
      assert_equal Fingerly::AiVerificationResult::NOT_ATTEMPTED, ai.verification.result
    end
  end

  def test_reads_the_agent_sightings_fixture
    want = named_response("agent_sightings").fetch("body")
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

  def test_reads_an_event_without_ai
    fixture = named_response("event")

    refute fixture.fetch("body").key?("ai")
    FakeAPI.run(FakeAPI.json(200, JSON.generate(fixture.fetch("body")))) do |api|
      assert_nil client(api).events.get("id").ai
    end
  end

  def test_reads_ai_values_this_sdk_does_not_know
    body = JSON.parse(JSON.generate(named_response("ai_agent").fetch("body")))
    body["visitor_kind"] = "future_kind"
    body["ai"].merge!("id" => "future-agent", "provider" => "future-provider",
                      "purpose" => "future_purpose", "runtime" => "future_runtime")
    body["ai"]["verification"] = { "method" => "future_method", "result" => "future_result" }
    FakeAPI.run(FakeAPI.json(200, JSON.generate(body))) do |api|
      event = client(api).events.get("id")

      assert_equal "future_kind", event.visitor_kind
      assert_equal "future-agent", event.ai.id
      assert_equal "future-provider", event.ai.provider
      assert_equal "future_purpose", event.ai.purpose
      assert_equal "future_runtime", event.ai.runtime
      assert_equal "future_method", event.ai.verification.method
      assert_equal "future_result", event.ai.verification.result
    end
  end

  def test_reads_every_page_fixture
    fixtures = Fixtures.responses("SDKEventsOut")

    refute_empty fixtures
    fixtures.each do |fixture|
      body = JSON.generate(fixture.fetch("body"))
      FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
        page = client(api).events.list
        want = fixture.fetch("body")

        assert_equal want["page"], page.page, fixture["name"]
        assert_equal want["page_size"], page.page_size, fixture["name"]
        assert_equal want.fetch("rows").map { |row| row["request_id"] }, page.map(&:request_id)
        assert_equal want.fetch("rows").map { |row| row["project_id"] }, page.map(&:project_id)
      end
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

  def test_parses_the_recorded_webhook_envelope
    delivery = Fingerly::Webhooks.parse(Fixtures.webhooks.first.fetch("payload"))

    refute_nil delivery.id
    refute_nil delivery.type
    # Data stays raw, so a new event type needs no SDK upgrade.
    assert_kind_of Hash, delivery.data
    refute_nil delivery.data["request_id"]
  end

  def test_openapi_retires_supplement_and_deferred_token
    openapi = JSON.parse(File.read(File.join(Fixtures::DIR, "openapi.json")))
    paths = openapi.fetch("paths")
    schemas = openapi.dig("components", "schemas")

    assert paths.key?("/api/v1/ingest")
    refute(paths.keys.any? { |route| route.include?("supplement") })
    refute schemas.key?("SupplementOut")
    refute schemas.dig("IdentifyOut", "properties").key?("deferred_token")
    assert schemas.dig("SDKEventOut", "properties").key?("reason")
  end

  def test_v3_signals_include_the_0_3_0_anti_spoofing_signals
    assert_equal "attestation_downgrade", Fingerly::EventTrigger::SIGNAL_ATTESTATION_DOWNGRADE
    assert_equal "probe_errors", Fingerly::EventTrigger::SIGNAL_PROBE_ERRORS
    assert_equal "fetch_metadata_missing", Fingerly::EventTrigger::SIGNAL_FETCH_METADATA_MISSING
    assert_includes Fingerly::EventTrigger::V3_SIGNALS, Fingerly::EventTrigger::SIGNAL_ATTESTATION_DOWNGRADE
    assert_includes Fingerly::EventTrigger::V3_SIGNALS, Fingerly::EventTrigger::SIGNAL_PROBE_ERRORS
    assert_includes Fingerly::EventTrigger::V3_SIGNALS, Fingerly::EventTrigger::SIGNAL_FETCH_METADATA_MISSING
    assert_equal "web_ticket_missing", Fingerly::EventTrigger::SIGNAL_WEB_TICKET_MISSING
    assert_equal "web_ticket_invalid", Fingerly::EventTrigger::SIGNAL_WEB_TICKET_INVALID
    assert_includes Fingerly::EventTrigger::V3_SIGNALS, Fingerly::EventTrigger::SIGNAL_WEB_TICKET_MISSING
    assert_includes Fingerly::EventTrigger::V3_SIGNALS, Fingerly::EventTrigger::SIGNAL_WEB_TICKET_INVALID
  end

  def test_decodes_unidentifiable_event_and_all_v3_trigger_signals
    payload = JSON.generate(
      "request_id" => "0199a963-e400-7000-8000-000000000099",
      "visitor_id" => "",
      "occurred_at" => "2026-09-17T12:00:00Z",
      "state" => "unavailable",
      "reason" => "enrichment_unavailable",
      "suspect_score" => 72,
      "suspect_level" => "high",
      "triggers" => Fingerly::EventTrigger::V3_SIGNALS.map do |sig|
        { "signal" => sig, "weight" => 15, "confidence" => "high" }
      end,
      "has_document" => false
    )

    FakeAPI.run(FakeAPI.json(200, payload)) do |api|
      event = client(api).events.get("0199a963-e400-7000-8000-000000000099")

      assert_equal "", event.visitor_id
      assert_equal "unavailable", event.state
      assert_equal "enrichment_unavailable", event.reason
      assert_equal Fingerly::EventTrigger::V3_SIGNALS, event.triggers.map(&:signal)
    end
  end

  private

  def named_response(name)
    Fixtures.document.fetch("responses").find { |item| item["name"] == name } ||

      flunk("no fixture named #{name}")
  end

  def client(api)
    Fingerly::Client.new(secret_key: SECRET_KEY, endpoint: api.origin,
                         allow_insecure_loopback: true)
  end

  # The agent_sightings fixture, read through a real report.
  def agent_sightings_report
    fixture = named_response("agent_sightings")
    items = fixture.dig("body", "items").map do
      Fingerly::AgentSightingInput.new(user_agent: "x", client_ip: "203.0.113.7")
    end
    body = JSON.generate(fixture.fetch("body"))
    FakeAPI.run(FakeAPI.json(fixture.fetch("status"), body)) do |api|
      return client(api).agents.report_sightings(items)
    end
  end
end
