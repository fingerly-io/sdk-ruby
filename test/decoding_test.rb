# frozen_string_literal: true

require "test_helper"

# An answer that does not match the contract fails where it is read, with the
# SDK's own error, or reads as the absent value its type allows. It never
# hands the application a value of another type to fail on later.
class DecodingTest < Minitest::Test
  SECRET_KEY = "fly_sk_staging_abc123"
  AI = {
    "id" => "gptbot", "name" => "GPTBot", "provider" => "openai",
    "provider_name" => "OpenAI", "purpose" => "training",
    "runtime" => "provider_cloud", "declared" => true,
    "verification" => { "method" => "ip_list", "result" => "fail" }
  }.freeze

  def test_an_ai_agent_always_has_its_verification
    ai = Fingerly::AiAgent.new(AI)

    assert_equal Fingerly::AiVerificationResult::FAIL, ai.verification.result
    assert_equal Fingerly::AiVerificationMethod::IP_LIST, ai.verification.method
  end

  def test_an_ai_agent_without_a_required_field_is_an_error_when_read
    broken = [
      AI.except("verification"), AI.merge("verification" => nil),
      AI.merge("verification" => "pass"), AI.merge("verification" => {}),
      AI.merge("verification" => { "method" => "ip_list", "result" => 1 }),
      AI.except("name"), AI.except("provider_name"), AI.merge("provider_name" => nil),
      AI.merge("id" => 1), AI.merge("provider" => {}), AI.merge("purpose" => 5),
      AI.merge("runtime" => []), AI.except("declared"), AI.merge("declared" => "yes")
    ]
    broken.each do |ai|
      error = assert_raises(Fingerly::Error, ai.inspect) { Fingerly::AiAgent.new(ai) }
      assert_instance_of Fingerly::Error, error
    end
  end

  # An agent that did not name itself has no identifier and no provider; it
  # still has its display text.
  def test_an_undeclared_ai_agent_reads_without_id_and_provider
    [AI.except("id", "provider"), AI.merge("id" => nil, "provider" => nil)].each do |payload|
      ai = Fingerly::AiAgent.new(payload.merge("declared" => false))

      assert_nil ai.id
      assert_nil ai.provider
      assert_equal "OpenAI", ai.provider_name
      assert_equal "GPTBot", ai.name
      refute_predicate ai, :declared?
    end
  end

  def test_an_unknown_value_still_reads
    ai = Fingerly::AiAgent.new(
      AI.merge("purpose" => "dreaming",
               "verification" => { "method" => "quantum", "result" => "maybe" }, "new" => 1)
    )

    assert_equal "dreaming", ai.purpose
    assert_equal "maybe", ai.verification.result
  end

  def test_an_event_whose_ai_lacks_its_verification_fails_on_read
    [AI.except("verification"), "GPTBot"].each do |ai|
      event = Fixtures.event
      event["visitor"] = event["visitor"].merge("kind" => "ai_bot", "ai" => ai)
      body = JSON.generate(Fixtures.body("event_read").merge("event" => event))
      FakeAPI.run(FakeAPI.json(200, body)) do |api|
        assert_raises(Fingerly::Error) { client(api).events.get("r1") }
        assert_raises(Fingerly::Error) { client(api).events.verify("r1", consume: false) }
      end
    end
  end

  # The event object always sends id and provider, null for an agent that did
  # not name itself, so a missing key is an error there; the agent sightings
  # answer may leave them out.
  def test_an_event_ai_agent_requires_its_id_and_provider_keys
    %w[id provider].each do |key|
      event = Fixtures.event
      event["visitor"] = event["visitor"].merge("kind" => "ai_bot", "ai" => AI.except(key))
      error = assert_raises(Fingerly::Error, key) { Fingerly::EventObject.new(event) }

      assert_equal "Fingerly API returned an event's AI agent without #{key}", error.message
      assert_nil Fingerly::AiAgent.new(AI.except(key)).public_send(key)
    end

    event = Fixtures.event
    undeclared = AI.merge("id" => nil, "provider" => nil, "declared" => false)
    event["visitor"] = event["visitor"].merge("kind" => "ai_bot", "ai" => undeclared)
    ai = Fingerly::EventObject.new(event).visitor.ai

    assert_nil ai.id
    assert_nil ai.provider
    refute_predicate ai, :declared?
  end

  # One unusable item is that request's answer, unknown; the others still
  # read. Only a body that is not an answer at all is an error.
  def test_a_sighting_whose_ai_lacks_its_verification_reads_as_unknown
    good = { "ttl" => 60, "visitor_kind" => "human" }
    payload = { "rules_version" => "r1",
                "items" => [{ "ttl" => 60, "visitor_kind" => "ai_bot",
                              "ai" => AI.except("verification") }, good, "GPTBot", nil] }
    report = Fingerly::AgentSightingsReport.new(payload)

    assert_equal 4, report.items.size
    assert_same Fingerly::AgentSightings::UNKNOWN, report.items[0]
    assert_equal "human", report.items[1].visitor_kind
    assert_same Fingerly::AgentSightings::UNKNOWN, report.items[2]
    assert_same Fingerly::AgentSightings::UNKNOWN, report.items[3]
    assert_raises(Fingerly::Error) do
      Fingerly::AgentSightingsReport.new("rules_version" => "r1", "items" => {})
    end
  end

  # Every key of the event object is required, and each has one type: an
  # answer that breaks either is an error where it is read.
  def test_a_missing_key_or_a_value_of_another_type_is_an_error
    broken = [
      Fixtures.event.except("tag"), Fixtures.event.except("signals"),
      Fixtures.event("request_id" => 1), Fixtures.event("occurred_at" => "yesterday"),
      Fixtures.event("visitor" => nil), Fixtures.event("risk" => { "score" => "12" }),
      Fixtures.event("signals" => { "vpn" => "found" }), Fixtures.event("velocity" => []),
      Fixtures.event("device" => { "platform" => "web" }), Fixtures.event("network" => 5),
      nested("visitor", "identifiable", "yes"), nested("visitor", "confidence", nil),
      nested("visitor", "id", 7), nested("sdk", "key_id", nil),
      nested("velocity", "hours_1", nil), nested("page", "path", nil)
    ]

    broken.each do |body|
      assert_raises(Fingerly::Error, body.inspect[0, 80]) { Fingerly::EventObject.new(body) }
    end
  end

  def test_a_group_entry_of_another_shape_is_an_error
    [{ "result" => "found" }, { "result" => 1, "confidence" => nil, "partial" => false,
                                "reason" => nil, "fired" => [] },
     { "result" => "found", "confidence" => nil, "partial" => false, "reason" => nil,
       "fired" => [{ "signal" => "vpn", "weight" => "9", "confidence" => nil }] }].each do |entry|
      body = Fixtures.event
      body["signals"]["vpn"] = entry
      assert_raises(Fingerly::Error, entry.inspect) { Fingerly::EventObject.new(body) }
    end
  end

  def test_the_read_and_the_list_are_checked_too
    read = Fixtures.body("event_read")
    [read.except("consumed_at"), read.merge("has_document" => "no"), read.merge("event" => nil),
     read.merge("consumed_at" => "soon"), read.merge("document" => "x")].each do |body|
      FakeAPI.run(FakeAPI.json(200, JSON.generate(body))) do |api|
        assert_raises(Fingerly::Error, body.keys.inspect) { client(api).events.get("r1") }
      end
    end
  end

  def test_a_page_of_another_shape_is_an_error
    ['{"rows":["row",5],"page":1,"page_size":1}', '{"rows":{"a":1},"page":1,"page_size":1}',
     '{"rows":[],"page":"1","page_size":null}', '{"rows":[],"page":1}'].each do |body|
      FakeAPI.run(FakeAPI.json(200, body)) do |api|
        assert_raises(Fingerly::Error) { client(api).events.list }
      end
    end
  end

  def test_the_error_names_the_part_and_the_key
    error = assert_raises(Fingerly::Error) do
      Fingerly::EventObject.new(nested("visitor", "confidence", "high"))
    end

    assert_equal "Fingerly API returned an event visitor whose confidence is not an integer",
                 error.message
  end

  def test_a_webhook_envelope_of_another_shape_reads_as_absent
    event = Fingerly::WebhookEvent.new("id" => 1, "type" => ["x"], "version" => "1",
                                       "data" => "payload")

    assert_nil event.id
    assert_nil event.type
    assert_nil event.version
    assert_equal({}, event.data)
  end

  def test_identification_data_of_another_shape_is_an_error
    [Fingerly::WebhookEventType::IDENTIFICATION_COMPLETED,
     Fingerly::WebhookEventType::VISITOR_SUSPECT,
     Fingerly::WebhookEventType::IDENTIFICATION_REFUSED].each do |type|
      [{ "request_id" => "r1" }, "payload", nil].each do |data|
        assert_raises(Fingerly::Error, type) do
          Fingerly::WebhookEvent.new("id" => "e1", "type" => type, "data" => data)
        end
      end
    end
  end

  private

  # A complete event object with one key of one part changed.
  def nested(part, key, value)
    event = Fixtures.event
    event[part] = event.fetch(part).merge(key => value)
    event
  end

  def client(api)
    Fingerly::Client.new(secret_key: SECRET_KEY, endpoint: api.origin,
                         allow_insecure_loopback: true)
  end
end
