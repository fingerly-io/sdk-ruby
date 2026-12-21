# frozen_string_literal: true

require "time"

module Fingerly
  # Whether an {AiAgent}'s claimed identity was confirmed, and by which check.
  #
  # The API always sends both values, so neither is ever nil.
  class AiVerification
    # @return [String] +signature+, +ip_list+, +reverse_dns+ or +none+;
    #   see {AiVerificationMethod}. Named for the wire field, so it hides
    #   +Object#method+ on this one class.
    attr_reader :method
    # @return [String] +pass+, +fail+ or +not_attempted+; see
    #   {AiVerificationResult}
    attr_reader :result

    # @api private
    # @raise [Error] if either value is missing or not a string
    def initialize(payload)
      @method = Models.required_string(payload, "method", "AI agent verification")
      @result = Models.required_string(payload, "result", "AI agent verification")
      freeze
    end

    def inspect
      "#<Fingerly::AiVerification method=#{@method.inspect} result=#{@result.inspect}>"
    end
  end

  # The AI agent behind an event whose +visitor.kind+ is
  # {VisitorKind::AI_BOT}: {EventVisitor#ai}, and {AgentSighting#ai}.
  #
  # The {#verification} result is {AiVerificationResult::PASS} (confirmed to
  # come from the operator it names), {AiVerificationResult::FAIL} (the name
  # is borrowed: the request did not come from that operator) or
  # {AiVerificationResult::NOT_ATTEMPTED} with method
  # {AiVerificationMethod::NONE} (it could not be confirmed; the name is only
  # the client's claim). Its method names which check confirmed it. {#id},
  # {#provider}, {#purpose}, {#runtime} and the verification
  # values are plain strings, so a value the API adds later still reads.
  #
  # Code compares {#id} and {#provider}, never {#name}, {#provider_name} or the
  # event's +device.agent+, which are display text. {#id} names a claim, so a decision
  # to let one agent in also checks the verification result:
  #
  #   ai.id == Fingerly::AiAgentId::CHATGPT_AGENT &&
  #     ai.verification.result == Fingerly::AiVerificationResult::PASS
  #
  # {#id} and {#provider} are present exactly when the agent is {#declared?};
  # every other field is always sent, so it is never nil: an answer without one
  # raises {Error} when it is read, never later in your code.
  class AiAgent
    # @return [String, nil] the agent, such as +chatgpt-agent+ or
    #   +claude-user+; see {AiAgentId}. Present exactly when {#declared?}.
    attr_reader :id
    # @return [String] the agent as its operator names it, such as
    #   +ChatGPT agent+ or +Claude-User+; display text, never compared
    attr_reader :name
    # @return [String, nil] the company that operates it, such as +openai+,
    #   +anthropic+ or +google+; see {AiProvider}. Present exactly when
    #   {#declared?}.
    attr_reader :provider
    # @return [String] the company's name, such as +OpenAI+; display text,
    #   never compared
    attr_reader :provider_name
    # @return [String] +training+, +search+, +user_fetch+ or +agent+; see
    #   {AiPurpose}
    attr_reader :purpose
    # @return [String] +provider_cloud+, +hosted_browser+ or +user_device+;
    #   see {AiRuntime}
    attr_reader :runtime
    # @return [Boolean] true when the agent named itself
    attr_reader :declared
    # @return [AiVerification] whether the claimed identity was confirmed
    attr_reader :verification

    # The +ai+ object of an answer, or nil when the answer has none.
    #
    # @param strict [Boolean] requires the +id+ and +provider+ keys, +null+ or
    #   not, as the event object always sends them; the agent sightings answer
    #   leaves them out for an agent that did not name itself
    # @api private
    # @raise [Error] if it is present but not an AI agent of the documented
    #   shape
    def self.from(value, strict: false)
      return nil if value.nil?
      return new(value, strict: strict) if value.is_a?(Hash)

      raise Error, "Fingerly API returned an AI agent that is not an object"
    end

    # @api private
    # @raise [Error] if a field is missing or of another type
    def initialize(payload, strict: false)
      @id = AiAgent.claim(payload, "id", strict)
      @name = Models.required_string(payload, "name", "AI agent")
      @provider = AiAgent.claim(payload, "provider", strict)
      @provider_name = Models.required_string(payload, "provider_name", "AI agent")
      @purpose = Models.required_string(payload, "purpose", "AI agent")
      @runtime = Models.required_string(payload, "runtime", "AI agent")
      declared = payload["declared"]
      unless [true, false].include?(declared)
        raise Error, "Fingerly API returned an AI agent without a boolean declared"
      end

      @declared = declared
      verification = payload["verification"]
      unless verification.is_a?(Hash)
        raise Error, "Fingerly API returned an AI agent without its verification"
      end

      @verification = AiVerification.new(verification)
      freeze
    end

    def declared? = declared

    # +id+ or +provider+: a string, or nil; with +strict+ the key must be sent.
    #
    # @api private
    def self.claim(payload, name, strict)
      return Models.string_field(payload, name, "an event's AI agent", null: true) if strict

      Models.optional_string(payload, name, "AI agent")
    end

    def inspect
      "#<Fingerly::AiAgent id=#{id.inspect} provider=#{provider.inspect} " \
        "purpose=#{purpose.inspect}>"
    end
  end

  # The first consumption of an event, from +fingerly.events.consume+.
  class EventConsumption
    # @return [String, nil] the consumed event's request id
    attr_reader :request_id
    # @return [String, nil] when it was consumed, as the API sent it (RFC 3339)
    attr_reader :consumed_at
    # @return [Boolean] true for the call that consumed the event
    attr_reader :first
    # @return [Hash] the response body exactly as it arrived
    attr_reader :raw

    # @api private
    def initialize(payload)
      @request_id = payload["request_id"].is_a?(String) ? payload["request_id"] : nil
      @consumed_at = payload["consumed_at"].is_a?(String) ? payload["consumed_at"] : nil
      @first = payload["first"] == true
      @raw = payload
      freeze
    end

    def first? = first

    def inspect
      "#<Fingerly::EventConsumption request_id=#{request_id.inspect} first=#{first}>"
    end
  end

  # The answer of +fingerly.events.verify+.
  #
  # {#reason} is +""+ when {#ok?}, and otherwise the first check that failed,
  # as one of the {VerifyReason} strings. The score is not judged: apply your
  # own policy to {#event} after {#ok?}.
  #
  #   result = fingerly.events.verify(request_id, tag: "checkout:8412")
  #   allow = result.ok? && result.event.risk.level != Fingerly::SuspectLevel::HIGH
  class EventVerification
    NOT_FOUND = VerifyReason::NOT_FOUND
    TOO_OLD = VerifyReason::TOO_OLD
    TAG_MISMATCH = VerifyReason::TAG_MISMATCH
    UNIDENTIFIABLE = VerifyReason::UNIDENTIFIABLE
    UNSCORED = VerifyReason::UNSCORED
    ALREADY_CONSUMED = VerifyReason::ALREADY_CONSUMED

    # Every failure reason, in the order the checks run.
    REASONS = [NOT_FOUND, TOO_OLD, TAG_MISMATCH, UNIDENTIFIABLE, UNSCORED, ALREADY_CONSUMED].freeze

    # @return [Boolean] whether every check passed
    attr_reader :ok
    # @return [String] the failed check, or +""+ when {#ok}
    attr_reader :reason
    # @return [EventObject, nil] the event read; nil only for +not_found+.
    #   Its +risk+ is never nil when {#ok?}.
    attr_reader :event

    # @api private
    def initialize(reason:, event:)
      @ok = reason.empty?
      @reason = reason
      @event = event
      freeze
    end

    def ok? = ok

    def inspect
      "#<Fingerly::EventVerification ok=#{ok} reason=#{reason.inspect}>"
    end
  end

  # What Apple holds for the device behind an event, from
  # +fingerly.device_check.query+. The bits mean what you decide; Fingerly
  # never reads them.
  class DeviceCheckBits
    # @return [Boolean] false when Apple holds no bits for the device yet;
    #   both bits are then false
    attr_reader :found
    # @return [Boolean] the first bit
    attr_reader :bit0
    # @return [Boolean] the second bit
    attr_reader :bit1
    # @return [String, nil] when the bits last changed, as +YYYY-MM+; nil when
    #   Apple holds no bits
    attr_reader :last_update
    # @return [Hash] the response body exactly as it arrived
    attr_reader :raw

    # @api private
    def initialize(payload)
      @found = payload["found"] == true
      @bit0 = payload["bit0"] == true
      @bit1 = payload["bit1"] == true
      @last_update = payload["last_update"].is_a?(String) ? payload["last_update"] : nil
      @raw = payload
      freeze
    end

    def found? = found

    def inspect
      "#<Fingerly::DeviceCheckBits found=#{found} bit0=#{bit0} bit1=#{bit1}>"
    end
  end

  # The bits Apple accepted, from +fingerly.device_check.write+.
  class DeviceCheckWrite
    # @return [Boolean, nil] the value set for the first bit; nil when the
    #   write left it out
    attr_reader :bit0
    # @return [Boolean, nil] the value set for the second bit; nil when the
    #   write left it out
    attr_reader :bit1
    # @return [Hash] the response body exactly as it arrived
    attr_reader :raw

    # @api private
    def initialize(payload)
      @bit0 = [true, false].include?(payload["bit0"]) ? payload["bit0"] : nil
      @bit1 = [true, false].include?(payload["bit1"]) ? payload["bit1"] : nil
      @raw = payload
      freeze
    end

    def inspect
      "#<Fingerly::DeviceCheckWrite bit0=#{bit0.inspect} bit1=#{bit1.inspect}>"
    end
  end

  # The envelope every webhook delivery shares.
  #
  # {#data} is typed by {#type}: an {EventObject} for
  # +identification.completed+ and +visitor.suspect+, a {Refusal} for
  # +identification.refused+, and the plain Hash for any other type, so a new
  # event type needs no SDK upgrade.
  #
  #   case delivery.type
  #   when Fingerly::WebhookEventType::VISITOR_SUSPECT
  #     review(delivery.data.visitor.id, delivery.data.risk.score)
  #   when Fingerly::WebhookEventType::IDENTIFICATION_REFUSED
  #     alert(delivery.data.reason)
  #   end
  class WebhookEvent
    # The types whose data is an {EventObject}.
    EVENT_TYPES = [
      WebhookEventType::IDENTIFICATION_COMPLETED, WebhookEventType::VISITOR_SUSPECT
    ].freeze
    # @return [String, nil] identifies this delivery. Persist it to
    #   deduplicate: a webhook may arrive more than once.
    attr_reader :id
    # @return [String, nil] the event name, such as +identification.completed+
    attr_reader :type
    # @return [Integer, nil] the envelope version
    attr_reader :version
    # @return [String, nil] the organization the event belongs to
    attr_reader :organization_id
    # @return [String, nil] the deployment the event came from
    attr_reader :environment
    # @return [Time, nil] when Fingerly recorded the event
    attr_reader :created_at
    # @return [EventObject, Refusal, Hash] the event-specific payload, typed by
    #   {#type}
    attr_reader :data
    # @return [Hash] the delivery body exactly as it arrived
    attr_reader :raw

    # @api private
    # @raise [Error] if the data of an identification webhook is not of its
    #   documented shape
    def initialize(payload)
      @id = Models.string(payload["id"])
      @type = Models.string(payload["type"])
      @version = payload["version"].is_a?(Integer) ? payload["version"] : nil
      @organization_id = Models.string(payload["organization_id"])
      @environment = Models.string(payload["environment"])
      @created_at = payload["created_at"] ? Models.parse_instant(payload["created_at"]) : nil
      @data = WebhookEvent.data(@type, payload["data"])
      @raw = payload
      freeze
    end

    # The data of a delivery, typed by its type.
    #
    # @api private
    def self.data(type, value)
      return EventObject.new(value) if EVENT_TYPES.include?(type)
      return Refusal.new(value) if type == WebhookEventType::IDENTIFICATION_REFUSED

      value.is_a?(Hash) ? value : {}
    end

    def inspect
      "#<Fingerly::WebhookEvent id=#{id.inspect} type=#{type.inspect}>"
    end
  end

  # One request your server served, as raw input for
  # +fingerly.agents.report_sightings+. Nothing here is judged by the SDK: the
  # server decides what sent it.
  class AgentSightingInput
    # @return [String] the +User-Agent+ header as received, or +""+
    attr_reader :user_agent
    # @return [String] the client's one IP literal, from a trusted source
    attr_reader :client_ip
    # @return [String, nil] the +Host+ the request was sent to
    attr_reader :host
    # @return [String, nil] the request method, sent as +method+
    attr_reader :request_method
    # @return [String, nil] the +Signature+ header
    attr_reader :signature
    # @return [String, nil] the +Signature-Input+ header
    attr_reader :signature_input
    # @return [String, nil] the +Signature-Agent+ header
    attr_reader :signature_agent
    # @return [Integer, nil] how many times this request was served since it
    #   was last reported, this one included
    attr_reader :count

    def initialize(user_agent:, client_ip:, host: nil, request_method: nil, signature: nil,
                   signature_input: nil, signature_agent: nil, count: nil)
      @user_agent = user_agent
      @client_ip = client_ip
      @host = host
      @request_method = request_method
      @signature = signature
      @signature_input = signature_input
      @signature_agent = signature_agent
      @count = count
      freeze
    end

    # @return [Hash{String=>Object}] the item as the API reads it
    def to_h
      {
        "user_agent" => user_agent, "client_ip" => client_ip, "host" => host,
        "method" => request_method, "signature" => signature,
        "signature_input" => signature_input, "signature_agent" => signature_agent,
        "count" => count
      }.compact
    end

    # The fields are a visitor's request; none of them is printed.
    def inspect
      "#<Fingerly::AgentSightingInput count=#{count.inspect}>"
    end
  end

  # What the server said sent one reported request.
  #
  # {AgentSightings::UNKNOWN} is the one answer that did not come from the
  # server: nothing is known yet, so serve the request as usual.
  class AgentSighting
    # @return [Integer] seconds this answer may be reused for the same user
    #   agent, address and +Signature-Agent+; 0 for a request carrying
    #   +Signature+ and +Signature-Input+
    attr_reader :ttl
    # @return [String] +human+, +ai_bot+, +automation+ or +search_crawler+;
    #   see {VisitorKind}. {VisitorKind::UNKNOWN}, with a ttl of 0, marks a
    #   request the server could not use; it is never remembered. The API can
    #   add values, so keep an +else+ branch.
    attr_reader :visitor_kind
    # @return [String, nil] the agent's name where the server knows it, such
    #   as +GPTBot+ or +Googlebot+
    attr_reader :agent
    # @return [AiAgent, nil] present when {#visitor_kind} is
    #   {VisitorKind::AI_BOT}
    attr_reader :ai

    # @api private
    # @raise [Error] if +ai+ is present but not an AI agent of the documented
    #   shape
    def initialize(payload)
      ttl = payload["ttl"]
      @ttl = ttl.is_a?(Integer) && ttl.positive? ? ttl : 0
      kind = payload["visitor_kind"]
      @visitor_kind = kind.is_a?(String) ? kind : ""
      @agent = payload["agent"].is_a?(String) ? payload["agent"] : nil
      @ai = AiAgent.from(payload["ai"])
      freeze
    end

    def inspect
      "#<Fingerly::AgentSighting visitor_kind=#{visitor_kind.inspect} agent=#{agent.inspect} " \
        "ttl=#{ttl}>"
    end
  end

  # The server's answer to +fingerly.agents.report_sightings+.
  class AgentSightingsReport
    # @return [String] names the classification rules; when it changes, every
    #   remembered answer is stale
    attr_reader :rules_version
    # @return [Array<AgentSighting>] one answer per reported request, in the
    #   same order. An item that is not an answer of the documented shape,
    #   such as one whose +ai+ lacks its verification, is
    #   {AgentSightings::UNKNOWN}: the others still count.
    attr_reader :items
    # @return [Hash] the response body exactly as it arrived
    attr_reader :raw

    # @api private
    # @raise [Error] if the body is not an answer of this shape
    def initialize(payload)
      items = payload["items"]
      version = payload["rules_version"]
      unless items.is_a?(Array) && version.is_a?(String)
        raise Error, "Fingerly API returned an agent sightings answer of another shape"
      end

      @rules_version = version
      @items = items.map { |item| AgentSightingsReport.answer(item) }.freeze
      @raw = payload
      freeze
    end

    # One item as an answer, or {AgentSightings::UNKNOWN} when it is not one.
    #
    # @api private
    def self.answer(item)
      return AgentSightings::UNKNOWN unless item.is_a?(Hash)

      AgentSighting.new(item)
    rescue Error
      AgentSightings::UNKNOWN
    end

    def inspect
      "#<Fingerly::AgentSightingsReport rules_version=#{rules_version.inspect} " \
        "items=#{items.size}>"
    end
  end

  # Shared decoding helpers.
  #
  # @api private
  module Models
    module_function

    # @return [String, nil] the value when it is a string, otherwise nil
    def string(value)
      value.is_a?(String) ? value : nil
    end

    # A string field the contract requires.
    #
    # @raise [Error] if it is missing or not a string
    def required_string(payload, name, what)
      value = payload[name]
      return value if value.is_a?(String)

      raise Error, "Fingerly API returned an #{what} without a string #{name}"
    end

    # A string field the contract allows to be absent.
    #
    # @return [String, nil] the value, or nil when it is absent or null
    # @raise [Error] if it is present but not a string
    def optional_string(payload, name, what)
      value = payload[name]
      return value if value.nil? || value.is_a?(String)

      raise Error, "Fingerly API returned an #{what} with a #{name} that is not a string"
    end

    # The value of a key the contract requires, +null+ or not.
    #
    # @raise [Error] if the key is missing
    def field(payload, name, what)
      return payload[name] if payload.key?(name)

      raise Error, "Fingerly API returned #{what} without #{name}"
    end

    # @return [String, nil] a required string; nil only when +null+ is
    #   allowed and sent
    # @raise [Error] if it is missing or of another type
    def string_field(payload, name, what, null: false)
      typed_field(payload, name, what, String, "a string", null)
    end

    # @return [Integer, nil] a required integer; nil only when +null+ is
    #   allowed and sent
    # @raise [Error] if it is missing or of another type
    def integer_field(payload, name, what, null: false)
      typed_field(payload, name, what, Integer, "an integer", null)
    end

    # @return [Array] a required list
    # @raise [Error] if it is missing or of another type
    def list_field(payload, name, what)
      typed_field(payload, name, what, Array, "a list", false)
    end

    # @return [Boolean] a required boolean, which is never +null+
    # @raise [Error] if it is missing or of another type
    def boolean_field(payload, name, what)
      value = field(payload, name, what)
      return value if [true, false].include?(value)

      raise Error, "Fingerly API returned #{what} whose #{name} is not a boolean"
    end

    # @return [Time, nil] a required RFC 3339 time; nil only when +null+ is
    #   allowed and sent
    # @raise [Error] if it is missing or not an RFC 3339 time
    def time_field(payload, name, what, null: false)
      value = field(payload, name, what)
      return nil if null && value.nil?

      rfc3339(value) || raise(Error, "Fingerly API returned #{what} whose #{name} is not RFC 3339")
    end

    # A required object, read by the block; nil only when +null+ is allowed
    # and sent.
    #
    # @raise [Error] if it is missing or not an object
    def object_field(payload, name, what, null: false)
      value = typed_field(payload, name, what, Hash, "an object", null)
      value.nil? ? nil : yield(value)
    end

    # A required part of an event object, read by its own class; nil only
    # when +null+ is allowed and sent.
    #
    # @raise [Error] if it is missing or not an object of the part's shape
    def part(payload, name, what, type, null: false)
      object_field(payload, name, what, null: null) { |hash| type.new(hash) }
    end

    # @api private
    def typed_field(payload, name, what, type, noun, null)
      value = field(payload, name, what)
      return value if value.is_a?(type) || (null && value.nil?)

      raise Error, "Fingerly API returned #{what} whose #{name} is not #{noun}"
    end

    # Reads an RFC 3339 timestamp into a Time.
    #
    # @raise [Error] if the API sent something that is not one
    def parse_instant(value)
      Time.iso8601(value.to_s)
    rescue ArgumentError, TypeError
      raise Error, "Fingerly API returned a timestamp that is not RFC 3339"
    end

    RFC3339 = /\A\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})\z/

    # A strict RFC 3339 date-time, or nil for anything else, a date alone
    # included.
    def rfc3339(value)
      return nil unless value.is_a?(String) && value.match?(RFC3339)

      Time.iso8601(value.upcase)
    rescue ArgumentError
      nil
    end
  end
end
