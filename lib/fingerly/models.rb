# frozen_string_literal: true

require "time"

module Fingerly
  # One signal that contributed to an event's suspect score.
  #
  # A group with several signals that fired has one trigger per signal, each
  # naming the group in {#group}:
  #
  #   event.triggers.select { |t| t.group == Fingerly::Signal::VPN }
  #
  # The +SIGNAL_*+ constants are the same strings as {Signal}'s.
  class EventTrigger
    SIGNAL_ATTESTATION_FAILED = Signal::ATTESTATION_FAILED
    SIGNAL_ATTESTATION_MISSING = Signal::ATTESTATION_MISSING
    SIGNAL_ATTESTATION_DOWNGRADE = Signal::ATTESTATION_DOWNGRADE
    SIGNAL_DEVICE_INCONSISTENT = Signal::DEVICE_INCONSISTENT
    SIGNAL_REPORT_INCOMPLETE = Signal::REPORT_INCOMPLETE
    SIGNAL_PROBE_ERRORS = Signal::PROBE_ERRORS
    SIGNAL_FETCH_METADATA_MISSING = Signal::FETCH_METADATA_MISSING
    SIGNAL_WEB_TICKET_MISSING = Signal::WEB_TICKET_MISSING
    SIGNAL_WEB_TICKET_INVALID = Signal::WEB_TICKET_INVALID
    SIGNAL_TAMPERING = Signal::TAMPERING
    SIGNAL_BROWSER_TAMPERING = Signal::BROWSER_TAMPERING
    SIGNAL_CUSTOM_ROOT_CA = Signal::CUSTOM_ROOT_CA
    SIGNAL_SECONDARY_USER_PROFILE = Signal::SECONDARY_USER_PROFILE

    V3_SIGNALS = [
      SIGNAL_ATTESTATION_FAILED,
      SIGNAL_ATTESTATION_DOWNGRADE,
      SIGNAL_DEVICE_INCONSISTENT,
      SIGNAL_REPORT_INCOMPLETE,
      SIGNAL_PROBE_ERRORS,
      SIGNAL_FETCH_METADATA_MISSING,
      SIGNAL_WEB_TICKET_MISSING,
      SIGNAL_WEB_TICKET_INVALID,
      SIGNAL_TAMPERING,
      SIGNAL_CUSTOM_ROOT_CA,
      SIGNAL_SECONDARY_USER_PROFILE
    ].freeze

    # @return [String, nil] the signal that fired, such as +vpn_public+; see
    #   {Signal}. {#group} is the group it was scored under.
    attr_reader :signal
    # @return [String, nil] the group the signal was scored under, such as
    #   +vpn+; see {Signal}. Compare this, not {#signal}, with a group. Nil
    #   from a server that does not send it.
    attr_reader :group
    # @return [Integer] what this signal added to the score
    attr_reader :weight
    # @return [String, nil] +low+, +medium+ or +high+; see {Confidence}
    attr_reader :confidence

    # @api private
    def initialize(payload)
      @signal = Models.string(payload["signal"])
      @group = Models.string(payload["group"])
      @weight = payload["weight"].is_a?(Integer) ? payload["weight"] : 0
      @confidence = Models.string(payload["confidence"])
      freeze
    end

    def inspect
      "#<Fingerly::EventTrigger #{group}/#{signal}=#{weight}>"
    end
  end

  # What one group's check answered on an event: one value of {Checks}.
  #
  # Compare {#result} with the {CheckResult} constants, never with truthiness:
  #
  #   event.checks&.vpn&.result == Fingerly::CheckResult::FOUND
  class Check
    # @return [String] +found+, +not_found+ or +not_checked+; see
    #   {CheckResult}. +not_found+ means checked and not found; it does not
    #   mean proven absent.
    attr_reader :result
    # @return [String, nil] why the group was not checked, such as
    #   +no_history+; see {CheckReason}. Set only with +not_checked+, and open
    #   to reasons the API adds later.
    attr_reader :reason
    # @return [String, nil] +low+, +medium+ or +high+, the strongest of the
    #   group's triggers; see {Confidence}. Set only with +found+.
    attr_reader :confidence
    # @return [Boolean] true when the result is +not_found+ and some of the
    #   group's checks could not run on this event
    attr_reader :partial

    # One value of +checks+, or nil when it is not a check of the documented
    # shape.
    #
    # @api private
    def self.from(value)
      return nil unless value.is_a?(Hash) && value["result"].is_a?(String)

      new(value)
    end

    # @api private
    def initialize(payload)
      @result = payload["result"]
      @reason = Models.string(payload["reason"])
      @confidence = Models.string(payload["confidence"])
      @partial = payload["partial"] == true
      freeze
    end

    def partial? = partial

    def inspect
      "#<Fingerly::Check result=#{result.inspect} reason=#{reason.inspect} " \
        "confidence=#{confidence.inspect} partial=#{partial}>"
    end
  end

  # An event's checks: one {Check} per group that applies on its platform.
  #
  # Each group has a reader named for it, nil when the event has no entry for
  # that group. A group the API adds after this SDK was released is kept in
  # {#others}, and {#[]} and {#each} reach every group either way.
  #
  #   case event.checks&.vpn&.result
  #   when Fingerly::CheckResult::FOUND then "VPN"
  #   when Fingerly::CheckResult::NOT_FOUND then "no VPN found"
  #   else "not checked"
  #   end
  class Checks
    include Enumerable

    # Every group this SDK has a reader for, in the server's catalogue order.
    GROUPS = [
      Signal::TOR, Signal::IOS_SIMULATOR, Signal::MITM_ATTACK, Signal::FRIDA_DETECTED,
      Signal::VIRTUAL_MACHINE, Signal::REMOTE_CONTROL, Signal::DATACENTER_PROXY,
      Signal::IP_BLOCKLIST, Signal::ROOTED_DEVICE, Signal::BOOTLOADER_UNLOCKED,
      Signal::JAILBROKEN_DEVICE, Signal::ANDROID_EMULATOR, Signal::CLONED_APP,
      Signal::BROWSER_TAMPERING, Signal::FINGERPRINT_SUPPRESSED, Signal::IDENTITY_OBFUSCATED,
      Signal::DEVELOPER_TOOLS, Signal::DEVICE_FARM, Signal::BOT, Signal::IP_REPUTATION,
      Signal::RESIDENTIAL_PROXY, Signal::PRIVACY_SETTINGS, Signal::EMBEDDED_WEB_VIEW,
      Signal::HIGH_ACTIVITY, Signal::LOCATION_SPOOFING, Signal::VPN, Signal::INCOGNITO_MODE,
      Signal::ACTIVE_CALL, Signal::ATTESTATION_MISSING, Signal::ATTESTATION_FAILED,
      Signal::DEVICE_INCONSISTENT, Signal::REPORT_INCOMPLETE, Signal::CUSTOM_ROOT_CA,
      Signal::SECONDARY_USER_PROFILE, Signal::PRIVATE_PROFILE, Signal::NETWORK_ANOMALY
    ].freeze

    # @!method tor
    #   @return [Check, nil] the +tor+ group's check; every name in {GROUPS}
    #     has a reader like it
    GROUPS.each { |group| attr_reader group.to_sym }

    # @return [Hash{String=>Check}] the groups this SDK has no reader for, by
    #   key; empty when there are none
    attr_reader :others

    # The +checks+ object of an event, or nil when the event has none.
    #
    # @api private
    def self.from(value)
      value.is_a?(Hash) ? new(value) : nil
    end

    # @api private
    def initialize(payload)
      known = {}
      others = {}
      payload.each do |key, value|
        check = Check.from(value)
        next if check.nil? || !key.is_a?(String)

        (GROUPS.include?(key) ? known : others)[key] = check
      end
      GROUPS.each { |group| instance_variable_set(:"@#{group}", known[group]) }
      @others = others.freeze
      @all = GROUPS.filter_map { |group| [group, known[group]] if known[group] }
                   .to_h.merge(@others).freeze
      freeze
    end

    # The check of any group, known to this SDK or not.
    #
    # @param group [String] a group key, such as {Signal::VPN}
    # @return [Check, nil]
    def [](group)
      @all[group]
    end

    # Yields each group present and its check, known groups first in
    # catalogue order, then {#others}.
    def each(&block)
      @all.each(&block)
    end

    # @return [Hash{String=>Check}] every group present, by key
    def to_h
      @all
    end

    def inspect
      "#<Fingerly::Checks #{@all.map { |group, check| "#{group}=#{check.result}" }.join(" ")}>"
    end
  end

  # When an event's visitor was first and last seen, as of that event.
  # Visitors are per project, so a visit in another environment counts.
  class VisitorTimes
    # @return [Time] when this visitor ID was created in this project
    attr_reader :first_seen_at
    # @return [Time, nil] the last time this visitor was identified before
    #   this event; nil for a new visitor. Exact within the last 25 hours,
    #   otherwise to within a day.
    attr_reader :last_seen_at

    # The +visitor+ object of an event, or nil when the event has none or its
    # +first_seen_at+ is not an RFC 3339 time.
    #
    # @api private
    def self.from(value)
      return nil unless value.is_a?(Hash)

      first = Models.rfc3339(value["first_seen_at"])
      first && new(first, Models.rfc3339(value["last_seen_at"]))
    end

    # @api private
    def initialize(first_seen_at, last_seen_at)
      @first_seen_at = first_seen_at
      @last_seen_at = last_seen_at
      freeze
    end

    def inspect
      "#<Fingerly::VisitorTimes first_seen_at=#{first_seen_at.inspect} " \
        "last_seen_at=#{last_seen_at.inspect}>"
    end
  end

  # A count over three trailing windows, this event included: identifications
  # for +events+ and +ip_events+, distinct networks or countries for
  # +distinct_networks+ and +distinct_countries+.
  class VelocityWindow
    # @return [Integer] in the last five minutes
    attr_reader :minutes_5
    # @return [Integer] in the last hour
    attr_reader :hours_1
    # @return [Integer] in the last 24 hours
    attr_reader :hours_24

    # @api private
    def self.from(value)
      value.is_a?(Hash) ? new(value) : nil
    end

    # @api private
    def initialize(payload)
      @minutes_5 = VelocityWindow.count(payload["minutes_5"])
      @hours_1 = VelocityWindow.count(payload["hours_1"])
      @hours_24 = VelocityWindow.count(payload["hours_24"])
      freeze
    end

    # @api private
    def self.count(value)
      value.is_a?(Integer) && value >= 0 ? value : 0
    end

    def inspect
      "#<Fingerly::VelocityWindow minutes_5=#{minutes_5} hours_1=#{hours_1} " \
        "hours_24=#{hours_24}>"
    end
  end

  # How often an event's visitor and its address were identified around it.
  class Velocity
    # @return [VelocityWindow, nil] identifications of this visitor (an
    #   install, in an app) in this project, environment and platform
    attr_reader :events
    # @return [VelocityWindow, nil] identifications from this event's address,
    #   by any visitor, in this project, environment and platform
    attr_reader :ip_events
    # @return [VelocityWindow, nil] distinct networks (an IPv4 /24 or an IPv6
    #   /40) this visitor came from, this request's included; at most 48,
    #   meaning 48 or more, and can rarely be one low
    attr_reader :distinct_networks
    # @return [VelocityWindow, nil] distinct countries this visitor came
    #   from, this request's included; at most 16, meaning 16 or more
    attr_reader :distinct_countries

    # The +velocity+ object of an event, or nil when the event has none.
    #
    # @api private
    def self.from(value)
      value.is_a?(Hash) ? new(value) : nil
    end

    # @api private
    def initialize(payload)
      @events = VelocityWindow.from(payload["events"])
      @ip_events = VelocityWindow.from(payload["ip_events"])
      @distinct_networks = VelocityWindow.from(payload["distinct_networks"])
      @distinct_countries = VelocityWindow.from(payload["distinct_countries"])
      freeze
    end

    def inspect
      "#<Fingerly::Velocity events=#{events.inspect} ip_events=#{ip_events.inspect} " \
        "distinct_networks=#{distinct_networks.inspect} " \
        "distinct_countries=#{distinct_countries.inspect}>"
    end
  end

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

  # The AI agent behind an event whose +visitor_kind+ is
  # {VisitorKind::AI_BOT}.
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
  # event's +agent+, which are display text. {#id} names a claim, so a decision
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
    # @api private
    # @raise [Error] if it is present but not an AI agent of the documented
    #   shape
    def self.from(value)
      return nil if value.nil?
      return new(value) if value.is_a?(Hash)

      raise Error, "Fingerly API returned an AI agent that is not an object"
    end

    # @api private
    # @raise [Error] if a field is missing or of another type
    def initialize(payload)
      @id = Models.optional_string(payload, "id", "AI agent")
      @name = Models.required_string(payload, "name", "AI agent")
      @provider = Models.optional_string(payload, "provider", "AI agent")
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

    def inspect
      "#<Fingerly::AiAgent id=#{id.inspect} provider=#{provider.inspect} " \
        "purpose=#{purpose.inspect}>"
    end
  end

  # A stored identification event.
  #
  # {#suspect_score} is +nil+ when the request was not scored, which must not
  # be read as zero: a visitor about whom nothing fired scores 0, while a
  # submission that was never enriched has no score at all. {#scored?} states
  # the distinction at the call site.
  class Event
    # Fields copied straight from the response, in the order the API documents
    # them. Anything not listed stays reachable through {#raw}. +visitor_id+ is
    # +""+ when the submission was unidentifiable, +reason+ explains why
    # enrichment did not happen when unavailable, and +project_id+ is the UUID
    # string of the Fingerly project the event belongs to (nil on older servers).
    STRING_FIELDS = %w[
      request_id project_id visitor_id state reason environment platform sdk_platform
      sdk_version origin url_host url_path tag ip_network country_code
      country_name asn asn_name anonymity_network agent agent_version os
      device_kind visitor_kind suspect_level
    ].freeze

    STRING_FIELDS.each { |name| attr_reader name.to_sym }

    # @return [Time] when the request arrived
    attr_reader :occurred_at
    # @return [Integer, nil] the suspect score, or nil when unscored
    attr_reader :suspect_score
    # @return [Array<EventTrigger>] the signals behind the score, one per
    #   signal with its group; never nil, and empty when nothing fired
    attr_reader :triggers
    # @return [Checks, nil] one check per group that applies on the event's
    #   platform; nil on an unscored event or one stored before checks existed
    attr_reader :checks
    # @return [VisitorTimes, nil] when the visitor was first and last seen, as
    #   of this event; nil when unknown
    attr_reader :visitor
    # @return [Velocity, nil] how often the visitor and the address were
    #   identified in the windows up to this event; nil when unknown
    attr_reader :velocity
    # @return [AiAgent, nil] the AI agent behind the event, present only when
    #   +visitor_kind+ is {VisitorKind::AI_BOT}; see {AiAgent#verification}
    #   for whether its claim was confirmed.
    attr_reader :ai
    # @return [Hash, nil] an allow-listed view of the archived request, when
    #   one was kept: schema, request id, time, SDK, network, IP
    #   classification and city-level location, risk, attestation and
    #   velocity. It holds no raw signals, user agent or address, and its
    #   contents are not a public contract.
    attr_reader :document
    # @return [Hash] the response body exactly as it arrived, so a field the
    #   API adds after this SDK was released needs no upgrade
    attr_reader :raw

    # @param lenient_time [Boolean] keeps a missing or malformed
    #   +occurred_at+ as nil rather than raising, for +events.verify+, which
    #   answers +too_old+ for it
    # @api private
    # @raise [Error] if the event is not an object, or its +ai+ is not an AI
    #   agent of the documented shape
    def initialize(payload, lenient_time: false)
      raise Error, "Fingerly API returned an event that is not an object" unless payload.is_a?(Hash)

      # A value of another JSON type reads as absent, so every reader returns
      # the type it documents.
      STRING_FIELDS.each { |name| instance_variable_set(:"@#{name}", Models.string(payload[name])) }
      @occurred_at = if lenient_time
                       Models.rfc3339(payload["occurred_at"])
                     else
                       Models.parse_instant(payload["occurred_at"])
                     end
      @suspect_score = payload["suspect_score"].is_a?(Integer) ? payload["suspect_score"] : nil
      @has_document = payload["has_document"] == true
      triggers = payload["triggers"].is_a?(Array) ? payload["triggers"].grep(Hash) : []
      @triggers = triggers.map { |item| EventTrigger.new(item) }.freeze
      @checks = Checks.from(payload["checks"])
      @visitor = VisitorTimes.from(payload["visitor"])
      @velocity = Velocity.from(payload["velocity"])
      @ai = AiAgent.from(payload["ai"])
      @document = payload["document"].is_a?(Hash) ? payload["document"] : nil
      @raw = payload
      freeze
    end

    # Whether the full submission was archived.
    # @return [Boolean]
    def has_document?
      @has_document
    end

    # Whether the API assigned this event a suspect score.
    #
    # Prefer it to a nil check: it states the question being asked.
    # @return [Boolean]
    def scored?
      !@suspect_score.nil?
    end

    def inspect
      "#<Fingerly::Event request_id=#{request_id.inspect} visitor_id=#{visitor_id.inspect}>"
    end
  end

  # One page of events, newest first.
  class EventPage
    include Enumerable

    # @return [Array<Event>] the events on this page; never nil, possibly empty
    attr_reader :rows
    # @return [Integer] the one-based page number returned
    attr_reader :page
    # @return [Integer] rows per page the server applied
    attr_reader :page_size
    # @return [Hash] the response body exactly as it arrived
    attr_reader :raw

    # @api private
    # @raise [Error] if +rows+ is not a list of events
    def initialize(payload)
      rows = payload["rows"]
      unless rows.nil? || rows.is_a?(Array)
        raise Error, "Fingerly API returned an event page whose rows are not a list"
      end

      @rows = Array(rows).map { |item| Event.new(item) }.freeze
      @page = payload["page"].is_a?(Integer) ? payload["page"] : 0
      @page_size = payload["page_size"].is_a?(Integer) ? payload["page_size"] : 0
      @raw = payload
      freeze
    end

    # Yields each event, so a page is usable anywhere an Enumerable is.
    def each(&block)
      rows.each(&block)
    end

    def inspect
      "#<Fingerly::EventPage page=#{page} page_size=#{page_size} rows=#{rows.size}>"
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
  # as one of the {VerifyReason} strings. The score is not checked: apply your own
  # policy to {#event} after {#ok?}.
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
    # @return [Event, nil] the event read; nil only for +not_found+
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
  # {#data} is left as a plain Hash, so a new event type needs no SDK upgrade.
  class WebhookEvent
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
    # @return [Hash] the event-specific payload
    attr_reader :data
    # @return [Hash] the delivery body exactly as it arrived
    attr_reader :raw

    # @api private
    def initialize(payload)
      @id = Models.string(payload["id"])
      @type = Models.string(payload["type"])
      @version = payload["version"].is_a?(Integer) ? payload["version"] : nil
      @organization_id = Models.string(payload["organization_id"])
      @environment = Models.string(payload["environment"])
      @created_at = payload["created_at"] ? Models.parse_instant(payload["created_at"]) : nil
      @data = payload["data"].is_a?(Hash) ? payload["data"] : {}
      @raw = payload
      freeze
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
