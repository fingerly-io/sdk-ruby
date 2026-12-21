# frozen_string_literal: true

module Fingerly
  # What every part of an event object shares: it is read from a JSON object,
  # keeps that object in {#raw}, and is frozen once read.
  #
  # Every key the contract lists is required: a missing key, or a value of
  # another JSON type, raises {Error} where the answer is read, never later in
  # your code. A key that can be +null+ reads as +nil+. A key this SDK does not
  # know is kept in {#raw}, and a value of a closed set that this SDK does not
  # know arrives as the plain string it is, so a newer server needs no upgrade.
  class EventPart
    # @return [Hash] the object exactly as it arrived, keys this SDK does not
    #   know included
    attr_reader :raw

    # @api private
    # @raise [Error] if the value is not a JSON object
    def initialize(payload, what)
      raise Error, "Fingerly API returned #{what} that is not an object" unless payload.is_a?(Hash)

      @raw = payload
    end

    # Prints the values read, never {#raw}.
    def inspect
      values = (instance_variables - [:@raw]).map do |name|
        "#{name.to_s.delete_prefix("@")}=#{instance_variable_get(name).inspect}"
      end
      "#<#{self.class.name} #{values.join(" ")}>"
    end
  end

  # The page a report came from: {EventObject#page}.
  class EventPage < EventPart
    # @return [String] the page's host, such as +shop.example.com+
    attr_reader :host
    # @return [String] the page's path; +/+ when the report named only a host
    attr_reader :path

    # @api private
    def initialize(payload)
      super(payload, "an event page")
      @host = Models.string_field(payload, "host", "an event page")
      @path = Models.string_field(payload, "path", "an event page")
      freeze
    end
  end

  # Who an event's visitor is: {EventObject#visitor}.
  class EventVisitor < EventPart
    WHAT = "an event visitor"

    # @return [String, nil] who this visitor is, stable across their visits;
    #   nil exactly when {#identifiable?} is false
    attr_reader :id
    # @return [String] +human+, +ai_bot+, +automation+ or +search_crawler+;
    #   see {VisitorKind}
    attr_reader :kind
    # @return [Boolean] false when the report carried too little to identify
    #   anyone
    attr_reader :identifiable
    # @return [Boolean] whether this is the first time this visitor was seen;
    #   false when not identifiable
    attr_reader :is_new
    # @return [Integer] how sure the identification is, 0 to 100; 0 when not
    #   identifiable
    attr_reader :confidence
    # @return [Time, nil] when this visitor was first seen; nil when not
    #   identifiable or the time was not recorded
    attr_reader :first_seen_at
    # @return [Time, nil] when this visitor was seen before this event; nil on
    #   a first visit, when not identifiable, or when the time was not recorded
    attr_reader :last_seen_at
    # @return [AiAgent, nil] the AI agent, present only when {#kind} is
    #   {VisitorKind::AI_BOT}
    attr_reader :ai

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @id = Models.string_field(payload, "id", WHAT, null: true)
      @kind = Models.string_field(payload, "kind", WHAT)
      @identifiable = Models.boolean_field(payload, "identifiable", WHAT)
      @is_new = Models.boolean_field(payload, "is_new", WHAT)
      @confidence = Models.integer_field(payload, "confidence", WHAT)
      @first_seen_at = Models.time_field(payload, "first_seen_at", WHAT, null: true)
      @last_seen_at = Models.time_field(payload, "last_seen_at", WHAT, null: true)
      @ai = AiAgent.from(Models.field(payload, "ai", WHAT), strict: true)
      freeze
    end

    def identifiable? = identifiable
    def new? = is_new
  end

  # An event's score, its level and the threshold that banded it:
  # {EventObject#risk}.
  class EventRisk < EventPart
    WHAT = "an event risk"

    # @return [Integer] the weighted sum of the signals that counted, 0 to
    #   65,535
    attr_reader :score
    # @return [String] +low+, +medium+ or +high+; see {SuspectLevel}
    attr_reader :level
    # @return [Integer, nil] the project's threshold the level was set
    #   against; nil on an event recorded before it was kept
    attr_reader :threshold

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @score = Models.integer_field(payload, "score", WHAT)
      @level = Models.string_field(payload, "level", WHAT)
      @threshold = Models.integer_field(payload, "threshold", WHAT, null: true)
      freeze
    end
  end

  # One signal that counts in a group: an item of {EventSignalGroup#fired}.
  class EventFiredSignal < EventPart
    WHAT = "a fired signal"

    # @return [String] the signal, such as +vpn_public+; see {Signal}
    attr_reader :signal
    # @return [Integer] what this signal added to the score
    attr_reader :weight
    # @return [String, nil] +low+, +medium+ or +high+; see {Confidence}. Nil
    #   when the signal carries none.
    attr_reader :confidence

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @signal = Models.string_field(payload, "signal", WHAT)
      @weight = Models.integer_field(payload, "weight", WHAT)
      @confidence = Models.string_field(payload, "confidence", WHAT, null: true)
      freeze
    end
  end

  # One group's answer on an event: a value of {EventSignals}.
  #
  # Compare {#result} with the {CheckResult} constants:
  #
  #   event.signals&.vpn&.result == Fingerly::CheckResult::FOUND
  class EventSignalGroup < EventPart
    WHAT = "a signal group"

    # @return [String] +found+, +not_found+ or +not_checked+; see
    #   {CheckResult}. +not_found+ means checked and not found; it does not
    #   mean proven absent.
    attr_reader :result
    # @return [String, nil] +low+, +medium+ or +high+, the strongest of
    #   {#fired}; see {Confidence}. Set only with +found+.
    attr_reader :confidence
    # @return [Boolean] true when the result is +not_found+ and some of the
    #   group's signals could not run on this event
    attr_reader :partial
    # @return [String, nil] why the group was not checked, such as
    #   +no_history+; see {CheckReason}. Set only with +not_checked+.
    attr_reader :reason
    # @return [Array<EventFiredSignal>] the signals that counted, each with
    #   its weight; empty unless the result is +found+
    attr_reader :fired

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @result = Models.string_field(payload, "result", WHAT)
      @confidence = Models.string_field(payload, "confidence", WHAT, null: true)
      @partial = Models.boolean_field(payload, "partial", WHAT)
      @reason = Models.string_field(payload, "reason", WHAT, null: true)
      @fired = Models.list_field(payload, "fired", WHAT).map do |item|
        EventFiredSignal.new(item)
      end.freeze
      freeze
    end

    def found? = result == CheckResult::FOUND
    def partial? = partial
  end

  # Every signal group's answer on a scored event: {EventObject#signals}.
  #
  # Each group has a reader named for it, nil when the event did not record
  # that group. A group the API adds after this SDK was released is kept in
  # {#others}, and {#[]} and {#each} reach every group either way.
  #
  #   case event.signals&.vpn&.result
  #   when Fingerly::CheckResult::FOUND then "VPN"
  #   when Fingerly::CheckResult::NOT_FOUND then "no VPN found"
  #   else "not checked"
  #   end
  class EventSignals < EventPart
    include Enumerable

    # Every group this SDK has a reader for, in the server's catalogue order.
    GROUPS = [
      Signal::TOR, Signal::IOS_SIMULATOR, Signal::MITM_ATTACK, Signal::INSTRUMENTATION_DETECTED,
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
    #   @return [EventSignalGroup, nil] the +tor+ group's answer; every name in
    #     {GROUPS} has a reader like it
    GROUPS.each { |group| attr_reader group.to_sym }

    # @return [Hash{String=>EventSignalGroup, nil}] the groups this SDK has no
    #   reader for, by key; empty when there are none
    attr_reader :others

    # @api private
    def initialize(payload)
      super(payload, "an event's signals")
      groups = payload.to_h do |key, value|
        [key, value.nil? ? nil : EventSignalGroup.new(value)]
      end
      GROUPS.each { |group| instance_variable_set(:"@#{group}", groups[group]) }
      @others = groups.except(*GROUPS).freeze
      @all = GROUPS.to_h { |group| [group, groups[group]] }.merge(@others).freeze
      freeze
    end

    # The answer of any group, known to this SDK or not.
    #
    # @param group [String] a group key, such as {Signal::VPN}
    # @return [EventSignalGroup, nil]
    def [](group)
      @all[group]
    end

    # Yields every group and its answer, known groups first in catalogue
    # order (nil for one the event did not record), then {#others}.
    def each(&block)
      @all.each(&block)
    end

    # @return [Hash{String=>EventSignalGroup, nil}] every group, by key
    def to_h
      @all
    end

    def inspect
      found = @all.filter_map { |group, entry| group if entry&.found? }
      "#<Fingerly::EventSignals found=#{found.inspect}>"
    end
  end

  # The browser or app that sent a report: {EventDevice#agent}.
  class EventDeviceAgent < EventPart
    # @return [String] the browser or app by name, such as +Chrome+; see
    #   {Browser}. Display text that can name values not listed there.
    attr_reader :name
    # @return [String, nil] the browser's major version; nil on an app
    attr_reader :version

    # @api private
    def initialize(payload)
      super(payload, "an event device agent")
      @name = Models.string_field(payload, "name", "an event device agent")
      @version = Models.string_field(payload, "version", "an event device agent", null: true)
      freeze
    end
  end

  # What a report came from: {EventObject#device}.
  class EventDevice < EventPart
    WHAT = "an event device"

    # @return [String] what the report was scored as: +web+, +android+ or
    #   +ios+; see {Platform}
    attr_reader :platform
    # @return [String, nil] +desktop+, +mobile+, +tablet+ or +server+; see
    #   {DeviceKind}. Nil when unknown.
    attr_reader :kind
    # @return [String, nil] the operating system, without a release; see
    #   {OperatingSystem}. Nil when unknown.
    attr_reader :os
    # @return [EventDeviceAgent, nil] the browser or app; nil when unknown
    attr_reader :agent

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @platform = Models.string_field(payload, "platform", WHAT)
      @kind = Models.string_field(payload, "kind", WHAT, null: true)
      @os = Models.string_field(payload, "os", WHAT, null: true)
      @agent = Models.part(payload, "agent", WHAT, EventDeviceAgent, null: true)
      freeze
    end
  end

  # The SDK that sent a report and the key it used: {EventObject#sdk}.
  class EventSdk < EventPart
    WHAT = "an event SDK"

    # @return [String] the SDK, such as +web+ or +react-native-ios+; see
    #   {SdkPlatform}
    attr_reader :platform
    # @return [String] the SDK's version
    attr_reader :version
    # @return [String] the SDK key the report was sent with
    attr_reader :key_id

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @platform = Models.string_field(payload, "platform", WHAT)
      @version = Models.string_field(payload, "version", WHAT)
      @key_id = Models.string_field(payload, "key_id", WHAT)
      freeze
    end
  end

  # The autonomous system an address belongs to: {EventNetwork#asn}.
  class EventAsn < EventPart
    # @return [Integer] the AS number, such as +3320+
    attr_reader :number
    # @return [String, nil] the network's name; nil when unknown
    attr_reader :name

    # @api private
    def initialize(payload)
      super(payload, "an event ASN")
      @number = Models.integer_field(payload, "number", "an event ASN")
      @name = Models.string_field(payload, "name", "an event ASN", null: true)
      freeze
    end
  end

  # The country an address is in: {EventNetwork#location}.
  class EventLocation < EventPart
    # @return [String] the ISO 3166 two letter country code
    attr_reader :country_code
    # @return [String] the country's English name
    attr_reader :country_name

    # @api private
    def initialize(payload)
      super(payload, "an event location")
      @country_code = Models.string_field(payload, "country_code", "an event location")
      @country_name = Models.string_field(payload, "country_name", "an event location")
      freeze
    end
  end

  # What is known about a request's address: {EventObject#network}.
  class EventNetwork < EventPart
    WHAT = "an event network"

    # @return [String] the network the request came from: an IPv4 /24 or an
    #   IPv6 /40, never the address
    attr_reader :ip_network
    # @return [EventAsn, nil] the autonomous system; nil when unknown
    attr_reader :asn
    # @return [EventLocation, nil] the country; nil when unknown
    attr_reader :location
    # @return [String, nil] +tor+, +relay+, +vpn+, +proxy+, +hosting+, or
    #   +none+ for an ordinary address; see {Anonymity}. Nil when the address
    #   could not be classified.
    attr_reader :anonymity

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @ip_network = Models.string_field(payload, "ip_network", WHAT)
      @asn = Models.part(payload, "asn", WHAT, EventAsn, null: true)
      @location = Models.part(payload, "location", WHAT, EventLocation, null: true)
      @anonymity = Models.string_field(payload, "anonymity", WHAT, null: true)
      freeze
    end
  end

  # The four counts of one window of {EventVelocity}. Each count includes this
  # event and is nil when it was not counted.
  class EventVelocityWindow < EventPart
    WHAT = "an event velocity window"

    # @return [Integer, nil] identifications of this visitor
    attr_reader :events
    # @return [Integer, nil] identifications from this address, by anyone
    attr_reader :ip_events
    # @return [Integer, nil] networks (an IPv4 /24 or an IPv6 /40) this
    #   visitor was seen from
    attr_reader :distinct_networks
    # @return [Integer, nil] countries this visitor was seen from
    attr_reader :distinct_countries

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @events = Models.integer_field(payload, "events", WHAT, null: true)
      @ip_events = Models.integer_field(payload, "ip_events", WHAT, null: true)
      @distinct_networks = Models.integer_field(payload, "distinct_networks", WHAT, null: true)
      @distinct_countries = Models.integer_field(payload, "distinct_countries", WHAT, null: true)
      freeze
    end
  end

  # How often an event's visitor and its address were identified, over three
  # windows up to and including the event: {EventObject#velocity}.
  class EventVelocity < EventPart
    WHAT = "an event velocity"

    # @return [EventVelocityWindow] the last five minutes
    attr_reader :minutes_5
    # @return [EventVelocityWindow] the last hour
    attr_reader :hours_1
    # @return [EventVelocityWindow] the last 24 hours
    attr_reader :hours_24

    # @api private
    def initialize(payload)
      super(payload, WHAT)
      @minutes_5 = Models.part(payload, "minutes_5", WHAT, EventVelocityWindow)
      @hours_1 = Models.part(payload, "hours_1", WHAT, EventVelocityWindow)
      @hours_24 = Models.part(payload, "hours_24", WHAT, EventVelocityWindow)
      freeze
    end
  end

  # One identification: what the event read, the event list and the
  # +identification.completed+ and +visitor.suspect+ webhooks carry.
  #
  # {#risk} and {#signals} are nil on an unscored event, which must not be read
  # as a score of zero: a visitor about whom nothing fired scores 0, while an
  # event that was never scored has no score at all. {#scored?} states the
  # distinction at the call site.
  #
  #   event.visitor.identifiable? && event.risk&.level == Fingerly::SuspectLevel::HIGH
  class EventObject < EventPart
    WHAT = "an event"

    # @return [String] identifies this identification
    attr_reader :request_id
    # @return [String] the project of the key that sent the report
    attr_reader :project_id
    # @return [Time, nil] when the identification happened. Never nil from
    #   {Events#get}, {Events#list} or a webhook; nil only inside
    #   {Events#verify}, which answers +too_old+ for an unreadable time.
    attr_reader :occurred_at
    # @return [String] +production+, +staging+ or +development+; see
    #   {Environment}
    attr_reader :environment
    # @return [String, nil] the page origin a browser sent; nil when there was
    #   none, as from an app
    attr_reader :origin
    # @return [String, nil] the tag the SDK was given; nil when none was set
    attr_reader :tag
    # @return [String] +enriched+, or +unavailable+ when the address could not
    #   be looked up; see {EventState}
    attr_reader :state
    # @return [String, nil] why the event is unavailable; see {StateReason}.
    #   Nil when {#state} is +enriched+.
    attr_reader :state_reason
    # @return [EventPage, nil] the page the report came from; nil when it
    #   named none
    attr_reader :page
    # @return [EventVisitor] who the visitor is
    attr_reader :visitor
    # @return [EventRisk, nil] the score and its level; nil when unscored
    attr_reader :risk
    # @return [EventSignals, nil] every signal group and what it found; nil
    #   when unscored
    attr_reader :signals
    # @return [EventDevice] what the report came from
    attr_reader :device
    # @return [EventSdk] the SDK that sent the report and the key it used
    attr_reader :sdk
    # @return [EventNetwork, nil] what is known about the address; nil when
    #   the address was unusable
    attr_reader :network
    # @return [EventVelocity, nil] how often this visitor and this address
    #   were identified; nil when nothing was counted
    attr_reader :velocity

    # @param lenient_time [Boolean] keeps a malformed +occurred_at+ as nil
    #   rather than raising, for {Events#verify}, which answers +too_old+ for it
    # @api private
    # @raise [Error] if the event is not an event object of the documented shape
    def initialize(payload, lenient_time: false)
      super(payload, WHAT)
      @request_id = Models.string_field(payload, "request_id", WHAT)
      @project_id = Models.string_field(payload, "project_id", WHAT)
      @occurred_at = if lenient_time
                       Models.rfc3339(Models.field(payload, "occurred_at", WHAT))
                     else
                       Models.time_field(payload, "occurred_at", WHAT)
                     end
      @environment = Models.string_field(payload, "environment", WHAT)
      @origin = Models.string_field(payload, "origin", WHAT, null: true)
      @tag = Models.string_field(payload, "tag", WHAT, null: true)
      @state = Models.string_field(payload, "state", WHAT)
      @state_reason = Models.string_field(payload, "state_reason", WHAT, null: true)
      read_parts(payload)
      freeze
    end

    # Whether the event was scored. Prefer it to a nil check on {#risk}: it
    # states the question being asked.
    # @return [Boolean]
    def scored?
      !@risk.nil?
    end

    def inspect
      "#<Fingerly::EventObject request_id=#{request_id.inspect} visitor_id=#{visitor.id.inspect}>"
    end

    private

    def read_parts(payload)
      @page = Models.part(payload, "page", WHAT, EventPage, null: true)
      @visitor = Models.part(payload, "visitor", WHAT, EventVisitor)
      @risk = Models.part(payload, "risk", WHAT, EventRisk, null: true)
      @signals = Models.part(payload, "signals", WHAT, EventSignals, null: true)
      @device = Models.part(payload, "device", WHAT, EventDevice)
      @sdk = Models.part(payload, "sdk", WHAT, EventSdk)
      @network = Models.part(payload, "network", WHAT, EventNetwork, null: true)
      @velocity = Models.part(payload, "velocity", WHAT, EventVelocity, null: true)
    end
  end

  # One event as +fingerly.events.get+ reads it: the event object, and what
  # the archive and the consume route add beside it.
  class EventRead < EventPart
    WHAT = "an event read"

    # @return [EventObject] the identification
    attr_reader :event
    # @return [Boolean] whether the archived submission can be read now:
    #   false until it has been archived
    attr_reader :has_document
    # @return [Time, nil] when the event was first consumed; nil while it has
    #   not been
    attr_reader :consumed_at
    # @return [Hash, nil] an allow-listed view of the archived submission: the
    #   scoring record and the IP intelligence, with no raw signals, user
    #   agent or address. Nil while {#has_document?} is false, or when the
    #   archive could not answer in time. Its contents are not a public
    #   contract.
    attr_reader :document

    # @api private
    # @raise [Error] if the body is not an event read of the documented shape
    def initialize(payload, lenient_time: false)
      super(payload, WHAT)
      @event = Models.object_field(payload, "event", WHAT) do |hash|
        EventObject.new(hash, lenient_time: lenient_time)
      end
      @has_document = Models.boolean_field(payload, "has_document", WHAT)
      @consumed_at = Models.time_field(payload, "consumed_at", WHAT, null: true)
      @document = Models.object_field(payload, "document", WHAT, null: true) { |hash| hash }
      freeze
    end

    # Whether the archived submission can be read now.
    # @return [Boolean]
    def has_document?
      @has_document
    end

    # Whether the event was already consumed.
    # @return [Boolean]
    def consumed?
      !@consumed_at.nil?
    end

    def inspect
      "#<Fingerly::EventRead event=#{event.inspect} has_document=#{has_document} " \
        "consumed_at=#{consumed_at.inspect}>"
    end
  end

  # One page of events, newest first, from +fingerly.events.list+.
  class EventList < EventPart
    include Enumerable

    WHAT = "an event list"

    # @return [Array<EventObject>] the events on this page; never nil, possibly
    #   empty
    attr_reader :rows
    # @return [Integer] the one-based page number returned
    attr_reader :page
    # @return [Integer] rows per page the server applied
    attr_reader :page_size

    # @api private
    # @raise [Error] if the body is not an event list of the documented shape
    def initialize(payload)
      super(payload, WHAT)
      @rows = Models.list_field(payload, "rows", WHAT).map { |item| EventObject.new(item) }.freeze
      @page = Models.integer_field(payload, "page", WHAT)
      @page_size = Models.integer_field(payload, "page_size", WHAT)
      freeze
    end

    # Yields each event, so a page is usable anywhere an Enumerable is.
    def each(&block)
      rows.each(&block)
    end

    def inspect
      "#<Fingerly::EventList page=#{page} page_size=#{page_size} rows=#{rows.size}>"
    end
  end

  # Which request was refused, and why: the {WebhookEvent#data} of an
  # +identification.refused+ delivery.
  class Refusal < EventPart
    WHAT = "a refusal"

    # @return [String] identifies the refused request
    attr_reader :request_id
    # @return [String] the SDK key the request was sent with
    attr_reader :sdk_key_id
    # @return [String, nil] the key's project; nil when the request named no
    #   key that exists
    attr_reader :project_id
    # @return [String] why the request was refused; see {RefusalReason}
    attr_reader :reason
    # @return [Integer] the HTTP status the request was answered with
    attr_reader :status
    # @return [Integer, nil] when a rate refusal can be retried, in seconds;
    #   nil for any other reason
    attr_reader :retry_after_seconds
    # @return [String, nil] which limit refused the request; see
    #   {RateLimitScope}. Nil when none applies.
    attr_reader :scope
    # @return [Integer] how many refusals of the same reason were folded into
    #   this one since the last one sent
    attr_reader :suppressed

    # @api private
    # @raise [Error] if the payload is not a refusal of the documented shape
    def initialize(payload)
      super(payload, WHAT)
      @request_id = Models.string_field(payload, "request_id", WHAT)
      @sdk_key_id = Models.string_field(payload, "sdk_key_id", WHAT)
      @project_id = Models.string_field(payload, "project_id", WHAT, null: true)
      @reason = Models.string_field(payload, "reason", WHAT)
      @status = Models.integer_field(payload, "status", WHAT)
      @retry_after_seconds = Models.integer_field(payload, "retry_after_seconds", WHAT, null: true)
      @scope = Models.string_field(payload, "scope", WHAT, null: true)
      @suppressed = Models.integer_field(payload, "suppressed", WHAT)
      freeze
    end

    def inspect
      "#<Fingerly::Refusal request_id=#{request_id.inspect} reason=#{reason.inspect}>"
    end
  end
end
