<p align="center">
  <a href="https://fingerly.io">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-dark.svg">
      <img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/logo-light.svg" alt="Fingerly" height="44">
    </picture>
  </a>
</p>

<p align="center"><b>Fingerly for Ruby</b><br>Read device intelligence events, verify webhooks and serve the browser SDK from your own domain.</p>

<p align="center">
  <a href="https://rubygems.org/gems/fingerly"><img src="https://img.shields.io/gem/v/fingerly?style=flat-square" alt="Gem version"></a>
  <a href="https://github.com/fingerly-io/sdk-ruby/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/fingerly-io/sdk-ruby/ci.yml?style=flat-square&label=ci" alt="CI status"></a>
  <a href="https://github.com/fingerly-io/sdk-ruby/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/ruby-%E2%89%A5%203.2-CC342D?style=flat-square" alt="Ruby 3.2 or newer">
  <a href="https://docs.fingerly.io/docs/sdks/ruby"><img src="https://img.shields.io/badge/docs-docs.fingerly.io-111827?style=flat-square" alt="Documentation"></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/fingerly-io/.github/main/assets/banner.webp" alt="Fingerly" width="100%"></p>

## What is this

The `fingerly` gem is the server-side SDK for Ruby. It reads Fingerly events
with a secret key, verifies webhook signatures and relays the browser SDK's
traffic through your own domain with a same-origin Rack proxy. It has no
runtime dependencies and is for backends that protect signups, logins and
payments from fraud and abuse. [Fingerly](https://fingerly.io) identifies the
device behind each session and scores how suspicious it is.

## Getting started

1. **Prerequisites.** A Fingerly account and a secret key (`fly_sk_...`). See
   [API keys and environments](https://docs.fingerly.io/docs/api-keys). Ruby
   3.2+.
2. **Install.** Add it to your `Gemfile`:

   ```ruby
   gem "fingerly", "~> 1.0"
   ```

3. **Read an event.**

   ```ruby
   require "fingerly"

   fingerly = Fingerly::Client.new(secret_key: ENV.fetch("FINGERLY_SECRET_KEY"))

   request_id = ARGV.fetch(0) # the requestId the browser SDK's identify() returned
   event = fingerly.events.get(request_id).event
   puts "#{event.visitor.id} #{event.risk&.score}"
   page = fingerly.events.list(level: Fingerly::SuspectLevel::HIGH, limit: 50)
   page.each { |row| puts "#{row.request_id} #{row.risk&.level}" }
   ```

4. **Verify a webhook.**

   ```ruby
   class FingerlyWebhooksController < ActionController::API
     def create
       payload = request.raw_post

       valid = Fingerly::Webhooks.verify(
         secret: ENV.fetch("FINGERLY_WEBHOOK_SECRET"),
         payload: payload,
         timestamp: request.headers["x-fingerly-timestamp"],
         signature: request.headers["x-fingerly-signature"]
       )
       return head :bad_request unless valid

       event = Fingerly::Webhooks.parse(payload)
       # Hand the work to your own job queue here, deduplicating on event.id.
       Rails.logger.info("Fingerly webhook #{event.id} (#{event.type})")
       head :no_content
     end
   end
   ```

   ```ruby
   # config/routes.rb
   post "/webhooks/fingerly", to: "fingerly_webhooks#create"
   ```

Full guide: [docs.fingerly.io/docs/sdks/ruby](https://docs.fingerly.io/docs/sdks/ruby).

## Choose what you need

| I want to | Use | Read |
| --- | --- | --- |
| Read an event after the browser identified a visitor | `Fingerly::Client` and `events.get` / `events.list` | [Read events](#read-events) |
| Let one event back one backend action | `events.verify` and `events.consume` | [Verify a backend action](#verify-a-backend-action) |
| Read or write an iOS device's DeviceCheck bits | `device_check.query` / `device_check.write` | [DeviceCheck bits](#devicecheck-bits) |
| Check a webhook delivery is genuine | `Fingerly::Webhooks.verify` and `.parse` | [Verify webhooks](#verify-webhooks) |
| Keep the browser SDK first-party, away from content blockers | `Fingerly::Proxy`, a Rack middleware | [First-party proxy](#first-party-proxy-same-origin) |
| See AI crawlers that never run your pages' JavaScript, and tell them apart | `Fingerly::AgentSightings` and its Rack middleware | [Agent sightings](#agent-sightings) |

On this page: [Read events](#read-events) · [DeviceCheck bits](#devicecheck-bits) · [Verify webhooks](#verify-webhooks) · [First-party proxy](#first-party-proxy-same-origin) · [Agent sightings](#agent-sightings) · [Threads, fibers and deadlines](#threads-fibers-and-deadlines) · [Requirements](#requirements) · [Development](#development-and-release-preparation) · [Documentation](#documentation) · [Help](#help) · [Licence](#licence)

## Read events

Event reads require `fly_sk_{production|staging|development}_` keys. Requests
go to `https://api.fingerly.io`; `endpoint:` overrides that with a bare
`https` origin, scheme, host and an optional port. A path, query, fragment,
credentials, whitespace, a control character or plain `http` is a
`ConfigurationError`, and the message never repeats the value. For a local
test API, `allow_insecure_loopback: true` accepts `http://127.0.0.1`,
`http://localhost` and `http://[::1]` (with any port); leave it off in
production. Public, proxy, management, malformed and unsupported keys are rejected
before network access, by the constructor rather than by the first call.
Requests do not follow redirects. `get` and `list` each perform one request
and never retry.

### The event object

`events.get` returns a `Fingerly::EventRead`: the event object in `event`, and
beside it `has_document?`, `consumed_at` (a `Time`, `nil` while the event was
not consumed) and `document`. `events.list` returns a `Fingerly::EventList`
whose `rows` are event objects, with `page` and `page_size`; it is
`Enumerable`. The `identification.completed` and `visitor.suspect` webhooks
carry the same `Fingerly::EventObject`.

```ruby
event = fingerly.events.get(request_id).event

event.request_id            # the identification
event.occurred_at           # Time, in UTC
event.visitor.id            # nil when event.visitor.identifiable? is false
event.visitor.confidence    # 0 to 100
event.risk&.score           # nil when the event was not scored
event.risk&.level           # Fingerly::SuspectLevel
event.signals&.vpn&.result  # Fingerly::CheckResult, one reader per group
event.device.platform       # Fingerly::Platform
event.network&.anonymity    # Fingerly::Anonymity
event.velocity&.hours_1&.events
```

| Reader | Holds | `nil` when |
| --- | --- | --- |
| `request_id`, `project_id`, `environment`, `state` | `String` | never |
| `occurred_at` | `Time` | never |
| `origin`, `tag` | `String` | not sent with the request |
| `state_reason` | `String`, a `Fingerly::StateReason` | `state` is `ENRICHED` |
| `page` | `EventPage` (`host`, `path`) | the report named no page |
| `visitor` | `EventVisitor` (`id`, `kind`, `identifiable?`, `new?`, `confidence`, `first_seen_at`, `last_seen_at`, `ai`) | never |
| `risk` | `EventRisk` (`score`, `level`, `threshold`) | the event was not scored |
| `signals` | `EventSignals`, one `EventSignalGroup` per group | the event was not scored |
| `device` | `EventDevice` (`platform`, `kind`, `os`, `agent`) | never |
| `sdk` | `EventSdk` (`platform`, `version`, `key_id`) | never |
| `network` | `EventNetwork` (`ip_network`, `asn`, `location`, `anonymity`) | the address was unusable |
| `velocity` | `EventVelocity` (`minutes_5`, `hours_1`, `hours_24`) | nothing was counted |

Every key of the event object is always sent, `null` where it has no value.
An answer that leaves out a key, or sends one of another type, raises
`Fingerly::Error` where it is read, never later in your code. A key the API
adds later is kept in `raw` on the object it belongs to, and a value the API
adds to a closed set arrives as the plain string it is.

### Unscored events

`event.risk` is `nil` when the event was not scored. Never read nil as zero: a
visitor about whom nothing fired scores 0, while an event that was never
scored has no score at all. `scored?` states the distinction at the call site.

```ruby
unless event.scored?
  # Decide on something else; do not treat it as clean.
end
```

`event.raw` keeps the event object exactly as it arrived, and `read.raw` the
whole response body.

`event.visitor.ai` is set only when `event.visitor.kind` is
`Fingerly::VisitorKind::AI_BOT`, and `nil` otherwise: a `Fingerly::AiAgent`
with the agent's `id`, `name`, `provider`, `provider_name`, `purpose`,
`runtime`, `declared?` and `verification` (`method`, `result`). Code compares
`id` (a `Fingerly::AiAgentId`, such as `chatgpt-agent`) and `provider` (a
`Fingerly::AiProvider`, such as `openai`); `name` (`ChatGPT agent`) and
`provider_name` (`OpenAI`) are display text, never compared.
`verification.result` is `Fingerly::AiVerificationResult::PASS` (confirmed
to come from the operator it names), `Fingerly::AiVerificationResult::FAIL`
(the name is borrowed: the request did not come from that operator) or
`Fingerly::AiVerificationResult::NOT_ATTEMPTED` with method
`Fingerly::AiVerificationMethod::NONE` (it could not be confirmed; the name
is only the client's claim). `verification.method` names which check
confirmed it, such as `Fingerly::AiVerificationMethod::SIGNATURE` or
`Fingerly::AiVerificationMethod::IP_LIST`. `id` and `provider` are set exactly when `declared?` is
true; every other field of `event.visitor.ai` is always set, `verification`
included, so `ai.verification.result` needs no nil check once `ai` is there;
an answer whose `ai` lacks one raises `Fingerly::Error` when it is read.

`id` names a claim, so a decision to let one agent in also checks that the
claim was verified:

```ruby
ai = event.visitor.ai
if ai&.id == Fingerly::AiAgentId::CHATGPT_AGENT &&
   ai.verification.result == Fingerly::AiVerificationResult::PASS
  # OpenAI's agent, verified
end
```

Only clients that run the Fingerly SDK produce events, so crawlers that do not
run JavaScript never appear. `events.list` filters on `kind:`, `ai_agent:` (a
`Fingerly::AiAgentId`), `ai_provider:` (a `Fingerly::AiProvider`) and
`ai_purpose:`; the server rejects an agent, provider or purpose it does not
know, and `ai_agent:` with `ai_provider:` must both match.

```ruby
fetches = fingerly.events.list(
  kind: Fingerly::VisitorKind::AI_BOT,
  ai_purpose: Fingerly::AiPurpose::USER_FETCH
)
agent_visits = fingerly.events.list(ai_agent: Fingerly::AiAgentId::CHATGPT_AGENT)
```

### Signals, visitor times and velocity

`event.signals` holds one `Fingerly::EventSignalGroup` per signal group, with
a reader named for each group (`signals.vpn`, `signals.tor`,
`signals.device_farm` and so on). `result` is `Fingerly::CheckResult::FOUND`,
`NOT_FOUND` (checked and not found; it does not mean proven absent) or
`NOT_CHECKED`. `fired` lists the signals that counted, each a
`Fingerly::EventFiredSignal` with `signal`, `weight` and `confidence`, and is
empty unless the result is `FOUND`. `confidence` is the strongest of them, set
only with `FOUND`; `partial?` is true only with `NOT_FOUND` when some of the
group's signals could not run; and `reason` is set only with `NOT_CHECKED`: a
`Fingerly::CheckReason`, such as `NO_HISTORY` or `NOT_SUPPORTED`.
`event.signals` is `nil` on an unscored event, and a group reader is `nil`
when the event did not record that group. A group the API adds after this gem
was released is kept in `signals.others`; `signals["vpn"]` and `signals.each`
reach every group either way.

```ruby
case event.signals&.vpn&.result
when Fingerly::CheckResult::FOUND
  # a VPN, with event.signals.vpn.confidence and event.signals.vpn.fired
when Fingerly::CheckResult::NOT_FOUND
  # checked, and none found
else
  # not checked on this event: see event.signals&.vpn&.reason
end
```

`event.visitor` has `first_seen_at` and `last_seen_at` (`Time`;
`last_seen_at` is `nil` for a new visitor, and both are `nil` when the visitor
is not identifiable), as of this event. Visitors are per project, so a visit in
another environment counts. `event.velocity` counts over three trailing
windows (`minutes_5`, `hours_1`, `hours_24`), this event included, four counts
each: `events` for this visitor, `ip_events` for this address by any visitor,
and `distinct_networks` and `distinct_countries`, the distinct networks (an
IPv4 /24 or an IPv6 /40) and countries this visitor came from, this request's
included. The distinct counts are exact to the minute, while the hours windows
of `events` and `ip_events` are bucketed and can reach a little further back.
`distinct_networks` stops at 48, meaning 48 or more, and can rarely be one low;
`distinct_countries` stops at 16, meaning 16 or more. A dual-stack visitor that
alternates between IPv4 and IPv6, or one behind a relay that rotates its exits,
counts each network. A count is `nil` when it was not counted, and
`event.velocity` is `nil` when nothing was.

```ruby
recent = event.velocity&.hours_1&.ip_events.to_i
networks_today = event.velocity&.hours_24&.distinct_networks.to_i
new_visitor = event.visitor.new?
```

### Read an event you just identified

An event is usually readable as soon as identification answers. If it is
still being recorded, the read raises a `Fingerly::APIError` whose `pending?`
is true and whose `retry_after` says when to read again:

```ruby
# Returns the event, or nil while it is still being recorded.
def read_event(fingerly, request_id)
  fingerly.events.get(request_id)
rescue Fingerly::APIError => e
  raise unless e.pending?

  # Not recorded yet, so nothing is decided: read again after e.retry_after
  # seconds (2 when nil), or verify asynchronously.
  nil
end
```

Retry a pending read a bounded number of times, for example from a background
job. `event_not_found?` means a request id that was never issued, or one past
retention, and is never pending.

The archived document arrives moments after the event itself, so check
`read.has_document?` rather than assuming it is there, and read
`read.document` (`Hash` or `nil`, holding allow-listed `risk`, `attestation`,
`ip_network` and `velocity` fields without raw signals, user agent or
address). When a submission is unidentifiable, such as insufficient entropy, a
genuine embedded WebView, or an unmatched high-risk Web payload,
`event.visitor.identifiable?` is false and `event.visitor.id` is `nil`.

Compare fields against the named constants rather than raw strings. Each is
the frozen wire string itself, so `event.risk.level ==
Fingerly::SuspectLevel::HIGH` is an ordinary string comparison, and every field
stays a `String`: a value the server adds later arrives unchanged, and is only
missing from the module's frozen `ALL` array.

| Module | Field | Values |
| --- | --- | --- |
| `Fingerly::Signal` | `EventFiredSignal#signal` (detectors) and the keys of `EventObject#signals` (groups) | every signal group and detector, such as `VPN`, `VPN_PUBLIC` and `FINGERPRINT_SUPPRESSED` |
| `Fingerly::SuspectLevel` | `EventRisk#level`, `events.list(level:)` | `LOW`, `MEDIUM`, `HIGH` |
| `Fingerly::Confidence` | `EventFiredSignal#confidence`, `EventSignalGroup#confidence` | `LOW`, `MEDIUM`, `HIGH` |
| `Fingerly::CheckResult` | `EventSignalGroup#result` | `FOUND`, `NOT_FOUND`, `NOT_CHECKED` |
| `Fingerly::CheckReason` | `EventSignalGroup#reason`, which the API can add values to, so keep a default branch | `NO_HISTORY`, `LEARNING`, `NOT_IN_REPORT`, `NOT_SUPPORTED` |
| `Fingerly::EventState` | `EventObject#state` | `ENRICHED`, `UNAVAILABLE`; an event still being recorded raises `APIError` with `pending?` instead |
| `Fingerly::StateReason` | `EventObject#state_reason`, which the API can add values to, so keep a default branch | `NO_IP_DATABASE`, `CLIENT_ADDRESS_UNUSABLE`, `IP_DATABASE_NOT_LOADED`, `IP_DATABASE_RECORD_UNREADABLE`, `NO_ENRICHER_CONFIGURED`, `UNKNOWN` |
| `Fingerly::Environment` | `EventObject#environment` | `PRODUCTION`, `STAGING`, `DEVELOPMENT` |
| `Fingerly::Platform` | `EventDevice#platform` | `WEB`, `ANDROID`, `IOS` |
| `Fingerly::Anonymity` | `EventNetwork#anonymity` | `TOR`, `RELAY`, `VPN`, `PROXY`, `HOSTING`, and `NONE` for an ordinary address |
| `Fingerly::SdkPlatform` | `EventSdk#platform` | `WEB`, `IOS`, `ANDROID`, `REACT_NATIVE_IOS`, `REACT_NATIVE_ANDROID`, `FLUTTER_IOS`, `FLUTTER_ANDROID`, `LYNX_IOS`, `LYNX_ANDROID` |
| `Fingerly::Browser` | `EventDeviceAgent#name`, which names apps, crawlers, AI agents and tools too, so keep a default branch | `BRAVE`, `CHROME`, `DUCKDUCKGO`, `EDGE`, `FIREFOX`, `OPERA`, `SAFARI`, `SAMSUNG_INTERNET`, `TOR_BROWSER`, `VIVALDI`, `YANDEX_BROWSER` |
| `Fingerly::OperatingSystem` | `EventDevice#os` | `ANDROID`, `CHROMEOS`, `IOS`, `LINUX`, `MACOS`, `WINDOWS` |
| `Fingerly::DeviceKind` | `EventDevice#kind` | `DESKTOP`, `MOBILE`, `TABLET`, `SERVER` |
| `Fingerly::VisitorKind` | `EventVisitor#kind`, `events.list(kind:)`, `AgentSighting#visitor_kind` | `HUMAN`, `AI_BOT`, `AUTOMATION`, `SEARCH_CRAWLER`, and `UNKNOWN` (only in an agent sightings answer: a request the server could not use) |
| `Fingerly::AiPurpose` | `AiAgent#purpose`, `events.list(ai_purpose:)` | `TRAINING`, `SEARCH`, `USER_FETCH`, `AGENT` |
| `Fingerly::AiAgentId` | `AiAgent#id`, `events.list(ai_agent:)` | `GPTBOT`, `OAI_SEARCHBOT`, `CHATGPT_USER`, `CHATGPT_AGENT`, `CLAUDE_AGENT`, `CLAUDE_USER`, `CLAUDE_SEARCHBOT`, `CLAUDEBOT`, `CLAUDE_WEB`, `ANTHROPIC_AI`, `GOOGLE_AGENT`, `GOOGLE_NOTEBOOKLM`, `GEMINI_DEEP_RESEARCH`, `GOOGLE_CLOUDVERTEXBOT`, `PERPLEXITY_USER`, `PERPLEXITYBOT`, `META_EXTERNALFETCHER`, `META_EXTERNALAGENT`, `META_WEBINDEXER`, `AMZN_USER`, `AMZN_SEARCHBOT`, `AMAZONBOT`, `MISTRALAI_USER`, `DUCKASSISTBOT`, `BYTESPIDER`, `CCBOT`, `YOUBOT`, `DIFFBOT`, `COHERE_AI`, `TIMPIBOT`, `OMGILI`, `IMAGESIFTBOT`, `AI2BOT`, `BROWSERBASE`, `ANCHOR_BROWSER` |
| `Fingerly::AiProvider` | `AiAgent#provider`, `events.list(ai_provider:)` | `OPENAI`, `ANTHROPIC`, `GOOGLE`, `PERPLEXITY`, `META`, `AMAZON`, `MISTRAL_AI`, `DUCKDUCKGO`, `BYTEDANCE`, `COMMON_CRAWL`, `YOU_COM`, `DIFFBOT`, `COHERE`, `TIMPI`, `WEBZ_IO`, `IMAGESIFT`, `ALLEN_INSTITUTE_FOR_AI`, `BROWSERBASE`, `ANCHOR_BROWSER` |
| `Fingerly::AiRuntime` | `AiAgent#runtime` | `PROVIDER_CLOUD`, `HOSTED_BROWSER`, `USER_DEVICE` |
| `Fingerly::AiVerificationMethod` | `AiVerification#method` | `SIGNATURE`, `IP_LIST`, `REVERSE_DNS`, `NONE` |
| `Fingerly::AiVerificationResult` | `AiVerification#result` | `PASS`, `FAIL`, `NOT_ATTEMPTED` |
| `Fingerly::AttestationState` | `read.document["attestation"]["state"]` | `ATTESTED`, `NOT_ATTESTED`, `FAILED` |
| `Fingerly::AttestationStatus` | `read.document["attestation"]["status"]` | `VERIFIED`, `INDETERMINATE`, `INVALID`, `ABSENT`, `UNCONFIGURED` |
| `Fingerly::AttestSkippedReason` | `read.document["attestation"]["attest_skipped"]` | `NOT_OFFERED`, `UNSUPPORTED`, `CHALLENGE_UNAVAILABLE`, `KEY_ERROR`, `TIMEOUT`, `BACKOFF`, `INSTALL_UNAVAILABLE` |
| `Fingerly::RefusalReason` | `Refusal#reason` | `EXPIRED_KEY`, `REVOKED_KEY`, `ORIGIN_NOT_ALLOWED`, `SECRET_KEY_IN_APP`, `APP_NOT_CONFIGURED`, `APP_NOT_ALLOWED`, `ORGANIZATION_SUSPENDED`, `BILLING_BLOCKED`, `NO_CREDIT`, `RATE_LIMITED` |
| `Fingerly::RateLimitScope` | `APIError#rate_limit_scope`, `Refusal#scope` | `KEY`, `ORGANIZATION`, `ORGANIZATION_NONPRODUCTION`, `ORGANIZATION_RESERVE`, `PROJECT_SHARE`, `ADDRESS`, `DAILY` |
| `Fingerly::BillingStatus` | webhook `data["previous_status"]` and `data["current_status"]` of `billing.status_changed` | `FREE`, `ACTIVE`, `PAST_DUE`, `BLOCKED` |
| `Fingerly::RiskSource` | `read.document["risk"]["source"]` | `KEY`, `ORGANIZATION`, `DEFAULT` |
| `Fingerly::VerifyReason` | `EventVerification#reason` | `OK` (`""`) and the failures in [Verify a backend action](#verify-a-backend-action) |
| `Fingerly::WebhookEventType` | `WebhookEvent#type` | see [Verify webhooks](#verify-webhooks) |
| `Fingerly::WebhookEnvironment` | `WebhookEvent#environment` | `LIVE`, `TEST` |

A constant's name is its value upper-cased, with `.`, `-` and spaces as `_`
(`VerifyReason::OK` is `""`). The keys of `event.signals` are groups
(`Fingerly::Signal::VPN`), and each entry of a group's `fired` names the
detector in `signal` (`Fingerly::Signal::VPN_PUBLIC`), so compare the group
when the question is about a group. Some names are both a group and a detector
(`DEVICE_FARM`). Inside `module Fingerly`, `Signal` names `Fingerly::Signal`;
write `::Signal` for Ruby's own.

### Verify a backend action

`fingerly.events.verify` reads the event with the server-only key, checks
that it can back the action, and consumes it, so one event backs one
decision:

```ruby
def authorize_checkout(fingerly, request_id)
  result = fingerly.events.verify(request_id, tag: "checkout") # max_age_seconds: 300, consume: true
  return "refuse" unless result.ok? # result.reason names the failed check

  # The score policy is yours: verify never judges the score.
  result.event.risk.level == Fingerly::SuspectLevel::LOW ? "allow" : "review"
rescue Fingerly::APIError => e
  return "retry later" if e.pending? # not decided yet: read again after e.retry_after

  raise
end
```

The checks run in this order and stop at the first failure, whose wire string
is `result.reason` (`""` when `result.ok?`), with a constant on
`Fingerly::VerifyReason` (also on `Fingerly::EventVerification`):

1. `not_found` (`NOT_FOUND`): the request id was never issued, or the event is
   past retention. `result.event` is `nil` for this reason only.
2. `too_old` (`TOO_OLD`): the event occurred more than `max_age_seconds`
   ago (300 by default). A time in the future passes.
3. `tag_mismatch` (`TAG_MISMATCH`): `tag:` was given and the event's tag is not
   exactly it. Without `tag:` nothing is compared; an empty tag raises
   `Fingerly::ConfigurationError`.
4. `unidentifiable` (`UNIDENTIFIABLE`): `event.visitor.identifiable?` is
   false.
5. `unscored` (`UNSCORED`): `event.risk` is `nil`, so an event that passes
   always has `result.event.risk.score`.
6. `already_consumed` (`ALREADY_CONSUMED`): another call consumed the event
   first.

The consume runs last, only when every other check passed, so a failed check
leaves the event unused. Pass `consume: false` to check without consuming. An
invalid option raises `Fingerly::ConfigurationError` before anything is sent.
Any other failure raises as it does for `events.get`. A pending event
(`pending?`) is not a verdict: retry after `retry_after` seconds or verify
asynchronously, rather than refusing the action.

`fingerly.events.consume(request_id)` is the consume on its own. It returns a
`Fingerly::EventConsumption` (`request_id`, `consumed_at`, `first?`) the first
time, is never retried, and raises `Fingerly::EventAlreadyConsumedError`, a
`Fingerly::APIError` with `event_already_consumed?` true and the first
`consumed_at`, every time after.

Do not authorize an action using scores or visitor identifiers supplied by the
browser. Tags correlate events; they do not replace your application's
authentication. A tag must never hold a personal identifier, such as a user
ID, email, install ID or advertising ID, because the server keeps tags in
long-lived rollups.

### Errors

Every runtime failure derives from `Fingerly::Error`. A bad option raises
`Fingerly::ConfigurationError`, which is an `ArgumentError`: a key that was
never valid is a programming mistake rather than something a rescue around the
call site can help with.

```ruby
def decide(fingerly, request_id)
  event = fingerly.events.get(request_id).event
  return "review" unless event.visitor.identifiable? && event.scored?
  return "refuse" if event.signals&.attestation_failed&.found?

  event.risk.level == Fingerly::SuspectLevel::LOW ? "allow" : "review"
rescue Fingerly::APIError => e
  return "retry later" if e.pending? # not decided yet: read again after e.retry_after
  return "refuse" if e.event_not_found?
  return "retry later" if e.status == 429

  raise
end
```

| Error | Raised when |
| --- | --- |
| `Fingerly::ConfigurationError` (an `ArgumentError`) | A bad option, such as a key that was never valid. |
| `Fingerly::APIError` | Every response outside 2xx, a redirect included. Carries `status`, and optional `code`, `details`, `request_id` and `retry_after`. |
| `Fingerly::TimeoutError` | The deadline (`timeout:`) passed. |
| `Fingerly::ConnectionError` | The API is unreachable. |

On `APIError`, the secret key is stripped from the first three of those
fields, and the response body is never echoed. `request_id` falls back to the
`x-request-id` header when the body is not an error envelope. `retry_after` is
the `Retry-After` header in whole seconds, from either of its forms, or `nil`
when there was none: on a `429` or a pending event, wait that long before
reading again.

A read answers `404` with one of two codes, each with its own predicate:

| Predicate | Code | Meaning |
| --- | --- | --- |
| `pending?` | `event_pending` | The request id was accepted and the event is still being recorded. Nothing is decided yet: read again after `retry_after` seconds (the API sends `Retry-After: 2`), or verify asynchronously. Do not treat it as fraud. |
| `event_not_found?` | `event_not_found` | The request id was never issued, or the event is past retention. |

The client never retries an event read by itself; only a
[DeviceCheck](#devicecheck-bits) call retries, and only the same request.

No object in the SDK shows a credential. A client or proxy printed with
`inspect`, `to_s`, `pp`, `to_json` or YAML shows `[redacted]` in place of its
key, and `Marshal.dump` refuses it. The request handed to `client_ip` hides the
visitor's cookies and authorization header the same way.

## DeviceCheck bits

On iOS, Apple keeps two DeviceCheck bits per device for your developer team,
and they survive a reinstall. When DeviceCheck is on for the project's Apple
key, Fingerly holds the two DeviceCheck tokens that came with an
identification for one hour, a read token and a write token, and your backend
spends each once:

```ruby
bits = fingerly.device_check.query(request_id)    # Fingerly::DeviceCheckBits
bits.found      # false when Apple holds no bits for the device yet
bits.bit0       # true or false
bits.last_update # "YYYY-MM", or nil when Apple holds no bits

written = fingerly.device_check.write(request_id, bit0: true) # Fingerly::DeviceCheckWrite
written.bit0    # true; a bit left out is nil, and keeps its value at Apple
```

Apple treats each DeviceCheck token as single-use, so one event supports one
read and one write: a read spends the read token, a write the write token,
and each pays for one Apple call. A flow that checks and then marks a device,
such as a once-per-device free trial, does both on the identification that
asks for the trial:

1. Query the bits. If they say the device already had one, refuse it.
2. Otherwise grant the trial and record the grant in your own data.
3. Write the bit with the same request ID. Until the write lands, your own
   record of the grant is what stops a second trial.

```ruby
# bit0 means "this device has had a free trial". The meaning is yours.
def start_trial(fingerly, account, request_id)
  bits = begin
    fingerly.device_check.query(request_id)
  rescue Fingerly::DeviceCheckError => e
    raise unless e.not_held? || e.spent? || e.apple_rejected?

    nil # no answer, not a verdict: decide without the bits
  end
  return "offer-paid-plan" if bits&.bit0

  Trial.grant(account, device_marked: false)
  mark_trial(fingerly, account, request_id)
  "granted"
end

def mark_trial(fingerly, account, request_id)
  fingerly.device_check.write(request_id, bit0: true)
  Trial.update(account, device_marked: true)
rescue Fingerly::DeviceCheckError => e
  raise unless e.not_held? || e.spent?
  # Keep device_marked false and write at a later identification from that
  # install.
end
```

A failure raises `Fingerly::DeviceCheckError`, a `Fingerly::APIError` with a
predicate per code:

| Status | Code | Predicate |
|---|---|---|
| 404 | `device_check_not_held` | `not_held?` |
| 409 | `device_check_spent` | `spent?` |
| 409 | `device_check_busy` | `busy?` |
| 409 | `credential_unavailable` | `credential_unavailable?` |
| 422 | `bits_required` | `bits_required?` |
| 422 | `apple_rejected` | `apple_rejected?`, with Apple's HTTP status in `apple_status` |
| 503 | `device_check_unavailable` | `unavailable?` |

A write that names neither bit raises `Fingerly::ConfigurationError` before
anything is sent.

The token may be retried only with the same request. After a `503` or a
transport failure the token is kept, so the client sends the identical request
again, up to three attempts in all; it retries nothing else. If you retry
later yourself, repeat the same call with the same bits: a second read, or a
write with other bits, answers `409 device_check_spent`. Apple asks
that DeviceCheck is never the only fraud check, and that users have a way to
have the bits reset.

## Verify webhooks

The controller and route are in [Getting started](#getting-started). Verify the
exact raw bytes before parsing them. `request.raw_post` is those bytes; a body
reconstructed from parsed parameters is not.

| Behaviour | Detail |
| --- | --- |
| What a signature covers | the timestamp and the body |
| Replay tolerance | five minutes by default |
| Secret rotation | any matching signature in the comma-separated header is accepted; only the first 32 are read |
| Malformed or missing input | a false result, never an exception; a body that is not valid UTF-8 verifies rather than raising on concatenation |
| Deduplication | persist processed `id` values to deduplicate deliveries |

`WebhookEvent#data` is typed by the delivery's type: a `Fingerly::EventObject`
for `identification.completed` and `visitor.suspect`, the same object
`events.get` reads; a `Fingerly::Refusal` for `identification.refused`; and a
plain `Hash` for any other type, so a new event type needs no gem upgrade.
Dispatch on `event.type` with `Fingerly::WebhookEventType`:

```ruby
case event.type
when Fingerly::WebhookEventType::VISITOR_SUSPECT # sent for SuspectLevel::HIGH only
  review(event.data.visitor.id, event.data.risk.score)
when Fingerly::WebhookEventType::IDENTIFICATION_COMPLETED
  record(event.data.request_id, event.data.risk&.level)
when Fingerly::WebhookEventType::IDENTIFICATION_REFUSED
  alert(event.data.reason) if event.data.reason == Fingerly::RefusalReason::NO_CREDIT
when Fingerly::WebhookEventType::WEBHOOK_TEST
  nil # sent to one endpoint on request; nobody subscribes to it
end
```

An event with risk level `HIGH` is sent as both `identification.completed`
and `visitor.suspect`, with the same `data`, so subscribe to only one of the
two. The other types are `BILLING_STATUS_CHANGED` (`billing.status_changed`)
and `USAGE_DAILY_SETTLED` (`usage.daily_settled`). A `Refusal` carries
`request_id`, `sdk_key_id`, `project_id` (`nil` when the refused request named
no known key), `reason`, `status`, `retry_after_seconds`, `scope` and
`suppressed`. An identification delivery whose `data` is not of its documented
shape raises `Fingerly::Error` from `parse`.

## First-party proxy (same-origin)

Content blockers refuse browser requests to third-party APIs, and a refused
identification is a visitor never identified. Mount the proxy on a path of
your own site and those requests become first-party. The proxy key is what
lets that hop declare the visitor's real address, origin and user agent; a
public key alone never can, so nobody can spoof them.

Create a proxy in the dashboard (**Integration > Proxy keys**). It issues a
path such as `/k7x2qm4a`, and the proxy answers that one path. Rack is the one
interface every Ruby server and framework shares, so there is one middleware
and no per-framework variants.

```ruby
# config/application.rb, inside `class Application < Rails::Application`
config.middleware.insert_before 0, Fingerly::Proxy,
  proxy_key: ENV.fetch("FINGERLY_PROXY_KEY"),
  path: "/k7x2qm4a",
  client_ip: ->(request) { request.header("CF-Connecting-IP") || request.peer_host }
```

Use `insert_before 0`, not `use`. `use` appends the proxy after Rails' own
middleware, which then rewrites its answers on the way out:
`ActionDispatch::RequestId` replaces Fingerly's `x-request-id` with a Rails
one, and `Rack::ETag` and `Rack::Runtime` add `etag` and `x-runtime`. At the
front of the stack the proxy answers before any of them, and before anything
that could redirect a signed-out visitor.

```ruby
# config.ru, for Sinatra, Hanami or a bare Rack app
require "fingerly"
require_relative "app" # defines MyApp, your Sinatra or Rack application

use Fingerly::Proxy,
    proxy_key: ENV.fetch("FINGERLY_PROXY_KEY"),
    path: "/k7x2qm4a",
    client_ip: ->(request) { request.header("CF-Connecting-IP") || request.peer_host }
run MyApp
```

Put it first, ahead of authentication: the browser SDK sends no cookies and
carries no user, and a filter that redirected it to a sign-in page would break
identification for every signed-out visitor.

> **`client_ip` is the one thing you must get right.** Resolve it from a
> header your own infrastructure sets, such as your load balancer's or CDN's,
> and fall back to `request.peer_host`, the TCP peer, when it is absent, as in
> local development. Trust that header only when traffic can reach your
> application through that CDN alone; otherwise a visitor can set it. Never read
> the left-most `X-Forwarded-For` value: the visitor writes it.

`client_ip` must return exactly one IPv4 or IPv6 address. Anything else, `nil`
or an empty string, a list, a port, a prefix length, or an exception, is a
configuration mistake: the proxy sends nothing upstream, answers `500` with
"The client IP callback returned no valid address", and logs it once per
process rather than once per visitor.

Then point the client SDK at the same path. Browser and proxied native SDKs post
a single `v: 3` identification envelope there, with nothing appended:

```ts
import { load } from '@fingerly/web-js'

const fingerly = await load({ apiKey: 'fly_pk_…', endpoints: '/k7x2qm4a' })
```

`proxy_key` and `path` are required. A proxy key that is not
`fly_px_<environment>_...` for `production`, `staging` or `development`, or a
missing `path`, is a `ConfigurationError` at start-up. The proxy matches it
exactly against `PATH_INFO`, so use it as middleware, as above, or run it as
the whole application. Do not put it behind a Rails `mount` or a
`Rack::URLMap` entry: those move the path into `SCRIPT_NAME`, and the proxy
then sees a path that is not its own and answers `404`.

### What the proxy does

| Rule | Behaviour |
| --- | --- |
| Path match | Only the configured path, matched exactly and case-sensitively: `/k7x2qm4a/`, `//k7x2qm4a`, `/k7x2qm4a/.`, `/k7x2qm4a%2F`, `/k7x2qm4a/admin` and retired `/supplement` paths are not its own. Anything else is passed along to your application, or answered `404` when the proxy has no application behind it. |
| Other methods | On its own path, anything but `POST` (plus `OPTIONS` when `allowed_origins:` is configured) gets `405`. Methods are compared exactly, so `post` gets `405` too. |
| Own answers | Every answer the proxy writes itself carries `cache-control: no-store`. |
| Upstream | Every request it accepts goes verbatim as raw bytes to one URL, `https://api.fingerly.io/api/v1/ingest`. `api_version:` changes only the version in that URL. |
| Event reads | Nothing else is reachable through it, event reads included: they need a secret key and stay unreachable from a browser by construction. |
| Public key | The caller must present a public key (`fly_pk_...`) from the same environment as the proxy key, or the request gets `401` and nothing is forwarded; a secret key is refused the same way. |
| Credentials upstream | Every request carries the proxy key as `X-Fingerly-Proxy-Key` and the caller's public key as `X-API-Key`, never a secret key. |
| Origin or platform | Requests without either `Origin` or a validated native `X-Fingerly-SDK-Platform` header (`ios`, `android`, `react-native`, `react-native-ios`, `react-native-android`, `flutter`, `flutter-ios`, `flutter-android`, `lynx-ios`, `lynx-android`, `capacitor`, `kotlin-multiplatform`) are rejected locally with `400` (`missing_origin`), and `x-fingerly-origin` is never synthesized from `Host`, `Referer` or the request URL. A request is forwarded on one channel only: with an `Origin` the proxy sends `x-fingerly-origin` and drops the platform header, and without one it sends the validated platform. |
| Body size | Bodies over 1 MiB get `413`, enforced while reading rather than after buffering. |
| Forwarded headers | All incoming `x-fingerly-*`, `cookie` and `authorization` headers are stripped, restoring only a validated `x-fingerly-sdk-platform` (when there is no `Origin`) alongside `x-fingerly-host`, `idempotency-key`, `sec-fetch-*`, `sec-ch-ua-*`, `signature`, `signature-input` and `signature-agent` (each dropped when over 4096 bytes). |
| Proxy identity | The proxy reports itself upstream as `ruby/1.0.0` in `x-fingerly-proxy-version`, which the dashboard shows per proxy. |
| Fingerly unreachable | The visitor gets a gateway error rather than your application's `500`. |
| Deadline passes | `504 Gateway timeout` when `timeout:` (5 seconds by default) passes. |
| Any other upstream failure | `502 Bad gateway`, whether the connection was refused or reset, the name did not resolve, or the answer was malformed, cut short or over 4 MiB. Redirects are never followed, and an upstream redirect or a status outside `200` to `599` is answered `502` as well. |
| Truncated answers | The whole answer is read before anything is written back, so a truncated response is never relayed as a success. |
| Failure logging | Each failure logs one line, without a stack trace, to `logger:` when you pass one, to `rack.logger` when your server provides it, and to standard error otherwise. The line names the kind of failure only, never the upstream address or a key. |
| Relayed back | Only `content-type`, `x-request-id`, `ratelimit-limit`, `ratelimit-remaining` and `retry-after`, plus `cache-control: no-store` set by the proxy. A content blocker can match a response header by name, and an allowlist keeps anything that names Fingerly off the response, whatever the API adds later. |
| Header shape | Relayed headers are lowercase and repeats joined with `", "`, which is the one shape Rack 2 and Rack 3 both accept: Rack 3 refuses an uppercase name outright, and Rack 2 refuses the array Rack 3 would rather have. |

The 1 MiB limit bounds what the proxy holds. A server that buffers the whole
request before calling the application, as Puma does, has already read it by
then, so bound request bodies there with the server's or the load balancer's own
limit as well. Falcon streams the body, so there the proxy stops reading at the
limit.

`upstream:` takes a bare origin, scheme, host and an optional port, such as
`https://api.fingerly.io`. A path, query, fragment, credentials, whitespace or
a control character is a `ConfigurationError`, and so is plain `http`. For a
local test API, `allow_insecure_loopback: true` accepts `http://127.0.0.1`,
`http://localhost` and `http://[::1]` (with any port), and nothing else; leave
it off in production.

<details>
<summary>Why the middleware decides from the path alone, and what <code>path</code> means</summary>

The middleware decides from the path alone before it reads anything. It sees
every request in the stack, and reading the body to find out whether one
belongs to Fingerly would have consumed it: under Rack 3 `rack.input` is not
required to rewind, so your application would receive an empty request rather
than an error.

`path` is the path within your application. It excludes anything a sub-URI
deployment puts in `SCRIPT_NAME`, because the proxy matches `PATH_INFO`, which
means the same thing wherever the application is deployed. Use the one the
dashboard issued rather than inventing one: blockers look for words such as
`fingerprint`, `tracking` and `analytics` in a path.

</details>

## Agent sightings

Most AI crawlers and fetchers, such as GPTBot or ClaudeBot, read your pages
without running their JavaScript, so the browser SDK never sees them.
`Fingerly::AgentSightings` reports the requests your server served to
Fingerly, which answers what sent each one: a person's browser, an AI agent,
other automation or a search crawler. The requests are then counted in the
dashboard, and your code can ask for the answer.

The SDK forwards raw input and remembers the answers; it never judges a user
agent or an address itself. An AI agent's identity starts from what the
request claims, and `answer.ai.verification` says whether that claim was
confirmed: `PASS` means it comes from the operator it names, `FAIL` means
the name is borrowed and the request did not come from that operator, and
`NOT_ATTEMPTED` means it could not be confirmed, so the name is only the
client's claim.

Build one per process at start-up with a secret key and the same kind of
`client_ip` callback the [proxy](#first-party-proxy-same-origin) takes, then
mount its middleware first in the stack, so it also sees `/robots.txt` and the
other files your server answers itself:

```ruby
# config/initializers/fingerly.rb
FINGERLY_SIGHTINGS = Fingerly::AgentSightings.new(
  secret_key: ENV.fetch("FINGERLY_SECRET_KEY"),
  client_ip: ->(request) { request.header("CF-Connecting-IP") || request.peer_host }
)

Rails.application.config.middleware.insert_before 0,
                                                  Fingerly::AgentSightings::Middleware,
                                                  FINGERLY_SIGHTINGS
```

```ruby
# config.ru, for Sinatra, Hanami or a bare Rack app
require "fingerly"
require_relative "app" # defines MyApp, your Sinatra or Rack application

SIGHTINGS = Fingerly::AgentSightings.new(
  secret_key: ENV.fetch("FINGERLY_SECRET_KEY"),
  client_ip: ->(request) { request.header("CF-Connecting-IP") || request.peer_host }
)

use Fingerly::AgentSightings::Middleware, SIGHTINGS
run MyApp
```

`lookup` answers from memory what the server said about this exact request
before, and `Fingerly::AgentSightings::UNKNOWN` when it has not said anything
yet. It never waits on the network and never raises. Treat `UNKNOWN` as
"serve as usual":

```ruby
class ArticlesController < ApplicationController
  def show
    @article = Article.find(params[:id])
    answer = FINGERLY_SIGHTINGS.lookup(request)
    return if answer == Fingerly::AgentSightings::UNKNOWN

    # Your policy: here, a crawler collecting training data gets the summary.
    @summary_only = answer.visitor_kind == Fingerly::VisitorKind::AI_BOT &&
                    answer.ai&.purpose == Fingerly::AiPurpose::TRAINING
  end
end
```

An answer is an `AgentSighting` with `visitor_kind` (see `VisitorKind`),
`agent` (such as `GPTBot` or `Googlebot`, when the server knows it) and, for
an AI agent, `ai` with `id` (`AiAgentId`), `name`, `provider` (`AiProvider`),
`provider_name`, `purpose` (`AiPurpose`), `runtime` (`AiRuntime`) and
`verification` (`AiVerificationMethod`,
`AiVerificationResult`). The first request from a new visitor is answered
`UNKNOWN`: the server is asked after the response, and later requests get its
answer.

### What is reported

By default the middleware reports every response with a `Content-Type` of
`text/html` or `application/xhtml+xml`, and every request for `/robots.txt`,
`/llms.txt` and `/llms-full.txt`, whatever the status. Static assets, API
routes and health checks are left out. What is reported is decided by your
own response and path, never by the visitor's user agent, address or headers.

```ruby
use Fingerly::AgentSightings::Middleware, SIGHTINGS,
    content_types: %w[text/html application/xhtml+xml text/markdown], # replaces the default
    include_path_prefixes: ["/feed"], # reported whatever their content type
    exclude_path_prefixes: ["/admin"] # never reported; wins over everything
```

Paths are matched against `PATH_INFO`, as the proxy does. The middleware
reports after your application answered, in memory, so it never delays a
response, and nothing it does can fail one. A framework that does not run
Rack middleware can call `SIGHTINGS.report(env)` itself after its response.

| Sent for each request | Never sent, never logged |
| --- | --- |
| `User-Agent` as received (a value over 4096 bytes is not reported at all, and stays `UNKNOWN`), the address `client_ip` returned (a request without one is not reported), `Host` (left out when over 4096 bytes), the method (a request whose method is over 4096 bytes is not reported), the `Signature`, `Signature-Input` and `Signature-Agent` headers (each left out when over 4096 bytes), and how many times the same request was seen since the last report, at most 1,000,000. Values go as UTF-8, an invalid byte sequence as U+FFFD, and the limits count the bytes sent | The path, the query string, cookies, `Authorization`, any other header, the request body and your response |

### Memory, flushing and failures

| Rule | Behaviour |
| --- | --- |
| Answers remembered | At most `capacity:` (4096 by default; a larger value than 65536 is read as 65536), least recently used dropped first. A few hundred bytes each: about 1.5 MB at the default. Each expires after the `ttl` the server gave it; a request carrying `Signature` and `Signature-Input` is never remembered, and a new `rules_version` drops them all. |
| Pending reports | At most 1000, the batch being sent included. Repeats of one request fold into one item with a count, except requests carrying `Signature` and `Signature-Input`. When full, a new request is not reported and stays `UNKNOWN`; `dropped_count` counts them. |
| Flushing | One background thread per process sends up to 200 items when 200 are pending, when their fields reach 64 KiB, or 2 seconds after the oldest, one flush at a time, each within 5 seconds. A forked worker starts its own thread and reports only its own requests. |
| `429` | The batch is kept and nothing is sent until `Retry-After` has passed, or the next UTC day for the daily allowance: at least 1 second and at most 24 hours, whatever `Retry-After` said. |
| `401` / `403` | The batch is dropped, nothing is sent for 60 seconds, and the refused key is logged at most once a minute. |
| `503`, or no answer at all | The batch is kept, as old as when it was first seen, and sent again after 1, 2, 4 and up to 60 seconds. |
| Timed out after sending | The batch is dropped, because the server may already have counted it. |
| An item the server could not use | Answered `VisitorKind::UNKNOWN` with a `ttl` of 0, so it is never remembered and that request stays `UNKNOWN`; the rest of the batch is answered as usual, and nothing is logged. |
| `422` | No item in the batch was usable. The batch is dropped and logged at most once a minute. |
| Any other status, `500`, `502` and `504` included | The batch is dropped and logged at most once a minute. |

In every case requests are served as usual and `lookup` keeps answering from
memory or `UNKNOWN`. Log lines go to `logger:` when you pass one and to
standard error otherwise, and never carry a request's fields.

`flush` sends what is pending now and waits for it, for runtimes that end
between invocations. `close` makes one last flush and stops the thread, for a
clean shutdown:

```ruby
at_exit { SIGHTINGS.close }
```

Register it next to where you build the instance. Under Puma, clustered or
not, and Unicorn with `preload_app`, every forked worker inherits the hook and
sends its own pending reports when it stops gracefully, and a worker never
sends what its parent holds. Unicorn stops gracefully on `QUIT`; on `TERM` or
`INT` it ends its workers at once, without running exit hooks, so what they
held is lost. `close` waits up to 6 seconds for a batch already in flight,
then sends what is left one batch at a time, each within 5 seconds, and stops
at the first that fails. `close` and `flush` never raise, may be called more
than once or from several threads at once, and also work inside a signal
handler such as `trap("TERM")`, which they hold up 12 seconds at most.

`fingerly.agents.report_sightings(items)` is the call underneath, for building
your own batching: it takes up to 200 `Fingerly::AgentSightingInput` values
and returns an `AgentSightingsReport` with `rules_version` and one
`AgentSighting` per item, in order; an item of another shape than the API
documents is `Fingerly::AgentSightings::UNKNOWN`. A `429` raises an `APIError` with
`retry_after` and `rate_limit_scope` (`APIError::RATE_LIMIT_SCOPE_DAILY` for
the daily allowance).

## Threads, fibers and deadlines

There is no asynchronous client, and none is needed.

The Python SDK ships two clients because ASGI and WSGI are two live server
standards, and a blocking call inside FastAPI stalls its event loop. Ruby has
one server interface, Rack, and every framework on it calls your application
synchronously.

The stack that is not thread-per-request is covered anyway. On Ruby 3.2+,
the floor this gem requires, `Net::HTTP` yields to a fiber scheduler, so under
Falcon or the `async` gem the blocking reads in this SDK hand the thread back
to the scheduler rather than holding it. Concurrent calls overlap without a
second API to choose between, and there are tests asserting exactly that under
both a fiber scheduler and plain threads.

Where there is no fiber scheduler, a call holds its thread until it answers,
for at most `timeout:`. That is what Puma and Unicorn expect. Do not call the
client from an event loop that is not a fiber scheduler, such as an
EventMachine reactor: there it would stall every connection the loop serves.

Size the thread pool for the slow case, not the average one: while Fingerly is
slow, every proxied request holds its thread for the whole `timeout:`. At 100
proxied requests a second with 1% of them running into a 5 second timeout, that
is 5 threads busy on average, before any fast request is served. Run more
threads than that across your Puma or Unicorn workers, lower `timeout:` for the
proxy, or serve with Falcon, where a waiting call holds no thread.

### Deadlines

`timeout:` bounds the whole exchange: connecting, sending, the response
headers and the body.

That takes care on this platform. `Net::HTTP` has `open_timeout`,
`read_timeout` and `write_timeout`, but each bounds a single operation: a
server that answers and then sends one byte a second would satisfy all three
forever, and so would one that sends a header line a second, because each
header line gets the full read timeout. The client shrinks the socket's own
timeouts to whatever is left of the deadline before each step, and one
`Timeout` around the whole exchange covers the header lines, so the bound is
tight rather than a multiple of the timeout. Under a fiber scheduler that
`Timeout` is the scheduler's own.

### Connection pool

Idle connections are kept in one pool per process and destination, shared by
every client and proxy in it. `Net::HTTP` cannot be used by two threads or
fibers at once, so each exchange checks a connection out and hands it back
when it is done: a burst of a few hundred concurrent requests reuses its
sockets rather than opening one each, and a fiber that ends (Falcon runs one
per client connection) returns its socket instead of stranding it.

| Pool rule | Value |
| --- | --- |
| Idle connections kept | at most 256 per destination |
| Reopened after | 60 seconds, so DNS is asked again |
| Dropped after | 15 seconds idle |
| Closed while idle by the other end | reopened and the request sent again, but only for `GET`, because a `POST` that may already have arrived must never be sent twice |
| Forked worker | starts with an empty pool |

## Requirements

Ruby 3.2+, which is what the gemspec declares (`required_ruby_version >= 3.2.0`),
and fiber-scheduler support needs nothing newer. CI runs Ruby 3.2, 3.3 and 3.4.
No runtime dependencies: everything it needs is in the standard library. Rack is
a contract rather than a dependency, so the proxy speaks it without loading it
and cannot pin a version against your own.

## Development and release preparation

<details>
<summary>Tests, signatures, contract snapshot, release, source structure</summary>

```sh
bundle install
bundle exec rake                 # tests, RuboCop and the RBS signatures

FINGERLY_CONTRACT_DIR=../../contract bundle exec ruby tools/sync_contract.rb
```

Tests run with Ruby's own warnings on, and every proxy response goes through
`Rack::Lint`, which holds it to the Rack 3 spec more strictly than any
assertion written by hand. The fake API is a real WEBrick server on a loopback
port rather than a stubbed `Net::HTTP`: a stub shares this SDK's assumptions
about framing, keep-alive and compression, so it cannot disprove any of them.

`sig/fingerly.rbs` describes the public surface. `rbs validate` proves the
signatures are consistent; `test/signatures_test.rb` proves they describe the
library that exists, which matters because several readers are defined by
metaprogramming.

The vendored synthetic contract snapshot makes tests independent of sibling
repositories. Its hashes are checked by `ContractTest`, so there is no
separate check step. Never put production secrets in fixtures.

The gemspec sets `allowed_push_host` to RubyGems, so a push to any other host
is refused.

### Source structure

`Client` holds the connection and the options; `Events` owns the reads and the
list filters, and `EventRead`, `EventList` and the `EventObject` with its
parts (`lib/fingerly/event.rb`) are what they speak in. `Webhooks` verifies
signatures and types each delivery's data. `Proxy` holds every proxy decision, with
`ProxyRequest` as the shape `client_ip` is given. `AgentSightings` holds the
answer cache, the pending buffer and the background flusher, and its
`Middleware` decides which responses are reported. `Config` validates every
caller-supplied option before any network access, and `Transport` is the one
place that knows how to bound an exchange and reuse a socket.

</details>

## Documentation

- [Ruby SDK guide](https://docs.fingerly.io/docs/sdks/ruby)
- [Webhooks](https://docs.fingerly.io/docs/webhooks)
- [Proxy integrations](https://docs.fingerly.io/docs/proxy-integrations)
- [API reference](https://docs.fingerly.io/reference/overview)

## Help

Open an issue on [this repository](https://github.com/fingerly-io/sdk-ruby/issues), or write to
[support@fingerly.io](mailto:support@fingerly.io). Report security issues to
[security@fingerly.io](mailto:security@fingerly.io).

## Licence

Apache-2.0. See [LICENSE](https://github.com/fingerly-io/sdk-ruby/blob/main/LICENSE).
