# frozen_string_literal: true

require "test_helper"
require "rack"
require "rack/lint"
require "rack/mock_request"
require "rack/urlmap"
require "stringio"
require "zlib"
require "logger"

# Every response goes through Rack::Lint, which holds it to the Rack 3 spec:
# lowercase header names, no newline in a value, a body that responds to each.
# That is stricter than any assertion written by hand, and it is the reason
# there is no per-framework variant to test: Rack is the interface every Ruby
# server and framework shares.
class ProxyTest < Minitest::Test
  PROXY_KEY = "fly_px_production_proxy"
  PUBLIC_KEY = "fly_pk_production_browser"
  PATH = "/k7x2qm4a"
  QUIET = Logger.new(File::NULL)

  # Written as escapes so the intent survives a copy and paste: a carriage
  # return and a line feed, then a header of the attacker's choosing.
  INJECTED_IP = "203.0.113.7\x0D\x0AX-Admin: yes"
  UNPRINTABLE_CONTENT_TYPE = "text/plain\x00"
  UNPRINTABLE_ORIGIN = "https://shop.example\x07"

  def test_refuses_to_start_without_a_proxy_key
    error = assert_raises(ArgumentError) do
      Fingerly::Proxy.new(path: PATH, client_ip: ->(_r) { "203.0.113.7" })
    end
    assert_match(/proxy_key/, error.message)
    assert_raises(Fingerly::ConfigurationError) do
      Fingerly::Proxy.new(proxy_key: nil, path: PATH, client_ip: ->(_r) { "203.0.113.7" })
    end
  end

  def test_refuses_a_secret_key_keyword
    assert_raises(ArgumentError) do
      Fingerly::Proxy.new(secret_key: "fly_sk_production_secret", path: PATH,
                          client_ip: ->(_r) { "203.0.113.7" })
    end
    error = assert_raises(ArgumentError) do
      Fingerly::Proxy.new(proxy_key: PROXY_KEY, secret_key: "fly_sk_production_secret",
                          path: PATH, client_ip: ->(_r) { "203.0.113.7" })
    end
    assert_match(/unknown keyword: :secret_key/, error.message)
  end

  def test_refuses_a_malformed_proxy_key_with_a_clear_message
    ["fly_px_production_", "fly_px_preview_proxy", "fly_px_production_a b",
     "fly_px_production_proxy\n", "FLY_PX_PRODUCTION_PROXY", "", 42].each do |key|
      error = assert_raises(Fingerly::ConfigurationError, "accepted #{key.inspect}") do
        Fingerly::Proxy.new(proxy_key: key, path: PATH, client_ip: ->(_r) { "203.0.113.7" })
      end
      assert_match(/proxy_key must be a Fingerly proxy key/, error.message)
    end
  end

  def test_never_sends_a_secret_key_upstream
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      %w[fly_sk_production_secret fly_sk_staging_secret fly_sk_development_secret].each do |key|
        response = post(api, PATH, "{}", "HTTP_X_API_KEY" => key)

        assert_equal 401, response.status, "accepted #{key}"
        assert_equal "Unauthorized", response.body
        assert_equal "text/plain; charset=utf-8", response.headers["content-type"]
        assert_equal "no-store", response.headers["cache-control"]
      end

      assert_empty api.requests

      assert_equal 200, post(api, PATH, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY).status
      forwarded = api.requests.fetch(0)

      assert_equal PUBLIC_KEY, forwarded.header("x-api-key")
      assert_equal PROXY_KEY, forwarded.header("x-fingerly-proxy-key")
      forwarded.headers.each_value do |value|
        refute_match(/fly_sk_/, Array(value).join(", "))
      end
    end
  end

  def test_refuses_to_start_without_a_client_ip
    assert_raises(ArgumentError) { Fingerly::Proxy.new(proxy_key: PROXY_KEY) }
    assert_raises(Fingerly::ConfigurationError) do
      Fingerly::Proxy.new(proxy_key: PROXY_KEY, client_ip: "not callable")
    end
  end

  def test_refuses_a_key_that_is_not_a_proxy_key
    %w[fly_sk_production_secret fly_pk_production_browser nonsense].each do |key|
      assert_raises(Fingerly::ConfigurationError, "accepted #{key}") do
        Fingerly::Proxy.new(proxy_key: key, client_ip: ->(_r) { "203.0.113.7" })
      end
    end
  end

  def test_refuses_a_path_that_is_not_a_path
    ["k7x2qm4a", "/k7x2qm4a?x=1", "/k7x2qm4a#x", "/", "///", "", " ", "//k7x2qm4a",
     "/a//b", "/./k7x2qm4a", "/a/../b", "/k7x2qm4a%2F", "/k7 x"].each do |path|
      assert_raises(Fingerly::ConfigurationError, "accepted #{path.inspect}") do
        Fingerly::Proxy.new(
          proxy_key: PROXY_KEY, path: path, client_ip: ->(_r) { "203.0.113.7" }
        )
      end
    end
  end

  def test_normalises_the_path_it_is_given
    proxy = Fingerly::Proxy.new(
      proxy_key: PROXY_KEY, path: " /k7x2qm4a// ", client_ip: ->(_r) { "203.0.113.7" }
    )

    assert_equal PATH, proxy.path
  end

  # The rescue for a visitor hanging up mid-body must never swallow what the
  # host application raises: that turned its 500s into a proxy's "Bad request".
  def test_leaves_an_error_from_the_application_alone
    [Errno::ENOENT.new("config.yml"), IOError.new("closed stream")].each do |raised|
      app = ->(_env) { raise raised }
      proxy = Fingerly::Proxy.new(
        app, proxy_key: PROXY_KEY, path: PATH, client_ip: ->(_r) { "203.0.113.7" }
      )

      assert_raises(raised.class) do
        proxy.call("REQUEST_METHOD" => "GET", "PATH_INFO" => "/elsewhere",
                   "rack.input" => StringIO.new)
      end
    end
  end

  # Some servers and middleware tag header values UTF-8 whether they are or
  # not, and a regular expression raises on a string invalid in its encoding.
  def test_a_header_invalid_in_its_encoding_is_refused_not_raised
    calls = 0
    proxy = Fingerly::Proxy.new(
      proxy_key: PROXY_KEY, path: PATH, upstream: "http://127.0.0.1:9", logger: QUIET,
      allow_insecure_loopback: true, client_ip: lambda { |_r|
        calls += 1
        "203.0.113.7\xFF"
      }
    )

    status, = proxy.call(
      Rack::MockRequest.env_for(PATH, method: "POST", input: "{}",
                                      "HTTP_X_API_KEY" => "fly_pk_production_\xFF")
    )

    assert_equal 401, status
    assert_equal 0, calls

    status, = proxy.call(
      Rack::MockRequest.env_for(PATH, method: "POST", input: "{}",
                                      "HTTP_X_API_KEY" => PUBLIC_KEY,
                                      "HTTP_ORIGIN" => "https://shop.example",
                                      "HTTP_USER_AGENT" => "caf\xC3\xA9\xFF")
    )

    assert_equal 500, status, "the callback returned bytes that are no address"
    assert_equal 1, calls
  end

  # The path is what the proxy matches exactly, as middleware or on its own.
  def test_refuses_to_start_without_a_path
    [->(_env) { [200, {}, []] }, nil].each do |app|
      error = assert_raises(Fingerly::ConfigurationError) do
        Fingerly::Proxy.new(app, proxy_key: PROXY_KEY, client_ip: ->(_r) { "203.0.113.7" })
      end

      assert_equal "path is required", error.message
    end
  end

  def test_refuses_a_non_positive_body_limit
    [0, -1, 1.5].each do |limit|
      assert_raises(Fingerly::ConfigurationError, "accepted #{limit}") do
        Fingerly::Proxy.new(
          proxy_key: PROXY_KEY, max_body_bytes: limit, client_ip: ->(_r) { "203.0.113.7" }
        )
      end
    end
  end

  ROUTES = {
    PATH => true,
    "#{PATH}/" => false,                     # matched exactly: no trailing slash
    "#{PATH}//" => false,
    "/#{PATH}" => false,                     # no doubled slash
    "#{PATH}/." => false,                    # no dot segment
    "#{PATH}/../k7x2qm4a" => false,
    "#{PATH}%2F" => false,                   # no encoded slash
    "#{PATH};x" => false,
    PATH.upcase => false,                    # case-sensitive
    "#{PATH}/admin" => false,                # nothing under it
    "#{PATH}/supplement" => false,           # retired supplement paths
    "#{PATH}/events/abc/supplement" => false,
    "#{PATH}x" => false,
    "/k7x2qm4" => false,
    "/other" => false,
    "/" => false,
    "" => false,
    "/api/v1/identify" => false,             # the old routes are gone
    "/api/v1/events/abc/supplement" => false
  }.freeze

  def test_recognises_only_the_configured_path
    proxy = build("http://127.0.0.1:9")

    ROUTES.each do |path, handled|
      assert_equal handled, proxy.handles?(path), path
    end
  end

  def test_forwards_an_identification_with_the_visitor_metadata
    FakeAPI.run(FakeAPI.json(200, "{\"visitor_id\":\"v1\"}")) do |api|
      response = post(
        api, PATH, "{\"payload\":1}",
        "HTTP_X_API_KEY" => PUBLIC_KEY,
        "HTTP_ORIGIN" => "https://shop.example",
        "HTTP_HOST" => "shop.example",
        "HTTP_USER_AGENT" => "Mozilla/5.0",
        "HTTP_IDEMPOTENCY_KEY" => "idem-1",
        "HTTP_COOKIE" => "session=secret",
        "HTTP_AUTHORIZATION" => "Bearer customer-token"
      )

      assert_equal 200, response.status
      sent = api.requests.first

      assert_equal "POST", sent.request_method
      assert_equal "/api/v1/ingest", sent.path
      assert_equal "{\"payload\":1}", sent.body

      # The browser's public key travels on, alongside the proxy's own.
      assert_equal PUBLIC_KEY, sent.header("x-api-key")
      assert_equal PROXY_KEY, sent.header("x-fingerly-proxy-key")
      assert_equal "203.0.113.7", sent.header("x-fingerly-client-ip")
      assert_equal "https://shop.example", sent.header("x-fingerly-origin")
      assert_equal "shop.example", sent.header("x-fingerly-host")
      assert_equal "Mozilla/5.0", sent.header("x-fingerly-user-agent")
      assert_equal "idem-1", sent.header("idempotency-key")
      assert_equal "fingerly-ruby/#{Fingerly::VERSION}", sent.header("user-agent")
      assert_equal "ruby/#{Fingerly::VERSION}", sent.header("x-fingerly-proxy-version")

      # The customer's own credentials never leave their domain.
      assert_nil sent.header("cookie")
      assert_nil sent.header("authorization")
    end
  end

  def test_preserves_raw_body_bytes_verbatim_without_reencoding
    raw_envelope = "{\"v\":3,\"signals\":{\"price\":142.50,\"order\":[2,1],\"space\":1 }}"
    FakeAPI.run(FakeAPI.json(200, "{\"request_id\":\"r1\",\"visitor_id\":\"v1\"}")) do |api|
      response = post(api, PATH, raw_envelope, "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 200, response.status
      assert_equal "/api/v1/ingest", api.requests.first.path
      assert_equal raw_envelope, api.requests.first.body
    end
  end

  def test_forwards_to_the_configured_versions_ingest_url
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, api_version: "v2", upstream: api.origin,
        allow_insecure_loopback: true, client_ip: ->(_r) { "203.0.113.7" }
      )
      response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )

      assert_equal 200, response.status
      assert_equal "/api/v2/ingest", api.requests.first.path
    end
  end

  def test_refuses_anything_but_post
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      response = request(api).get(PATH, "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 405, response.status
      assert_equal "POST", response.headers["allow"]
      assert_empty api.requests
    end
  end

  # The path is checked before the method, so a wrong method elsewhere is not
  # told that this path exists.
  def test_refuses_another_path_before_the_method
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      ["#{PATH}/admin", "#{PATH}/supplement", "#{PATH}/events/abc/supplement",
       "/other", "/api/v1/events/abc"].each do |path|
        res = post(api, path, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY)

        assert_equal 404, res.status, path
        assert_equal "no-store", res.headers["cache-control"], path
        assert_equal 404, request(api).get(path).status, path
      end

      assert_empty api.requests
    end
  end

  def test_refuses_a_key_from_another_deployment
    presented = [
      nil, "", "fly_sk_production_secret", "fly_px_production_proxy",
      "fly_pk_staging_browser", "nonsense"
    ]
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      presented.each do |key|
        env = key.nil? ? {} : { "HTTP_X_API_KEY" => key }
        response = post(api, PATH, "{}", **env)

        assert_equal 401, response.status, "accepted #{key.inspect}"
      end

      assert_empty api.requests
    end
  end

  def test_refuses_a_declared_body_over_the_limit
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      response = post(api, PATH, "a" * 4096, max: 32, "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 413, response.status
      assert_empty api.requests
    end
  end

  def test_refuses_a_streamed_body_over_the_limit
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      # No declared length, so only reading can tell.
      env = Rack::MockRequest.env_for(
        PATH, method: "POST", input: StringIO.new("a" * 4096),
              "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )
      env.delete("CONTENT_LENGTH")
      status, = build(api.origin, max_body_bytes: 32).call(env)

      assert_equal 413, status
      assert_empty api.requests
    end
  end

  def test_refuses_a_client_ip_that_could_inject_a_header
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, upstream: api.origin, logger: QUIET,
        allow_insecure_loopback: true, client_ip: ->(_r) { INJECTED_IP }
      )
      response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )

      assert_equal 500, response.status
      assert_empty api.requests
    end
  end

  NOT_ONE_ADDRESS = [
    nil, "", " ", "null", "unknown", "203.0.113.7, 10.0.0.1", "203.0.113.7 ", "203.0.113.7:443",
    "203.0.113.0/24", "fe80::1%en0", "203.0.113", "203.0.113.256", "010.0.0.1", "[2001:db8::1]",
    ["203.0.113.7"], 203
  ].freeze

  def test_refuses_anything_from_client_ip_but_one_address
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      NOT_ONE_ADDRESS.each do |value|
        response = post_with_client_ip(api, ->(_r) { value })

        assert_equal 500, response.status, value.inspect
        assert_equal "The client IP callback returned no valid address", response.body
        assert_equal "no-store", response.headers["cache-control"]
      end

      assert_empty api.requests, "nothing goes upstream with a wrong address"
    end
  end

  def test_a_client_ip_that_raises_is_refused_the_same_way
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      response = post_with_client_ip(api, ->(_r) { raise KeyError, "no header" })

      assert_equal 500, response.status
      assert_empty api.requests
    end
  end

  def test_logs_a_broken_client_ip_once_per_process_not_per_request
    lines = []
    logger = Object.new
    logger.define_singleton_method(:warn) { |line| lines << line }
    proxy = Fingerly::Proxy.new(proxy_key: PROXY_KEY, path: PATH, upstream: "http://127.0.0.1:9",
                                allow_insecure_loopback: true, logger: logger, client_ip: ->(_r) {})
    3.times do
      Rack::MockRequest.new(proxy).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )
    end

    assert_equal 1, lines.size
    assert_match(/client_ip returned NilClass/, lines.first)
  end

  def test_forwards_ipv4_and_ipv6_addresses
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      %w[203.0.113.7 2001:db8::1 ::ffff:203.0.113.7].each do |address|
        api.reset!
        response = post_with_client_ip(api, ->(_r) { address })

        assert_equal 200, response.status, address
        assert_equal address, api.requests.first.header("x-fingerly-client-ip")
      end
    end
  end

  # Without a CDN header, as in local development, the README's callback
  # falls back to the TCP peer.
  def test_the_readme_callback_falls_back_to_the_peer_address
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      callback = ->(request) { request.header("CF-Connecting-IP") || request.peer_host }
      response = post_with_client_ip(api, callback, "REMOTE_ADDR" => "198.51.100.20")

      assert_equal 200, response.status
      assert_equal "198.51.100.20", api.requests.first.header("x-fingerly-client-ip")
    end
  end

  def test_drops_a_visitor_supplied_header_that_could_not_be_repeated
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      response = post(
        api, PATH, "{}",
        "HTTP_X_API_KEY" => PUBLIC_KEY,
        "HTTP_X_FINGERLY_SDK_PLATFORM" => "ios",
        "CONTENT_TYPE" => UNPRINTABLE_CONTENT_TYPE,
        "HTTP_ORIGIN" => UNPRINTABLE_ORIGIN
      )

      assert_equal 200, response.status
      assert_equal "application/json", api.requests.first.header("content-type")
      assert_nil api.requests.first.header("x-fingerly-origin")
      assert_equal "ios", api.requests.first.header("x-fingerly-sdk-platform")
    end
  end

  def test_relays_the_upstream_answer_uncacheable
    handler = lambda do |_req, res|
      res.status = 201
      res["content-type"] = "application/json"
      res["cache-control"] = "public, max-age=600"
      res.body = '{"visitor_id":"v1"}'
    end
    FakeAPI.run(handler) do |api|
      response = post(api, PATH, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 201, response.status
      assert_equal '{"visitor_id":"v1"}', response.body
      assert_equal "application/json", response.headers["content-type"]
      assert_equal "no-store", response.headers["cache-control"]
      assert_nil response.headers["transfer-encoding"]
    end
  end

  # A content blocker can match a response header by name, so only the
  # allowlist is relayed, whatever else the API sends.
  def test_relays_only_the_allowlisted_headers
    handler = lambda do |_req, res|
      res.status = 429
      res["content-type"] = "application/json"
      res["x-request-id"] = "one"
      res["ratelimit-limit"] = "100"
      res["ratelimit-remaining"] = "0"
      res["retry-after"] = "7"
      res["fingerly-balance-micros"] = "100"
      res["x-fingerly-trace"] = "trace-1"
      res["set-cookie"] = "a=b"
      res["vary"] = "origin"
      res.body = "{}"
    end
    FakeAPI.run(handler) do |api|
      response = post(api, PATH, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 429, response.status
      relayed = response.headers.to_h.transform_keys(&:downcase)

      assert_equal(
        {
          "content-type" => "application/json", "x-request-id" => "one",
          "ratelimit-limit" => "100", "ratelimit-remaining" => "0", "retry-after" => "7",
          "cache-control" => "no-store"
        },
        relayed.except("content-length")
      )
      refute relayed.any? { |name, value| "#{name} #{value}".match?(/fingerly/i) }, relayed
    end
  end

  # A relayed body must be described by the headers that go with it. Net::HTTP
  # decodes a compressed response and drops the header itself; the allowlist
  # keeps that true for anything it does not.
  def test_does_not_repeat_the_upstream_content_encoding
    answer = '{"visitor_id":"v1"}'
    compressed = StringIO.new
    Zlib::GzipWriter.new(compressed).tap do |gz|
      gz.write(answer)
      gz.close
    end
    handler = lambda do |_req, res|
      res.status = 200
      res["content-type"] = "application/json"
      res["content-encoding"] = "gzip"
      res.body = compressed.string
    end
    FakeAPI.run(handler) do |api|
      response = post(api, PATH, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_nil response.headers["content-encoding"]
      assert_equal answer, response.body
    end
  end

  def test_relays_a_bodiless_status_with_no_body
    FakeAPI.run(->(_req, res) { res.status = 204 }) do |api|
      response = post(api, PATH, "{}", "HTTP_X_API_KEY" => PUBLIC_KEY)

      assert_equal 204, response.status
      assert_equal "", response.body

      env = Rack::MockRequest.env_for(PATH, method: "POST", input: "{}",
                                            "HTTP_X_API_KEY" => PUBLIC_KEY,
                                            "HTTP_ORIGIN" => "https://shop.example")
      _status, _headers, body = build(api.origin).call(env)

      assert_empty body, "not even one empty chunk"
    end
  end

  def test_answers_bad_gateway_when_fingerly_cannot_be_reached
    proxy = build("http://127.0.0.1:9")
    response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
      PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
    )

    assert_gateway_error 502, "Bad gateway", response
  end

  # Upstream trouble of every kind is a gateway error with a short plain
  # body, never the application's 500 and never a truncated success.
  UPSTREAM_FAILURES = {
    "a body cut short" =>
      "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{\"a\":",
    "a status line that is not one" => "garbage\r\n\r\n",
    "a gzip body that is not gzip" =>
      "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 8\r\n\r\nnot gzip",
    "a declared body over the cap" =>
      "HTTP/1.1 200 OK\r\ncontent-length: #{(4 << 20) + 1}\r\n\r\n{}",
    "a streamed body over the cap" =>
      "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n#{" " * ((4 << 20) + 1)}"
  }.freeze

  def test_answers_bad_gateway_for_every_kind_of_upstream_failure
    UPSTREAM_FAILURES.each do |label, raw|
      RawServer.run(raw) do |server|
        response = Rack::MockRequest.new(Rack::Lint.new(build(server.origin))).post(
          PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
        )

        assert_gateway_error 502, "Bad gateway", response, label
      end
    end
  end

  def test_logs_one_line_per_upstream_failure
    lines = []
    logger = Object.new
    logger.define_singleton_method(:warn) { |line| lines << line }
    proxy = Fingerly::Proxy.new(
      proxy_key: PROXY_KEY, path: PATH, upstream: "http://127.0.0.1:9", logger: logger,
      allow_insecure_loopback: true, client_ip: ->(_r) { "203.0.113.7" }
    )
    Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
      PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
    )

    assert_equal 1, lines.size
    assert_match(/\Afingerly proxy: 502 .*ECONNREFUSED/, lines.first)
    refute_includes lines.first, "\n"
    refute_includes lines.first, PROXY_KEY
  end

  def test_uses_the_rack_logger_when_none_is_given
    lines = []
    logger = Object.new
    logger.define_singleton_method(:warn) { |line| lines << line }
    proxy = Fingerly::Proxy.new(proxy_key: PROXY_KEY, path: PATH, upstream: "http://127.0.0.1:9",
                                allow_insecure_loopback: true, client_ip: ->(_r) { "203.0.113.7" })
    Rack::MockRequest.new(proxy).post(
      PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY,
            "HTTP_ORIGIN" => "https://shop.example", "rack.logger" => logger
    )

    assert_equal 1, lines.size
  end

  def test_refuses_a_logger_that_cannot_log
    assert_raises(Fingerly::ConfigurationError) do
      Fingerly::Proxy.new(proxy_key: PROXY_KEY, path: PATH, logger: Object.new,
                          client_ip: ->(_r) { "203.0.113.7" })
    end
  end

  # A visitor who goes away mid-upload leaves nobody to answer; the proxy
  # ends quietly instead of raising into the application.
  def test_ends_quietly_when_the_visitor_disconnects_mid_body
    input = Object.new
    input.define_singleton_method(:read) { |*_args| raise EOFError, "client went away" }
    env = Rack::MockRequest.env_for(
      PATH, method: "POST", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
    )
    env["rack.input"] = input
    status, = build("http://127.0.0.1:9").call(env)

    assert_equal 400, status
  end

  def test_answers_gateway_timeout_when_fingerly_stalls
    handler = lambda do |_req, res|
      sleep 3
      res.status = 200
    end
    FakeAPI.run(handler) do |api|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, upstream: api.origin, logger: QUIET, timeout: 0.3,
        allow_insecure_loopback: true, client_ip: ->(_r) { "203.0.113.7" }
      )
      response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )

      assert_gateway_error 504, "Gateway timeout", response
    end
  end

  def test_the_deadline_covers_the_upstream_headers
    TricklingServer.run(interval: 0.2, lines: 50) do |server|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, upstream: server.origin, logger: QUIET, timeout: 0.75,
        allow_insecure_loopback: true, client_ip: ->(_r) { "203.0.113.7" }
      )
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )

      assert_equal 504, response.status
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 2
    end
  end

  # The trap this middleware exists to avoid. Reading the body to find out
  # whether a request is Fingerly's would leave the application nothing to
  # read: under Rack 3 the input stream is not required to rewind.
  def test_passes_another_route_along_with_its_body_intact
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      app = lambda do |env|
        [200, { "content-type" => "text/plain" }, ["app read: #{env["rack.input"].read}"]]
      end
      proxy = build(api.origin, app: app)
      response = Rack::MockRequest.new(Rack::Lint.new(proxy))
                                  .post("/orders", input: "{\"order\":1}")

      assert_equal 200, response.status
      assert_equal "app read: {\"order\":1}", response.body
      assert_empty api.requests
    end
  end

  def test_answers_not_found_for_another_route_when_mounted_alone
    proxy = build("http://127.0.0.1:9")
    response = Rack::MockRequest.new(Rack::Lint.new(proxy)).post("/orders", input: "{}")

    assert_equal 404, response.status
  end

  # A sub-URI deployment is a detail the configured path knows nothing
  # about. Matching on PATH_INFO rather than SCRIPT_NAME + PATH_INFO is what
  # keeps the same configuration working in both places.
  def test_works_under_a_sub_uri_deployment
    FakeAPI.run(FakeAPI.json(200, "{\"visitor_id\":\"v1\"}")) do |api|
      env = Rack::MockRequest.env_for(
        "/shop#{PATH}", method: "POST", input: "{}",
                        "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )
      env["SCRIPT_NAME"] = "/shop"
      env["PATH_INFO"] = PATH
      status, = build(api.origin).call(env)

      assert_equal 200, status
      assert_equal "/api/v1/ingest", api.requests.first.path
    end
  end

  def test_reads_the_visitor_address_from_the_header_the_customer_names
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, upstream: api.origin, logger: QUIET,
        allow_insecure_loopback: true, client_ip: ->(request) { request.header("CF-Connecting-IP") }
      )
      Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}",
              "HTTP_X_API_KEY" => PUBLIC_KEY,
              "HTTP_ORIGIN" => "https://shop.example",
              "HTTP_CF_CONNECTING_IP" => "198.51.100.9",
              "HTTP_X_FORWARDED_FOR" => "10.0.0.1, 198.51.100.9"
      )

      assert_equal "198.51.100.9", api.requests.first.header("x-fingerly-client-ip")
    end
  end

  def test_the_request_shows_what_client_ip_has_to_work_with
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      seen = nil
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, upstream: api.origin, logger: QUIET,
        allow_insecure_loopback: true, client_ip: lambda { |request|
          seen = request
          request.peer_host
        }
      )
      Rack::MockRequest.new(Rack::Lint.new(proxy)).post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example"
      )

      assert_equal "POST", seen.request_method
      assert_equal PATH, seen.path
      assert_equal PUBLIC_KEY, seen.header("x-api-key")
      assert_predicate seen.headers, :frozen?
    end
  end

  def test_refuses_an_originless_browser_post_without_synthesizing_origin
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      response = post(
        api, PATH, "{}",
        "HTTP_ORIGIN" => nil,
        "HTTP_X_API_KEY" => PUBLIC_KEY,
        "HTTP_HOST" => "shop.example",
        "HTTP_REFERER" => "https://shop.example/checkout"
      )

      assert_equal 400, response.status
      assert_equal "no-store", response.headers["cache-control"]
      assert_equal "application/json", response.headers["content-type"]
      assert_equal "missing_origin", JSON.parse(response.body).dig("error", "code")
      assert_empty api.requests
    end
  end

  def test_discards_invalid_or_smuggled_sdk_platform_values_without_origin
    invalid = ["web", "browser", "IOS", " ios ", "ios,android", "electron"]
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      invalid.each do |platform|
        res = post(api, PATH, "{}", "HTTP_ORIGIN" => nil,
                                    "HTTP_X_API_KEY" => PUBLIC_KEY,
                                    "HTTP_X_FINGERLY_SDK_PLATFORM" => platform)

        assert_equal 400, res.status, platform.inspect
      end

      bad_utf8 = Rack::MockRequest.env_for(
        PATH, method: "POST", input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY,
              "HTTP_X_FINGERLY_SDK_PLATFORM" => "ios\xFF"
      )
      status_utf8, = build(api.origin).call(bad_utf8)

      assert_equal 400, status_utf8

      env = Rack::MockRequest.env_for(
        PATH, method: "POST", input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY,
              "HTTP_X_FINGERLY_SDK_PLATFORM" => "ios", "HTTP_x_fingerly_sdk_platform" => "android"
      )
      status, = build(api.origin).call(env)

      assert_equal 400, status
      assert_empty api.requests
    end
  end

  VALID_NATIVE_PLATFORMS = %w[
    ios android react-native react-native-ios react-native-android
    flutter flutter-ios flutter-android lynx-ios lynx-android
    capacitor kotlin-multiplatform
  ].freeze

  def test_forwards_valid_native_platforms_without_origin_or_synthesized_origin
    FakeAPI.run(FakeAPI.json(200, "{\"visitor_id\":\"v_native\"}")) do |api|
      VALID_NATIVE_PLATFORMS.each do |platform|
        api.reset!
        res = post(api, PATH, "{\"v\":3}", "HTTP_ORIGIN" => nil,
                                           "HTTP_X_API_KEY" => PUBLIC_KEY,
                                           "HTTP_X_FINGERLY_SDK_PLATFORM" => platform,
                                           "HTTP_HOST" => "shop.example")

        assert_equal 200, res.status, platform
        sent = api.requests.first

        assert_equal platform, sent.header("x-fingerly-sdk-platform")
        assert_nil sent.header("x-fingerly-origin")
        assert_equal "shop.example", sent.header("x-fingerly-host")
      end
    end
  end

  def test_strips_all_caller_spoofed_fingerly_headers
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      res = post(
        api, PATH, "{}",
        "HTTP_X_API_KEY" => PUBLIC_KEY,
        "HTTP_ORIGIN" => "https://shop.example",
        "HTTP_HOST" => "shop.example",
        "HTTP_X_FINGERLY_PROXY_KEY" => "fly_px_production_attacker",
        "HTTP_X_FINGERLY_KEY" => "fly_px_production_attacker",
        "HTTP_X_FINGERLY_CLIENT_IP" => "198.51.100.250",
        "HTTP_X_FINGERLY_FORWARDED_FOR" => "198.51.100.250",
        "HTTP_X_FINGERLY_ORIGIN" => "https://evil.example",
        "HTTP_X_FINGERLY_HOST" => "evil.example",
        "HTTP_X_FINGERLY_EDGE_TLS_VERSION" => "TLSv1.3",
        "HTTP_X_FINGERLY_SDK_PLATFORM" => "web",
        "HTTP_X_FINGERLY_CUSTOM" => "spoof"
      )

      assert_equal 200, res.status
      sent = api.requests.first

      assert_equal PROXY_KEY, sent.header("x-fingerly-proxy-key")
      assert_equal "203.0.113.7", sent.header("x-fingerly-client-ip")
      assert_equal "https://shop.example", sent.header("x-fingerly-origin")
      assert_equal "shop.example", sent.header("x-fingerly-host")
      assert_nil sent.header("x-fingerly-key")
      assert_nil sent.header("x-fingerly-forwarded-for")
      assert_nil sent.header("x-fingerly-edge-tls-version")
      assert_nil sent.header("x-fingerly-sdk-platform")
      assert_nil sent.header("x-fingerly-custom")
    end
  end

  def test_forwards_fetch_metadata_and_client_hint_headers_and_relays_409_retry_after
    handler = lambda do |_req, res|
      res.status = 409
      res["content-type"] = "application/json"
      res["retry-after"] = "1"
      res["x-request-id"] = "req-409"
      res.body = "{\"error\":{\"code\":\"request_in_progress\"}}"
    end
    FakeAPI.run(handler) do |api|
      res = post(
        api, PATH, "{}",
        "HTTP_X_API_KEY" => PUBLIC_KEY,
        "HTTP_IDEMPOTENCY_KEY" => "idem-v3",
        "HTTP_SEC_FETCH_SITE" => "same-origin",
        "HTTP_SEC_FETCH_MODE" => "cors",
        "HTTP_SEC_FETCH_DEST" => "empty",
        "HTTP_SEC_CH_UA" => "\"Chromium\";v=\"130\"",
        "HTTP_SEC_CH_UA_MOBILE" => "?0",
        "HTTP_SEC_CH_UA_PLATFORM" => "\"macOS\""
      )

      assert_equal 409, res.status
      assert_equal "1", res.headers["retry-after"]
      assert_equal "req-409", res.headers["x-request-id"]
      sent = api.requests.first

      assert_equal "idem-v3", sent.header("idempotency-key")
      assert_equal "same-origin", sent.header("sec-fetch-site")
      assert_equal "cors", sent.header("sec-fetch-mode")
      assert_equal "empty", sent.header("sec-fetch-dest")
      assert_equal "\"Chromium\";v=\"130\"", sent.header("sec-ch-ua")
      assert_equal "?0", sent.header("sec-ch-ua-mobile")
      assert_equal "\"macOS\"", sent.header("sec-ch-ua-platform")
    end
  end

  def test_handles_configured_cross_origin_cors_preflight_and_post
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      proxy = Fingerly::Proxy.new(
        proxy_key: PROXY_KEY, path: PATH, allowed_origins: ["https://app.example/"],
        upstream: api.origin, allow_insecure_loopback: true, logger: QUIET,
        client_ip: ->(_r) { "203.0.113.7" }
      )
      mock = Rack::MockRequest.new(Rack::Lint.new(proxy))

      pre = mock.options(PATH, "HTTP_ORIGIN" => "https://app.example")

      assert_equal 204, pre.status
      assert_equal "https://app.example", pre.headers["access-control-allow-origin"]
      assert_includes pre.headers["access-control-allow-headers"], "x-fingerly-sdk-platform"
      assert_includes pre.headers["access-control-expose-headers"], "retry-after"

      [{ "HTTP_ORIGIN" => "https://evil.example" }, {}].each do |headers|
        refused = mock.options(PATH, headers)

        assert_equal 405, refused.status
        assert_equal "POST, OPTIONS", refused.headers["allow"]
        assert_nil refused.headers["access-control-allow-origin"]
      end

      accepted = mock.post(
        PATH, input: "{}", "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://app.example"
      )

      assert_equal 200, accepted.status
      assert_equal "https://app.example", accepted.headers["access-control-allow-origin"]
      # The agent's browser adds the Web Bot Auth headers itself and never preflights them.
      refute_includes pre.headers["access-control-allow-headers"], "signature"
    end
  end

  SIGNATURE = "sig1=:dGVzdC1zaWduYXR1cmU=:"
  SIGNATURE_INPUT = 'sig1=("@authority" "signature-agent");created=1735689600;' \
                    'keyid="k1";alg="ed25519";tag="web-bot-auth"'
  SIGNATURE_AGENT = '"https://chatgpt.com"'

  def signed_env(signature, agent)
    {
      "HTTP_X_API_KEY" => PUBLIC_KEY,
      "HTTP_HOST" => "shop.example",
      "HTTP_X_CUSTOM_TOKEN" => "app-header",
      "HTTP_SIGNATURE" => signature,
      "HTTP_SIGNATURE_INPUT" => SIGNATURE_INPUT,
      "HTTP_SIGNATURE_AGENT" => agent
    }
  end

  def test_forwards_web_bot_auth_headers_unchanged
    handler = lambda do |_req, res|
      res.status = 200
      res["content-type"] = "application/json"
      res["x-request-id"] = "req-1"
      res["fingerly-balance-micros"] = "100"
      res.body = "{\"request_id\":\"req-1\"}"
    end
    FakeAPI.run(handler) do |api|
      res = post(api, PATH, "{}", **signed_env(SIGNATURE, SIGNATURE_AGENT))

      assert_equal 200, res.status
      assert_equal "req-1", res.headers["x-request-id"]
      assert_equal "no-store", res.headers["cache-control"]
      assert_nil res.headers["fingerly-balance-micros"]
      assert_equal "{\"request_id\":\"req-1\"}", res.body
      sent = api.requests.first

      assert_equal SIGNATURE, sent.header("signature")
      assert_equal SIGNATURE_INPUT, sent.header("signature-input")
      assert_equal SIGNATURE_AGENT, sent.header("signature-agent")
      assert_equal "shop.example", sent.header("x-fingerly-host")
      assert_nil sent.header("x-custom-token")
    end
  end

  def test_drops_a_web_bot_auth_header_over_4096_bytes
    at_cap = "\"https://#{"a" * (4096 - 10)}\""

    assert_equal 4096, at_cap.bytesize
    FakeAPI.run(FakeAPI.json(200, "{}")) do |api|
      res = post(api, PATH, "{}", **signed_env("sig1=:#{"A" * 4097}:", at_cap))

      assert_equal 200, res.status
      sent = api.requests.first

      assert_nil sent.header("signature")
      assert_equal SIGNATURE_INPUT, sent.header("signature-input")
      assert_equal at_cap, sent.header("signature-agent")
    end
  end

  private

  def post_with_client_ip(api, callback, **env)
    proxy = Fingerly::Proxy.new(proxy_key: PROXY_KEY, path: PATH, upstream: api.origin,
                                allow_insecure_loopback: true, logger: QUIET, client_ip: callback)
    headers = { "HTTP_X_API_KEY" => PUBLIC_KEY, "HTTP_ORIGIN" => "https://shop.example" }.merge(env)
    Rack::MockRequest.new(Rack::Lint.new(proxy)).post(PATH, input: "{}", **headers)
  end

  def assert_gateway_error(status, text, response, label = nil)
    assert_equal status, response.status, label
    assert_equal text, response.body, label
    assert_equal "no-store", response.headers["cache-control"], label
    assert_match %r{\Atext/plain}, response.headers["content-type"], label
    refute_match(/fingerly/i, response.body, label)
  end

  def build(upstream, app: nil, path: PATH, max_body_bytes: 1 << 20)
    Fingerly::Proxy.new(
      app,
      proxy_key: PROXY_KEY, path: path, upstream: upstream, logger: QUIET,
      allow_insecure_loopback: true, max_body_bytes: max_body_bytes,
      client_ip: ->(_r) { "203.0.113.7" }
    )
  end

  def request(api, max: 1 << 20)
    Rack::MockRequest.new(Rack::Lint.new(build(api.origin, max_body_bytes: max)))
  end

  def post(api, path, body, max: 1 << 20, **env)
    merged = { "HTTP_ORIGIN" => "https://shop.example" }.merge(env)
    merged.delete("HTTP_ORIGIN") if merged["HTTP_ORIGIN"].nil?
    request(api, max: max).post(path, input: body, **merged)
  end
end
