# frozen_string_literal: true

require "net/http"
require "uri"

module XWingHPKE
  # Client helpers and the server primitive of the HTTP protocol (Contract 00 section 8).
  module HTTP
    DEFAULT_CONTENT_TYPE = "application/octet-stream"
    # Shared by every {open_request} call that passes no store of its own.
    DEFAULT_REPLAY_STORE = MemoryReplayStore.new

    # A sealed request: send `headers` and `body`, then open the response with {#open_response}.
    class SealedRequest
      attr_reader :headers, :body

      def initialize(headers, body, opener)
        @headers = headers
        @body = body
        @opener = opener
      end

      # Returns `[content_type, body]` of the encrypted response. Usable once.
      def open_response(status, body)
        @opener.open(status, body)
      end
    end

    module_function

    # Seals a request to `public_key`. Bodyless methods (see {XWingHPKE.bodyless?}) travel in
    # the `PQE-Request` header and must not carry a body.
    def seal_request(public_key, method, target, body = "", content_type = DEFAULT_CONTENT_TYPE, now: nil)
      body = Args.str(body)
      bodyless = XWingHPKE.bodyless?(method)
      raise XWingHPKE.build_error("invalid_argument", "invalid_argument: #{method} requests carry no body") if bodyless && !body.empty?

      content_type = "" if bodyless
      q, opener = XWingHPKE.native_seal_request(public_key, Args.str(method), Args.str(target),
                                                Args.str(content_type), body, now || XWingHPKE.native_now_unix)
      headers = if bodyless
                  { REQUEST_HEADER => encode_header(q) }
                else
                  { "Content-Type" => MEDIA_TYPE }
                end
      SealedRequest.new(headers, bodyless ? "".b : q, opener)
    end

    # `PQE-Request` header value for a `Q` object (base64url).
    def encode_header(request)
      XWingHPKE.native_encode_header(Args.str(request))
    end

    # Strict inverse of {encode_header}.
    def decode_header(value)
      XWingHPKE.native_decode_header(Args.str(value))
    end

    # Server primitive: steps 1 to 5 of Contract 00 section 8. `body_or_header` is the
    # `PQE-Request` header value for bodyless methods and the raw request body otherwise.
    # Raises a {XWingHPKEError}; the caller turns it into an HTTP status.
    def open_request(keyring, method, target, body_or_header, now: nil, window: DEFAULT_WINDOW_SECS,
                     replay_store: DEFAULT_REPLAY_STORE)
      now ||= XWingHPKE.native_now_unix
      q = XWingHPKE.bodyless?(method) ? decode_header(body_or_header) : Args.str(body_or_header)
      opened = XWingHPKE.native_open_request(keyring, Args.str(method), Args.str(target), q, now, window)
      fresh = check_replay(replay_store, opened.request_id, XWingHPKE.native_replay_ttl_secs(window), now)
      raise XWingHPKE.build_error("replay_detected", "replay_detected: request id already seen") unless fresh

      opened
    end

    # Asks the replay store, failing closed: whatever the store raises (a Redis outage, a bug, an
    # error of its own, even an unimplemented abstract method) becomes `replay_store_full` (503),
    # never "not a replay". Only `rng_failure` (500) keeps its own code. The answer must be a real
    # boolean: `true` is a fresh id and `false` a replay; anything else (`0`, `nil`, a String) is a
    # store failure too. The message names the exception class, nothing else.
    def check_replay(replay_store, request_id, ttl, now)
      fresh = ask_store(replay_store, request_id, ttl, now)
      return fresh if [true, false].include?(fresh)

      raise store_failed("replay store returned a #{fresh.class.name}, not a boolean")
    end

    def ask_store(replay_store, request_id, ttl, now)
      replay_store.check_and_store(request_id, ttl, now)
    rescue XWingHPKEError => e
      raise e if e.code == "rng_failure"

      raise store_failed("replay store failed (#{e.class.name} #{e.code})")
    rescue StandardError, ScriptError => e
      raise store_failed("replay store failed (#{e.class.name})")
    end

    def store_failed(detail)
      XWingHPKE.build_error("replay_store_full", "replay_store_full: #{detail}")
    end
    private_class_method :ask_store, :store_failed

    # Whether `content_type` is the xwing-hpke media type (case-insensitive, parameters ignored).
    def media_type?(content_type)
      XWingHPKE.native_is_media_type(Args.str(content_type))
    end

    # Whether a request is encrypted (Contract 00 section 8); nil header values mean "absent".
    def encrypted_request?(method, content_type, pqe_request)
      XWingHPKE.native_is_encrypted_request(Args.str(method), content_type, pqe_request)
    end

    # Whether a response with this method and status is wrapped (false for HEAD, 1xx, 204, 205, 304).
    def wraps_response?(method, status)
      XWingHPKE.native_wraps_response(Args.str(method), status)
    end

    # Whether the raw path part of a target is exempt from encryption (the core's only policy).
    def exempt_path?(path, exempt_paths)
      XWingHPKE.native_is_exempt_path(Args.str(path), exempt_paths)
    end

    # A decoded HTTP response.
    Response = Struct.new(:status, :headers, :content_type, :body, :encrypted, keyword_init: true) do
      alias_method :encrypted?, :encrypted

      def json
        JSON.parse(body.dup.force_encoding(Encoding::UTF_8))
      end
    end

    # Net::HTTP client that encrypts every request to `public_key` and decrypts every response.
    class Client
      # `http_options` are forwarded to `Net::HTTP.start` (TLS verification, CA file, proxy, timeouts).
      def initialize(base_url, public_key:, headers: {}, **http_options)
        @base = URI(base_url)
        @public_key = public_key
        @headers = headers
        @http_options = { use_ssl: @base.scheme == "https", open_timeout: 10, read_timeout: 30 }.merge(http_options)
      end

      %w[get delete head options].each do |verb|
        define_method(verb) { |path, headers: {}| request(verb, path, headers: headers) }
      end

      %w[post put patch].each do |verb|
        define_method(verb) do |path, body = "", content_type: DEFAULT_CONTENT_TYPE, headers: {}|
          request(verb, path, body: body, content_type: content_type, headers: headers)
        end
      end

      def request(method, path, body: "", content_type: DEFAULT_CONTENT_TYPE, headers: {})
        unless path.is_a?(String) && path.start_with?("/")
          raise XWingHPKE.build_error("invalid_argument", "invalid_argument: the path must be a String starting with /")
        end

        target = @base.path.chomp("/") + path
        sealed = HTTP.seal_request(@public_key, method, target, body, content_type)
        response = transport(method, target, @headers.merge(headers).merge(sealed.headers), sealed.body)
        decode(method, response, sealed)
      end

      private

      def transport(method, target, headers, body)
        req = Net::HTTPGenericRequest.new(method.upcase, !body.empty?, !method.casecmp?("HEAD"),
                                          target, headers)
        req.body = body unless body.empty?
        Net::HTTP.start(@base.host, @base.port, **@http_options) do |http|
          http.request(req)
        end
      end

      # Encrypted responses are opened; unencrypted ones are accepted only when they carry no
      # secret by construction (204, 304, HEAD, or an error status), never as a successful answer.
      def decode(method, response, sealed)
        status = response.code.to_i
        headers = response.each_header.to_h
        raw = (response.body || "").b
        if HTTP.media_type?(response["content-type"].to_s)
          content_type, body = sealed.open_response(status, raw)
          return Response.new(status: status, headers: headers, content_type: content_type, body: body, encrypted: true)
        end
        unless !HTTP.wraps_response?(method, status) || status >= 400
          raise XWingHPKE.build_error("invalid_format", "invalid_format: unencrypted response to an encrypted request")
        end

        Response.new(status: status, headers: headers, content_type: response["content-type"], body: raw, encrypted: false)
      end
    end
  end
end
