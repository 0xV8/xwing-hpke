# frozen_string_literal: true

require "logger"
require "stringio"
require_relative "../xwing_hpke"

module XWingHPKE
  # Rack integration. Inside this module `::Rack` is the Rack gem; this namespace only adds
  # {Middleware}. Every policy (which requests are encrypted, which paths are exempt, which
  # headers are stripped, which responses are wrapped, the replay TTL, the status of a failure,
  # the well-known document) is decided by the Rust core and only applied here.
  module Rack
    PLAIN = { "content-type" => "text/plain" }.freeze
    # Env entries that would let the app bypass the wrapper: connection takeover and upgrades
    # (Rack hijack and `rack.upgrade`; a `rack.protocol` request is refused before this), raw client sockets (Puma, Unicorn), the
    # async callbacks (Thin) and interim 1xx responses (`rack.early_hints`).
    ESCAPE_ENV_KEYS = %w[rack.hijack? rack.hijack rack.upgrade? rack.upgrade rack.early_hints
                         puma.socket unicorn.socket async.callback async.close].freeze
    # The one request header the middleware removes besides the core's list: its framing no
    # longer describes the decrypted body.
    FRAMING_ENV_KEY = "HTTP_TRANSFER_ENCODING"
    # Raised by {StreamBuffer} when a response body grows past `max_response_bytes`. An ordinary
    # exception, so it crosses `Thread#join` and `Fiber#resume`; the buffer's flag, not the
    # exception, decides the outcome, so an app that rescues it still gets the refusal.
    class ResponseTooLarge < StandardError; end
    private_constant :ResponseTooLarge

    # Collects a Rack 3 streaming body (`body.call(stream)`) into a String. With a `limit`, the size
    # is checked before each append: the write that would pass it empties the buffer, sets
    # {#overflowed?} and raises, and every later write raises without appending.
    class StreamBuffer
      attr_reader :buffer

      def initialize(limit: nil)
        @buffer = String.new(encoding: Encoding::BINARY)
        @limit = limit
        @closed = false
        @overflowed = false
      end

      def write(chunk)
        data = chunk.to_s
        overflow! if @overflowed || (@limit && @buffer.bytesize + data.bytesize > @limit)
        @buffer << data.b
        data.bytesize
      end

      # Whether a write passed the limit (the buffer is then empty and stays so).
      def overflowed?
        @overflowed
      end

      def <<(chunk)
        write(chunk)
        self
      end

      def flush
        self
      end

      def close_write
        @closed = true
      end
      alias close close_write

      def closed?
        @closed
      end

      private

      def overflow!
        @overflowed = true
        @buffer.clear
        raise ResponseTooLarge, "response body is larger than max_response_bytes"
      end
    end

    # Decrypts encrypted requests and encrypts their responses, transparently to the app.
    #
    # Options (validated here, never per request): keyring (required), require_encryption (true),
    # exempt_paths ([] path prefixes on segment boundaries), window_seconds (300),
    # replay_store (MemoryReplayStore), bind_target (true), max_body_bytes (16 MiB),
    # max_response_bytes (16 MiB), serve_public_keys (false), logger (Rack logger or stderr).
    class Middleware
      # The largest value the core accepts for a count option (a `u64`).
      MAX_COUNT = (2**64) - 1

      def initialize(app, keyring:, require_encryption: true, exempt_paths: [], window_seconds: DEFAULT_WINDOW_SECS,
                     replay_store: MemoryReplayStore.new, bind_target: true, max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                     max_response_bytes: DEFAULT_MAX_BODY_BYTES, serve_public_keys: false, logger: nil)
        @app = app
        @keyring = keyring
        @require_encryption = require_encryption
        @exempt_paths = exempt_paths
        @window = window_seconds
        @replay_store = replay_store
        @bind_target = bind_target
        @max_body_bytes = max_body_bytes
        @max_response_bytes = max_response_bytes
        @serve_public_keys = serve_public_keys
        @logger = logger || Logger.new($stderr)
        validate_options!
      end

      def call(env)
        method = env["REQUEST_METHOD"].to_s
        target = target_of(env)
        path = target[/\A[^?]*/]
        return well_known(method) if @serve_public_keys && path == WELL_KNOWN_PATH
        return encrypted(env, method, target) if HTTP.encrypted_request?(method, env["CONTENT_TYPE"], env["HTTP_PQE_REQUEST"])
        return @app.call(env) if !@require_encryption || HTTP.exempt_path?(path, @exempt_paths)

        reject(env, 400, "plaintext request refused")
      end

      private

      def validate_options!
        raise TypeError, "keyring must be an XWingHPKE::Keyring" unless @keyring.is_a?(Keyring)

        { require_encryption: @require_encryption, bind_target: @bind_target, serve_public_keys: @serve_public_keys }.each do |name, flag|
          raise TypeError, "#{name} must be true or false" unless [true, false].include?(flag)
        end
        validate_count!(:window_seconds, @window)
        validate_count!(:max_body_bytes, @max_body_bytes)
        validate_count!(:max_response_bytes, @max_response_bytes)
        raise TypeError, "logger must respond to warn" unless @logger.respond_to?(:warn)

        validate_exempt_paths!
        raise TypeError, "replay_store must respond to check_and_store" unless @replay_store.respond_to?(:check_and_store)
      end

      def validate_count!(name, value)
        raise TypeError, "#{name} must be an Integer" unless value.is_a?(Integer)
        return unless value.negative? || value > MAX_COUNT

        raise XWingHPKE.build_error("invalid_argument", "invalid_argument: #{name} must be between 0 and 2**64 - 1")
      end

      def validate_exempt_paths!
        raise TypeError, "exempt_paths must be an Array of Strings" unless @exempt_paths.is_a?(Array) && @exempt_paths.all?(String)
        return if @exempt_paths.all? { |entry| entry.b.force_encoding(Encoding::UTF_8).valid_encoding? }

        raise XWingHPKE.build_error("invalid_argument", "invalid_argument: exempt_paths must be valid UTF-8")
      end

      def encrypted(env, method, target)
        return reject(env, 500, "upgrade of an encrypted request refused") if upgrade?(env)

        body = read_body(env, method)
        return reject(env, 413, "body over #{@max_body_bytes} bytes") unless body

        opened = open_request(env, method, target, body)
        return opened if opened.is_a?(Array) # a rejection response

        # The app may raise: that propagates, it is never turned into a 400.
        seal(env, opened, method, @app.call(rewrite(env, opened)))
      end

      # Upgrades (websocket, HTTP/2 protocols) hand the connection to the app: never for an
      # encrypted request, so they are refused before the app runs.
      def upgrade?(env)
        env.key?("HTTP_UPGRADE") || env.key?("rack.protocol")
      end

      # The raw `Q` source: the header value for bodyless methods, else the bounded body.
      # Returns nil when the body is over the limit.
      def read_body(env, method)
        return env["HTTP_PQE_REQUEST"].to_s if XWingHPKE.bodyless?(method)
        return nil if env["CONTENT_LENGTH"].to_i > @max_body_bytes

        data = env["rack.input"]&.read(@max_body_bytes + 1).to_s
        data.bytesize > @max_body_bytes ? nil : data
      end

      def open_request(env, method, target, body)
        HTTP.open_request(@keyring, method, @bind_target ? target : "", body, window: @window, replay_store: @replay_store)
      rescue XWingHPKEError => e
        failure(env, e)
      end

      # The request target as the client sent it: path plus query.
      def target_of(env)
        uri = env["REQUEST_URI"].to_s
        return uri if uri.start_with?("/")

        query = env["QUERY_STRING"].to_s
        path = env["SCRIPT_NAME"].to_s + env["PATH_INFO"].to_s
        query.empty? ? path : "#{path}?#{query}"
      end

      # Hands the app the decrypted request and nothing that could undo the protection: no method
      # override, content negotiation, range or rewrite headers, and no connection takeover.
      def rewrite(env, opened)
        env.delete_if { |key, _| stripped_header_key?(key.to_s) }
        env.delete(FRAMING_ENV_KEY)
        ESCAPE_ENV_KEYS.each { |key| env.delete(key) }
        body = opened.body
        env["rack.input"] = StringIO.new(body)
        env["CONTENT_LENGTH"] = body.bytesize.to_s
        opened.content_type.empty? ? env.delete("CONTENT_TYPE") : env["CONTENT_TYPE"] = opened.content_type
        env["xwing_hpke.encrypted"] = true
        env
      end

      # An `HTTP_*` env key whose header the core lists as stripped (the core compares the names).
      def stripped_header_key?(key)
        key.start_with?("HTTP_") && XWingHPKE.native_is_stripped_request_header(key.delete_prefix("HTTP_"))
      end

      # Builds the response to an encrypted request. Anything that goes wrong while judging or
      # sealing it (an invalid inner content type, a status outside 16 bits, a response that could
      # bypass the wrapper) ends in a plaintext 500 with the fixed rejection body; the app's
      # plaintext is never sent. Errors of the app itself, including those raised while its body
      # is read, propagate.
      def seal(env, opened, method, response)
        app_body = response[2]
        status, headers, wrap = judge(env, method, response)
        return refuse(env, app_body, headers) unless status
        return unwrapped(app_body, status, headers) unless wrap

        plain = buffer(app_body)
        return refuse(env, nil, "response over #{@max_response_bytes} bytes") unless plain

        begin
          sealed = opened.seal_response(status, inner_type(headers["content-type"]), plain)
        rescue StandardError => e
          return refuse(env, nil, failure_reason(e))
        end
        [status, outer_headers(headers).merge("content-type" => MEDIA_TYPE, "content-length" => sealed.bytesize.to_s), [sealed]]
      end

      # `[status, headers, wrap]` for a response that may be passed on (`wrap`: whether its body is
      # to be wrapped), or `[nil, reason]` for one that must be refused.
      def judge(env, method, response)
        raw_status, raw_headers, = response
        headers = raw_headers.each_with_object({}) { |(name, value), out| out[name.to_s.downcase] = value }
        status = Integer(raw_status)
        wrap = HTTP.wraps_response?(method, status)
        reason = refusal_for(env, status, headers, wrap)
        reason ? [nil, reason] : [status, headers, wrap]
      rescue StandardError => e
        [nil, failure_reason(e)]
      end

      def failure_reason(error)
        "#{error.class.name}#{" #{error.code}" if error.respond_to?(:code)}"
      end

      # Why a response must not be passed on at all, or nil.
      def refusal_for(env, status, headers, wrap)
        return "101 upgrade refused" if status == 101
        return "upgrade refused" if env["rack.upgrade"] || headers.key?("rack.protocol")
        return "partial hijack refused" if headers.key?("rack.hijack")
        return "sendfile response refused" if SENDFILE_HEADERS.any? { |name| headers.key?(name) }
        return "content-encoding refused" if wrap && !identity?(headers["content-encoding"])

        nil
      end

      # An absent Content-Encoding, or `identity`: the body is not compressed.
      def identity?(encoding)
        encoding.to_s.strip.then { |value| value.empty? || value.casecmp?("identity") }
      end

      # The inner content type: a String (or a Rack 3 Array of Strings), nothing else.
      def inner_type(value)
        case value
        when nil then ""
        when String then value
        when Array then value.all?(String) ? value.join(", ") : raise(TypeError, "content-type must hold Strings")
        else raise TypeError, "content-type must be a String"
        end
      end

      # Responses without a body (HEAD, 1xx, 204, 205, 304): sent as they are, minus everything
      # that describes or validates the plaintext.
      def unwrapped(app_body, status, headers)
        app_body.close if app_body.respond_to?(:close)
        [status, outer_headers(headers, keep_type: true), []]
      end

      # The headers that stay: everything except the plaintext validators (and the headers that
      # describe the plaintext framing), with caching switched off. A wrapped response gets its
      # own content type, so the app's is dropped.
      def outer_headers(headers, keep_type: false)
        dropped = keep_type ? %w[cache-control] : %w[content-type cache-control]
        kept = headers.reject { |name, _| STRIPPED_RESPONSE_HEADERS.include?(name) || dropped.include?(name) }
        kept.merge("cache-control" => "no-store")
      end

      # The body as one String, or nil when it grows past `max_response_bytes` (the body is
      # closed either way).
      def buffer(body)
        stream = StreamBuffer.new(limit: @max_response_bytes)
        begin
          body.respond_to?(:each) ? body.each { |chunk| stream.write(chunk) } : body.call(stream)
        rescue ResponseTooLarge
          nil # the flag below decides, whether or not the app let this reach us
        end
        stream.overflowed? ? nil : stream.buffer
      ensure
        body.close if body.respond_to?(:close)
      end

      # The plaintext 500 for a response that cannot be sealed; the reason is only logged.
      def refuse(env, app_body, reason)
        app_body.close if app_body.respond_to?(:close)
        reject(env, 500, reason)
      end

      # Maps a core error to the status of Contract 00 section 8; the reason is only logged.
      def failure(env, error)
        reject(env, error.http_status, "#{error.class.name} #{error.message}")
      end

      # A plaintext reply of the middleware: 503 says "service unavailable", every other status
      # carries the fixed rejection body. The reason is only logged.
      def reject(env, status, reason)
        (env["rack.logger"] || @logger).warn("xwing-hpke: #{reason}")
        message = status == 503 ? "service unavailable" : REJECTION_BODY
        [status, PLAIN.merge("content-length" => message.bytesize.to_s, "cache-control" => "no-store"), [message]]
      end

      # The public-keys document of the core, for GET and HEAD; any other method is a 405.
      def well_known(method)
        document = @keyring.public_keys_document
        headers = { "content-type" => "application/json", "content-length" => document.bytesize.to_s, "cache-control" => "no-store" }
        case method
        when "GET" then [200, headers, [document]]
        when "HEAD" then [200, headers, []]
        else [405, PLAIN.merge("allow" => "GET, HEAD", "cache-control" => "no-store", "content-length" => REJECTION_BODY.bytesize.to_s),
              [REJECTION_BODY]]
        end
      end
    end
  end
end
