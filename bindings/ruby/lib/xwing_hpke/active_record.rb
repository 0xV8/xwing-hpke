# frozen_string_literal: true

require "active_record"
require "openssl"
require "securerandom"
require_relative "../xwing_hpke"

module XWingHPKE
  # Process-wide settings. The keyring defaults to the `XWING_HPKE_KEYS` environment variable.
  class Configuration
    attr_writer :keyring

    def keyring
      @keyring ||= Keyring.from_env
    end
  end

  def self.configuration
    @configuration ||= Configuration.new
  end

  def self.configure
    yield configuration
  end

  def self.reset_configuration!
    @configuration = nil
  end

  # ActiveRecord integration. Inside this module `::ActiveRecord` is the Rails library.
  #
  #   class Patient < ApplicationRecord
  #     pq_encrypts :ssn, :notes
  #     pq_encrypts :scan, type: :binary
  #     pq_encrypts :history, type: :json, aad_extra: ["v2"]
  #   end
  module ActiveRecord
    CONTEXT = "xwing-hpke:db"
    MODES = %i[text binary json].freeze
    FILTERED = "[FILTERED]"
    # What dirty tracking remembers about a ciphertext: a keyed digest (HMAC-SHA256 under a random
    # per-process key that is never persisted) of `[aad, canonical value]`, never the value. It
    # lives here, keyed by the ciphertext String's content and held only while that String is
    # alive, with strong values so a collection cannot drop it. It is never attached to a value or
    # a ciphertext object, so `Marshal`, `Rails.cache` and `dup` cannot carry it.
    DIGESTS = ObjectSpace::WeakKeyMap.new
    DIGEST_KEY = SecureRandom.bytes(32).freeze
    private_constant :DIGESTS, :DIGEST_KEY

    # What an attribute holds internally when the keyring cannot read its ciphertext (an
    # encrypt-only keyring has public keys only). It lets ActiveRecord compare it with a new value
    # and write that value over it, nothing more: every other message raises the original
    # `UnknownKeyError`, so no read surface (`attributes`, `changes`, `to_json`, `to_s`) ever
    # yields placeholder data.
    class Unreadable < BasicObject
      attr_reader :ciphertext, :error

      # Whether `value` is one (it cannot be asked: it answers no message).
      def self.unreadable?(value)
        self === value # rubocop:disable Style/CaseEquality
      end

      def initialize(ciphertext, error)
        @ciphertext = ciphertext
        @error = error
      end

      def ==(other)
        equal?(other)
      end

      # ActiveRecord asks whether a value is NULL; it is not.
      def nil?
        false
      end

      private

      # A BasicObject has no `respond_to?`, so there is nothing for `respond_to_missing?` to answer.
      def method_missing(*) # rubocop:disable Style/MissingRespondToMissing
        ::Kernel.raise @error
      end
    end

    # Attribute type: encrypts on write, decrypts on read. The AAD binds every value to
    # `[table, column, *aad_extra]`, so a value copied to another column fails to decrypt.
    #
    # Text mode accepts only Strings and binary mode only Strings taken as raw bytes; anything
    # else is `invalid_argument`. JSON mode keeps any JSON value. NULL always passes through.
    #
    # Dirty tracking remembers a digest of what a ciphertext holds (see {DIGESTS}), so it never
    # decrypts a value again.
    class Type < ::ActiveModel::Type::Value
      def initialize(model:, column:, mode:, aad_extra: [], query: false)
        super()
        @model = model
        @column = column
        @mode = mode
        @aad_extra = aad_extra
        @query = query
      end

      def type
        :xwing_hpke
      end

      # The variant handed to the query builder. ActiveRecord also uses it to serialize bulk
      # writes (`insert_all`, `upsert_all`, `update_all`), so one message covers both: ciphertext
      # is randomized, so equality search can never match, and bulk writes are not supported.
      def for_query
        self.class.new(model: @model, column: @column, mode: @mode, aad_extra: @aad_extra, query: true)
      end

      # Strict inputs: raises on assignment, never coerces.
      def assert_valid_value(value)
        check_string(value) unless value.nil? || @mode == :json
      end

      # A String is copied, so changing the caller's String later cannot change the record.
      def cast(value)
        value.is_a?(String) && !value.frozen? ? value.dup : value
      end

      def serialize(value)
        return nil if value.nil?

        raise invalid("#{@model.name}.#{@column} is encrypted: it cannot be queried by value, and bulk writes are not supported") if @query

        Unreadable.unreadable?(value) ? value.ciphertext : encrypt(value)
      end

      def deserialize(value)
        return nil if value.nil?

        plain = decrypt(value.to_s)
        parsed = parse(plain)
        remember(value.to_s, parsed)
        parsed
      rescue UnknownKeyError => e
        raise if @query # `pluck` and `pick` read through the query variant: they raise

        Unreadable.new(value, e)
      end

      # Detects in-place mutation (`record.notes << "x"`) against the digest of what the ciphertext
      # holds, taken when it was read or written; the value is not decrypted again.
      def changed_in_place?(raw_old_value, new_value)
        return !new_value.nil? if raw_old_value.nil?
        return false if Unreadable.unreadable?(new_value)

        held = DIGESTS[raw_old_value.to_s]
        held ? held != digest(new_value) : parse(decrypt(raw_old_value.to_s)) != new_value
      rescue UnknownKeyError
        true
      end

      private

      def invalid(message)
        XWingHPKE.build_error("invalid_argument", "invalid_argument: #{message}")
      end

      def check_string(value)
        raise invalid("#{@model.name}.#{@column} accepts only a String, got #{value.class}") unless value.is_a?(String)

        value
      end

      # The ciphertext (a String; binary mode wraps it for the driver) of `value`.
      def encrypt(value)
        plain = @mode == :json ? JSONText.dump(value) : check_string(value)
        cipher = @mode == :binary ? keyring.encrypt(plain, aad, CONTEXT) : keyring.encrypt_text(plain, aad, CONTEXT)
        remember(cipher, value)
        @mode == :binary ? ::ActiveModel::Type::Binary::Data.new(cipher) : cipher
      end

      def decrypt(raw)
        @mode == :binary ? keyring.decrypt(raw, aad, CONTEXT) : keyring.decrypt_text(raw, aad, CONTEXT)
      end

      # The Ruby value of decrypted bytes.
      def parse(plain)
        case @mode
        when :json then JSONText.load(plain)
        when :text then plain.force_encoding(Encoding::UTF_8)
        else plain
        end
      end

      # The keyed digest of `value` bound to this column and mode: HMAC-SHA256 over the length-
      # prefixed mode and AAD and the value's bytes (or its JSON), fed in pieces so no copy of a text
      # value is made. The mode matters: two models can map one column in different modes.
      def digest(value)
        mac = OpenSSL::HMAC.new(DIGEST_KEY, "SHA256")
        mode = @mode.to_s
        mac << [mode.bytesize].pack("N") << mode << [aad.bytesize].pack("N") << aad << (@mode == :json ? JSONText.dump(value) : value)
        mac.digest.freeze
      end

      # Notes the digest of `value` for `cipher` (the ciphertext String).
      def remember(cipher, value)
        DIGESTS[cipher] = digest(value)
      end

      def aad
        XWingHPKE.encode_aad([@model.table_name, @column, *@aad_extra])
      end

      def keyring
        XWingHPKE.configuration.keyring
      end
    end

    # Makes `Model.where(encrypted_column: value)` raise instead of silently matching nothing.
    module QueryGuard
      def type_for_attribute(attr_name, &)
        type = super
        type.is_a?(Type) ? type.for_query : type
      end
    end

    # Class-level writes. A failed INSERT or UPDATE keeps its bind attributes on the exception
    # (`#binds`), and those hold the plaintext the caller assigned. The message never does; the
    # binds are dropped too. Every write goes through these two methods, `update_columns` and
    # `update_column` included.
    module Writes
      def _insert_record(...)
        without_binds { super(...) }
      end

      def _update_record(...)
        without_binds { super(...) }
      end

      private

      def without_binds
        yield
      rescue ::ActiveRecord::StatementInvalid => e
        e.instance_variable_set(:@binds, [])
        raise
      end
    end

    # Instance behaviour of a model with encrypted attributes.
    module Record
      # Every reader that can return a value read from a ciphertext this keyring cannot open
      # raises that `UnknownKeyError` instead.
      GUARDED = %i[_read_attribute read_attribute attributes attribute_in_database attribute_was
                   attribute_before_last_save attribute_previously_was attribute_change
                   attribute_change_to_be_saved saved_change_to_attribute changes changed_attributes
                   saved_changes previous_changes changes_to_save].freeze

      GUARDED.each do |reader|
        define_method(reader) { |*args, **kwargs, &block| unreadable_guard(super(*args, **kwargs, &block)) }
        private reader if ::ActiveRecord::Base.private_method_defined?(reader) # keep ActiveModel's visibility
      end

      # ActiveRecord casts an assigned value lazily, so a String is copied here, at assignment:
      # changing the caller's String afterwards cannot change the record.
      def _write_attribute(attr_name, value)
        type = self.class.attribute_types[attr_name.to_s]
        super(attr_name, type.is_a?(Type) ? type.cast(value) : value)
      end

      # `inspect`, `pretty_inspect` and logs never decrypt and never show a plaintext.
      def attribute_for_inspect(attr_name)
        name = self.class.attribute_aliases[attr_name.to_s] || attr_name.to_s
        return super unless self.class.attribute_types[name].is_a?(Type)

        read_attribute_before_type_cast(name).nil? ? "nil" : FILTERED
      end

      private

      def unreadable_guard(value)
        case value
        when Unreadable then raise value.error
        when Hash then value.each_value { |item| unreadable_guard(item) }
        when Array then value.each { |item| unreadable_guard(item) }
        end
        value
      end
    end

    # Class-level macro available on every ActiveRecord model.
    module Model
      def pq_encrypts(*names, type: :text, aad_extra: [])
        raise ArgumentError, "type must be one of #{MODES.inspect}" unless MODES.include?(type)

        extend QueryGuard
        singleton_class.prepend Writes
        prepend Record

        self.filter_attributes += names.map(&:to_s)

        names.each do |name|
          attribute name, Type.new(model: self, column: name.to_s, mode: type, aad_extra: aad_extra)
        end
      end
    end
  end
end

ActiveSupport.on_load(:active_record) { extend XWingHPKE::ActiveRecord::Model }
