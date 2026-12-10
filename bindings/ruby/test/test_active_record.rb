# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"

DB_DIR = Dir.mktmpdir("xwing-hpke-ar")
Minitest.after_run { FileUtils.remove_entry(DB_DIR) }
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: File.join(DB_DIR, "test.sqlite3"))
ActiveRecord::Migration.verbose = false
ActiveRecord::Schema.define do
  create_table :patients, force: true do |t|
    t.string :name
    t.string :required_tag, null: false, default: "t"
    t.text :ssn
    t.text :notes
    t.binary :scan
    t.text :history
  end
  create_table :archived_patients, force: true do |t|
    t.text :ssn
  end
end

class Patient < ActiveRecord::Base
  pq_encrypts :ssn, :notes
  pq_encrypts :scan, type: :binary
  pq_encrypts :history, type: :json, aad_extra: ["v2"]
end

# Counts native decrypts (every attribute read or dirty check that opens a ciphertext).
module DecryptCounter
  def self.count
    @count ||= 0
  end

  def self.reset
    @count = 0
  end

  def self.bump
    @count = count + 1
  end

  def native_decrypt_text(*)
    DecryptCounter.bump
    super
  end

  def native_decrypt(*)
    DecryptCounter.bump
    super
  end
end
XWingHPKE::Keyring.prepend(DecryptCounter)

class ArchivedPatient < ActiveRecord::Base
  pq_encrypts :ssn
end

class TestActiveRecord < Minitest::Test
  def setup
    @sk = XWingHPKE::SecretKey.generate
    @ring = XWingHPKE::Keyring.new([@sk])
    XWingHPKE.reset_configuration!
    XWingHPKE.configure { |c| c.keyring = @ring }
    Patient.delete_all
    ArchivedPatient.delete_all
  end

  def teardown
    XWingHPKE.reset_configuration!
  end

  def raw(column, id)
    Patient.connection.select_value("SELECT #{column} FROM patients WHERE id = #{id.to_i}")
  end

  def test_round_trip_for_every_type
    history = { "visits" => [1, 2], "ok" => true }
    p = Patient.create!(name: "Ann", ssn: "123-45-6789", notes: "café ☕", scan: "\x00\xFF binary".b, history: history)
    found = Patient.find(p.id)
    assert_equal "123-45-6789", found.ssn
    assert_equal "café ☕", found.notes
    assert_equal Encoding::UTF_8, found.notes.encoding
    assert_equal "\x00\xFF binary".b, found.scan
    assert_equal Encoding::BINARY, found.scan.encoding
    assert_equal history, found.history
    assert_equal "Ann", found.name
  end

  def test_database_holds_only_ciphertext
    p = Patient.create!(ssn: "123-45-6789", notes: "secret", scan: "blob", history: { "a" => 1 })
    assert_match(/\Apqe1m:/, raw(:ssn, p.id))
    assert_match(/\Apqe1m:/, raw(:history, p.id))
    stored = raw(:scan, p.id)
    assert_equal "PQEM", stored.b[0, 4]
    refute_includes raw(:ssn, p.id), "123-45-6789"
    refute_includes raw(:notes, p.id), "secret"
  end

  def test_null_passes_through
    p = Patient.create!(name: "Nul")
    assert_nil raw(:ssn, p.id)
    assert_nil raw(:scan, p.id)
    found = Patient.find(p.id)
    assert_nil found.ssn
    assert_nil found.scan
    assert_nil found.history
    found.update!(ssn: "x")
    found.update!(ssn: nil)
    assert_nil raw(:ssn, p.id)
    assert_equal [p.id], Patient.where(ssn: nil).pluck(:id)
    assert_empty Patient.where.not(ssn: nil)
  end

  # Contract 02 "Strict DB inputs": text mode takes only Strings, binary mode only Strings (raw
  # bytes), anything else is invalid_argument and nothing is coerced. JSON mode keeps any JSON value.
  def test_inputs_are_strict_and_never_coerced
    [123, :sym, 1.5, [1], { "a" => 1 }, true].each do |bad|
      err = assert_raises(XWingHPKE::InvalidArgumentError, bad.inspect) { Patient.new(ssn: bad) }
      assert_equal "invalid_argument", err.code
      assert_raises(XWingHPKE::InvalidArgumentError, bad.inspect) { Patient.new(scan: bad) }
    end
    refute_includes assert_raises(XWingHPKE::InvalidArgumentError) { Patient.new(ssn: 123) }.message, "123"
    p = Patient.new(ssn: nil, history: nil, scan: nil)
    assert_equal [nil, nil, nil], [p.ssn, p.history, p.scan]
    [1, "s", [1, { "a" => nil }], true, 2.5].each do |value|
      saved = Patient.create!(history: value)
      assert_equal value, Patient.find(saved.id).history
    end
    assert_equal "\xFF\x00".b, Patient.find(Patient.create!(scan: "\xFF\x00".dup.force_encoding("EUC-JP")).id).scan
    saved = Patient.create!
    assert_raises(XWingHPKE::InvalidArgumentError) { saved.update_columns(ssn: 123) }
  end

  def test_rotation_keeps_old_rows_readable
    old = Patient.create!(ssn: "old row")
    fresh = XWingHPKE::SecretKey.generate
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([fresh, @sk]) }
    assert_equal "old row", Patient.find(old.id).ssn
    newer = Patient.create!(ssn: "new row")
    assert_equal fresh.id, XWingHPKE.inspect(raw(:ssn, newer.id)).key_id
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([fresh]) }
    assert_raises(XWingHPKE::UnknownKeyError) { Patient.find(old.id).ssn }
  end

  def test_value_copied_between_columns_fails_to_decrypt
    p = Patient.create!(ssn: "123", notes: "n")
    Patient.connection.execute("UPDATE patients SET notes = ssn WHERE id = #{p.id}")
    err = assert_raises(XWingHPKE::DecryptionError) { Patient.find(p.id).notes }
    assert_equal "decryption_failed", err.code
  end

  def test_value_copied_between_tables_and_aad_extra_fail
    p = Patient.create!(ssn: "123", history: { "a" => 1 })
    Patient.connection.execute("INSERT INTO archived_patients (ssn) SELECT ssn FROM patients WHERE id = #{p.id}")
    assert_raises(XWingHPKE::DecryptionError) { ArchivedPatient.first.ssn }
    Patient.connection.execute("UPDATE patients SET history = ssn WHERE id = #{p.id}")
    assert_raises(XWingHPKE::DecryptionError) { Patient.find(p.id).history }
  end

  def test_encrypt_only_keyring_writes_but_cannot_read
    producer = XWingHPKE::Keyring.new([@sk.public_key])
    XWingHPKE.configure { |c| c.keyring = producer }
    p = Patient.create!(ssn: "write only", scan: "b", history: { "k" => 1 })
    err = assert_raises(XWingHPKE::UnknownKeyError) { Patient.find(p.id).ssn }
    assert_equal "unknown_key", err.code
    XWingHPKE.configure { |c| c.keyring = @ring }
    assert_equal "write only", Patient.find(p.id).ssn
    assert_equal({ "k" => 1 }, Patient.find(p.id).history)
  end

  # Contract 02 "ORM": an encrypt-only keyring must insert AND update.
  def test_encrypt_only_keyring_can_update_encrypted_attributes
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    created = Patient.create!(ssn: "p1", scan: "s1", history: { "v" => 1 })
    before = raw(:ssn, created.id)
    created.update!(ssn: "p2", scan: "s2", history: { "v" => 2 })
    refute_equal before, raw(:ssn, created.id)
    Patient.find(created.id).update!(ssn: "p3")
    found = Patient.find(created.id)
    found.update!(name: "untouched ciphertext")
    unchanged = raw(:history, created.id)
    found.update!(name: "again")
    assert_equal unchanged, raw(:history, created.id), "an update that does not assign an attribute leaves its ciphertext alone"
    XWingHPKE.configure { |c| c.keyring = @ring }
    row = Patient.find(created.id)
    assert_equal ["p3", "s2".b, { "v" => 2 }], [row.ssn, row.scan, row.history]
  end

  def test_encrypt_only_records_inspect_and_serialize_without_reading
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    created = Patient.create!(ssn: "p1", history: { "v" => 1 })
    found = Patient.find(created.id)
    assert_includes found.inspect, "ssn: [FILTERED]"
    assert_includes found.inspect, "scan: nil"
    assert_equal "[FILTERED]", found.attribute_for_inspect(:ssn)
    assert_raises(XWingHPKE::UnknownKeyError) { found.history }
    assert_raises(XWingHPKE::UnknownKeyError) { found.read_attribute(:ssn) }
    assert_raises(XWingHPKE::UnknownKeyError) { found[:ssn] }
    assert_raises(XWingHPKE::UnknownKeyError) { Patient.where(id: created.id).pluck(:ssn) }
    assert_raises(XWingHPKE::UnknownKeyError) { Patient.where(id: created.id).pick(:history) }
    refute_includes found.pretty_inspect, "p1"
  end

  def test_decryption_failure_never_returns_placeholder_data
    p = Patient.create!(ssn: "x")
    Patient.connection.execute("UPDATE patients SET ssn = 'garbage' WHERE id = #{p.id}")
    assert_raises(XWingHPKE::InvalidFormatError) { Patient.find(p.id).ssn }
  end

  def test_querying_by_an_encrypted_column_is_refused
    Patient.create!(ssn: "123")
    err = assert_raises(XWingHPKE::InvalidArgumentError) { Patient.where(ssn: "123").to_a }
    assert_equal "invalid_argument", err.code
    assert_includes err.message, "Patient.ssn is encrypted"
    assert_raises(XWingHPKE::InvalidArgumentError) { Patient.find_by(history: { "a" => 1 }) }
    assert_equal ["Ann"], [Patient.create!(name: "Ann").then { Patient.where(name: "Ann").first.name }]
    assert_instance_of ActiveModel::Type::String, Patient.type_for_attribute("name")
    assert_equal :xwing_hpke, Patient.type_for_attribute("ssn").type
  end

  def test_in_place_mutation_is_detected
    p = Patient.create!(ssn: "abc", history: { "n" => 1 })
    found = Patient.find(p.id)
    refute found.changed?
    found.ssn << "d"
    assert found.changed?
    found.save!
    assert_equal "abcd", Patient.find(p.id).ssn
    found = Patient.find(p.id)
    found.history["n"] = 2
    found.save!
    assert_equal({ "n" => 2 }, Patient.find(p.id).history)
    fresh = Patient.new
    fresh.ssn = "z"
    assert fresh.changed?
    unchanged = Patient.new
    unchanged.ssn = nil
    refute unchanged.changed?
  end

  # Reads the attribute first, so `changed_in_place?` really runs (it only runs for read values).
  def test_unchanged_row_is_not_rewritten
    p = Patient.create!(ssn: "abc", scan: "bin", history: { "n" => 1 })
    before = %i[ssn scan history].map { |c| raw(c, p.id) }
    found = Patient.find(p.id)
    assert_equal ["abc", "bin".b, { "n" => 1 }], [found.ssn, found.scan, found.history]
    refute found.changed?
    refute found.ssn_changed?
    found.update!(name: "renamed")
    assert_equal(before, %i[ssn scan history].map { |c| raw(c, p.id) })
    found.ssn = "abc" # the same value again is not a change either
    refute found.changed_attributes.key?("ssn")
  end

  def test_changed_in_place_reports_real_changes_only
    p = Patient.create!(ssn: "abc", scan: "bin", history: { "n" => [1] })
    found = Patient.find(p.id)
    found.ssn << "d"
    found.scan << "!"
    found.history["n"] << 2
    assert found.ssn_changed?
    assert found.scan_changed?
    assert found.history_changed?
    found.save!
    reread = Patient.find(p.id)
    assert_equal ["abcd", "bin!".b, { "n" => [1, 2] }], [reread.ssn, reread.scan, reread.history]
    mutated_back = Patient.find(p.id)
    mutated_back.ssn << "x"
    mutated_back.ssn.chop!
    refute mutated_back.ssn_changed?
  end

  # R18: the plaintext is remembered, so a value is opened at most once per read.
  def test_dirty_tracking_does_not_decrypt_again
    DecryptCounter.reset
    created = Patient.create!(ssn: "s", notes: "n", scan: "b", history: { "a" => 1 })
    assert_equal 0, DecryptCounter.count, "create! must not decrypt what it just wrote"
    created.update!(name: "x")
    assert_equal 0, DecryptCounter.count
    found = Patient.find(created.id)
    found.ssn
    found.scan
    found.history
    assert_equal 3, DecryptCounter.count, "one decrypt per attribute read"
    found.update!(name: "y")
    found.save!
    assert_equal 3, DecryptCounter.count, "saving a read record must not decrypt again"
    untouched = Patient.find(created.id)
    untouched.update!(name: "z")
    assert_equal 3, DecryptCounter.count, "attributes that are not read are not decrypted"
  end

  def test_remembered_plaintext_is_checked_against_the_column
    p = Patient.create!(ssn: "abc", notes: "other")
    swapped = Patient.find(p.id)
    type = Patient.attribute_types["notes"]
    cipher = Patient.attribute_types["ssn"].serialize("abc")
    assert_equal "abc", Patient.attribute_types["ssn"].deserialize(cipher)
    assert_raises(XWingHPKE::DecryptionError) { type.deserialize(cipher) }
    assert type.changed_in_place?(cipher, "abc"), "a digest taken for another column never matches"
    assert_equal "other", swapped.notes
  end

  # R3-5: the table is keyed by the ciphertext's content, so an equal copy is found; a ciphertext
  # nobody remembered is opened again (once per question).
  def test_equal_ciphertext_is_found_and_an_unknown_one_is_opened_again
    type = Patient.attribute_types["ssn"]
    cipher = type.serialize("abc")
    DecryptCounter.reset
    refute type.changed_in_place?(cipher.dup.freeze, "abc")
    assert type.changed_in_place?(cipher.dup, "abd")
    assert_equal 0, DecryptCounter.count
    unknown = XWingHPKE.configuration.keyring.encrypt_text("abc", type.send(:aad), XWingHPKE::ActiveRecord::CONTEXT)
    refute type.changed_in_place?(unknown, "abc")
    assert type.changed_in_place?(unknown, "abd")
    assert_equal 2, DecryptCounter.count
    assert_equal "abc", type.deserialize(unknown)
    DecryptCounter.reset
    refute type.changed_in_place?(unknown, "abc"), "reading a ciphertext remembers it"
    assert_equal 0, DecryptCounter.count
    forgotten = XWingHPKE.configuration.keyring.encrypt_text("abc", type.send(:aad), XWingHPKE::ActiveRecord::CONTEXT)
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    assert type.changed_in_place?(forgotten, "abc"), "a ciphertext that cannot be opened counts as changed"
  end

  # R3-5: the side table holds a keyed digest, never plaintext.
  def test_dirty_tracking_table_holds_only_a_keyed_digest
    table = XWingHPKE::ActiveRecord.const_get(:DIGESTS)
    assert_instance_of ObjectSpace::WeakKeyMap, table
    secret = "PLAINTEXT-MARKER-#{SecureRandom.hex(4)}"
    { "ssn" => secret, "scan" => secret.b, "history" => { "k" => secret } }.each do |name, value|
      type = Patient.attribute_types[name]
      cipher = type.serialize(value)
      cipher = cipher.to_s
      held = table[cipher]
      assert_instance_of String, held
      assert_equal 32, held.bytesize, name
      assert_predicate held, :frozen?
      refute_includes held, "PLAINTEXT-MARKER", name
      assert_equal Encoding::BINARY, held.encoding
      type.deserialize(cipher)
      assert_equal held, table[cipher], "#{name}: reading yields the digest the writing took"
    end
    refute_equal Patient.attribute_types["ssn"].send(:digest, secret), Patient.attribute_types["notes"].send(:digest, secret), "bound to the column"
    ssn = Patient.attribute_types["ssn"]
    key = XWingHPKE::ActiveRecord.const_get(:DIGEST_KEY)
    aad = ssn.send(:aad)
    assert_equal 32, key.bytesize
    refute_equal "\0" * 32, key
    expected = "#{[4].pack('N')}text#{[aad.bytesize].pack('N')}#{aad}x"
    assert_equal OpenSSL::HMAC.digest("SHA256", key, expected), ssn.send(:digest, "x"), "HMAC-SHA256 over the mode, the AAD and the value"
  end

  # R3-5: a collection between the read and the save does not cost decrypts.
  def test_snapshots_survive_garbage_collection
    created = Patient.create!(ssn: "s", notes: "n", scan: "b", history: { "a" => 1 })
    found = Patient.find(created.id)
    DecryptCounter.reset
    found.ssn
    found.notes
    found.scan
    found.history
    assert_equal 4, DecryptCounter.count
    3.times { GC.start(full_mark: true, immediate_sweep: true) }
    GC.compact if GC.respond_to?(:compact)
    found.ssn << "x"
    assert_predicate found, :ssn_changed?
    refute_predicate found, :notes_changed?
    found.save!
    assert_equal 4, DecryptCounter.count, "a value is decrypted at most once per read, even across GC"
    assert_equal "sx", Patient.find(created.id).ssn
  end

  # R3-1: the JSON column raises this gem's errors with a fixed message and no plaintext anywhere.
  def assert_clean_json_error(klass, code, name, &)
    error = assert_raises(klass, name, &)
    assert_equal code, error.code, name
    forms = [error.message, error.inspect, error.full_message(highlight: false), error.detailed_message, Marshal.dump(error)]
    forms.each { |form| refute_includes form.b, "SECRETMARK".b, name }
    assert_nil error.cause, name
  end

  def test_json_column_errors_carry_no_plaintext
    bad = "SECRETMARK\xFF".dup.force_encoding("UTF-8")
    assert_clean_json_error(XWingHPKE::InvalidArgumentError, "invalid_argument", "create! with bad value") do
      Patient.create!(history: { "k" => bad })
    end
    assert_clean_json_error(XWingHPKE::InvalidArgumentError, "invalid_argument", "create! with bad key") do
      Patient.create!(history: { bad => 1 })
    end
    assert_clean_json_error(XWingHPKE::InvalidArgumentError, "invalid_argument", "create! with bad string") { Patient.create!(history: bad) }
    record = Patient.create!(history: { "k" => 1 })
    record.history = { "k" => bad }
    assert_clean_json_error(XWingHPKE::InvalidArgumentError, "invalid_argument", "in-place dirty check") do
      edited = Patient.find(record.id)
      edited.history["k"] = bad
      edited.changed?
    end
    assert_clean_json_error(XWingHPKE::InvalidArgumentError, "invalid_argument", "save!") { record.save! }
    assert_equal({ "k" => 1 }, Patient.find(record.id).history, "nothing was written")

    type = Patient.attribute_types["history"]
    { "not JSON" => "SECRETMARK SSN 123-45-6789", "not UTF-8" => "\"SECRETMARK\xFF\"".b, "truncated" => '{"SECRETMARK' }.each do |name, plain|
      cipher = XWingHPKE.configuration.keyring.encrypt_text(plain, type.send(:aad), XWingHPKE::ActiveRecord::CONTEXT)
      id = Patient.connection.insert("INSERT INTO patients (history) VALUES (#{Patient.connection.quote(cipher)})")
      assert_clean_json_error(XWingHPKE::InvalidFormatError, "invalid_format", "read #{name}") { Patient.find(id).history }
    end
  end

  # R4-2: two models can map one column in different modes; the digest keeps them apart, so a text
  # edit is not mistaken for the JSON model's remembered canonical form.
  def test_two_modes_on_one_column_do_not_hide_an_edit
    text_model = Class.new(ActiveRecord::Base) { self.table_name = "patients" }
    json_model = Class.new(ActiveRecord::Base) { self.table_name = "patients" }
    text_model.pq_encrypts :notes
    json_model.pq_encrypts :notes, type: :json
    id = text_model.create!(notes: '{"a": 1}').id
    text = text_model.find(id)
    assert_equal '{"a": 1}', text.notes
    assert_equal({ "a" => 1 }, json_model.find(id).notes) # remembers the JSON digest for the same ciphertext
    text.notes.replace('{"a":1}') # the JSON model's canonical text
    assert_predicate text, :notes_changed?
    text.save!
    assert_equal '{"a":1}', text_model.find(id).notes
    same_bytes = text_model.attribute_types["notes"].send(:digest, '{"a":1}')
    refute_equal same_bytes, json_model.attribute_types["notes"].send(:digest, { "a" => 1 }), "the mode is part of the digest"
  end

  # R3-N2: the guarded readers keep the visibility ActiveModel gave them.
  def test_guarded_readers_keep_their_visibility
    plain = Class.new(ActiveRecord::Base) { self.table_name = "patients" }
    XWingHPKE::ActiveRecord::Record::GUARDED.each do |reader|
      assert_equal plain.public_method_defined?(reader), Patient.public_method_defined?(reader), reader.to_s
      assert_equal plain.private_method_defined?(reader), Patient.private_method_defined?(reader), reader.to_s
    end
    refute Patient.public_method_defined?(:attribute_change)
    assert Patient.private_method_defined?(:attribute_change)
  end

  def test_json_scalars_are_compared_by_value
    type = Patient.attribute_types["history"]
    cipher = type.serialize(5)
    assert_equal 5, type.deserialize(cipher)
    refute type.changed_in_place?(cipher, 5)
    assert type.changed_in_place?(cipher, 6)
  end

  def test_unreadable_values_round_trip_their_ciphertext
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    type = Patient.attribute_types["ssn"]
    cipher = type.serialize("x")
    unreadable = type.deserialize(cipher)
    assert XWingHPKE::ActiveRecord::Unreadable.unreadable?(unreadable), "the placeholder itself answers no message"
    assert_equal cipher, type.serialize(unreadable)
    refute type.changed_in_place?(cipher, unreadable)
    assert type.changed_in_place?(cipher, "assigned")
    frozen = String.new(cipher).freeze # a ciphertext straight from the driver carries no note
    assert type.changed_in_place?(frozen, "assigned")
    %i[inspect to_s to_str to_json as_json to_a length].each do |message|
      err = assert_raises(XWingHPKE::UnknownKeyError, message.to_s) { unreadable.public_send(message) }
      assert_equal "unknown_key", err.code
    end
  end

  # ------------------------------------------------ R5: no plaintext in inspect, logs or errors

  def test_inspect_never_shows_plaintext
    p = Patient.create!(name: "visible", ssn: "LOGGED-SSN-222", notes: "NOTE-PLAIN", scan: "BIN-PLAIN", history: { "x" => "JSON-PLAIN" })
    found = Patient.find(p.id)
    found.ssn
    found.history
    [p, found].each do |record|
      [record.inspect, record.full_inspect, record.pretty_inspect, record.attribute_for_inspect(:ssn),
       record.attribute_for_inspect("history"), record.attribute_for_inspect(:scan), record.to_s].each do |shown|
        %w[LOGGED-SSN-222 NOTE-PLAIN BIN-PLAIN JSON-PLAIN].each { |secret| refute_includes shown, secret }
      end
      assert_includes record.inspect, "ssn: [FILTERED]"
      assert_includes record.inspect, "name: \"visible\""
    end
    assert_includes Patient.filter_attributes.map(&:to_s), "ssn"
    assert_includes Patient.filter_attributes.map(&:to_s), "history"
    assert_equal "nil", Patient.new.attribute_for_inspect(:ssn)
  end

  def test_aliased_attributes_are_filtered_too
    klass = Class.new(ActiveRecord::Base) do
      self.table_name = "patients"
      pq_encrypts :ssn
      alias_attribute :social, :ssn
    end
    record = klass.new(ssn: "ALIAS-PLAIN")
    refute_includes record.attribute_for_inspect(:social), "ALIAS-PLAIN"
  end

  def test_a_failed_write_never_carries_the_plaintext
    secrets = %w[SECRET-SSN-PLAIN SECRET-NOTE-PLAIN SECRET-JSON-PLAIN]
    err = assert_raises(ActiveRecord::NotNullViolation) do
      Patient.create!(required_tag: nil, ssn: secrets[0], notes: secrets[1], history: { "k" => secrets[2] })
    end
    [err.message, err.inspect, err.full_message, err.detailed_message, err.sql.to_s, err.binds.inspect].each do |shown|
      secrets.each { |secret| refute_includes shown, secret }
    end
    assert_empty err.binds
    saved = Patient.create!(name: "n")
    saved.ssn = secrets[0]
    saved.required_tag = nil
    err = assert_raises(ActiveRecord::NotNullViolation) { saved.save! }
    [err.message, err.inspect, err.binds.inspect].each { |shown| refute_includes shown, secrets[0] }
  end

  # ------------------------------------------------ R11: bulk writes are refused with a clear message

  def test_bulk_writes_are_refused_and_never_store_plaintext
    Patient.create!(name: "keep")
    [
      -> { Patient.insert_all([{ name: "a", ssn: "BULK-PLAIN" }]) },
      -> { Patient.insert_all!([{ name: "a", ssn: "BULK-PLAIN" }]) },
      -> { Patient.upsert_all([{ id: 99, name: "a", ssn: "BULK-PLAIN" }]) },
      -> { Patient.update_all(ssn: "BULK-PLAIN") },
      -> { Patient.where(name: "keep").update_all(history: { "a" => "BULK-PLAIN" }) }
    ].each do |bulk|
      err = assert_raises(XWingHPKE::InvalidArgumentError) { bulk.call }
      assert_equal "invalid_argument", err.code
      assert_includes err.message, "bulk writes are not supported"
      refute_includes err.message, "BULK-PLAIN"
    end
    assert_empty Patient.connection.select_values("SELECT ssn FROM patients WHERE ssn LIKE '%BULK-PLAIN%'")
    assert_equal 1, Patient.count
    keep = Patient.find_by(name: "keep")
    keep.update_columns(ssn: "via update_columns")
    assert_equal "via update_columns", Patient.find(keep.id).ssn
    assert_equal 1, Patient.insert_all([{ name: "plain columns still work" }]).length
  end

  def test_aad_extra_is_part_of_the_aad
    a = Class.new(ActiveRecord::Base) do
      self.table_name = "patients"
      pq_encrypts :ssn, aad_extra: ["tenant-a"]
    end
    b = Class.new(ActiveRecord::Base) do
      self.table_name = "patients"
      pq_encrypts :ssn, aad_extra: ["tenant-b"]
    end
    row = a.create!(ssn: "123")
    assert_equal "123", a.find(row.id).ssn
    assert_raises(XWingHPKE::DecryptionError) { b.find(row.id).ssn }
  end

  def test_keyring_defaults_to_the_environment_variable
    XWingHPKE.reset_configuration!
    ENV["XWING_HPKE_KEYS"] = @sk.to_text
    p = Patient.create!(ssn: "from env")
    assert_equal "from env", Patient.find(p.id).ssn
  ensure
    ENV.delete("XWING_HPKE_KEYS")
  end

  def test_invalid_type_is_refused
    err = assert_raises(ArgumentError) do
      Class.new(ActiveRecord::Base) do
        self.table_name = "patients"
        pq_encrypts :ssn, type: :xml
      end
    end
    assert_includes err.message, "type must be one of"
  end

  # ------------------------------------------------ round 2

  # R2-1: no plaintext copy rides on any object ActiveRecord can serialize.
  def test_marshal_of_records_carries_no_plaintext_snapshot
    secret = "SSN-987-65-4321"
    json_secret = "SECRET-DX"
    previous = ::ActiveRecord.marshalling_format_version
    [7.1, 6.1].each do |format|
      ::ActiveRecord.marshalling_format_version = format
      created = Patient.create!(ssn: secret, scan: "SECRET-BIN", history: { "dx" => json_secret })
      found = Patient.find(created.id)
      dumps = { "found, unread" => Marshal.dump(found), "before_type_cast" => Marshal.dump(created.ssn_before_type_cast),
                "attributes_for_database" => Marshal.dump(found.send(:attributes_for_database)) }
      dumps["created"] = Marshal.dump(created) if format >= 7.1 # the 6.1 format dumps the ORM's own attribute values
      dumps.each do |name, dump|
        [secret, json_secret, "SECRET-BIN"].each { |plain| refute_includes dump, plain, "format #{format}: #{name}" }
      end
      assert_equal secret, Marshal.load(Marshal.dump(found)).ssn, "a dumped record still loads and decrypts"
    end
  ensure
    ::ActiveRecord.marshalling_format_version = previous
  end

  def test_no_plaintext_is_attached_to_ciphertexts_or_values
    created = Patient.create!(ssn: "ATTACHED-PLAIN", history: { "k" => "ATTACHED-JSON" })
    found = Patient.find(created.id)
    [created.ssn_before_type_cast, found.ssn_before_type_cast, found.ssn, found.history, created.history].each do |object|
      assert_empty object.instance_variables, "no instance variable on #{object.class}"
    end
  end

  # R2-2: every write path scrubs the binds, update_columns and update_column included.
  def test_failed_column_updates_never_carry_the_plaintext
    saved = Patient.create!(name: "n")
    failures = {
      "update_columns" => -> { saved.update_columns(ssn: "LEAK-COLUMNS", notes: "LEAK-NOTES", required_tag: nil) },
      "update_column" => -> { saved.update_column(:required_tag, nil) },
      "update_columns with history" => -> { Patient.find(saved.id).update_columns(history: { "a" => "LEAK-JSON" }, required_tag: nil) }
    }
    failures.each do |name, failure|
      err = assert_raises(ActiveRecord::NotNullViolation, name, &failure)
      shown = [err.message, err.sql.to_s, err.binds.inspect, err.binds.map { |b| b.respond_to?(:value_before_type_cast) ? b.value_before_type_cast : b }.inspect,
               err.cause&.message.to_s, err.inspect, err.full_message]
      shown.each { |text| refute_match(/LEAK/, text, name) }
      assert_empty err.binds, name
    end
  end

  # R2-5: with an encrypt-only keyring no read surface returns placeholder data.
  def test_encrypt_only_keyring_never_yields_placeholder_data_from_any_reader
    id = Patient.create!(name: "a", ssn: "SSN-ENC", notes: "n0", history: { "x" => 1 }).id
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    record = Patient.find(id)
    readers = {
      "attributes" => -> { record.attributes },
      "attributes[ssn]" => -> { record.attributes["ssn"] },
      "attribute_in_database" => -> { record.attribute_in_database(:ssn) },
      "ssn_was" => -> { record.ssn_was },
      "attribute_was" => -> { record.attribute_was("ssn") },
      "ssn_in_database" => -> { record.ssn_in_database },
      "as_json" => -> { record.as_json },
      "to_json" => -> { record.to_json },
      "serializable_hash" => -> { record.serializable_hash },
      "slice" => -> { record.slice(:ssn) },
      "select first attributes" => -> { Patient.select(:ssn).first.attributes },
      "pluck" => -> { Patient.pluck(:ssn) },
      "dup attributes" => -> { record.dup.attributes },
      "reload" => -> { record.reload.ssn }
    }
    readers.each do |name, read|
      err = assert_raises(XWingHPKE::UnknownKeyError, name, &read)
      assert_equal "unknown_key", err.code
    end
    record.ssn = "NEW-VALUE"
    changes = {
      "changes" => -> { record.changes }, "changed_attributes" => -> { record.changed_attributes },
      "ssn_change" => -> { record.ssn_change }, "changes_to_save" => -> { record.changes_to_save },
      "attribute_change" => -> { record.send(:attribute_change, "ssn") },
      "attribute_change_to_be_saved" => -> { record.send(:attribute_change_to_be_saved, "ssn") }
    }
    changes.each { |name, change| assert_raises(XWingHPKE::UnknownKeyError, name, &change) }
    record.save!
    after_save = {
      "saved_changes" => -> { record.saved_changes }, "previous_changes" => -> { record.previous_changes },
      "attribute_before_last_save" => -> { record.attribute_before_last_save("ssn") },
      "saved_change_to_ssn" => -> { record.saved_change_to_ssn },
      "attribute_previously_was" => -> { record.attribute_previously_was("ssn") }
    }
    after_save.each { |name, read| assert_raises(XWingHPKE::UnknownKeyError, name, &read) }
    export = Class.new(ActiveRecord::Base) { self.table_name = "patients" }
    assert_raises(XWingHPKE::UnknownKeyError) { export.create!(record.attributes.except("id")) }
    assert_equal 1, Patient.where(name: "a").count, "nothing was copied"
    XWingHPKE.configure { |c| c.keyring = @ring }
    assert_equal "NEW-VALUE", Patient.find(id).ssn
  end

  def test_updates_that_do_not_read_still_work_with_an_encrypt_only_keyring
    id = Patient.create!(name: "a", ssn: "S", notes: "n0").id
    XWingHPKE.configure { |c| c.keyring = XWingHPKE::Keyring.new([@sk.public_key]) }
    record = Patient.find(id)
    record.update!(name: "b")
    record.update!(notes: "n1")
    record.ssn = record.notes = "same"
    record.save!
    XWingHPKE.configure { |c| c.keyring = @ring }
    assert_equal(%w[b same same], Patient.find(id).then { |r| [r.name, r.ssn, r.notes] })
  end

  # R2-N4: the record keeps its own copy of an assigned String.
  def test_an_assigned_string_is_copied
    text = +"abc"
    record = Patient.new(ssn: text)
    text << "def"
    record.save!
    assert_equal "abc", Patient.find(record.id).ssn
    frozen = "frozen"
    assert_same frozen, Patient.new(ssn: frozen).ssn, "a frozen String cannot change, it is not copied"
    json = Patient.new(history: "a string")
    assert_equal "a string", json.history
  end
end
