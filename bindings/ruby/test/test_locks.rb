# frozen_string_literal: true

require_relative "test_helper"
require "rbconfig"
require "timeout"

# Contract 02 "Locks and host callbacks": no Rust lock is held while Ruby code runs.
#
# The old glue built the Ruby exception while a Keyring read or write guard was alive. Ruby can
# switch threads there, and the next thread then blocks on the lock while holding the GVL: the whole
# process stops, and an in-process `Thread#join(timeout)` cannot even fire (the main thread needs
# the GVL too). So every scenario runs in a child process with a hard deadline and a SIGKILL.
class TestLocks < Minitest::Test
  DEADLINE = 25
  ROOT = File.expand_path("..", __dir__)

  PRELUDE = <<~RUBY
    require "xwing_hpke"
    require "xwing_hpke/http"
    sk = XWingHPKE::SecretKey.generate
    ring = XWingHPKE::Keyring.new([sk])
    stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1.5
    running = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) < stop }
  RUBY

  # Runs `script` in a fresh Ruby; returns [finished_in_time, output].
  def run_child(script)
    reader, writer = IO.pipe
    pid = Process.spawn(RbConfig.ruby, "-I#{File.join(ROOT, 'lib')}", "-e", PRELUDE + script, out: writer, err: writer, chdir: ROOT)
    writer.close
    finished = wait_or_kill(pid)
    [finished, reader.read]
  ensure
    reader&.close
  end

  def wait_or_kill(pid)
    Timeout.timeout(DEADLINE) { Process.wait(pid) }
    Process.last_status.success?
  rescue Timeout::Error
    Process.kill("KILL", pid)
    Process.wait(pid)
    false
  end

  def assert_finishes(script, message)
    finished, output = run_child(script)
    assert finished, "#{message}: the child hung or failed (#{output.lines.first(3).join})"
    assert_includes output, "done"
  end

  def test_failing_decrypts_while_another_thread_adds_keys
    assert_finishes(<<~RUBY, "decrypt errors raised under the read lock")
      failing = Thread.new { while running.call; begin; ring.decrypt("garbage"); rescue XWingHPKE::XWingHPKEError; end; end }
      adding = Thread.new { while running.call; ring.add_data_key(XWingHPKE::DataKey.generate); end }
      [failing, adding].each(&:join)
      puts "done"
    RUBY
  end

  def test_tampered_requests_while_another_thread_adds_keys
    assert_finishes(<<~RUBY, "open_request errors raised under the read lock")
      sealed = XWingHPKE::HTTP.seal_request(sk.public_key, "POST", "/x", "body")
      bad = sealed.body.dup
      bad.setbyte(bad.bytesize - 1, bad.getbyte(bad.bytesize - 1) ^ 1)
      failing = Thread.new { while running.call; begin; XWingHPKE::HTTP.open_request(ring, "POST", "/x", bad); rescue XWingHPKE::XWingHPKEError; end; end }
      adding = Thread.new { while running.call; ring.add_data_key(XWingHPKE::DataKey.generate); end }
      [failing, adding].each(&:join)
      puts "done"
    RUBY
  end

  def test_errors_raised_under_the_write_lock_while_readers_run
    assert_finishes(<<~RUBY, "duplicate adds raise under the write lock")
      duplicate = XWingHPKE::DataKey.generate
      ring.add_data_key(duplicate)
      failing = Thread.new { while running.call; begin; ring.add_data_key(duplicate); rescue XWingHPKE::XWingHPKEError; end; end }
      wrapped = Thread.new { while running.call; begin; ring.add_wrapped_data_key("pqe1wk:bad"); rescue XWingHPKE::XWingHPKEError; end; end }
      reading = Thread.new { while running.call; ring.decrypt_text(ring.encrypt_text("x")); end }
      [failing, wrapped, reading].each(&:join)
      puts "done"
    RUBY
  end

  def test_a_full_keyring_text_add_failing_while_readers_run
    assert_finishes(<<~RUBY, "add_text errors raised under the write lock")
      failing = Thread.new { while running.call; begin; ring.add_text("pqe1sk:broken"); rescue XWingHPKE::XWingHPKEError; end; end }
      reading = Thread.new { while running.call; begin; ring.open("junk"); rescue XWingHPKE::XWingHPKEError; end; end }
      [failing, reading].each(&:join)
      puts "done"
    RUBY
  end

  def test_failing_decrypt_text_while_another_thread_adds_keys
    assert_finishes(<<~RUBY, "decrypt_text errors raised under the read lock")
      failing = Thread.new { while running.call; begin; ring.decrypt_text("pqe1m:garbage"); rescue XWingHPKE::XWingHPKEError; end; end }
      adding = Thread.new { while running.call; ring.add_data_key(XWingHPKE::DataKey.generate); end }
      [failing, adding].each(&:join)
      puts "done"
    RUBY
  end

  def test_duplicate_add_secret_key_while_another_thread_encrypts
    assert_finishes(<<~RUBY, "add_secret_key errors raised under the write lock")
      failing = Thread.new { while running.call; begin; ring.add_secret_key(sk); rescue XWingHPKE::XWingHPKEError; end; end }
      reading = Thread.new { while running.call; ring.encrypt("x"); end }
      [failing, reading].each(&:join)
      puts "done"
    RUBY
  end

  def test_duplicate_add_public_key_while_another_thread_encrypts
    assert_finishes(<<~RUBY, "add_public_key errors raised under the write lock")
      failing = Thread.new { while running.call; begin; ring.add_public_key(sk.public_key); rescue XWingHPKE::XWingHPKEError; end; end }
      reading = Thread.new { while running.call; ring.encrypt("x"); end }
      [failing, reading].each(&:join)
      puts "done"
    RUBY
  end
end
